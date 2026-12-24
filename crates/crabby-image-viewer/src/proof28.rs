//! Proof/depth round 28: hostile / false-ready depth.

#[cfg(test)]
mod tests {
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

    // ------------------------------------------------ seeded: PNG ancillary values
    #[test]
    fn png_colour_ancillary_values_reader_voids() {
        // gAMA zero, pHYs zero dimension, cHRM zero
        // chromaticities, cICP bad enums, mDCv zero,
        // cLLI fall>max: audit errors and embed refuses,
        // the reader claimed the title. (sRGB intent,
        // pHYs unit and tIME values were proof27.)
        let xmp = || xmp_itxt(title_packet("T").as_bytes());
        let cases: Vec<(&str, Vec<u8>)> = vec![
            (
                "gama-zero",
                rgb_png(vec![png_chunk(b"gAMA", &0u32.to_be_bytes()), xmp()]),
            ),
            (
                "phys-zero",
                rgb_png(vec![
                    png_chunk(b"pHYs", &[0, 0, 0, 0, 0, 0, 0, 1, 1]),
                    xmp(),
                ]),
            ),
            (
                "chrm-zero",
                rgb_png(vec![png_chunk(b"cHRM", &[0u8; 32]), xmp()]),
            ),
            (
                "cicp-bad-enum",
                rgb_png(vec![png_chunk(b"cICP", &[99, 99, 1, 9]), xmp()]),
            ),
            (
                "mdcv-zero",
                rgb_png(vec![png_chunk(b"mDCv", &[0u8; 24]), xmp()]),
            ),
            (
                "clli-fall-gt-max",
                rgb_png(vec![png_chunk(b"cLLI", &[0, 0, 0, 1, 0, 0, 0, 2]), xmp()]),
            ),
        ];
        for (name, data) in cases {
            assert_void(name, &data);
        }
        let ok = rgb_png(vec![png_chunk(b"gAMA", &45455u32.to_be_bytes()), xmp()]);
        assert_eq!(crate::xmp_metadata(&ok).title.as_deref(), Some("T"));
    }

    #[test]
    fn png_misc_ancillary_values_reader_voids() {
        // sTER/oFFs/sCAL/pCAL/gIFg/gIFt/gIFx values audit
        // rejects and embed refuses; reader claimed.
        let xmp = || xmp_itxt(title_packet("T").as_bytes());
        let cases: Vec<(&str, Vec<u8>)> = vec![
            ("ster-9", rgb_png(vec![png_chunk(b"sTER", &[9]), xmp()])),
            (
                "offs-unit-9",
                rgb_png(vec![
                    png_chunk(b"oFFs", &[0, 0, 0, 0, 0, 0, 0, 0, 9]),
                    xmp(),
                ]),
            ),
            (
                "scal-bad",
                rgb_png(vec![png_chunk(b"sCAL", b"\x09-1\0-2"), xmp()]),
            ),
            (
                "pcal-junk",
                rgb_png(vec![png_chunk(b"pCAL", b"n\0junk"), xmp()]),
            ),
            (
                "gifg-bad",
                rgb_png(vec![png_chunk(b"gIFg", &[9, 9, 0, 0]), xmp()]),
            ),
            (
                "gift-zero-grid",
                rgb_png(vec![png_chunk(b"gIFt", &[0u8; 24]), xmp()]),
            ),
            (
                "gifx-short",
                rgb_png(vec![png_chunk(b"gIFx", &[0u8; 3]), xmp()]),
            ),
        ];
        for (name, data) in cases {
            assert_void(name, &data);
        }
    }

    #[test]
    fn png_text_ancillary_values_reader_voids() {
        // Malformed tEXt/zTXt/iTXt framing and sPLT shape
        // beside a valid XMP iTXt: audit errors, embed
        // refuses, reader claimed.
        let xmp = || xmp_itxt(title_packet("T").as_bytes());
        let cases: Vec<(&str, Vec<u8>)> = vec![
            (
                "text-bad-keyword",
                rgb_png(vec![png_chunk(b"tEXt", b"\x01bad\0hi"), xmp()]),
            ),
            (
                "text-control",
                rgb_png(vec![png_chunk(b"tEXt", b"K\0a\x01b"), xmp()]),
            ),
            (
                "ztxt-bad-method",
                rgb_png(vec![png_chunk(b"zTXt", b"K\0\x09junk"), xmp()]),
            ),
            (
                "itxt-bad-lang",
                rgb_png(vec![png_chunk(b"iTXt", b"K\0\0\0-en-\0\0hi"), xmp()]),
            ),
            (
                "splt-bad-depth",
                rgb_png(vec![
                    png_chunk(b"sPLT", b"pal\0\x07\xff\0\0\xff\0\x01"),
                    xmp(),
                ]),
            ),
            (
                "splt-freq-order",
                rgb_png(vec![
                    png_chunk(b"sPLT", b"pal\0\x08\xff\0\0\xff\0\x01\0\xff\0\xff\0\x09"),
                    xmp(),
                ]),
            ),
        ];
        for (name, data) in cases {
            assert_void(name, &data);
        }
        let ok = rgb_png(vec![png_chunk(b"tEXt", b"Comment\0hi"), xmp()]);
        assert_eq!(crate::xmp_metadata(&ok).title.as_deref(), Some("T"));
    }

    #[test]
    fn png_trns_bkgd_hist_sbit_shape_reader_voids() {
        // Colour-type shapes audit/embed enforce; the
        // reader gate checked only tRNS-with-alpha and
        // after-IDAT placement.
        let xmp = || xmp_itxt(title_packet("T").as_bytes());
        let pal_idat = || png_chunk(b"IDAT", &stored_zlib(&[0, 0]));
        let cases: Vec<(&str, Vec<u8>)> = vec![
            (
                "trns-wrong-len",
                rgb_png(vec![png_chunk(b"tRNS", &[0, 0]), xmp()]),
            ),
            (
                "trns-sample-past-depth",
                rgb_png(vec![png_chunk(b"tRNS", &[1, 0, 0, 0, 0, 0]), xmp()]),
            ),
            (
                "bkgd-wrong-len",
                rgb_png(vec![png_chunk(b"bKGD", &[0, 0]), xmp()]),
            ),
            (
                "bkgd-sample-past-depth",
                rgb_png(vec![png_chunk(b"bKGD", &[1, 0, 0, 0, 0, 0]), xmp()]),
            ),
            (
                "hist-no-plte",
                rgb_png(vec![png_chunk(b"hIST", &[0, 1]), xmp()]),
            ),
            (
                "sbit-wrong-len",
                rgb_png(vec![png_chunk(b"sBIT", &[8]), xmp()]),
            ),
            (
                "sbit-past-depth",
                rgb_png(vec![png_chunk(b"sBIT", &[9, 8, 8]), xmp()]),
            ),
            (
                "sbit-zero",
                rgb_png(vec![png_chunk(b"sBIT", &[0, 8, 8]), xmp()]),
            ),
            (
                "hist-wrong-len",
                png_wrap(vec![
                    ihdr_ct(1, 1, 8, 3),
                    png_chunk(b"PLTE", &[255, 0, 0]),
                    png_chunk(b"hIST", &[0, 1, 0, 2]),
                    xmp(),
                    pal_idat(),
                ]),
            ),
            (
                "bkgd-index-oob",
                png_wrap(vec![
                    ihdr_ct(1, 1, 8, 3),
                    png_chunk(b"PLTE", &[255, 0, 0]),
                    png_chunk(b"bKGD", &[5]),
                    xmp(),
                    pal_idat(),
                ]),
            ),
            (
                "trns-too-many",
                png_wrap(vec![
                    ihdr_ct(1, 1, 8, 3),
                    png_chunk(b"PLTE", &[255, 0, 0]),
                    png_chunk(b"tRNS", &[1, 2]),
                    xmp(),
                    pal_idat(),
                ]),
            ),
        ];
        for (name, data) in cases {
            assert_void(name, &data);
        }
    }

    #[test]
    fn png_ancillary_placement_and_colour_conflict_reader_voids() {
        // After-IDAT ancillary kinds proof27 did not
        // cover, iCCP/pCAL after PLTE, tRNS/bKGD before
        // PLTE, and competing colour descriptions.
        let xmp = || xmp_itxt(title_packet("T").as_bytes());
        let pal_idat = || png_chunk(b"IDAT", &stored_zlib(&[0, 0]));
        let after = |kind: &[u8; 4], body: &[u8]| {
            png_wrap(vec![ihdr(1, 1), xmp(), idat_rgb(), png_chunk(kind, body)])
        };
        let cases: Vec<(&str, Vec<u8>)> = vec![
            (
                "offs-after-idat",
                after(b"oFFs", &[0, 0, 0, 0, 0, 0, 0, 0, 0]),
            ),
            ("scal-after-idat", after(b"sCAL", b"\x011\01")),
            ("ster-after-idat", after(b"sTER", &[0])),
            ("gifg-after-idat", after(b"gIFg", &[0, 0, 0, 0])),
            (
                "iccp-after-plte",
                png_wrap(vec![
                    ihdr_ct(1, 1, 8, 3),
                    png_chunk(b"PLTE", &[255, 0, 0]),
                    png_chunk(b"iCCP", b"p\0\0junk"),
                    xmp(),
                    pal_idat(),
                ]),
            ),
            (
                "pcal-after-plte",
                png_wrap(vec![
                    ihdr_ct(1, 1, 8, 3),
                    png_chunk(b"PLTE", &[255, 0, 0]),
                    png_chunk(b"pCAL", b"n\0\0\0\0\0\0\0\0\x01\0\0\x02\0\x30\0\x31"),
                    xmp(),
                    pal_idat(),
                ]),
            ),
            (
                "trns-before-plte",
                png_wrap(vec![
                    ihdr_ct(1, 1, 8, 3),
                    png_chunk(b"tRNS", &[128]),
                    png_chunk(b"PLTE", &[255, 0, 0]),
                    xmp(),
                    pal_idat(),
                ]),
            ),
            (
                "bkgd-before-plte",
                png_wrap(vec![
                    ihdr_ct(1, 1, 8, 3),
                    png_chunk(b"bKGD", &[0]),
                    png_chunk(b"PLTE", &[255, 0, 0]),
                    xmp(),
                    pal_idat(),
                ]),
            ),
            (
                "cicp-srgb-conflict",
                rgb_png(vec![
                    png_chunk(b"cICP", &[9, 13, 0, 1]),
                    png_chunk(b"sRGB", &[0]),
                    xmp(),
                ]),
            ),
            (
                "srgb-iccp-conflict",
                rgb_png(vec![
                    png_chunk(b"sRGB", &[0]),
                    png_chunk(b"iCCP", b"p\0\0junk"),
                    xmp(),
                ]),
            ),
        ];
        for (name, data) in cases {
            assert_void(name, &data);
        }
    }

    #[test]
    fn png_exif_junk_reader_voids() {
        // Proof27 voided malformed EXIF in WebP/JPEG; a
        // junk/empty/bad-magic PNG eXIf beside valid XMP
        // still claimed (audit sub-audit errors, embed
        // refuses).
        let xmp = || xmp_itxt(title_packet("T").as_bytes());
        let cases: Vec<(&str, Vec<u8>)> = vec![
            (
                "exif-junk",
                rgb_png(vec![png_chunk(b"eXIf", b"junkjunk"), xmp()]),
            ),
            ("exif-empty", rgb_png(vec![png_chunk(b"eXIf", b""), xmp()])),
            (
                "exif-bad-magic",
                rgb_png(vec![png_chunk(b"eXIf", b"II\x63\0\x08\0\0\0\0\0"), xmp()]),
            ),
        ];
        for (name, data) in cases {
            assert_void(name, &data);
        }
        let ok = rgb_png(vec![
            png_chunk(b"eXIf", b"II*\0\x08\0\0\0\0\0\0\0\0\0"),
            xmp(),
        ]);
        assert_eq!(crate::xmp_metadata(&ok).title.as_deref(), Some("T"));
    }

    #[test]
    fn png_apng_structure_leftovers_reader_voids() {
        // First fcTL before IDAT not the full canvas, a
        // frame with no data, fdAT split by a text chunk:
        // audit/strip/embed refuse, reader claimed.
        let xmp = || xmp_itxt(title_packet("T").as_bytes());
        let actl = |f: u32| {
            let mut b = f.to_be_bytes().to_vec();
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
        let stream = stored_zlib(&[0, 255, 0, 0]);
        let (a, b) = stream.split_at(6);
        let fd = |seq: u32, part: &[u8]| {
            let mut v = seq.to_be_bytes().to_vec();
            v.extend_from_slice(part);
            png_chunk(b"fdAT", &v)
        };
        let cases: Vec<(&str, Vec<u8>)> = vec![
            (
                "first-fctl-subrect",
                png_wrap(vec![
                    ihdr(2, 1),
                    actl(1),
                    fctl(0, 1, 1),
                    xmp(),
                    png_chunk(b"IDAT", &stored_zlib(&[0, 255, 0, 0, 0, 255, 0])),
                ]),
            ),
            (
                "frame-no-data",
                png_wrap(vec![
                    ihdr(1, 1),
                    actl(2),
                    fctl(0, 1, 1),
                    xmp(),
                    idat_rgb(),
                    fctl(1, 1, 1),
                ]),
            ),
            (
                "fdat-split-by-text",
                png_wrap(vec![
                    ihdr(1, 1),
                    actl(2),
                    fctl(0, 1, 1),
                    xmp(),
                    idat_rgb(),
                    fctl(1, 1, 1),
                    fd(2, a),
                    png_chunk(b"tEXt", b"K\0v"),
                    fd(3, b),
                ]),
            ),
        ];
        for (name, data) in cases {
            assert_void(name, &data);
        }
        let ok = png_wrap(vec![ihdr(1, 1), actl(1), fctl(0, 1, 1), xmp(), idat_rgb()]);
        assert_eq!(crate::xmp_metadata(&ok).title.as_deref(), Some("T"));
    }

    // ------------------------------------------------ seeded: JPEG framing
    #[test]
    fn jpeg_standalone_marker_reader_voids() {
        // RSTn/TEM between segments: audit errors and
        // strip/embed refuse; the segment walk skipped
        // them and the reader claimed.
        for (name, marker) in [("rst0-in-header", 0xD0u8), ("tem-in-header", 0x01)] {
            let mut parts = vec![vec![0xFF, marker], jpeg_xmp()];
            parts.extend(jpeg_tail());
            assert_void(name, &jpeg(parts));
        }
    }

    #[test]
    fn jpeg_reserved_marker_reader_voids() {
        // Reserved markers (FF02/FFDF/FFF0): audit errors
        // and embed refuses; reader claimed. (Strip drops
        // unknown segments by design and is unchanged.)
        for (name, marker) in [
            ("reserved-02", 0x02u8),
            ("reserved-df", 0xDF),
            ("reserved-f0", 0xF0),
        ] {
            let mut parts = vec![seg(marker, b"junk"), jpeg_xmp()];
            parts.extend(jpeg_tail());
            assert_void(name, &jpeg(parts));
        }
        let mut parts = vec![jpeg_xmp()];
        parts.extend(jpeg_tail());
        assert_eq!(
            crate::xmp_metadata(&jpeg(parts)).title.as_deref(),
            Some("T")
        );
    }

    // ------------------------------------------------ seeded: TIFF structure
    fn tiff(entries: &[(u16, u16, u32, u32)], next: u32, tail: &[u8]) -> Vec<u8> {
        let mut out = b"II*\0".to_vec();
        out.extend(8u32.to_le_bytes());
        out.extend((entries.len() as u16).to_le_bytes());
        for &(tag, ty, n, v) in entries {
            out.extend(tag.to_le_bytes());
            out.extend(ty.to_le_bytes());
            out.extend(n.to_le_bytes());
            out.extend(v.to_le_bytes());
        }
        out.extend(next.to_le_bytes());
        out.extend_from_slice(tail);
        out
    }
    fn tiff_xmp(extra: &[(u16, u16, u32, u32)]) -> Vec<u8> {
        let pkt = title_packet("T");
        let n = 5 + extra.len();
        let strip_at = (8 + 2 + n * 12 + 4) as u32;
        let xmp_at = strip_at + 4;
        let mut entries = vec![
            (256, 4, 1, 1),
            (257, 4, 1, 1),
            (273, 4, 1, strip_at),
            (279, 4, 1, 4),
        ];
        entries.extend_from_slice(extra);
        entries.sort_by_key(|e| e.0);
        entries.push((700, 1, pkt.len() as u32, xmp_at));
        let mut tail = vec![255, 0, 0, 255];
        tail.extend(pkt.as_bytes());
        tiff(&entries, 0, &tail)
    }

    #[test]
    fn tiff_value_extent_reader_voids() {
        // Non-geometry value extents past EOF or laid
        // over the header/directory/strip: audit errors,
        // the gate only checked geometry/strip extents.
        // Strip sits at 86 in these 6-entry fixtures.
        let cases: Vec<(&str, Vec<u8>)> = vec![
            ("make-outside", tiff_xmp(&[(271, 2, 100, 99999)])),
            ("make-overlaps-strip", tiff_xmp(&[(271, 2, 100, 86)])),
            ("make-overlaps-header", tiff_xmp(&[(271, 2, 100, 0)])),
        ];
        for (name, data) in cases {
            assert_void(name, &data);
        }
    }

    #[test]
    fn tiff_chained_ifd_structure_reader_voids() {
        // Proof27 checked entry structure in IFD0 only;
        // a second page with duplicate/out-of-order/
        // unknown-type/zero-count entries or a value
        // extent past EOF still claimed.
        let pkt = title_packet("T");
        let strip_at = (8 + 2 + 5 * 12 + 4) as u32;
        let xmp_at = strip_at + 4;
        let ifd1 = xmp_at + pkt.len() as u32;
        let build = |page2: &[(u16, u16, u32, u32)]| {
            let mut tail = vec![255, 0, 0, 255];
            tail.extend(pkt.as_bytes());
            let mut d = tiff(
                &[
                    (256, 4, 1, 1),
                    (257, 4, 1, 1),
                    (273, 4, 1, strip_at),
                    (279, 4, 1, 4),
                    (700, 1, pkt.len() as u32, xmp_at),
                ],
                ifd1,
                &tail,
            );
            d.extend((page2.len() as u16).to_le_bytes());
            for &(tag, ty, n, v) in page2 {
                d.extend(tag.to_le_bytes());
                d.extend(ty.to_le_bytes());
                d.extend(n.to_le_bytes());
                d.extend(v.to_le_bytes());
            }
            d.extend(0u32.to_le_bytes());
            d
        };
        let cases: Vec<(&str, Vec<u8>)> = vec![
            (
                "page2-duplicate",
                build(&[(271, 2, 2, 0x41), (271, 2, 2, 0x42)]),
            ),
            (
                "page2-out-of-order",
                build(&[(272, 2, 2, 0x41), (271, 2, 2, 0x42)]),
            ),
            ("page2-unknown-type", build(&[(271, 99, 1, 0)])),
            ("page2-zero-count", build(&[(271, 2, 0, 0)])),
            ("page2-value-outside", build(&[(271, 2, 100, 99999)])),
        ];
        for (name, data) in cases {
            assert_void(name, &data);
        }
    }

    #[test]
    fn tiff_pointer_ifd_outside_reader_voids() {
        // SubIFD/Exif/GPS/Interop pointers past EOF:
        // audit walks them and errors; the gate never
        // read the pointer tags.
        let pkt = title_packet("T");
        let strip_at = (8 + 2 + 6 * 12 + 4) as u32;
        let xmp_at = strip_at + 4;
        let mut tail = vec![255, 0, 0, 255];
        tail.extend(pkt.as_bytes());
        for (name, tag) in [
            ("subifd-outside", 330u16),
            ("exif-ptr-outside", 34665),
            ("gps-ptr-outside", 34853),
            ("interop-ptr-outside", 40965),
        ] {
            let mut entries = vec![
                (256, 4, 1, 1),
                (257, 4, 1, 1),
                (273, 4, 1, strip_at),
                (279, 4, 1, 4),
                (700, 1, pkt.len() as u32, xmp_at),
                (tag, 4, 1, 99999),
            ];
            entries.sort_by_key(|e| e.0);
            assert_void(name, &tiff(&entries, 0, &tail));
        }
    }

    // ------------------------------------------------ seeded: amplification
    #[test]
    fn png_aggregate_ancillary_inflate_reader_bounded() {
        // The proof27 zTXt pile beside a valid XMP: the
        // reader gate must apply the same aggregate
        // ancillary-inflate budget as audit/embed/APNG
        // decode instead of claiming past it (and must
        // not inflate every chunk to decide).
        let stream = zlib_zeros(16 * 1024 * 1024);
        let mut chunks = vec![ihdr(1, 1)];
        for i in 0..24 {
            let mut body = format!("K{i}\0").into_bytes();
            body.push(0);
            body.extend_from_slice(&stream);
            chunks.push(png_chunk(b"zTXt", &body));
        }
        chunks.push(xmp_itxt(title_packet("T").as_bytes()));
        chunks.push(idat_rgb());
        let data = png_wrap(chunks);
        let start = std::time::Instant::now();
        let title = crate::xmp_metadata(&data).title;
        assert!(
            start.elapsed() < std::time::Duration::from_secs(6),
            "aggregate ancillary inflate reader took {:?}",
            start.elapsed()
        );
        assert_eq!(title, None, "over-budget ancillary inflate must void");
    }

    fn apng_pile() -> Vec<u8> {
        // 400 frames of 256x256 RGB zeros: ~78 MiB of
        // fdAT raw from a ~0.5 MB file.
        let (w, h) = (256u32, 256u32);
        let raw_len = (h * (1 + 3 * w)) as usize;
        let stream = zlib_zeros(raw_len);
        let frames = 400u32;
        let actl = {
            let mut b = frames.to_be_bytes().to_vec();
            b.extend(0u32.to_be_bytes());
            png_chunk(b"acTL", &b)
        };
        let fctl = |seq: u32| {
            let mut b = vec![0u8; 26];
            b[0..4].copy_from_slice(&seq.to_be_bytes());
            b[4..8].copy_from_slice(&w.to_be_bytes());
            b[8..12].copy_from_slice(&h.to_be_bytes());
            png_chunk(b"fcTL", &b)
        };
        let mut chunks = vec![
            ihdr(w, h),
            actl,
            fctl(0),
            xmp_itxt(title_packet("T").as_bytes()),
        ];
        chunks.push(png_chunk(b"IDAT", &stream));
        let mut seq = 1u32;
        for _ in 1..frames {
            chunks.push(fctl(seq));
            seq += 1;
            let mut fb = seq.to_be_bytes().to_vec();
            fb.extend_from_slice(&stream);
            chunks.push(png_chunk(b"fdAT", &fb));
            seq += 1;
        }
        png_wrap(chunks)
    }

    #[test]
    fn apng_fdat_aggregate_reader_bounded() {
        // The reader gate inflated every fdAT frame with
        // no aggregate budget (audit/APNG decode already
        // bound total frame pixels).
        let data = apng_pile();
        let start = std::time::Instant::now();
        let title = crate::xmp_metadata(&data).title;
        assert!(
            start.elapsed() < std::time::Duration::from_secs(4),
            "aggregate fdAT inflate reader took {:?}",
            start.elapsed()
        );
        assert_eq!(title, None, "over-budget fdAT aggregate must void");
    }

    #[test]
    fn apng_fdat_aggregate_strip_embed_refuse() {
        // Strip/embed validated every fdAT frame with no
        // aggregate budget and certified the pile.
        let data = apng_pile();
        let start = std::time::Instant::now();
        assert!(
            crate::strip_metadata(&data, true).is_err(),
            "strip must refuse"
        );
        assert!(
            start.elapsed() < std::time::Duration::from_secs(4),
            "aggregate fdAT strip took {:?}",
            start.elapsed()
        );
        let meta = crate::XmpMetadata {
            title: Some("N".into()),
            ..Default::default()
        };
        let start = std::time::Instant::now();
        assert!(crate::embed_xmp(&data, &meta).is_err(), "embed must refuse");
        assert!(
            start.elapsed() < std::time::Duration::from_secs(4),
            "aggregate fdAT embed took {:?}",
            start.elapsed()
        );
    }

    #[test]
    fn png_splt_names_quadratic_bounded() {
        // 20k sPLT chunks with long shared-prefix names:
        // duplicate-name checks in the reader gate and
        // strip/embed were Vec scans (quadratic; audit
        // already uses a HashSet).
        let mut chunks = vec![ihdr(1, 1)];
        for i in 0..20_000u32 {
            let name = format!("{:0>70}{i:05}", "a");
            let mut body = name.into_bytes();
            body.push(0);
            body.push(8);
            body.extend([255, 0, 0, 255, 0, 1]);
            chunks.push(png_chunk(b"sPLT", &body));
        }
        chunks.push(xmp_itxt(title_packet("T").as_bytes()));
        chunks.push(idat_rgb());
        let data = png_wrap(chunks);
        let start = std::time::Instant::now();
        assert_eq!(crate::xmp_metadata(&data).title.as_deref(), Some("T"));
        assert!(
            start.elapsed() < std::time::Duration::from_secs(2),
            "sPLT name reader took {:?}",
            start.elapsed()
        );
        let start = std::time::Instant::now();
        assert!(crate::strip_metadata(&data, true).is_ok());
        assert!(
            start.elapsed() < std::time::Duration::from_secs(2),
            "sPLT name strip took {:?}",
            start.elapsed()
        );
    }
}
