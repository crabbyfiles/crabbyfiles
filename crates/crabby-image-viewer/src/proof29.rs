//! Proof/depth round 29: hostile / false-ready depth.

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
    fn assert_void(name: &str, data: &[u8]) {
        assert!(
            crate::hostile::audit_image(data).has_errors(),
            "{name}: audit must error (fixture sanity): {}",
            crate::hostile::audit_image(data).summary()
        );
        assert_eq!(crate::xmp_metadata(data).title, None, "{name}");
    }

    // ------------------------------------------------ seeded: JPEG coding finish/entropy
    #[test]
    fn jpeg_finish_state_reader_voids() {
        // The reader gate fed segments to the coding state
        // but never finished it: unreferenced tables, an
        // Adobe transform disagreeing with the frame, a
        // scan covering only some components/coefficients,
        // and a zero-height frame with no DNL all audit as
        // errors and strip/embed refuse, yet the reader
        // claimed the title.
        let mut cases: Vec<(&str, Vec<u8>)> = Vec::new();
        {
            let mut dqt1 = vec![1u8];
            dqt1.extend([16u8; 64]);
            let mut parts = vec![jpeg_xmp(), seg(0xDB, &dqt1)];
            parts.extend(jpeg_tail());
            cases.push(("unref-dqt", jpeg(parts)));
        }
        {
            let mut dht = vec![1u8, 1];
            dht.extend([0u8; 15]);
            dht.push(0);
            let mut parts = vec![jpeg_xmp(), seg(0xC4, &dht)];
            parts.extend(jpeg_tail());
            cases.push(("unref-dht", jpeg(parts)));
        }
        {
            let mut parts = vec![seg(0xEE, b"Adobe\0\x64\0\0\0\0\x01"), jpeg_xmp()];
            parts.extend(jpeg_tail());
            cases.push(("adobe-transform-mismatch", jpeg(parts)));
        }
        {
            // Baseline 3-component frame, scan covers one.
            let mut tail = jpeg_tail();
            let mut sof = vec![8u8];
            sof.extend(8u16.to_be_bytes());
            sof.extend(8u16.to_be_bytes());
            sof.extend([3, 1, 0x11, 0, 2, 0x11, 0, 3, 0x11, 0]);
            tail[3] = seg(0xC0, &sof);
            let mut parts = vec![jpeg_xmp()];
            parts.extend(tail);
            cases.push(("baseline-partial-scan", jpeg(parts)));
        }
        {
            // Progressive frame, DC-only scan.
            let mut tail = jpeg_tail();
            let mut sof = vec![8u8];
            sof.extend(8u16.to_be_bytes());
            sof.extend(8u16.to_be_bytes());
            sof.extend([1, 1, 0x11, 0]);
            tail[3] = seg(0xC2, &sof);
            let mut scan = seg(0xDA, &[1, 1, 0, 0, 0, 0]);
            scan.push(0x11);
            tail[4] = scan;
            let mut parts = vec![jpeg_xmp()];
            parts.extend(tail);
            cases.push(("progressive-dc-only", jpeg(parts)));
        }
        {
            // Zero-height frame, no DNL ever defines it.
            let mut tail = jpeg_tail();
            let mut sof = vec![8u8];
            sof.extend(0u16.to_be_bytes());
            sof.extend(8u16.to_be_bytes());
            sof.extend([1, 1, 0x11, 0]);
            tail[3] = seg(0xC0, &sof);
            let mut parts = vec![jpeg_xmp()];
            parts.extend(tail);
            cases.push(("sof-h0-no-dnl", jpeg(parts)));
        }
        for (name, data) in cases {
            assert_void(name, &data);
        }
        let mut parts = vec![jpeg_xmp()];
        parts.extend(jpeg_tail());
        assert_eq!(
            crate::xmp_metadata(&jpeg(parts)).title.as_deref(),
            Some("T")
        );
    }

    #[test]
    fn jpeg_entropy_restart_reader_voids() {
        // Restart markers inside scan entropy were never
        // fed to the coding state in the reader gate: RST
        // with no DRI, out of sequence, or in the wrong
        // count for the MCU geometry audit as errors and
        // strip/embed refuse, yet the reader claimed.
        let build = |dri: Option<u16>, w: u16, entropy: &[u8]| -> Vec<u8> {
            let mut parts = vec![jpeg_xmp()];
            if let Some(d) = dri {
                parts.push(seg(0xDD, &d.to_be_bytes()));
            }
            let mut tail = jpeg_tail();
            let mut sof = vec![8u8];
            sof.extend(8u16.to_be_bytes());
            sof.extend(w.to_be_bytes());
            sof.extend([1, 1, 0x11, 0]);
            tail[3] = seg(0xC0, &sof);
            let mut scan = seg(0xDA, &[1, 1, 0, 0, 63, 0]);
            scan.extend_from_slice(entropy);
            tail[4] = scan;
            parts.extend(tail);
            jpeg(parts)
        };
        let cases: Vec<(&str, Vec<u8>)> = vec![
            ("rst-no-dri", build(None, 8, &[0x11, 0xFF, 0xD0, 0x11])),
            (
                "rst-wrong-sequence",
                build(Some(1), 8, &[0x11, 0xFF, 0xD1, 0x11]),
            ),
            (
                "rst-count-extra",
                build(Some(100), 8, &[0x11, 0xFF, 0xD0, 0x11]),
            ),
            // 64x8, one component: 8 MCUs, DRI 1 wants 7 RSTs.
            ("rst-count-missing", build(Some(1), 64, &[0x11])),
        ];
        for (name, data) in cases {
            assert_void(name, &data);
        }
    }

    #[test]
    fn jpeg_dnl_height_reader_claims() {
        // The legal DNL form (zero-height SOF, DNL right
        // after the first scan) audits clean and
        // strip/embed accept it, but the reader gate never
        // fed scan entropy to the coding state, so the
        // DNL always looked misplaced and the title was
        // voided for a well-formed file.
        let mut tail = jpeg_tail();
        let mut sof = vec![8u8];
        sof.extend(0u16.to_be_bytes());
        sof.extend(8u16.to_be_bytes());
        sof.extend([1, 1, 0x11, 0]);
        tail[3] = seg(0xC0, &sof);
        let mut parts = vec![jpeg_xmp()];
        parts.extend(tail);
        parts.push(seg(0xDC, &8u16.to_be_bytes()));
        let data = jpeg(parts);
        assert!(
            !crate::hostile::audit_image(&data).has_errors(),
            "fixture sanity: {}",
            crate::hostile::audit_image(&data).summary()
        );
        assert_eq!(crate::xmp_metadata(&data).title.as_deref(), Some("T"));
    }

    // ------------------------------------------------ seeded: APNG fdAT rows
    #[test]
    fn png_apng_fdat_rows_reader_voids() {
        // fdAT frames were inflated to exact length in the
        // reader gate but their rows were never examined:
        // a filter byte past 4 (audit errors) or a palette
        // index past the PLTE (strip/embed refuse) in a
        // later frame still claimed the title, while the
        // same bytes in IDAT void.
        let xmp = || xmp_itxt(title_packet("T").as_bytes());
        let actl = |f: u32| {
            let mut b = f.to_be_bytes().to_vec();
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
        let fd = |seq: u32, raw: &[u8]| {
            let mut v = seq.to_be_bytes().to_vec();
            v.extend(stored_zlib(raw));
            png_chunk(b"fdAT", &v)
        };
        let filter = png_wrap(vec![
            ihdr(1, 1),
            actl(2),
            fctl(0),
            xmp(),
            idat_rgb(),
            fctl(1),
            fd(2, &[9, 255, 0, 0]),
        ]);
        assert_void("fdat-filter9", &filter);
        let palette = png_wrap(vec![
            ihdr_ct(1, 1, 8, 3),
            actl(2),
            png_chunk(b"PLTE", &[255, 0, 0]),
            fctl(0),
            xmp(),
            png_chunk(b"IDAT", &stored_zlib(&[0, 0])),
            fctl(1),
            fd(2, &[0, 5]),
        ]);
        let meta = crate::XmpMetadata {
            title: Some("N".into()),
            ..Default::default()
        };
        assert!(
            crate::strip_metadata(&palette, true).is_err()
                && crate::embed_xmp(&palette, &meta).is_err(),
            "fixture sanity: strip/embed must refuse fdat-palette-oob"
        );
        assert_eq!(
            crate::xmp_metadata(&palette).title,
            None,
            "fdat-palette-oob"
        );
        let ok = png_wrap(vec![
            ihdr(1, 1),
            actl(2),
            fctl(0),
            xmp(),
            idat_rgb(),
            fctl(1),
            fd(2, &[0, 0, 255, 0]),
        ]);
        assert_eq!(crate::xmp_metadata(&ok).title.as_deref(), Some("T"));
    }

    // ------------------------------------------------ seeded: TIFF pointer IFDs / segments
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
    /// TIFF with XMP title; `extra` IFD0 entries and bytes
    /// appended after strip+XMP. Returns (data, tail_at)
    /// where tail_at is where `tail_extra` lands.
    fn tiff_xmp(extra: &[(u16, u16, u32, u32)], tail_extra: &[u8]) -> (Vec<u8>, u32) {
        let pkt = title_packet("T");
        let n = 5 + extra.len();
        let strip_at = (8 + 2 + n * 12 + 4) as u32;
        let xmp_at = strip_at + 4;
        let tail_at = xmp_at + pkt.len() as u32;
        let mut entries = vec![
            (256, 4, 1, 1),
            (257, 4, 1, 1),
            (273, 4, 1, strip_at),
            (279, 4, 1, 4),
        ];
        entries.extend_from_slice(extra);
        entries.push((700, 1, pkt.len() as u32, xmp_at));
        entries.sort_by_key(|e| e.0);
        let mut tail = vec![255, 0, 0, 255];
        tail.extend(pkt.as_bytes());
        tail.extend_from_slice(tail_extra);
        (tiff(&entries, 0, &tail), tail_at)
    }
    fn mk_ifd(entries: &[(u16, u16, u32, u32)], next: u32) -> Vec<u8> {
        let mut out = (entries.len() as u16).to_le_bytes().to_vec();
        for &(tag, ty, n, v) in entries {
            out.extend(tag.to_le_bytes());
            out.extend(ty.to_le_bytes());
            out.extend(n.to_le_bytes());
            out.extend(v.to_le_bytes());
        }
        out.extend(next.to_le_bytes());
        out
    }
    /// One pointer entry whose target IFD is the tail.
    fn tiff_pointer(tag: u16, ifd_entries: &[(u16, u16, u32, u32)], next: u32) -> Vec<u8> {
        let (_, tail_at) = tiff_xmp(&[(tag, 4, 1, 0)], &[]);
        tiff_xmp(&[(tag, 4, 1, tail_at)], &mk_ifd(ifd_entries, next)).0
    }

    #[test]
    fn tiff_pointer_ifd_entries_reader_voids() {
        // Proof28 checked pointer IFDs fit in the file;
        // their entries were never read. Duplicate,
        // out-of-order, unknown-type, zero-count entries
        // and value extents past EOF or over the strip
        // inside Exif/GPS IFDs audit as errors while the
        // reader claimed the title.
        let strip_at = (8 + 2 + 6 * 12 + 4) as u32;
        let cases: Vec<(&str, Vec<u8>)> = vec![
            (
                "exififd-duplicate",
                tiff_pointer(34665, &[(271, 2, 2, 0x41), (271, 2, 2, 0x42)], 0),
            ),
            (
                "exififd-out-of-order",
                tiff_pointer(34665, &[(272, 2, 2, 0x41), (271, 2, 2, 0x42)], 0),
            ),
            (
                "exififd-unknown-type",
                tiff_pointer(34665, &[(271, 99, 1, 0)], 0),
            ),
            (
                "exififd-zero-count",
                tiff_pointer(34665, &[(271, 2, 0, 0)], 0),
            ),
            (
                "exififd-value-outside",
                tiff_pointer(34665, &[(271, 2, 100, 99999)], 0),
            ),
            (
                "exififd-value-over-strip",
                tiff_pointer(34665, &[(271, 2, 100, strip_at)], 0),
            ),
            (
                "gpsifd-duplicate",
                tiff_pointer(34853, &[(0, 1, 4, 0x0202_0202), (0, 1, 4, 0x0202_0202)], 0),
            ),
        ];
        for (name, data) in cases {
            assert_void(name, &data);
        }
        let ok = tiff_pointer(34665, &[(271, 2, 2, 0x41)], 0);
        assert_eq!(crate::xmp_metadata(&ok).title.as_deref(), Some("T"));
    }

    #[test]
    fn tiff_pointer_ifd_chain_reader_voids() {
        // Pointer-IFD next pointers and nested pointers
        // were likewise unread: a next pointer past EOF or
        // back at itself, an Exif pointer at IFD0, a nested
        // Interop pointer past EOF, and an Exif<->Interop
        // cycle all audit as errors while the reader
        // claimed (and a naive walk would loop).
        let (_, tail_at) = tiff_xmp(&[(34665, 4, 1, 0)], &[]);
        let good = mk_ifd(&[(271, 2, 2, 0x41)], 0);
        let interop_at = tail_at + good.len() as u32;
        let mut cycle_tail = mk_ifd(&[(40965, 4, 1, interop_at)], 0);
        cycle_tail.extend(mk_ifd(&[(34665, 4, 1, tail_at)], 0));
        let cases: Vec<(&str, Vec<u8>)> = vec![
            (
                "exififd-next-outside",
                tiff_pointer(34665, &[(271, 2, 2, 0x41)], 99999),
            ),
            (
                "exififd-next-self",
                tiff_pointer(34665, &[(271, 2, 2, 0x41)], tail_at),
            ),
            ("exifptr-at-ifd0", tiff_xmp(&[(34665, 4, 1, 8)], &good).0),
            (
                "nested-interop-outside",
                tiff_pointer(34665, &[(40965, 4, 1, 99999)], 0),
            ),
            (
                "exif-interop-cycle",
                tiff_xmp(&[(34665, 4, 1, tail_at)], &cycle_tail).0,
            ),
        ];
        for (name, data) in cases {
            assert_void(name, &data);
        }
    }

    #[test]
    fn tiff_pointer_tag_shape_reader_voids() {
        // Pointer tags typed ASCII/SHORT instead of a
        // single LONG/IFD offset audit as bad-pointer-tag;
        // the gate read the inline bytes as an offset and
        // claimed when they happened to land on a directory.
        let (_, tail_at) = tiff_xmp(&[(34665, 4, 1, 0)], &[]);
        let good = mk_ifd(&[(271, 2, 2, 0x41)], 0);
        let cases: Vec<(&str, Vec<u8>)> = vec![
            (
                "exifptr-ascii",
                tiff_xmp(&[(34665, 2, 4, tail_at)], &good).0,
            ),
            (
                "exifptr-short",
                tiff_xmp(&[(34665, 3, 1, tail_at)], &good).0,
            ),
            ("gpsptr-ascii", tiff_xmp(&[(34853, 2, 4, tail_at)], &good).0),
        ];
        for (name, data) in cases {
            assert_void(name, &data);
        }
    }

    #[test]
    fn tiff_segment_overlap_reader_voids() {
        // Pixel segments laid over the header, IFD0, each
        // other, or a directory (chained/pointer IFD bytes
        // doubling as strip data) audit as errors; the gate
        // checked value extents against segments but never
        // segments against directories or each other.
        let pkt = title_packet("T");
        let mut cases: Vec<(&str, Vec<u8>)> = Vec::new();
        {
            let xmp_at = (8 + 2 + 5 * 12 + 4 + 4) as u32;
            let mut tail = vec![255, 0, 0, 255];
            tail.extend(pkt.as_bytes());
            for (name, strip_at) in [("strip-at-4", 4u32), ("strip-over-ifd", 8)] {
                let entries = vec![
                    (256, 4, 1, 1),
                    (257, 4, 1, 1),
                    (273, 4, 1, strip_at),
                    (279, 4, 1, 4),
                    (700, 1, pkt.len() as u32, xmp_at),
                ];
                cases.push((name, tiff(&entries, 0, &tail)));
            }
        }
        {
            // Two strips overlapping each other (distinct
            // extents; identical extents are writer dedup).
            let ifd_end = (8 + 2 + 5 * 12 + 4) as u32;
            let strip_at = ifd_end + 16;
            let xmp_at = strip_at + 8;
            let entries = vec![
                (256, 4, 1, 1),
                (257, 4, 1, 2),
                (273, 4, 2, ifd_end),
                (279, 4, 2, ifd_end + 8),
                (700, 1, pkt.len() as u32, xmp_at),
            ];
            let mut tail = Vec::new();
            tail.extend(strip_at.to_le_bytes());
            tail.extend((strip_at + 2).to_le_bytes());
            tail.extend(4u32.to_le_bytes());
            tail.extend(4u32.to_le_bytes());
            tail.extend([255, 0, 0, 255, 0, 255, 0, 255]);
            tail.extend(pkt.as_bytes());
            cases.push(("strips-overlap", tiff(&entries, 0, &tail)));
        }
        {
            // Strip bytes are a valid-looking IFD; the
            // chained next-IFD and the Exif pointer aim at
            // them, so pixels double as a directory.
            let ifd_bytes = mk_ifd(&[(271, 2, 2, 0x41)], 0);
            let strip_at = (8 + 2 + 5 * 12 + 4) as u32;
            let xmp_at = strip_at + ifd_bytes.len() as u32;
            let entries = vec![
                (256, 4, 1, 1),
                (257, 4, 1, 1),
                (273, 4, 1, strip_at),
                (279, 4, 1, ifd_bytes.len() as u32),
                (700, 1, pkt.len() as u32, xmp_at),
            ];
            let mut tail = ifd_bytes.clone();
            tail.extend(pkt.as_bytes());
            cases.push(("next-over-strip", tiff(&entries, strip_at, &tail)));
            let strip_at6 = (8 + 2 + 6 * 12 + 4) as u32;
            let xmp_at6 = strip_at6 + ifd_bytes.len() as u32;
            let mut entries6 = vec![
                (256, 4, 1, 1),
                (257, 4, 1, 1),
                (273, 4, 1, strip_at6),
                (279, 4, 1, ifd_bytes.len() as u32),
                (700, 1, pkt.len() as u32, xmp_at6),
                (34665, 4, 1, strip_at6),
            ];
            entries6.sort_by_key(|e| e.0);
            cases.push(("exifptr-over-strip", tiff(&entries6, 0, &tail)));
        }
        for (name, data) in cases {
            assert_void(name, &data);
        }
    }

    #[test]
    fn tiff_value_over_pointer_ifd_reader_voids() {
        // A value extent laid over a pointer IFD: pointer
        // directories were not in the gate's forbidden
        // intervals, so field data read as directory bytes
        // still claimed.
        let (_, tail_at) = tiff_xmp(&[(271, 2, 100, 0), (34665, 4, 1, 0)], &[]);
        let good = mk_ifd(&[(271, 2, 2, 0x41)], 0);
        let data = tiff_xmp(&[(271, 2, 18, tail_at), (34665, 4, 1, tail_at)], &good).0;
        assert_void("value-over-exififd", &data);
    }

    #[test]
    fn tiff_inline_padding_reader_voids() {
        // Nonzero padding in an inline value field audits
        // as an error (unaccounted payload in the entry);
        // the gate read the value and claimed.
        let cases: Vec<(&str, Vec<u8>)> = vec![
            (
                "make-inline-padding",
                tiff_xmp(&[(271, 2, 2, 0xFFFF_0041)], &[]).0,
            ),
            (
                "bps-inline-padding",
                tiff_xmp(&[(258, 3, 1, 0xFFFF_0008)], &[]).0,
            ),
        ];
        for (name, data) in cases {
            assert_void(name, &data);
        }
    }

    // ------------------------------------------------ seeded: GIF/BMP trailing decode
    #[test]
    fn gif_bmp_trailing_decode_refused() {
        // Audit errors on GIF bytes after the trailer and
        // BMP bytes after the pixel array, and every
        // own-decoder format (QOI/TGA/ICO/PAM/PFM/PCX)
        // refuses trailing payload; the render decoder
        // still decoded both, certifying appended data as
        // a clean image. (PNG/JPEG trailing is an audit
        // warning and stays tolerated: chief-call.)
        let gif = crate::encode_gif(&crate::synthetic_photo(1, 4, 4));
        assert!(crate::decode_still(&gif).is_ok(), "clean GIF decodes");
        let mut dirty = gif.clone();
        dirty.extend(b"junkjunk");
        assert!(
            crate::hostile::audit_image(&dirty).has_errors(),
            "fixture sanity: {}",
            crate::hostile::audit_image(&dirty).summary()
        );
        assert!(crate::decode_still(&dirty).is_err(), "GIF trailing kept");

        // 1x1 24bpp BMP, pixel array exactly at EOF.
        let mut bmp = vec![0u8; 54];
        bmp[0] = b'B';
        bmp[1] = b'M';
        bmp[2..6].copy_from_slice(&58u32.to_le_bytes());
        bmp[10..14].copy_from_slice(&54u32.to_le_bytes());
        bmp[14..18].copy_from_slice(&40u32.to_le_bytes());
        bmp[18..22].copy_from_slice(&1i32.to_le_bytes());
        bmp[22..26].copy_from_slice(&1i32.to_le_bytes());
        bmp[26..28].copy_from_slice(&1u16.to_le_bytes());
        bmp[28..30].copy_from_slice(&24u16.to_le_bytes());
        bmp.extend([0, 0, 255, 0]);
        assert!(crate::decode_still(&bmp).is_ok(), "clean BMP decodes");
        let mut dirty = bmp.clone();
        dirty.extend(b"junkjunk");
        assert!(
            crate::hostile::audit_image(&dirty).has_errors(),
            "fixture sanity: {}",
            crate::hostile::audit_image(&dirty).summary()
        );
        assert!(crate::decode_still(&dirty).is_err(), "BMP trailing kept");
    }
}
