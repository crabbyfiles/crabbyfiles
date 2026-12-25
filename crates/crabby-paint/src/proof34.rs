//! Proof round 34: hostile-input / false-ready depth.
//!
//! Invariants pinned here (same family as rounds 1-33,
//! taking up the proof33 candidate list):
//! - PNG compressed text: `zTXt` and compressed `iTXt`
//!   really inflate (bounded, Adler-checked, no trailing
//!   bytes) and report the real text — a zlib header over
//!   garbage is not text, and an empty value for present
//!   text is a false report;
//! - PNG IDAT: the concatenated IDAT stream really
//!   inflates to exactly the scanline geometry IHDR
//!   declares (colour type / bit depth row sizes,
//!   sub-byte packing, Adam7 passes when interlaced),
//!   every row filter byte is 0..=4, and palette indices
//!   name PLTE entries — a zlib header over garbage is
//!   not a renderable image;
//! - JPEG APP2 ICC: the reassembled (by sequence number)
//!   ICC_PROFILE payload is a profile `parse_icc`
//!   accepts, and it arrives before the first scan — a
//!   complete sequence of garbage is not a profile;
//! - EXIF: tile tags (TileWidth/TileLength dimensions,
//!   TileOffsets/TileByteCounts pairing, ranges and
//!   tile-count geometry, strips-vs-tiles exclusivity),
//!   strip-count geometry from RowsPerStrip, SampleFormat
//!   values/count vs SamplesPerPixel, and the ASCII
//!   structure tags (ImageDescription/Artist/HostComputer/
//!   Copyright, IFD0 and thumbnail IFD) are validated
//!   when present.

#[cfg(test)]
mod tests {
    use crate::codecs::parse_png_metadata;
    use crate::color_mgmt::{list_jpeg_segments, parse_exif_tiff};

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

    fn adler32(data: &[u8]) -> u32 {
        let (mut a, mut b) = (1u32, 0u32);
        for &byte in data {
            a = (a + byte as u32) % 65521;
            b = (b + a) % 65521;
        }
        (b << 16) | a
    }

    /// zlib stream of stored (uncompressed) deflate blocks.
    fn zlib_stored(data: &[u8]) -> Vec<u8> {
        let mut out = vec![0x78, 0x01];
        if data.is_empty() {
            out.extend_from_slice(&[1, 0, 0, 0xff, 0xff]);
        }
        let mut chunks = data.chunks(65535).peekable();
        while let Some(chunk) = chunks.next() {
            out.push(if chunks.peek().is_none() { 1 } else { 0 });
            out.extend_from_slice(&(chunk.len() as u16).to_le_bytes());
            out.extend_from_slice(&(!(chunk.len() as u16)).to_le_bytes());
            out.extend_from_slice(chunk);
        }
        out.extend_from_slice(&adler32(data).to_be_bytes());
        out
    }

    fn png(
        width: u32,
        height: u32,
        depth: u8,
        color: u8,
        interlace: u8,
        before: &[Vec<u8>],
        idats: &[&[u8]],
    ) -> Vec<u8> {
        let mut out = b"\x89PNG\r\n\x1a\n".to_vec();
        let mut ihdr = Vec::new();
        ihdr.extend_from_slice(&width.to_be_bytes());
        ihdr.extend_from_slice(&height.to_be_bytes());
        ihdr.extend_from_slice(&[depth, color, 0, 0, interlace]);
        out.extend(png_chunk(b"IHDR", &ihdr));
        for chunk in before {
            out.extend_from_slice(chunk);
        }
        for idat in idats {
            out.extend(png_chunk(b"IDAT", idat));
        }
        out.extend(png_chunk(b"IEND", &[]));
        out
    }

    /// Honest 1x1 RGBA8 PNG carrying `before` chunks.
    fn png_1x1(before: &[Vec<u8>]) -> Vec<u8> {
        let raw = [0u8, 0x10, 0x20, 0x30, 0xff];
        png(1, 1, 8, 6, 0, before, &[&zlib_stored(&raw)])
    }

    // --- PNG compressed text inflates to real text ---

    #[test]
    fn proof34_png_ztxt_inflates_real_text() {
        let mut data = b"Title\0\0".to_vec();
        data.extend(zlib_stored(b"caf\xe9 \x07end"));
        let meta = parse_png_metadata(&png_1x1(&[png_chunk(b"zTXt", &data)]))
            .expect("honest zTXt refused");
        assert_eq!(meta.text.len(), 1);
        assert_eq!(meta.text[0].key, "Title");
        assert_eq!(meta.text[0].value, "café  end"); // control -> space
        for payload in [&[0x78, 0x9c, 0x00][..], &[0x78, 0x9c, 0x07, 0x00, 0x00][..]] {
            let mut data = b"Title\0\0".to_vec();
            data.extend_from_slice(payload);
            assert!(
                parse_png_metadata(&png_1x1(&[png_chunk(b"zTXt", &data)])).is_err(),
                "zTXt garbage deflate {payload:?} certified"
            );
        }
        let mut bad = zlib_stored(b"hello");
        let last = bad.len() - 1;
        bad[last] ^= 0xff;
        let mut data = b"Title\0\0".to_vec();
        data.extend_from_slice(&bad);
        assert!(
            parse_png_metadata(&png_1x1(&[png_chunk(b"zTXt", &data)])).is_err(),
            "zTXt Adler mismatch certified"
        );
        let mut trailing = zlib_stored(b"hello");
        trailing.push(0);
        let mut data = b"Title\0\0".to_vec();
        data.extend_from_slice(&trailing);
        assert!(
            parse_png_metadata(&png_1x1(&[png_chunk(b"zTXt", &data)])).is_err(),
            "zTXt trailing bytes certified"
        );
    }

    #[test]
    fn proof34_png_itxt_compressed_inflates_utf8() {
        let mut data = b"Title\0\x01\0en\0Title\0".to_vec();
        data.extend(zlib_stored("café ☃".as_bytes()));
        let meta = parse_png_metadata(&png_1x1(&[png_chunk(b"iTXt", &data)]))
            .expect("honest compressed iTXt refused");
        assert_eq!(meta.text.len(), 1);
        assert_eq!(meta.text[0].value, "café ☃");
        let mut data = b"Title\0\x01\0en\0Title\0".to_vec();
        data.extend(zlib_stored(&[0xff, 0xfe]));
        assert!(
            parse_png_metadata(&png_1x1(&[png_chunk(b"iTXt", &data)])).is_err(),
            "compressed iTXt non-UTF-8 certified"
        );
        let mut data = b"Title\0\x01\0en\0Title\0".to_vec();
        data.extend_from_slice(&[0x78, 0x9c, 0x00]);
        assert!(
            parse_png_metadata(&png_1x1(&[png_chunk(b"iTXt", &data)])).is_err(),
            "compressed iTXt garbage deflate certified"
        );
    }

    #[test]
    fn proof34_png_compressed_text_bomb_refused() {
        // 5000 chars inflate and truncate like tEXt; a 300k
        // expansion is a zip bomb, refused whole.
        let mut data = b"Title\0\0".to_vec();
        data.extend(zlib_stored(&vec![b'A'; 5000]));
        let meta = parse_png_metadata(&png_1x1(&[png_chunk(b"zTXt", &data)]))
            .expect("large-but-bounded zTXt refused");
        assert_eq!(meta.text[0].value.chars().count(), 1024);
        let mut data = b"Title\0\0".to_vec();
        data.extend(zlib_stored(&vec![b'A'; 300_000]));
        assert!(
            parse_png_metadata(&png_1x1(&[png_chunk(b"zTXt", &data)])).is_err(),
            "zTXt expansion bomb certified"
        );
        let mut data = b"Title\0\x01\0en\0Title\0".to_vec();
        data.extend(zlib_stored(&vec![b'A'; 300_000]));
        assert!(
            parse_png_metadata(&png_1x1(&[png_chunk(b"iTXt", &data)])).is_err(),
            "iTXt expansion bomb certified"
        );
    }

    // --- PNG IDAT inflates to IHDR geometry ---

    #[test]
    fn proof34_png_idat_must_inflate() {
        let raw = [0u8, 0x10, 0x20, 0x30, 0xff];
        assert!(
            parse_png_metadata(&png(1, 1, 8, 6, 0, &[], &[&zlib_stored(&raw)])).is_ok(),
            "honest IDAT refused"
        );
        for payload in [
            &[0x78, 0x9c, 0x00][..],
            &[0x78, 0x9c, 0x07, 0x00, 0x00][..],
            &[0x78, 0x01, 1, 5, 0, 0xfa, 0xff, 0][..],
        ] {
            assert!(
                parse_png_metadata(&png(1, 1, 8, 6, 0, &[], &[payload])).is_err(),
                "IDAT garbage {payload:?} certified renderable"
            );
        }
        let mut bad_adler = zlib_stored(&raw);
        let last = bad_adler.len() - 1;
        bad_adler[last] ^= 0xff;
        assert!(
            parse_png_metadata(&png(1, 1, 8, 6, 0, &[], &[&bad_adler])).is_err(),
            "IDAT Adler mismatch certified"
        );
        let mut trailing = zlib_stored(&raw);
        trailing.push(0);
        assert!(
            parse_png_metadata(&png(1, 1, 8, 6, 0, &[], &[&trailing])).is_err(),
            "IDAT trailing bytes certified"
        );
    }

    #[test]
    fn proof34_png_idat_scanline_geometry() {
        let row = [0u8, 1, 2, 3, 4, 5, 6];
        let exact = [row, row].concat();
        assert!(
            parse_png_metadata(&png(2, 2, 8, 2, 0, &[], &[&zlib_stored(&exact)])).is_ok(),
            "exact scanlines refused"
        );
        assert!(
            parse_png_metadata(&png(2, 2, 8, 2, 0, &[], &[&zlib_stored(&row)])).is_err(),
            "short IDAT certified"
        );
        let extra = [row, row, row].concat();
        assert!(
            parse_png_metadata(&png(2, 2, 8, 2, 0, &[], &[&zlib_stored(&extra)])).is_err(),
            "extra scanline certified"
        );
        assert!(
            parse_png_metadata(&png(
                2,
                2,
                8,
                2,
                0,
                &[],
                &[&zlib_stored(&exact[..exact.len() - 1])]
            ))
            .is_err(),
            "truncated scanline certified"
        );
        // The zlib stream may split across IDAT chunks at
        // any byte boundary (an empty IDAT is inert).
        let stream = zlib_stored(&exact);
        let (a, b) = stream.split_at(3);
        assert!(
            parse_png_metadata(&png(2, 2, 8, 2, 0, &[], &[a, &[], b])).is_ok(),
            "split IDAT stream refused"
        );
        assert!(
            parse_png_metadata(&png(2, 2, 8, 6, 0, &[], &[&zlib_stored(&exact)])).is_err(),
            "RGB scanlines certified as RGBA"
        );
    }

    #[test]
    fn proof34_png_idat_filter_bytes() {
        for filter in 0..=4u8 {
            let raw = [filter, 0x10, 0x20, 0x30, 0xff];
            assert!(
                parse_png_metadata(&png(1, 1, 8, 6, 0, &[], &[&zlib_stored(&raw)])).is_ok(),
                "filter {filter} refused"
            );
        }
        for filter in [5u8, 0x80, 0xff] {
            let raw = [filter, 0x10, 0x20, 0x30, 0xff];
            assert!(
                parse_png_metadata(&png(1, 1, 8, 6, 0, &[], &[&zlib_stored(&raw)])).is_err(),
                "filter {filter} certified"
            );
        }
        let raw = [0u8, 1, 2, 3, 4, 5, 6, 9, 1, 2, 3, 4, 5, 6];
        assert!(
            parse_png_metadata(&png(2, 2, 8, 2, 0, &[], &[&zlib_stored(&raw)])).is_err(),
            "second-row filter 9 certified"
        );
    }

    #[test]
    fn proof34_png_idat_subbyte_and_16bit_geometry() {
        // Greyscale 1-bit, width 9: 2 packed bytes per row.
        let raw = [0u8, 0xaa, 0x80];
        assert!(
            parse_png_metadata(&png(9, 1, 1, 0, 0, &[], &[&zlib_stored(&raw)])).is_ok(),
            "1-bit grey row refused"
        );
        assert!(
            parse_png_metadata(&png(9, 1, 1, 0, 0, &[], &[&zlib_stored(&raw[..2])])).is_err(),
            "1-bit grey short row certified"
        );
        // Greyscale+alpha 16-bit, width 2: 2ch * 2B * 2px.
        let raw = [0u8; 9];
        assert!(
            parse_png_metadata(&png(2, 1, 16, 4, 0, &[], &[&zlib_stored(&raw)])).is_ok(),
            "16-bit grey+alpha row refused"
        );
        assert!(
            parse_png_metadata(&png(2, 1, 16, 4, 0, &[], &[&zlib_stored(&raw[..5])])).is_err(),
            "8-bit-sized row certified as 16-bit"
        );
        assert!(
            parse_png_metadata(&png(1, 1, 16, 2, 0, &[], &[&zlib_stored(&[0u8; 7])])).is_ok(),
            "16-bit RGB row refused"
        );
        assert!(
            parse_png_metadata(&png(1, 1, 16, 2, 0, &[], &[&zlib_stored(&[0u8; 4])])).is_err(),
            "8-bit RGB row certified as 16-bit"
        );
    }

    #[test]
    fn proof34_png_idat_interlaced_geometry() {
        // Adam7 8x8 RGBA8 pass rows total 271 bytes; the
        // non-interlaced 264 does not fit.
        let interlaced = vec![0u8; 271];
        assert!(
            parse_png_metadata(&png(8, 8, 8, 6, 1, &[], &[&zlib_stored(&interlaced)])).is_ok(),
            "Adam7 scanlines refused"
        );
        let flat = vec![0u8; 264];
        assert!(
            parse_png_metadata(&png(8, 8, 8, 6, 1, &[], &[&zlib_stored(&flat)])).is_err(),
            "non-interlaced scanlines certified as Adam7"
        );
        assert!(
            parse_png_metadata(&png(8, 8, 8, 6, 0, &[], &[&zlib_stored(&interlaced)])).is_err(),
            "Adam7 scanlines certified as flat"
        );
        let raw = [0u8, 1, 2, 3, 4];
        assert!(
            parse_png_metadata(&png(1, 1, 8, 6, 1, &[], &[&zlib_stored(&raw)])).is_ok(),
            "1x1 interlaced refused"
        );
        // Bad filter in the last pass (starts at 271-132).
        let mut bad = interlaced.clone();
        bad[139] = 7;
        assert!(
            parse_png_metadata(&png(8, 8, 8, 6, 1, &[], &[&zlib_stored(&bad)])).is_err(),
            "Adam7 pass filter 7 certified"
        );
    }

    #[test]
    fn proof34_png_palette_indices_name_plte() {
        let plte = png_chunk(b"PLTE", &[255, 0, 0, 0, 255, 0]);
        let raw = [0u8, 1];
        assert!(
            parse_png_metadata(&png(
                1,
                1,
                8,
                3,
                0,
                std::slice::from_ref(&plte),
                &[&zlib_stored(&raw)]
            ))
            .is_ok(),
            "in-palette index refused"
        );
        let raw = [0u8, 2];
        assert!(
            parse_png_metadata(&png(1, 1, 8, 3, 0, &[plte.clone()], &[&zlib_stored(&raw)]))
                .is_err(),
            "palette index past PLTE certified"
        );
        // 2-bit palette width 4, 3 entries: 0,1,2,2 ok;
        // 0,1,2,3 names a missing entry.
        let plte3 = png_chunk(b"PLTE", &[255, 0, 0, 0, 255, 0, 0, 0, 255]);
        let raw = [0u8, 0x1a];
        assert!(
            parse_png_metadata(&png(
                4,
                1,
                2,
                3,
                0,
                std::slice::from_ref(&plte3),
                &[&zlib_stored(&raw)]
            ))
            .is_ok(),
            "packed in-palette indices refused"
        );
        let raw = [0u8, 0x1b];
        assert!(
            parse_png_metadata(&png(4, 1, 2, 3, 0, &[plte3], &[&zlib_stored(&raw)])).is_err(),
            "packed palette index past PLTE certified"
        );
    }

    // --- JPEG APP2 ICC payload is a real profile ---

    fn seg(marker: u8, payload: &[u8]) -> Vec<u8> {
        let mut b = vec![0xff, marker];
        b.extend_from_slice(&((payload.len() + 2) as u16).to_be_bytes());
        b.extend_from_slice(payload);
        b
    }

    fn sof(marker: u8, comps: &[(u8, u8, u8)]) -> Vec<u8> {
        let mut p = vec![8u8];
        p.extend_from_slice(&16u16.to_be_bytes());
        p.extend_from_slice(&16u16.to_be_bytes());
        p.push(comps.len() as u8);
        for (id, sampling, quant) in comps {
            p.extend_from_slice(&[*id, *sampling, *quant]);
        }
        seg(marker, &p)
    }

    fn sof0() -> Vec<u8> {
        sof(0xc0, &[(1, 0x22, 0), (2, 0x11, 1), (3, 0x11, 1)])
    }

    fn sos(comps: &[(u8, u8)], params: [u8; 3], scan: &[u8]) -> Vec<u8> {
        let mut p = vec![comps.len() as u8];
        for (id, tables) in comps {
            p.extend_from_slice(&[*id, *tables]);
        }
        p.extend_from_slice(&params);
        let mut b = seg(0xda, &p);
        b.extend_from_slice(scan);
        b
    }

    fn sos_ok() -> Vec<u8> {
        sos(
            &[(1, 0x00), (2, 0x11), (3, 0x11)],
            [0, 63, 0],
            &[0x11, 0x22, 0xff, 0xd9],
        )
    }

    fn jpeg(parts: &[Vec<u8>]) -> Vec<u8> {
        let mut b = vec![0xff, 0xd8];
        for part in parts {
            b.extend_from_slice(part);
        }
        b
    }

    fn app2_icc(seq: u8, count: u8, data: &[u8]) -> Vec<u8> {
        let mut p = b"ICC_PROFILE\0".to_vec();
        p.extend_from_slice(&[seq, count]);
        p.extend_from_slice(data);
        seg(0xe2, &p)
    }

    fn jpeg_with_icc(chunks: &[Vec<u8>]) -> Vec<u8> {
        let mut parts: Vec<Vec<u8>> = chunks.to_vec();
        parts.push(crate::color_mgmt::jpeg_test_tables());
        parts.push(sof0());
        parts.push(sos_ok());
        jpeg(&parts)
    }

    #[test]
    fn proof34_jpeg_app2_icc_must_parse() {
        let profile = crate::color_mgmt::icc_test_profile();
        assert!(
            list_jpeg_segments(&jpeg_with_icc(&[app2_icc(1, 1, &profile)])).is_ok(),
            "honest APP2 profile refused"
        );
        assert!(
            list_jpeg_segments(&jpeg_with_icc(&[app2_icc(1, 1, b"icc")])).is_err(),
            "garbage APP2 profile certified"
        );
        assert!(
            list_jpeg_segments(&jpeg_with_icc(&[app2_icc(1, 1, &profile[..200])])).is_err(),
            "truncated APP2 profile certified"
        );
        let mut corrupt = profile.clone();
        corrupt[36] = b'X'; // acsp signature
        assert!(
            list_jpeg_segments(&jpeg_with_icc(&[app2_icc(1, 1, &corrupt)])).is_err(),
            "corrupt APP2 profile certified"
        );
    }

    #[test]
    fn proof34_jpeg_app2_icc_reassembly_by_sequence() {
        let profile = crate::color_mgmt::icc_test_profile();
        let (a, b) = profile.split_at(profile.len() / 2);
        assert!(
            list_jpeg_segments(&jpeg_with_icc(&[app2_icc(1, 2, a), app2_icc(2, 2, b)])).is_ok(),
            "split APP2 profile refused"
        );
        // Out-of-order arrival reassembles by sequence.
        assert!(
            list_jpeg_segments(&jpeg_with_icc(&[app2_icc(2, 2, b), app2_icc(1, 2, a)])).is_ok(),
            "out-of-order APP2 chunks refused"
        );
        assert!(
            list_jpeg_segments(&jpeg_with_icc(&[app2_icc(1, 2, b), app2_icc(2, 2, a)])).is_err(),
            "mislabelled APP2 chunks certified"
        );
    }

    #[test]
    fn proof34_jpeg_app2_icc_before_first_scan() {
        let profile = crate::color_mgmt::icc_test_profile();
        let dqt = {
            let mut p = vec![0u8];
            p.extend_from_slice(&[16u8; 64]);
            seg(0xdb, &p)
        };
        let dht = |id: u8| {
            let mut p = vec![id];
            let mut counts = [0u8; 16];
            counts[0] = 1;
            p.extend_from_slice(&counts);
            p.push(0);
            seg(0xc4, &p)
        };
        let frame = sof(0xc2, &[(1, 0x11, 0)]);
        let dc_scan = sos(&[(1, 0x00)], [0, 0, 0], &[0x11]);
        let ac_scan = sos(&[(1, 0x00)], [1, 63, 0], &[0x22, 0xff, 0xd9]);
        let honest = jpeg(&[
            app2_icc(1, 1, &profile),
            dqt.clone(),
            frame.clone(),
            dht(0x00),
            dc_scan.clone(),
            dht(0x10),
            ac_scan.clone(),
        ]);
        assert!(
            list_jpeg_segments(&honest).is_ok(),
            "honest progressive ICC refused"
        );
        let late = jpeg(&[
            dqt,
            frame,
            dht(0x00),
            dc_scan,
            app2_icc(1, 1, &profile),
            dht(0x10),
            ac_scan,
        ]);
        assert!(
            list_jpeg_segments(&late).is_err(),
            "ICC profile after first scan certified"
        );
    }

    // --- EXIF tile / strip geometry, SampleFormat, ASCII ---

    fn exif(entries: &[(u16, u16, u32, [u8; 4])], extra: &[u8], next: u32) -> Vec<u8> {
        let mut b = b"II*\0\x08\0\0\0".to_vec();
        b.extend_from_slice(&(entries.len() as u16).to_le_bytes());
        for (tag, ty, count, value) in entries {
            b.extend_from_slice(&tag.to_le_bytes());
            b.extend_from_slice(&ty.to_le_bytes());
            b.extend_from_slice(&count.to_le_bytes());
            b.extend_from_slice(value);
        }
        b.extend_from_slice(&next.to_le_bytes());
        b.extend_from_slice(extra);
        b
    }

    fn ifd(entries: &[(u16, u16, u32, [u8; 4])], next: u32) -> Vec<u8> {
        let mut b = Vec::new();
        b.extend_from_slice(&(entries.len() as u16).to_le_bytes());
        for (tag, ty, count, value) in entries {
            b.extend_from_slice(&tag.to_le_bytes());
            b.extend_from_slice(&ty.to_le_bytes());
            b.extend_from_slice(&count.to_le_bytes());
            b.extend_from_slice(value);
        }
        b.extend_from_slice(&next.to_le_bytes());
        b
    }

    fn short1(v: u16) -> [u8; 4] {
        [v as u8, (v >> 8) as u8, 0, 0]
    }

    fn long1(v: u32) -> [u8; 4] {
        v.to_le_bytes()
    }

    const ORIENT: (u16, u16, u32, [u8; 4]) = (0x0112, 3, 1, [6, 0, 0, 0]);

    /// Tiled image: 640x480, 256x256 tiles => 3x2 = 6
    /// tiles of 8 bytes; `declared` tiles in the arrays.
    fn tiled(declared: usize, tile_w: u32, with_counts: bool) -> Vec<u8> {
        let n_entries = if with_counts { 7 } else { 6 };
        let extra_at = 8 + 2 + 12 * n_entries + 4;
        let offsets_at = extra_at;
        let counts_at = offsets_at + 4 * declared;
        let data_at = counts_at + if with_counts { 4 * declared } else { 0 };
        let mut entries = vec![
            (0x0100, 4, 1, long1(640)),
            (0x0101, 4, 1, long1(480)),
            ORIENT,
            (0x0142, 4, 1, long1(tile_w)),
            (0x0143, 4, 1, long1(256)),
            (0x0144, 4, declared as u32, long1(offsets_at as u32)),
        ];
        if with_counts {
            entries.push((0x0145, 4, declared as u32, long1(counts_at as u32)));
        }
        let mut extra = Vec::new();
        for i in 0..declared {
            extra.extend_from_slice(&((data_at + 8 * i) as u32).to_le_bytes());
        }
        if with_counts {
            for _ in 0..declared {
                extra.extend_from_slice(&8u32.to_le_bytes());
            }
        }
        extra.extend_from_slice(&vec![0xaau8; 8 * declared]);
        exif(&entries, &extra, 0)
    }

    #[test]
    fn proof34_exif_tile_dimensions_and_types() {
        assert!(
            parse_exif_tiff(&tiled(6, 256, true)).is_ok(),
            "honest tiled image refused"
        );
        assert!(
            parse_exif_tiff(&tiled(6, 0, true)).is_err(),
            "zero TileWidth certified"
        );
        for bad in [
            (0x0142, 2, 4, *b"256\0"),
            (0x0143, 3, 1, short1(0)),
            (0x0143, 4, 2, long1(256)),
            (0x0144, 2, 4, *b"offs"),
            (0x0145, 2, 4, *b"cnts"),
        ] {
            let mut entries = vec![ORIENT, bad];
            entries.sort_by_key(|e| e.0);
            assert!(
                parse_exif_tiff(&exif(&entries, &[], 0)).is_err(),
                "bad tile tag {bad:?} certified"
            );
        }
    }

    #[test]
    fn proof34_exif_tile_pairing_and_ranges() {
        assert!(
            parse_exif_tiff(&tiled(6, 256, false)).is_err(),
            "TileOffsets without TileByteCounts certified"
        );
        let counts_at = 8 + 2 + 12 * 7 + 4 + 4 * 6;
        let mut overrun = tiled(6, 256, true);
        overrun[counts_at..counts_at + 4].copy_from_slice(&9999u32.to_le_bytes());
        assert!(
            parse_exif_tiff(&overrun).is_err(),
            "tile range past block certified"
        );
        let offsets_at = 8 + 2 + 12 * 7 + 4;
        let mut alias = tiled(6, 256, true);
        alias[offsets_at..offsets_at + 4].copy_from_slice(&8u32.to_le_bytes());
        assert!(
            parse_exif_tiff(&alias).is_err(),
            "tile range aliasing IFD0 certified"
        );
        let mut zero = tiled(6, 256, true);
        zero[counts_at..counts_at + 4].copy_from_slice(&0u32.to_le_bytes());
        assert!(
            parse_exif_tiff(&zero).is_err(),
            "zero-length tile certified"
        );
    }

    #[test]
    fn proof34_exif_tile_count_geometry() {
        for declared in [5usize, 7] {
            assert!(
                parse_exif_tiff(&tiled(declared, 256, true)).is_err(),
                "{declared} tiles for a 3x2 tile grid certified"
            );
        }
        // Strips and tiles both claiming the image data.
        let extra_at = 8 + 2 + 12 * 9 + 4;
        let strip_at = extra_at;
        let tile_offsets_at = strip_at + 8;
        let tile_counts_at = tile_offsets_at + 24;
        let tile_data_at = tile_counts_at + 24;
        let entries = [
            (0x0100, 4, 1, long1(640)),
            (0x0101, 4, 1, long1(480)),
            (0x0111, 4, 1, long1(strip_at as u32)),
            ORIENT,
            (0x0117, 4, 1, long1(8)),
            (0x0142, 4, 1, long1(256)),
            (0x0143, 4, 1, long1(256)),
            (0x0144, 4, 6, long1(tile_offsets_at as u32)),
            (0x0145, 4, 6, long1(tile_counts_at as u32)),
        ];
        let mut extra = vec![0xaau8; 8];
        for i in 0..6 {
            extra.extend_from_slice(&((tile_data_at + 8 * i) as u32).to_le_bytes());
        }
        for _ in 0..6 {
            extra.extend_from_slice(&8u32.to_le_bytes());
        }
        extra.extend_from_slice(&[0xbbu8; 48]);
        assert!(
            parse_exif_tiff(&exif(&entries, &extra, 0)).is_err(),
            "strips and tiles both present certified"
        );
    }

    #[test]
    fn proof34_exif_strip_count_geometry() {
        // ImageLength 480, RowsPerStrip 100 => 5 strips.
        let build = |declared: usize, planar: Option<u16>| {
            let n_entries = if planar.is_some() { 7 } else { 5 };
            let extra_at = 8 + 2 + 12 * n_entries + 4;
            let offsets_at = extra_at;
            let counts_at = offsets_at + 4 * declared;
            let data_at = counts_at + 4 * declared;
            let mut entries = vec![
                (0x0101, 4, 1, long1(480)),
                (0x0111, 4, declared as u32, long1(offsets_at as u32)),
                ORIENT,
                (0x0116, 4, 1, long1(100)),
                (0x0117, 4, declared as u32, long1(counts_at as u32)),
            ];
            if let Some(planar) = planar {
                entries.push((0x0115, 3, 1, short1(3)));
                entries.push((0x011c, 3, 1, short1(planar)));
                entries.sort_by_key(|e| e.0);
            }
            let mut extra = Vec::new();
            for i in 0..declared {
                extra.extend_from_slice(&((data_at + 4 * i) as u32).to_le_bytes());
            }
            for _ in 0..declared {
                extra.extend_from_slice(&4u32.to_le_bytes());
            }
            extra.extend_from_slice(&vec![0xaau8; 4 * declared]);
            exif(&entries, &extra, 0)
        };
        assert!(
            parse_exif_tiff(&build(5, None)).is_ok(),
            "honest strip geometry refused"
        );
        for declared in [4usize, 6] {
            assert!(
                parse_exif_tiff(&build(declared, None)).is_err(),
                "{declared} strips for 480 rows / 100 certified"
            );
        }
        // PlanarConfiguration 2: one strip set per sample.
        assert!(
            parse_exif_tiff(&build(15, Some(2))).is_ok(),
            "honest planar strip geometry refused"
        );
        assert!(
            parse_exif_tiff(&build(5, Some(2))).is_err(),
            "chunky strip count certified as planar"
        );
    }

    #[test]
    fn proof34_exif_sample_format() {
        let mut extra = Vec::new();
        for v in [1u16, 2, 3] {
            extra.extend_from_slice(&v.to_le_bytes());
        }
        let honest = exif(
            &[ORIENT, (0x0115, 3, 1, short1(3)), (0x0153, 3, 3, long1(50))],
            &extra,
            0,
        );
        assert!(
            parse_exif_tiff(&honest).is_ok(),
            "honest SampleFormat refused"
        );
        let mismatch = exif(
            &[ORIENT, (0x0115, 3, 1, short1(3)), (0x0153, 3, 1, short1(1))],
            &[],
            0,
        );
        assert!(
            parse_exif_tiff(&mismatch).is_err(),
            "SampleFormat count != SPP certified"
        );
        for bad in [(0x0153, 3, 1, short1(4)), (0x0153, 4, 1, long1(1))] {
            let bytes = exif(&[ORIENT, bad], &[], 0);
            assert!(
                parse_exif_tiff(&bytes).is_err(),
                "bad SampleFormat {bad:?} certified"
            );
        }
    }

    #[test]
    fn proof34_exif_ascii_structure_tags() {
        let honest = exif(&[(0x010e, 2, 8, long1(38)), ORIENT], b"A crab\0\0", 0);
        assert!(
            parse_exif_tiff(&honest).is_ok(),
            "honest ImageDescription refused"
        );
        for (tag, ty, count, value) in [
            (0x010e, 3, 2, [b'A', 0, b'B', 0]),
            (0x010e, 2, 4, [b'A', 0x01, b'B', 0]),
            (0x013b, 2, 4, [b'A', 0, b'B', 0]),
            (0x013c, 2, 4, [b' ', b' ', b' ', 0]),
            (0x8298, 2, 1, [0, 0, 0, 0]),
        ] {
            let mut entries = vec![(tag, ty, count, value), ORIENT];
            entries.sort_by_key(|e| e.0);
            assert!(
                parse_exif_tiff(&exif(&entries, &[], 0)).is_err(),
                "bad ASCII tag {tag:#06x} certified"
            );
        }
        let long_text = vec![b'A'; 300];
        let bytes = exif(&[(0x010e, 2, 300, long1(38)), ORIENT], &long_text, 0);
        assert!(
            parse_exif_tiff(&bytes).is_err(),
            "overlong ImageDescription certified"
        );
    }

    #[test]
    fn proof34_exif_thumbnail_ascii_tags() {
        // IFD0 one entry: IFD1 at 26.
        let honest_ifd1 = ifd(&[(0x010e, 2, 4, *b"Img\0")], 0);
        let honest = exif(&[ORIENT], &honest_ifd1, 26);
        assert!(
            parse_exif_tiff(&honest).is_ok(),
            "honest thumbnail description refused"
        );
        for value in [
            [b'A', 0x01, b'B', 0],
            [b'A', 0, b'B', 0],
            [b' ', b' ', 0, 0],
        ] {
            let ifd1 = ifd(&[(0x010e, 2, 4, value)], 0);
            assert!(
                parse_exif_tiff(&exif(&[ORIENT], &ifd1, 26)).is_err(),
                "thumbnail ASCII {value:?} certified"
            );
        }
        let ifd1 = ifd(&[(0x0142, 4, 1, long1(0))], 0);
        assert!(
            parse_exif_tiff(&exif(&[ORIENT], &ifd1, 26)).is_err(),
            "thumbnail zero TileWidth certified"
        );
    }
}
