//! Proof round 33: hostile-input / false-ready depth.
//!
//! Invariants pinned here (same family as rounds 1-32,
//! taking up the proof32 candidate list):
//! - JPEG: a scan's table references are complete — every
//!   SOF quantiser id and every SOS Huffman selector the
//!   scan actually uses names a DQT/DHT table defined
//!   before the scan (tables may be defined after SOF and
//!   persist/redefine between progressive scans; unused
//!   selector nibbles in progressive/lossless scans and
//!   the lossless quantiser field need no table); a frame
//!   with no scan is not a complete JPEG;
//! - PNG iCCP: the payload really inflates (bounded,
//!   Adler-checked, no trailing bytes) to a profile
//!   `parse_icc` accepts, and the chunk's profile name is
//!   the embedded profile's own description — a zlib
//!   header over garbage is not a colour profile;
//! - EXIF: IFD0 image-structure tags (dimensions, bits
//!   per sample vs samples per pixel, compression,
//!   photometric, planar configuration, YCbCr sampling/
//!   positioning, strip offset/byte-count pairing and
//!   ranges) and the same tags in the next-IFD (thumbnail)
//!   chain, plus JPEGInterchangeFormat/Length pairing
//!   pointing at a whole embedded JPEG, are validated
//!   when present;
//! - ICC: mAB/mBA sub-elements are whole at depth —
//!   curve slots hold an array of one whole curve per
//!   channel, the CLUT holds its full grid data with no
//!   grid points for absent channels, sub-element extents
//!   do not overlap; ncl2 holds one whole colour record
//!   (name + PCS + device coordinates) per declared
//!   colour;
//! - dither: ordered threshold offsets are display-space
//!   like error diffusion (proof32) — on a semi-transparent
//!   pixel the straight-space offset scales by 1/alpha.

#[cfg(test)]
mod tests {
    use crate::canvas::Canvas;
    use crate::codecs::parse_png_metadata;
    use crate::color_mgmt::{list_jpeg_segments, parse_exif_tiff, parse_icc};
    use crate::pro_tools::{dither_grayscale, quantize_dithered, DitherMethod};

    // --- JPEG table-reference completeness ---

    fn seg(marker: u8, payload: &[u8]) -> Vec<u8> {
        let mut b = vec![0xff, marker];
        b.extend_from_slice(&((payload.len() + 2) as u16).to_be_bytes());
        b.extend_from_slice(payload);
        b
    }

    fn dqt(ids: &[u8]) -> Vec<u8> {
        let mut p = Vec::new();
        for &id in ids {
            p.push(id);
            p.extend_from_slice(&[16u8; 64]);
        }
        seg(0xdb, &p)
    }

    fn dht(class_ids: &[u8]) -> Vec<u8> {
        let mut p = Vec::new();
        for &id in class_ids {
            p.push(id);
            let mut counts = [0u8; 16];
            counts[0] = 1;
            p.extend_from_slice(&counts);
            p.push(0);
        }
        seg(0xc4, &p)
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

    fn all_tables() -> Vec<Vec<u8>> {
        vec![dqt(&[0, 1]), dht(&[0x00, 0x10, 0x01, 0x11])]
    }

    #[test]
    fn proof33_jpeg_quantiser_tables_defined() {
        // Tables after SOF, before SOS, are honest.
        let mut parts = vec![sof0()];
        parts.extend(all_tables());
        parts.push(sos_ok());
        assert!(
            list_jpeg_segments(&jpeg(&parts)).is_ok(),
            "complete JPEG refused"
        );
        // No DQT at all: components name quantisers 0/1
        // that no segment defines.
        let no_dqt = jpeg(&[sof0(), dht(&[0x00, 0x10, 0x01, 0x11]), sos_ok()]);
        assert!(
            list_jpeg_segments(&no_dqt).is_err(),
            "undefined quantiser table certified"
        );
        // Only quantiser 0 defined; chroma names 1.
        let half = jpeg(&[dqt(&[0]), sof0(), dht(&[0x00, 0x10, 0x01, 0x11]), sos_ok()]);
        assert!(
            list_jpeg_segments(&half).is_err(),
            "half-defined quantiser tables certified"
        );
    }

    #[test]
    fn proof33_jpeg_huffman_tables_defined() {
        // DC selector 0/1 used, only AC tables defined.
        let no_dc = jpeg(&[dqt(&[0, 1]), sof0(), dht(&[0x10, 0x11]), sos_ok()]);
        assert!(
            list_jpeg_segments(&no_dc).is_err(),
            "undefined DC Huffman table certified"
        );
        // AC selector 0/1 used, only DC tables defined.
        let no_ac = jpeg(&[dqt(&[0, 1]), sof0(), dht(&[0x00, 0x01]), sos_ok()]);
        assert!(
            list_jpeg_segments(&no_ac).is_err(),
            "undefined AC Huffman table certified"
        );
        // No DHT at all.
        let none = jpeg(&[dqt(&[0, 1]), sof0(), sos_ok()]);
        assert!(
            list_jpeg_segments(&none).is_err(),
            "scan with no Huffman tables certified"
        );
    }

    #[test]
    fn proof33_jpeg_progressive_table_references() {
        // One-component progressive: DC scan (AC nibble 3
        // unused), AC table defined between scans, AC scan
        // (DC nibble 3 unused). Tables persist.
        let frame = sof(0xc2, &[(1, 0x11, 0)]);
        let dc_scan = sos(&[(1, 0x03)], [0, 0, 0], &[0x11]);
        let ac_scan = sos(&[(1, 0x30)], [1, 63, 0], &[0x22, 0xff, 0xd9]);
        let honest = jpeg(&[
            dqt(&[0]),
            frame.clone(),
            dht(&[0x00]),
            dc_scan.clone(),
            dht(&[0x10]),
            ac_scan.clone(),
        ]);
        assert!(
            list_jpeg_segments(&honest).is_ok(),
            "honest progressive table use refused"
        );
        // AC scan before any AC table is defined.
        let early_ac = jpeg(&[dqt(&[0]), frame.clone(), dht(&[0x00]), dc_scan, ac_scan]);
        assert!(
            list_jpeg_segments(&early_ac).is_err(),
            "progressive AC scan with undefined AC table certified"
        );
        // DC scan naming DC table 1, never defined.
        let dc_scan_bad = sos(&[(1, 0x10)], [0, 0, 0], &[0x11]);
        let ac_scan_ok = sos(&[(1, 0x00)], [1, 63, 0], &[0x22, 0xff, 0xd9]);
        let bad_dc = jpeg(&[
            dqt(&[0]),
            frame,
            dht(&[0x00, 0x10]),
            dc_scan_bad,
            ac_scan_ok,
        ]);
        assert!(
            list_jpeg_segments(&bad_dc).is_err(),
            "progressive DC scan with undefined DC table certified"
        );
    }

    #[test]
    fn proof33_jpeg_lossless_table_references() {
        // Lossless needs no quantiser table (the SOF field
        // is unused) but its DC Huffman table must exist.
        let frame = sof(0xc3, &[(1, 0x11, 0)]);
        let scan = sos(&[(1, 0x00)], [1, 0, 0], &[0x11, 0xff, 0xd9]);
        assert!(
            list_jpeg_segments(&jpeg(&[frame.clone(), dht(&[0x00]), scan.clone()])).is_ok(),
            "honest lossless JPEG refused"
        );
        assert!(
            list_jpeg_segments(&jpeg(&[frame, scan])).is_err(),
            "lossless scan with undefined DC table certified"
        );
    }

    #[test]
    fn proof33_jpeg_frame_without_scan_refused() {
        // A frame (even with tables) and then EOI: no scan
        // data ever arrived, so no image exists.
        let mut parts = vec![sof0()];
        parts.extend(all_tables());
        parts.push(vec![0xff, 0xd9]);
        assert!(
            list_jpeg_segments(&jpeg(&parts)).is_err(),
            "frame with no scan certified"
        );
        // The pinned minimal SOI+EOI (proof2) stays Ok: it
        // claims no frame.
        assert!(list_jpeg_segments(&[0xff, 0xd8, 0xff, 0xd9]).is_ok());
    }

    // --- PNG iCCP inflate + profile identity ---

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

    fn png_with_iccp(payload: &[u8]) -> Vec<u8> {
        let mut png = b"\x89PNG\r\n\x1a\n".to_vec();
        let mut ihdr = Vec::new();
        ihdr.extend_from_slice(&1u32.to_be_bytes());
        ihdr.extend_from_slice(&1u32.to_be_bytes());
        ihdr.extend_from_slice(&[8, 6, 0, 0, 0]);
        png.extend(png_chunk(b"IHDR", &ihdr));
        png.extend(png_chunk(b"iCCP", payload));
        png.extend(png_chunk(
            b"IDAT",
            &crate::codecs::png_test_idat(1, 1, 8, 6, false),
        ));
        png.extend(png_chunk(b"IEND", &[]));
        png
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
        let mut chunks = data.chunks(65535).peekable();
        if data.is_empty() {
            chunks = [].chunks(65535).peekable();
            out.extend_from_slice(&[1, 0, 0, 0xff, 0xff]);
        }
        while let Some(chunk) = chunks.next() {
            out.push(if chunks.peek().is_none() { 1 } else { 0 });
            out.extend_from_slice(&(chunk.len() as u16).to_le_bytes());
            out.extend_from_slice(&(!(chunk.len() as u16)).to_le_bytes());
            out.extend_from_slice(chunk);
        }
        out.extend_from_slice(&adler32(data).to_be_bytes());
        out
    }

    fn icc_elem(ty: &[u8; 4], payload: &[u8]) -> Vec<u8> {
        let mut b = ty.to_vec();
        b.extend_from_slice(&[0; 4]);
        b.extend_from_slice(payload);
        while b.len() % 4 != 0 {
            b.push(0);
        }
        b
    }

    fn desc_elem(name: &str) -> Vec<u8> {
        let mut p = ((name.len() + 1) as u32).to_be_bytes().to_vec();
        p.extend_from_slice(name.as_bytes());
        p.push(0);
        p.extend_from_slice(&[0; 8]);
        p.extend_from_slice(&[0; 3]);
        p.extend_from_slice(&[0u8; 67]);
        icc_elem(b"desc", &p)
    }

    fn xyz_elem() -> Vec<u8> {
        let mut p = Vec::new();
        for v in [0x0000_f6d6u32, 0x0001_0000, 0x0000_d32d] {
            p.extend_from_slice(&v.to_be_bytes());
        }
        icc_elem(b"XYZ ", &p)
    }

    fn curv_elem() -> Vec<u8> {
        let mut p = 1u32.to_be_bytes().to_vec();
        p.extend_from_slice(&0x0233u16.to_be_bytes());
        icc_elem(b"curv", &p)
    }

    /// Honest mntr/RGB profile whose desc is `name`, plus
    /// any extra tags.
    fn icc_profile(name: &str, extra: &[(&[u8; 4], Vec<u8>)]) -> Vec<u8> {
        let mut tags: Vec<(&[u8; 4], Vec<u8>)> = vec![
            (b"desc", desc_elem(name)),
            (b"cprt", icc_elem(b"text", b"Crab\0")),
            (b"wtpt", xyz_elem()),
            (b"rXYZ", xyz_elem()),
            (b"gXYZ", xyz_elem()),
            (b"bXYZ", xyz_elem()),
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

    fn iccp_payload(name: &str, compressed: &[u8]) -> Vec<u8> {
        let mut p = name.as_bytes().to_vec();
        p.push(0);
        p.push(0); // compression method
        p.extend_from_slice(compressed);
        p
    }

    #[test]
    fn proof33_png_iccp_inflates_to_profile() {
        let profile = icc_profile("Crab", &[]);
        let honest = png_with_iccp(&iccp_payload("Crab", &zlib_stored(&profile)));
        let meta = parse_png_metadata(&honest).expect("honest iCCP refused");
        assert_eq!(meta.icc_profile_name.as_deref(), Some("Crab"));
        // Reserved deflate block type under a valid zlib
        // header: no inflater can start, let alone finish.
        let garbage = png_with_iccp(&iccp_payload("Crab", &[0x78, 0x9c, 0x07, 0x00, 0x00]));
        assert!(
            parse_png_metadata(&garbage).is_err(),
            "iCCP garbage deflate certified"
        );
        // Stored block whose NLEN is not ~LEN.
        let mut bad_nlen = zlib_stored(&profile);
        bad_nlen[5] ^= 0xff;
        assert!(
            parse_png_metadata(&png_with_iccp(&iccp_payload("Crab", &bad_nlen))).is_err(),
            "iCCP stored block with bad NLEN certified"
        );
        // Stored block claiming more bytes than remain.
        let truncated = &zlib_stored(&profile)[..20];
        assert!(
            parse_png_metadata(&png_with_iccp(&iccp_payload("Crab", truncated))).is_err(),
            "iCCP truncated deflate certified"
        );
    }

    #[test]
    fn proof33_png_iccp_adler_and_trailing() {
        let profile = icc_profile("Crab", &[]);
        let mut bad_adler = zlib_stored(&profile);
        let last = bad_adler.len() - 1;
        bad_adler[last] ^= 0xff;
        assert!(
            parse_png_metadata(&png_with_iccp(&iccp_payload("Crab", &bad_adler))).is_err(),
            "iCCP Adler mismatch certified"
        );
        let mut trailing = zlib_stored(&profile);
        trailing.push(0);
        assert!(
            parse_png_metadata(&png_with_iccp(&iccp_payload("Crab", &trailing))).is_err(),
            "iCCP trailing byte after zlib stream certified"
        );
        // Window-size code CINFO > 7 is not a zlib stream
        // any inflater accepts, whatever the check bits say.
        let mut bad_window = zlib_stored(&profile);
        bad_window[0] = 0x88;
        bad_window[1] = 0x1d; // (0x881d % 31 == 0)
        assert!(
            parse_png_metadata(&png_with_iccp(&iccp_payload("Crab", &bad_window))).is_err(),
            "iCCP CINFO>7 zlib header certified"
        );
    }

    #[test]
    fn proof33_png_iccp_payload_is_icc() {
        // Inflates cleanly, but to text, not a profile.
        let text = png_with_iccp(&iccp_payload(
            "Crab",
            &zlib_stored(b"this is not an ICC profile at all, honestly"),
        ));
        assert!(
            parse_png_metadata(&text).is_err(),
            "iCCP non-ICC payload certified"
        );
        // Profile-shaped but the acsp signature is wrong.
        let mut profile = icc_profile("Crab", &[]);
        profile[36..40].copy_from_slice(b"xxxx");
        let bad = png_with_iccp(&iccp_payload("Crab", &zlib_stored(&profile)));
        assert!(
            parse_png_metadata(&bad).is_err(),
            "iCCP profile without acsp certified"
        );
        // Empty inflated payload.
        let empty = png_with_iccp(&iccp_payload("Crab", &zlib_stored(&[])));
        assert!(
            parse_png_metadata(&empty).is_err(),
            "iCCP empty profile certified"
        );
    }

    #[test]
    fn proof33_png_iccp_name_matches_desc() {
        let profile = icc_profile("Crab", &[]);
        // Chunk name claims a different profile than the
        // embedded desc: two identities for one profile.
        let mismatch = png_with_iccp(&iccp_payload("Other", &zlib_stored(&profile)));
        assert!(
            parse_png_metadata(&mismatch).is_err(),
            "iCCP name/desc mismatch certified"
        );
        let matching = png_with_iccp(&iccp_payload("Crab", &zlib_stored(&profile)));
        assert!(parse_png_metadata(&matching).is_ok());
    }

    /// Fixed-Huffman literal-only zlib stream (bit writer).
    fn zlib_fixed_literals(data: &[u8], corrupt_distance: bool) -> Vec<u8> {
        let mut bits: Vec<bool> = Vec::new();
        let push = |bits: &mut Vec<bool>, code: u32, len: u32| {
            for i in (0..len).rev() {
                bits.push((code >> i) & 1 == 1);
            }
        };
        // Header fields are LSB-first (Huffman codes
        // below are MSB-first).
        bits.push(true); // BFINAL
        bits.push(true); // BTYPE=01, low bit first
        bits.push(false);
        for &byte in data {
            let sym = byte as u32;
            if sym <= 143 {
                push(&mut bits, 0x30 + sym, 8);
            } else {
                push(&mut bits, 0x190 + (sym - 144), 9);
            }
        }
        if corrupt_distance {
            // Length code 257 (7 bits, code 1) then the
            // invalid distance code 30 (5 bits).
            push(&mut bits, 1, 7);
            push(&mut bits, 30, 5);
        }
        push(&mut bits, 0, 7); // end of block (256)
        let mut out = vec![0x78, 0x9c];
        for chunk in bits.chunks(8) {
            let mut byte = 0u8;
            for (i, &bit) in chunk.iter().enumerate() {
                if bit {
                    byte |= 1 << i;
                }
            }
            out.push(byte);
        }
        out.extend_from_slice(&adler32(data).to_be_bytes());
        out
    }

    #[test]
    fn proof33_png_iccp_fixed_huffman() {
        let profile = icc_profile("Crab", &[]);
        let honest = png_with_iccp(&iccp_payload("Crab", &zlib_fixed_literals(&profile, false)));
        assert!(
            parse_png_metadata(&honest).is_ok(),
            "fixed-Huffman iCCP refused"
        );
        let corrupt = png_with_iccp(&iccp_payload("Crab", &zlib_fixed_literals(&profile, true)));
        assert!(
            parse_png_metadata(&corrupt).is_err(),
            "iCCP invalid distance code certified"
        );
    }

    // --- EXIF image structure + thumbnail IFD ---

    fn exif(entries: &[(u16, u16, u32, [u8; 4])], extra: &[u8], next: u32) -> Vec<u8> {
        let mut b = Vec::new();
        b.extend_from_slice(b"II");
        b.extend_from_slice(&42u16.to_le_bytes());
        b.extend_from_slice(&8u32.to_le_bytes());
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

    #[test]
    fn proof33_exif_ifd0_dimensions() {
        // Honest structure tags parse.
        let honest = exif(
            &[
                (0x0100, 4, 1, long1(640)),
                (0x0101, 3, 1, short1(480)),
                ORIENT,
            ],
            &[],
            0,
        );
        assert!(parse_exif_tiff(&honest).is_ok(), "honest IFD0 refused");
        for bad in [
            (0x0100, 4, 1, long1(0)),   // zero width
            (0x0101, 3, 1, short1(0)),  // zero length
            (0x0100, 2, 4, *b"640\0"),  // width as ASCII
            (0x0100, 4, 2, long1(640)), // two widths (value past)
        ] {
            let bytes = exif(&[bad, ORIENT], &[], 0);
            assert!(
                parse_exif_tiff(&bytes).is_err(),
                "bad IFD0 dimension {bad:?} certified"
            );
        }
    }

    #[test]
    fn proof33_exif_bits_and_samples() {
        // BitsPerSample 8,8,8 (external) + SamplesPerPixel 3.
        // IFD0: 3 entries, extra starts at 8+2+36+4 = 50.
        let mut extra = Vec::new();
        for v in [8u16, 8, 8] {
            extra.extend_from_slice(&v.to_le_bytes());
        }
        let honest = exif(
            &[(0x0102, 3, 3, long1(50)), ORIENT, (0x0115, 3, 1, short1(3))],
            &extra,
            0,
        );
        assert!(parse_exif_tiff(&honest).is_ok(), "honest BPS/SPP refused");
        // A zero bits-per-sample channel.
        let mut extra = Vec::new();
        for v in [8u16, 0, 8] {
            extra.extend_from_slice(&v.to_le_bytes());
        }
        let zero = exif(
            &[(0x0102, 3, 3, long1(50)), ORIENT, (0x0115, 3, 1, short1(3))],
            &extra,
            0,
        );
        assert!(parse_exif_tiff(&zero).is_err(), "zero BPS certified");
        // SamplesPerPixel zero, and BPS count disagreeing
        // with SamplesPerPixel.
        let spp0 = exif(&[ORIENT, (0x0115, 3, 1, short1(0))], &[], 0);
        assert!(parse_exif_tiff(&spp0).is_err(), "SPP 0 certified");
        let mismatch = exif(
            &[(0x0102, 3, 1, short1(8)), ORIENT, (0x0115, 3, 1, short1(3))],
            &[],
            0,
        );
        assert!(
            parse_exif_tiff(&mismatch).is_err(),
            "BPS count != SPP certified"
        );
    }

    #[test]
    fn proof33_exif_compression_photometric_ycbcr() {
        let honest = exif(
            &[
                (0x0103, 3, 1, short1(6)), // JPEG compression
                (0x0106, 3, 1, short1(2)), // RGB
                ORIENT,
                (0x011c, 3, 1, short1(1)), // chunky
                (0x0212, 3, 2, [2, 0, 1, 0]),
                (0x0213, 3, 1, short1(2)),
            ],
            &[],
            0,
        );
        assert!(parse_exif_tiff(&honest).is_ok(), "honest structure refused");
        for bad in [
            (0x0103, 3, 1, short1(99)),   // compression
            (0x0106, 3, 1, short1(99)),   // photometric
            (0x011c, 3, 1, short1(3)),    // planar config
            (0x0212, 3, 2, [3, 0, 1, 0]), // subsampling h=3
            (0x0212, 3, 2, [2, 0, 0, 0]), // subsampling v=0
            (0x0213, 3, 1, short1(3)),    // positioning
            (0x013d, 3, 1, short1(9)),    // predictor
        ] {
            // Keep ascending tag order.
            let mut entries = vec![bad, ORIENT];
            entries.sort_by_key(|e| e.0);
            let bytes = exif(&entries, &[], 0);
            assert!(
                parse_exif_tiff(&bytes).is_err(),
                "bad structure tag {bad:?} certified"
            );
        }
    }

    #[test]
    fn proof33_exif_strip_pairing() {
        // StripOffsets + StripByteCounts paired, strip data
        // inside the block. IFD0 3 entries: extra at 50;
        // strip bytes at 50..58.
        let honest = exif(
            &[(0x0111, 4, 1, long1(50)), ORIENT, (0x0117, 4, 1, long1(8))],
            &[0xaa; 8],
            0,
        );
        assert!(parse_exif_tiff(&honest).is_ok(), "honest strips refused");
        // Offsets with no byte counts (and vice versa).
        let unpaired = exif(&[(0x0111, 4, 1, long1(38)), ORIENT], &[0xaa; 8], 0);
        assert!(
            parse_exif_tiff(&unpaired).is_err(),
            "StripOffsets without ByteCounts certified"
        );
        let unpaired2 = exif(&[ORIENT, (0x0117, 4, 1, long1(8))], &[], 0);
        assert!(
            parse_exif_tiff(&unpaired2).is_err(),
            "StripByteCounts without Offsets certified"
        );
        // Strip range running past the block.
        let overrun = exif(
            &[
                (0x0111, 4, 1, long1(50)),
                ORIENT,
                (0x0117, 4, 1, long1(999)),
            ],
            &[0xaa; 8],
            0,
        );
        assert!(
            parse_exif_tiff(&overrun).is_err(),
            "strip range past block certified"
        );
        // Count mismatch between the pair.
        let mismatch = exif(
            &[(0x0111, 4, 2, long1(50)), ORIENT, (0x0117, 4, 1, long1(8))],
            &[0u8; 16],
            0,
        );
        assert!(
            parse_exif_tiff(&mismatch).is_err(),
            "strip pair count mismatch certified"
        );
    }

    #[test]
    fn proof33_exif_thumbnail_jpeg_pairing() {
        // IFD0 one entry: IFD1 at 26. IFD1 two entries
        // (18+12=30 bytes) ends at 56; thumbnail JPEG there.
        let thumb = {
            let mut parts = vec![sof0()];
            parts.extend(all_tables());
            parts.push(sos_ok());
            jpeg(&parts)
        };
        let ifd1 = ifd(
            &[
                (0x0201, 4, 1, long1(56)),
                (0x0202, 4, 1, long1(thumb.len() as u32)),
            ],
            0,
        );
        let mut extra = ifd1;
        extra.extend_from_slice(&thumb);
        let honest = exif(&[ORIENT], &extra, 26);
        assert!(
            parse_exif_tiff(&honest).is_ok(),
            "honest thumbnail IFD refused"
        );
        // Format without length.
        let ifd1 = ifd(&[(0x0201, 4, 1, long1(44))], 0);
        let mut extra = ifd1;
        extra.extend_from_slice(&thumb);
        assert!(
            parse_exif_tiff(&exif(&[ORIENT], &extra, 26)).is_err(),
            "JPEGInterchangeFormat without Length certified"
        );
        // Pair pointing at non-JPEG bytes.
        let ifd1 = ifd(&[(0x0201, 4, 1, long1(56)), (0x0202, 4, 1, long1(8))], 0);
        let mut extra = ifd1;
        extra.extend_from_slice(&[0xaa; 8]);
        assert!(
            parse_exif_tiff(&exif(&[ORIENT], &extra, 26)).is_err(),
            "thumbnail pair at non-JPEG certified"
        );
        // Length overrunning the block.
        let ifd1 = ifd(&[(0x0201, 4, 1, long1(56)), (0x0202, 4, 1, long1(9999))], 0);
        let mut extra = ifd1;
        extra.extend_from_slice(&thumb);
        assert!(
            parse_exif_tiff(&exif(&[ORIENT], &extra, 26)).is_err(),
            "thumbnail length overrun certified"
        );
    }

    #[test]
    fn proof33_exif_next_ifd_structure_tags() {
        // Structure tags in IFD1 get IFD0 semantics:
        // Compression 99 and a zero-denominator resolution
        // are corrupt there too. IFD1 at 26.
        let bad_comp = ifd(&[(0x0103, 3, 1, short1(99))], 0);
        assert!(
            parse_exif_tiff(&exif(&[ORIENT], &bad_comp, 26)).is_err(),
            "IFD1 Compression 99 certified"
        );
        // XResolution rational at 26+18=44: 72/0.
        let bad_res = ifd(&[(0x011a, 5, 1, long1(44))], 0);
        let mut extra = bad_res;
        extra.extend_from_slice(&72u32.to_le_bytes());
        extra.extend_from_slice(&0u32.to_le_bytes());
        assert!(
            parse_exif_tiff(&exif(&[ORIENT], &extra, 26)).is_err(),
            "IFD1 XResolution 72/0 certified"
        );
        let honest = ifd(&[(0x0103, 3, 1, short1(6)), ORIENT], 0);
        assert!(
            parse_exif_tiff(&exif(&[ORIENT], &honest, 26)).is_ok(),
            "honest IFD1 structure refused"
        );
    }

    // --- ICC mAB depth + ncl2 records ---

    fn mab(offsets: [u32; 5], tail: &[u8]) -> Vec<u8> {
        let mut p = vec![3u8, 3, 0, 0];
        for off in offsets {
            p.extend_from_slice(&off.to_be_bytes());
        }
        p.extend_from_slice(tail);
        icc_elem(b"mAB ", &p)
    }

    #[test]
    fn proof33_icc_mab_curve_arrays_whole() {
        let curve = curv_elem();
        // B curves: one per output channel (3).
        let three = [curve.clone(), curve.clone(), curve.clone()].concat();
        assert!(
            parse_icc(&icc_profile(
                "Crab",
                &[(b"A2B0", mab([32, 0, 0, 0, 0], &three))]
            ))
            .is_ok(),
            "whole B-curve array refused"
        );
        // One curve where three are owed.
        assert!(
            parse_icc(&icc_profile(
                "Crab",
                &[(b"A2B0", mab([32, 0, 0, 0, 0], &curve))]
            ))
            .is_err(),
            "short B-curve array certified"
        );
        // A curves: one per input channel; two is short.
        let two = [curve.clone(), curve.clone()].concat();
        assert!(
            parse_icc(&icc_profile(
                "Crab",
                &[(b"A2B0", mab([0, 0, 0, 0, 32], &two))]
            ))
            .is_err(),
            "short A-curve array certified"
        );
        // A curve in the array that is internally corrupt
        // (zero gamma) — type signature alone is not whole.
        let mut bad_gamma = 1u32.to_be_bytes().to_vec();
        bad_gamma.extend_from_slice(&0u16.to_be_bytes());
        let bad = icc_elem(b"curv", &bad_gamma);
        let array = [curve.clone(), bad, curve].concat();
        assert!(
            parse_icc(&icc_profile(
                "Crab",
                &[(b"A2B0", mab([32, 0, 0, 0, 0], &array))]
            ))
            .is_err(),
            "corrupt curve inside mAB array certified"
        );
    }

    #[test]
    fn proof33_icc_mab_clut_whole() {
        // CLUT at 32: grid 2,2,2, precision 1, padding,
        // then 2^3 * 3 output values.
        let clut = |grid: [u8; 16], data: &[u8]| {
            let mut tail = grid.to_vec();
            tail.push(1);
            tail.extend_from_slice(&[0; 3]);
            tail.extend_from_slice(data);
            mab([0, 0, 0, 32, 0], &tail)
        };
        let mut grid = [0u8; 16];
        grid[..3].copy_from_slice(&[2, 2, 2]);
        assert!(
            parse_icc(&icc_profile("Crab", &[(b"A2B0", clut(grid, &[0u8; 24]))])).is_ok(),
            "whole CLUT refused"
        );
        assert!(
            parse_icc(&icc_profile("Crab", &[(b"A2B0", clut(grid, &[0u8; 4]))])).is_err(),
            "truncated CLUT data certified"
        );
        // Grid points declared for a fourth channel the
        // element does not have.
        let mut grid4 = grid;
        grid4[3] = 2;
        assert!(
            parse_icc(&icc_profile("Crab", &[(b"A2B0", clut(grid4, &[0u8; 24]))])).is_err(),
            "CLUT grid for absent channel certified"
        );
        // B-curve array and CLUT extents overlapping: CLUT
        // offset inside the curve array.
        let curve = curv_elem();
        let three = [curve.clone(), curve.clone(), curve].concat();
        let mut tail = three;
        tail.extend_from_slice(&[2, 2, 2]);
        tail.extend_from_slice(&[0u8; 13]);
        tail.push(1);
        tail.extend_from_slice(&[0; 3]);
        tail.extend_from_slice(&[0u8; 24]);
        let overlap_at = 32 + 16; // inside second curve
        assert!(
            parse_icc(&icc_profile(
                "Crab",
                &[(b"A2B0", mab([32, 0, 0, overlap_at, 0], &tail))]
            ))
            .is_err(),
            "overlapping mAB sub-elements certified"
        );
    }

    fn ncl2(count: u32, records: &[u8]) -> Vec<u8> {
        let mut p = 0u32.to_be_bytes().to_vec();
        p.extend_from_slice(&count.to_be_bytes());
        p.extend_from_slice(&[0u8; 64]);
        p.extend_from_slice(records);
        icc_elem(b"ncl2", &p)
    }

    fn ncl2_record(name: &str) -> Vec<u8> {
        let mut r = vec![0u8; 32];
        r[..name.len()].copy_from_slice(name.as_bytes());
        r.extend_from_slice(&[0; 6]); // PCS coordinates
        r.extend_from_slice(&[0; 6]); // device coords (RGB)
        r
    }

    #[test]
    fn proof33_icc_ncl2_records_whole() {
        let one = ncl2_record("Crab Red");
        assert!(
            parse_icc(&icc_profile("Crab", &[(b"ncl2", ncl2(1, &one))])).is_ok(),
            "whole ncl2 record refused"
        );
        // Declared colour with no record bytes at all.
        assert!(
            parse_icc(&icc_profile("Crab", &[(b"ncl2", ncl2(1, &[]))])).is_err(),
            "ncl2 count with no records certified"
        );
        // Two declared, one present.
        assert!(
            parse_icc(&icc_profile("Crab", &[(b"ncl2", ncl2(2, &one))])).is_err(),
            "short ncl2 record array certified"
        );
        // Record name with junk after its NUL padding.
        let mut bad_name = ncl2_record("Crab");
        bad_name[10] = b'X';
        assert!(
            parse_icc(&icc_profile("Crab", &[(b"ncl2", ncl2(1, &bad_name))])).is_err(),
            "ncl2 name junk after NUL certified"
        );
        // Truncated record (name only, no coordinates).
        assert!(
            parse_icc(&icc_profile("Crab", &[(b"ncl2", ncl2(1, &one[..32]))])).is_err(),
            "truncated ncl2 record certified"
        );
    }

    // --- ordered dither semi-transparent thresholds ---

    #[test]
    fn proof33_ordered_dither_semi_alpha_display_space() {
        // Bayer2 cell (0,0) offset is -0.375*255 = -95.6
        // display units. On an alpha-64 white pixel that is
        // -382 straight units: it must snap to black, where
        // straight-space offset (255-96=159) stays white.
        // Cell (1,0) offset +31.9 on alpha-32 black is +255
        // straight: snaps white, where straight (32) stays
        // black. Opaque white at (0,0) stays white.
        let mut c = Canvas::new(2, 1, 0);
        c.pixels[0] = 0x40ff_ffff;
        c.pixels[1] = 0x2000_0000;
        quantize_dithered(
            &mut c,
            &[0xff00_0000, 0xffff_ffff],
            DitherMethod::Bayer2,
            1.0,
            false,
        );
        assert_eq!(
            c.pixels,
            vec![0x4000_0000, 0x20ff_ffff],
            "ordered offset not display-space on semi pixels"
        );
        let mut opaque = Canvas::new(1, 1, 0xffff_ffff);
        quantize_dithered(
            &mut opaque,
            &[0xff00_0000, 0xffff_ffff],
            DitherMethod::Bayer2,
            1.0,
            false,
        );
        assert_eq!(opaque.pixels[0], 0xffff_ffff);
    }

    #[test]
    fn proof33_grayscale_dither_semi_alpha_display_space() {
        // Same display-space threshold through the
        // grey-levels path (2 levels = black/white).
        let mut c = Canvas::new(2, 1, 0);
        c.pixels[0] = 0x40ff_ffff;
        c.pixels[1] = 0x2000_0000;
        dither_grayscale(&mut c, 2, DitherMethod::Bayer2, 1.0);
        assert_eq!(
            c.pixels,
            vec![0x4000_0000, 0x20ff_ffff],
            "grayscale ordered offset not display-space"
        );
    }
}
