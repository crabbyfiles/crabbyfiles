//! Proof round 30: hostile-input / false-ready depth.
//!
//! Invariants pinned here (same family as rounds 1-29,
//! taking up the proof29 candidate list):
//! - ICC: each device class carries its required tag set
//!   (desc/cprt everywhere, wtpt for the device/space
//!   classes, a real transform: matrix/TRC tags or A2B0,
//!   A2B0+B2A0 for output/space, ncl2 for named colour) —
//!   a desc-only "monitor profile" defines no transform;
//! - EXIF: next-IFD and Exif/GPS sub-IFD entries are
//!   validated like IFD0 entries (ascending, real types,
//!   values inside the block and not aliasing framing,
//!   zero inline padding), an empty next/sub IFD refuses,
//!   the next-IFD chain cannot cycle, and a sub-IFD's
//!   next pointer is zero;
//! - JPEG: SOS components are frame components with
//!   in-range table selectors and baseline spectral
//!   parameters, a scan needs a frame, SOF quant ids and
//!   sampling/precision are in range, DQT values are
//!   non-zero, DHT tables are real Huffman tables, DRI
//!   is unique and restart markers only appear (in
//!   RST0..RST7 cycle) when a restart interval is set,
//!   APP2 ICC_PROFILE chunks form a complete sequence,
//!   and an Adobe APP14 header is self-consistent;
//! - PNG: sPLT and cICP chunks are validated (structure,
//!   ordering, duplicates, value ranges) instead of
//!   waved through as unknown ancillaries, cICP does not
//!   coexist with the colour chunks it supersedes, and
//!   PLTE does not arrive after bKGD/tRNS;
//! - palette: a semi-transparent swatch is its display
//!   colour over white (as in `quantize`), not its
//!   straight RGB promoted to opaque — in extraction,
//!   construction, nearest and GPL export alike.

#[cfg(test)]
mod tests {
    use crate::canvas::Canvas;
    use crate::codecs::parse_png_metadata;
    use crate::color_mgmt::{icc_test_element, list_jpeg_segments, parse_exif_tiff, parse_icc};
    use crate::palette::{color_distance, extract_palette, Palette};

    // --- ICC required-tag sets ---

    fn icc(class: &[u8; 4], space: &[u8; 4], tags: &[&[u8; 4]]) -> Vec<u8> {
        let table_end = 132 + tags.len() * 12;
        let mut b = vec![0u8; table_end + tags.len() * 1664];
        let size = b.len() as u32;
        b[0..4].copy_from_slice(&size.to_be_bytes());
        b[8..12].copy_from_slice(&0x0430_0000u32.to_be_bytes());
        b[12..16].copy_from_slice(class);
        b[16..20].copy_from_slice(space);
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
        for (i, sig) in tags.iter().enumerate() {
            let at = 132 + i * 12;
            let off = table_end + i * 1664;
            b[at..at + 4].copy_from_slice(*sig);
            b[at + 4..at + 8].copy_from_slice(&(off as u32).to_be_bytes());
            // Element type the tag carries (proof31), whole
            // element (proof32).
            let ty: &[u8; 4] = match *sig {
                b"desc" => b"desc",
                b"cprt" => b"text",
                b"wtpt" | b"rXYZ" | b"gXYZ" | b"bXYZ" => b"XYZ ",
                b"rTRC" | b"gTRC" | b"bTRC" | b"kTRC" => b"curv",
                b"A2B0" | b"B2A0" => b"mft2",
                b"ncl2" => b"ncl2",
                _ => b"desc",
            };
            let element = icc_test_element(ty);
            b[at + 8..at + 12].copy_from_slice(&(element.len() as u32).to_be_bytes());
            b[off..off + element.len()].copy_from_slice(&element);
        }
        b
    }

    const RGB_MATRIX: [&[u8; 4]; 9] = [
        b"desc", b"cprt", b"wtpt", b"rXYZ", b"gXYZ", b"bXYZ", b"rTRC", b"gTRC", b"bTRC",
    ];

    #[test]
    fn proof30_icc_monitor_rgb_requires_matrix_set() {
        assert!(
            parse_icc(&icc(b"mntr", b"RGB ", &[b"desc"])).is_err(),
            "desc-only monitor certified"
        );
        assert!(
            parse_icc(&icc(b"mntr", b"RGB ", &[b"desc", b"cprt", b"wtpt"])).is_err(),
            "monitor with no transform certified"
        );
        let mut missing_trc = RGB_MATRIX.to_vec();
        missing_trc.retain(|t| *t != b"rTRC");
        assert!(
            parse_icc(&icc(b"mntr", b"RGB ", &missing_trc)).is_err(),
            "monitor missing rTRC certified"
        );
        assert!(
            parse_icc(&icc(b"mntr", b"RGB ", &RGB_MATRIX)).is_ok(),
            "complete matrix monitor refused"
        );
        // A2B0 is the alternative transform.
        assert!(
            parse_icc(&icc(
                b"mntr",
                b"RGB ",
                &[b"desc", b"cprt", b"wtpt", b"A2B0"]
            ))
            .is_ok(),
            "A2B0 monitor refused"
        );
    }

    #[test]
    fn proof30_icc_monitor_gray_requires_ktrc() {
        assert!(
            parse_icc(&icc(
                b"mntr",
                b"GRAY",
                &[b"desc", b"cprt", b"wtpt", b"rXYZ"]
            ))
            .is_err(),
            "gray monitor with RGB matrix tag but no kTRC certified"
        );
        assert!(
            parse_icc(&icc(
                b"mntr",
                b"GRAY",
                &[b"desc", b"cprt", b"wtpt", b"kTRC"]
            ))
            .is_ok(),
            "gray monitor with kTRC refused"
        );
    }

    #[test]
    fn proof30_icc_printer_requires_both_directions() {
        assert!(
            parse_icc(&icc(
                b"prtr",
                b"CMYK",
                &[b"desc", b"cprt", b"wtpt", b"A2B0"]
            ))
            .is_err(),
            "printer with no B2A0 certified"
        );
        assert!(
            parse_icc(&icc(
                b"prtr",
                b"CMYK",
                &[b"desc", b"cprt", b"wtpt", b"A2B0", b"B2A0"]
            ))
            .is_ok(),
            "complete printer refused"
        );
    }

    #[test]
    fn proof30_icc_link_abstract_named_required_sets() {
        // Device link / abstract: desc + cprt + A2B0, no wtpt.
        for class in [b"link", b"abst"] {
            assert!(
                parse_icc(&icc(class, b"RGB ", &[b"desc", b"cprt"])).is_err(),
                "{class:?} with no A2B0 certified"
            );
            assert!(
                parse_icc(&icc(class, b"RGB ", &[b"desc", b"cprt", b"A2B0"])).is_ok(),
                "{class:?} with A2B0 refused"
            );
        }
        // Named colour: desc + cprt + ncl2; an A2B0 is not
        // a named-colour table.
        assert!(
            parse_icc(&icc(b"nmcl", b"RGB ", &[b"desc", b"cprt", b"A2B0"])).is_err(),
            "named-colour profile with no ncl2 certified"
        );
        assert!(
            parse_icc(&icc(b"nmcl", b"RGB ", &[b"desc", b"cprt", b"ncl2"])).is_ok(),
            "named-colour profile with ncl2 refused"
        );
    }

    #[test]
    fn proof30_icc_scanner_and_space_required_sets() {
        assert!(
            parse_icc(&icc(b"scnr", b"RGB ", &RGB_MATRIX)).is_ok(),
            "complete matrix scanner refused"
        );
        let mut no_cprt = RGB_MATRIX.to_vec();
        no_cprt.retain(|t| *t != b"cprt");
        assert!(
            parse_icc(&icc(b"scnr", b"RGB ", &no_cprt)).is_err(),
            "scanner missing cprt certified"
        );
        // Colour-space conversion: both directions, like output.
        assert!(
            parse_icc(&icc(
                b"spac",
                b"RGB ",
                &[b"desc", b"cprt", b"wtpt", b"A2B0"]
            ))
            .is_err(),
            "space profile with no B2A0 certified"
        );
        assert!(
            parse_icc(&icc(
                b"spac",
                b"RGB ",
                &[b"desc", b"cprt", b"wtpt", b"A2B0", b"B2A0"]
            ))
            .is_ok(),
            "complete space profile refused"
        );
    }

    // --- EXIF next/sub IFD entry validation ---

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

    /// IFD0 is one Orientation entry: extra starts at 26.
    const EXTRA: u32 = 26;
    const ORIENT: (u16, u16, u32, [u8; 4]) = (0x0112, 3, 1, [6, 0, 0, 0]);

    #[test]
    fn proof30_exif_next_ifd_entries_validated() {
        let honest = exif(&[ORIENT], &ifd(&[ORIENT], 0), EXTRA);
        assert!(parse_exif_tiff(&honest).is_ok(), "honest IFD1 refused");
        // Bad type, unsorted entries, value past the block,
        // and inline padding junk in IFD1 are corrupt, not
        // framing to wave through.
        for bad_ifd in [
            ifd(&[(0x0112, 99, 1, [6, 0, 0, 0])], 0),
            ifd(
                &[(0x0112, 3, 1, [6, 0, 0, 0]), (0x010f, 2, 1, [65, 0, 0, 0])],
                0,
            ),
            ifd(&[(0x9999, 1, 16, 9999u32.to_le_bytes())], 0),
            ifd(&[(0x0112, 3, 1, [6, 0, 0x99, 0])], 0),
        ] {
            let bytes = exif(&[ORIENT], &bad_ifd, EXTRA);
            assert!(
                parse_exif_tiff(&bytes).is_err(),
                "corrupt IFD1 entries certified: {bad_ifd:?}"
            );
        }
    }

    #[test]
    fn proof30_exif_empty_next_ifd_refuses() {
        let bytes = exif(&[ORIENT], &ifd(&[], 0), EXTRA);
        assert!(
            parse_exif_tiff(&bytes).is_err(),
            "empty IFD1 certified (empty IFD0 already refuses)"
        );
    }

    #[test]
    fn proof30_exif_next_chain_cannot_cycle() {
        // IFD1 (at 26, one entry, 18 bytes) -> IFD2 at 44.
        let mut extra = ifd(&[ORIENT], 44);
        extra.extend_from_slice(&ifd(&[ORIENT], 0));
        assert!(
            parse_exif_tiff(&exif(&[ORIENT], &extra, EXTRA)).is_ok(),
            "honest IFD1->IFD2 chain refused"
        );
        for cycle in [EXTRA, 8] {
            // IFD1's next points at itself / back at IFD0.
            let extra = ifd(&[ORIENT], cycle);
            assert!(
                parse_exif_tiff(&exif(&[ORIENT], &extra, EXTRA)).is_err(),
                "next-IFD cycle to {cycle} certified"
            );
        }
        // IFD1's next points past the block.
        let extra = ifd(&[ORIENT], 9999);
        assert!(
            parse_exif_tiff(&exif(&[ORIENT], &extra, EXTRA)).is_err(),
            "next-IFD chain past the block certified"
        );
    }

    #[test]
    fn proof30_exif_sub_ifd_entries_validated() {
        for tag in [0x8769u16, 0x8825] {
            let honest = exif(&[(tag, 4, 1, EXTRA.to_le_bytes())], &ifd(&[ORIENT], 0), 0);
            assert!(parse_exif_tiff(&honest).is_ok(), "honest sub-IFD refused");
            for bad_ifd in [
                ifd(&[(0x9000, 99, 1, [0; 4])], 0),
                ifd(
                    &[
                        (0x9000, 7, 4, *b"0232"),
                        (0x829a, 5, 1, 9999u32.to_le_bytes()),
                    ],
                    0,
                ),
                ifd(&[(0x9000, 7, 1, [50, 0x99, 0, 0])], 0),
            ] {
                let bytes = exif(&[(tag, 4, 1, EXTRA.to_le_bytes())], &bad_ifd, 0);
                assert!(
                    parse_exif_tiff(&bytes).is_err(),
                    "corrupt sub-IFD {tag:#x} entries certified"
                );
            }
        }
    }

    #[test]
    fn proof30_exif_sub_ifd_empty_or_chained_refuses() {
        // Empty sub-IFD, and a sub-IFD whose next pointer
        // chains onward (Exif/GPS sub-IFDs end at zero).
        let empty = exif(&[(0x8769, 4, 1, EXTRA.to_le_bytes())], &ifd(&[], 0), 0);
        assert!(parse_exif_tiff(&empty).is_err(), "empty sub-IFD certified");
        let mut extra = ifd(&[ORIENT], 44);
        extra.extend_from_slice(&ifd(&[ORIENT], 0));
        let chained = exif(&[(0x8769, 4, 1, EXTRA.to_le_bytes())], &extra, 0);
        assert!(
            parse_exif_tiff(&chained).is_err(),
            "chained sub-IFD certified"
        );
    }

    #[test]
    fn proof30_exif_next_external_value_must_not_alias() {
        // IFD1 entry value pointing into IFD0 / the header /
        // IFD1 itself decodes framing bytes as a value.
        for alias in [0u32, 8, EXTRA] {
            let mut extra = ifd(&[(0x9999, 1, 16, alias.to_le_bytes())], 0);
            extra.extend_from_slice(&[7u8; 16]);
            let bytes = exif(&[ORIENT], &extra, EXTRA);
            assert!(
                parse_exif_tiff(&bytes).is_err(),
                "IFD1 value aliasing offset {alias} certified"
            );
        }
        // The same value after IFD1 (at 44) is honest.
        let mut extra = ifd(&[(0x9999, 1, 16, 44u32.to_le_bytes())], 0);
        extra.extend_from_slice(&[7u8; 16]);
        assert!(
            parse_exif_tiff(&exif(&[ORIENT], &extra, EXTRA)).is_ok(),
            "honest IFD1 external value refused"
        );
    }

    // --- JPEG ---

    fn seg(marker: u8, payload: &[u8]) -> Vec<u8> {
        let mut b = vec![0xff, marker];
        b.extend_from_slice(&((payload.len() + 2) as u16).to_be_bytes());
        b.extend_from_slice(payload);
        b
    }

    fn sof(marker: u8, precision: u8, comps: &[(u8, u8, u8)]) -> Vec<u8> {
        let mut p = vec![precision];
        p.extend_from_slice(&16u16.to_be_bytes());
        p.extend_from_slice(&16u16.to_be_bytes());
        p.push(comps.len() as u8);
        for (id, sampling, quant) in comps {
            p.extend_from_slice(&[*id, *sampling, *quant]);
        }
        seg(marker, &p)
    }

    fn sof0() -> Vec<u8> {
        sof(0xc0, 8, &[(1, 0x22, 0), (2, 0x11, 1), (3, 0x11, 1)])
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
        // Honest fixtures carry the tables their scans
        // name (proof33).
        let mut b = vec![0xff, 0xd8];
        b.extend_from_slice(&crate::color_mgmt::jpeg_test_tables());
        for part in parts {
            b.extend_from_slice(part);
        }
        b
    }

    #[test]
    fn proof30_jpeg_sos_components_are_frame_components() {
        assert!(list_jpeg_segments(&jpeg(&[sof0(), sos_ok()])).is_ok());
        // Component 9 is not in the frame.
        let bad = jpeg(&[
            sof0(),
            sos(
                &[(1, 0x00), (2, 0x11), (9, 0x11)],
                [0, 63, 0],
                &[0x11, 0xff, 0xd9],
            ),
        ]);
        assert!(
            list_jpeg_segments(&bad).is_err(),
            "SOS component outside the frame certified"
        );
        // A scan with no frame at all.
        let bad = jpeg(&[sos_ok()]);
        assert!(
            list_jpeg_segments(&bad).is_err(),
            "SOS before SOF certified"
        );
    }

    #[test]
    fn proof30_jpeg_table_selectors_in_range() {
        // SOS Huffman selectors: DC and AC ids are 0..=3.
        for tables in [0x40u8, 0x04] {
            let bad = jpeg(&[
                sof0(),
                sos(
                    &[(1, tables), (2, 0x11), (3, 0x11)],
                    [0, 63, 0],
                    &[0x11, 0xff, 0xd9],
                ),
            ]);
            assert!(
                list_jpeg_segments(&bad).is_err(),
                "SOS table selector {tables:#x} certified"
            );
        }
        // SOF quantisation table id is 0..=3.
        let bad = jpeg(&[
            sof(0xc0, 8, &[(1, 0x22, 4), (2, 0x11, 1), (3, 0x11, 1)]),
            sos_ok(),
        ]);
        assert!(
            list_jpeg_segments(&bad).is_err(),
            "SOF quant id 4 certified"
        );
    }

    #[test]
    fn proof30_jpeg_sos_baseline_spectral_params() {
        // Sequential scan: Ss=0, Se=63, Ah=Al=0.
        for params in [[1u8, 63, 0], [0, 62, 0], [0, 63, 0x10], [0, 63, 0x01]] {
            let bad = jpeg(&[
                sof0(),
                sos(
                    &[(1, 0x00), (2, 0x11), (3, 0x11)],
                    params,
                    &[0x11, 0xff, 0xd9],
                ),
            ]);
            assert!(
                list_jpeg_segments(&bad).is_err(),
                "baseline SOS params {params:?} certified"
            );
        }
    }

    #[test]
    fn proof30_jpeg_restart_needs_interval_and_unique_dri() {
        let scan_rst = sos(
            &[(1, 0x00), (2, 0x11), (3, 0x11)],
            [0, 63, 0],
            &[0x11, 0xff, 0xd0, 0x22, 0xff, 0xd9],
        );
        // RST in the scan with no DRI, and with DRI 0.
        assert!(
            list_jpeg_segments(&jpeg(&[sof0(), scan_rst.clone()])).is_err(),
            "restart marker with no restart interval certified"
        );
        assert!(
            list_jpeg_segments(&jpeg(&[seg(0xdd, &[0, 0]), sof0(), scan_rst.clone()])).is_err(),
            "restart marker with zero restart interval certified"
        );
        // Two DRI segments: readers disagree on the interval.
        assert!(
            list_jpeg_segments(&jpeg(&[
                seg(0xdd, &[0, 1]),
                seg(0xdd, &[0, 2]),
                sof0(),
                sos_ok()
            ]))
            .is_err(),
            "duplicate DRI certified"
        );
        // Honest: interval set, RST0 in scan.
        assert!(
            list_jpeg_segments(&jpeg(&[seg(0xdd, &[0, 1]), sof0(), scan_rst])).is_ok(),
            "honest restart scan refused"
        );
    }

    #[test]
    fn proof30_jpeg_restart_sequence_cycles() {
        let with_scan = |scan: &[u8]| {
            jpeg(&[
                seg(0xdd, &[0, 1]),
                sof0(),
                sos(&[(1, 0x00), (2, 0x11), (3, 0x11)], [0, 63, 0], scan),
            ])
        };
        // Sequence starts at RST0 and cycles in order.
        assert!(
            list_jpeg_segments(&with_scan(&[0x11, 0xff, 0xd1, 0x22, 0xff, 0xd9])).is_err(),
            "scan starting at RST1 certified"
        );
        assert!(
            list_jpeg_segments(&with_scan(&[
                0x11, 0xff, 0xd0, 0x22, 0xff, 0xd2, 0x33, 0xff, 0xd9
            ]))
            .is_err(),
            "RST0 then RST2 certified"
        );
        let mut honest = vec![0x11u8];
        for rst in 0xd0u8..=0xd7 {
            honest.extend_from_slice(&[0xff, rst, 0x22]);
        }
        honest.extend_from_slice(&[0xff, 0xd0, 0x33, 0xff, 0xd9]);
        assert!(
            list_jpeg_segments(&with_scan(&honest)).is_ok(),
            "full RST0..RST7,RST0 cycle refused"
        );
    }

    #[test]
    fn proof30_jpeg_dqt_values_nonzero() {
        // 8-bit table with a zero quantiser.
        let mut p = vec![0u8];
        p.extend_from_slice(&[16u8; 64]);
        p[10] = 0;
        let bad = jpeg(&[seg(0xdb, &p), sof0(), sos_ok()]);
        assert!(
            list_jpeg_segments(&bad).is_err(),
            "zero DQT value certified"
        );
        // 16-bit table with a zero quantiser.
        let mut p = vec![0x10u8];
        for _ in 0..64 {
            p.extend_from_slice(&16u16.to_be_bytes());
        }
        p[1] = 0;
        p[2] = 0;
        let bad = jpeg(&[seg(0xdb, &p), sof0(), sos_ok()]);
        assert!(
            list_jpeg_segments(&bad).is_err(),
            "zero 16-bit DQT value certified"
        );
    }

    #[test]
    fn proof30_jpeg_dht_is_a_real_huffman_table() {
        let dht = |id: u8, counts: [u8; 16], symbols: &[u8]| {
            let mut p = vec![id];
            p.extend_from_slice(&counts);
            p.extend_from_slice(symbols);
            seg(0xc4, &p)
        };
        // Three 1-bit codes oversubscribe the code space.
        let mut counts = [0u8; 16];
        counts[0] = 3;
        let bad = jpeg(&[dht(0x00, counts, &[0, 1, 2]), sof0(), sos_ok()]);
        assert!(
            list_jpeg_segments(&bad).is_err(),
            "oversubscribed DHT certified"
        );
        // A table with no codes at all.
        let bad = jpeg(&[dht(0x00, [0u8; 16], &[]), sof0(), sos_ok()]);
        assert!(list_jpeg_segments(&bad).is_err(), "empty DHT certified");
        // DC symbols are magnitude categories 0..=11.
        let mut counts = [0u8; 16];
        counts[0] = 1;
        let bad = jpeg(&[dht(0x00, counts, &[12]), sof0(), sos_ok()]);
        assert!(
            list_jpeg_segments(&bad).is_err(),
            "DC category 12 certified"
        );
        // Duplicate AC symbols: one code cannot mean two
        // things, and one symbol cannot have two codes.
        let mut counts = [0u8; 16];
        counts[1] = 2;
        let bad = jpeg(&[dht(0x10, counts, &[0x01, 0x01]), sof0(), sos_ok()]);
        assert!(
            list_jpeg_segments(&bad).is_err(),
            "duplicate DHT symbol certified"
        );
    }

    #[test]
    fn proof30_jpeg_app2_icc_sequence_complete() {
        let app2 = |seq: u8, count: u8, data: &[u8]| {
            let mut p = b"ICC_PROFILE\0".to_vec();
            p.extend_from_slice(&[seq, count]);
            p.extend_from_slice(data);
            seg(0xe2, &p)
        };
        // Honest chunks carry a real profile (proof34).
        let profile = crate::color_mgmt::icc_test_profile();
        let (half_a, half_b) = profile.split_at(profile.len() / 2);
        assert!(
            list_jpeg_segments(&jpeg(&[app2(1, 1, &profile), sof0(), sos_ok()])).is_ok(),
            "single-chunk ICC APP2 refused"
        );
        assert!(
            list_jpeg_segments(&jpeg(&[
                app2(1, 2, half_a),
                app2(2, 2, half_b),
                sof0(),
                sos_ok()
            ]))
            .is_ok(),
            "two-chunk ICC APP2 refused"
        );
        for parts in [
            vec![app2(0, 1, b"icc")],                   // sequence 0
            vec![app2(2, 1, b"icc")],                   // sequence past count
            vec![app2(1, 0, b"icc")],                   // count 0
            vec![app2(1, 1, b"")],                      // no profile bytes
            vec![app2(1, 2, b"aa")],                    // incomplete set
            vec![app2(1, 2, b"aa"), app2(1, 2, b"bb")], // duplicate sequence
            vec![app2(1, 2, b"aa"), app2(2, 3, b"bb")], // disagreeing count
        ] {
            let mut all = parts;
            all.push(sof0());
            all.push(sos_ok());
            assert!(
                list_jpeg_segments(&jpeg(&all)).is_err(),
                "broken ICC APP2 sequence certified"
            );
        }
    }

    #[test]
    fn proof30_jpeg_adobe_app14_consistent() {
        let app14 = |version: u16, transform: u8| {
            let mut p = b"Adobe".to_vec();
            p.extend_from_slice(&version.to_be_bytes());
            p.extend_from_slice(&0u16.to_be_bytes());
            p.extend_from_slice(&0u16.to_be_bytes());
            p.push(transform);
            seg(0xee, &p)
        };
        assert!(
            list_jpeg_segments(&jpeg(&[app14(100, 1), sof0(), sos_ok()])).is_ok(),
            "honest Adobe APP14 refused"
        );
        for bad in [app14(99, 1), app14(100, 3), seg(0xee, b"Adobe\x00")] {
            assert!(
                list_jpeg_segments(&jpeg(&[bad, sof0(), sos_ok()])).is_err(),
                "inconsistent Adobe APP14 certified"
            );
        }
    }

    #[test]
    fn proof30_jpeg_sof_sampling_and_precision() {
        // Sum of Hi*Vi over components is at most 10.
        let bad = jpeg(&[
            sof(0xc0, 8, &[(1, 0x44, 0), (2, 0x44, 1), (3, 0x44, 1)]),
            sos_ok(),
        ]);
        assert!(
            list_jpeg_segments(&bad).is_err(),
            "sampling sum past 10 certified"
        );
        // Baseline (SOF0) is 8-bit; 12-bit needs SOF1/SOF2.
        let bad = jpeg(&[
            sof(0xc0, 12, &[(1, 0x22, 0), (2, 0x11, 1), (3, 0x11, 1)]),
            sos_ok(),
        ]);
        assert!(
            list_jpeg_segments(&bad).is_err(),
            "12-bit baseline frame certified"
        );
    }

    // --- PNG sPLT / cICP / PLTE order ---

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

    fn png(color_type: u8, chunks: &[Vec<u8>]) -> Vec<u8> {
        let mut png = b"\x89PNG\r\n\x1a\n".to_vec();
        let mut ihdr = Vec::new();
        ihdr.extend_from_slice(&1u32.to_be_bytes());
        ihdr.extend_from_slice(&1u32.to_be_bytes());
        ihdr.extend_from_slice(&[8, color_type, 0, 0, 0]);
        png.extend(png_chunk(b"IHDR", &ihdr));
        for chunk in chunks {
            png.extend(chunk.iter());
        }
        png
    }

    fn png_with(chunks: &[Vec<u8>]) -> Vec<u8> {
        let mut all: Vec<Vec<u8>> = chunks.to_vec();
        all.push(png_chunk(
            b"IDAT",
            &crate::codecs::png_test_idat(1, 1, 8, 6, false),
        ));
        all.push(png_chunk(b"IEND", &[]));
        png(6, &all)
    }

    fn splt(name: &[u8], depth: u8, entries: &[(u16, u16, u16, u16, u32)]) -> Vec<u8> {
        let mut data = name.to_vec();
        data.push(0);
        data.push(depth);
        for (r, g, b, a, freq) in entries {
            if depth == 16 {
                for v in [r, g, b, a] {
                    data.extend_from_slice(&v.to_be_bytes());
                }
            } else {
                data.extend_from_slice(&[*r as u8, *g as u8, *b as u8, *a as u8]);
            }
            data.extend_from_slice(&freq.to_be_bytes());
        }
        png_chunk(b"sPLT", &data)
    }

    #[test]
    fn proof30_png_splt_structure() {
        let ok8 = png_with(&[splt(
            b"pal",
            8,
            &[(255, 0, 0, 255, 10), (0, 0, 255, 128, 5)],
        )]);
        assert!(
            parse_png_metadata(&ok8).is_ok(),
            "honest 8-bit sPLT refused"
        );
        let ok16 = png_with(&[splt(b"pal", 16, &[(65535, 0, 0, 65535, 10)])]);
        assert!(
            parse_png_metadata(&ok16).is_ok(),
            "honest 16-bit sPLT refused"
        );
        for bad in [
            splt(b"pal", 12, &[(255, 0, 0, 255, 10)]), // depth not 8/16
            splt(b"pal", 8, &[]),                      // no entries
            splt(b"", 8, &[(255, 0, 0, 255, 10)]),     // empty name
            splt(b"a  b", 8, &[(255, 0, 0, 255, 10)]), // keyword grammar
            png_chunk(b"sPLT", b"pal\0\x08\x01\x02\x03"), // truncated entry
            png_chunk(b"sPLT", b"pal"),                // no separator/depth
        ] {
            assert!(
                parse_png_metadata(&png_with(&[bad])).is_err(),
                "malformed sPLT certified"
            );
        }
    }

    #[test]
    fn proof30_png_splt_name_order_frequency() {
        // Distinct names may repeat the chunk; one name may not.
        let ok = png_with(&[
            splt(b"one", 8, &[(255, 0, 0, 255, 10)]),
            splt(b"two", 8, &[(0, 255, 0, 255, 10)]),
        ]);
        assert!(parse_png_metadata(&ok).is_ok(), "two named sPLTs refused");
        let dup = png_with(&[
            splt(b"one", 8, &[(255, 0, 0, 255, 10)]),
            splt(b"one", 8, &[(0, 255, 0, 255, 10)]),
        ]);
        assert!(
            parse_png_metadata(&dup).is_err(),
            "duplicate sPLT name certified"
        );
        // Entries are sorted by decreasing frequency.
        let unsorted = png_with(&[splt(
            b"pal",
            8,
            &[(255, 0, 0, 255, 5), (0, 0, 255, 255, 10)],
        )]);
        assert!(
            parse_png_metadata(&unsorted).is_err(),
            "sPLT frequencies ascending certified"
        );
        // sPLT precedes IDAT.
        let late = png(
            6,
            &[
                png_chunk(b"IDAT", &crate::codecs::png_test_idat(1, 1, 8, 6, false)),
                splt(b"pal", 8, &[(255, 0, 0, 255, 10)]),
                png_chunk(b"IEND", &[]),
            ],
        );
        assert!(
            parse_png_metadata(&late).is_err(),
            "sPLT after IDAT certified"
        );
    }

    #[test]
    fn proof30_png_cicp_values() {
        // BT.2020 PQ full-range and sRGB are honest cICP.
        for ok in [[9u8, 16, 0, 1], [1, 13, 0, 1], [9, 18, 0, 0]] {
            assert!(
                parse_png_metadata(&png_with(&[png_chunk(b"cICP", &ok)])).is_ok(),
                "honest cICP {ok:?} refused"
            );
        }
        for bad in [
            [0u8, 13, 0, 1], // primaries reserved
            [3, 13, 0, 1],   // primaries unassigned
            [1, 0, 0, 1],    // transfer reserved
            [1, 19, 0, 1],   // transfer unassigned
            [1, 13, 1, 1],   // matrix must be 0 (RGB) in PNG
            [1, 13, 0, 2],   // range flag is 0/1
        ] {
            assert!(
                parse_png_metadata(&png_with(&[png_chunk(b"cICP", &bad)])).is_err(),
                "cICP {bad:?} certified"
            );
        }
        assert!(
            parse_png_metadata(&png_with(&[png_chunk(b"cICP", &[1, 13, 0])])).is_err(),
            "short cICP certified"
        );
    }

    #[test]
    fn proof30_png_cicp_singleton_order_conflicts() {
        let cicp = png_chunk(b"cICP", &[1, 13, 0, 1]);
        // Singleton.
        assert!(
            parse_png_metadata(&png_with(&[cicp.clone(), cicp.clone()])).is_err(),
            "duplicate cICP certified"
        );
        // Before PLTE and IDAT.
        let late = png(
            6,
            &[
                png_chunk(b"IDAT", &crate::codecs::png_test_idat(1, 1, 8, 6, false)),
                cicp.clone(),
                png_chunk(b"IEND", &[]),
            ],
        );
        assert!(
            parse_png_metadata(&late).is_err(),
            "cICP after IDAT certified"
        );
        let after_plte = png_with(&[png_chunk(b"PLTE", &[255, 0, 0]), cicp.clone()]);
        assert!(
            parse_png_metadata(&after_plte).is_err(),
            "cICP after PLTE certified"
        );
        // cICP supersedes gAMA/cHRM/sRGB/iCCP: coexistence
        // in either order describes two colour spaces.
        let gama = png_chunk(b"gAMA", &45_455u32.to_be_bytes());
        let srgb = png_chunk(b"sRGB", &[0]);
        let iccp = png_chunk(b"iCCP", b"name\0\0\x78\x9c\x00");
        for pair in [
            vec![cicp.clone(), gama.clone()],
            vec![gama, cicp.clone()],
            vec![cicp.clone(), srgb.clone()],
            vec![srgb, cicp.clone()],
            vec![cicp.clone(), iccp.clone()],
            vec![iccp, cicp.clone()],
        ] {
            assert!(
                parse_png_metadata(&png_with(&pair)).is_err(),
                "cICP coexisting with a superseded colour chunk certified"
            );
        }
    }

    #[test]
    fn proof30_png_plte_after_bkgd_trns_refuses() {
        // Colour type 2 with a suggested PLTE: bKGD/tRNS
        // follow PLTE when PLTE is present.
        let plte = png_chunk(b"PLTE", &[255, 0, 0]);
        let bkgd = png_chunk(b"bKGD", &[0, 1, 0, 2, 0, 3]);
        let trns = png_chunk(b"tRNS", &[0, 1, 0, 2, 0, 3]);
        let idat = png_chunk(b"IDAT", &crate::codecs::png_test_idat(1, 1, 8, 2, false));
        let iend = png_chunk(b"IEND", &[]);
        for chunks in [
            vec![plte.clone(), bkgd.clone(), idat.clone(), iend.clone()],
            vec![plte.clone(), trns.clone(), idat.clone(), iend.clone()],
        ] {
            assert!(
                parse_png_metadata(&png(2, &chunks)).is_ok(),
                "honest PLTE-first order refused"
            );
        }
        for chunks in [
            vec![bkgd, plte.clone(), idat.clone(), iend.clone()],
            vec![trns, plte, idat, iend],
        ] {
            assert!(
                parse_png_metadata(&png(2, &chunks)).is_err(),
                "PLTE after bKGD/tRNS certified"
            );
        }
    }

    // --- palette semi-alpha swatches ---

    #[test]
    fn proof30_palette_extract_semi_alpha_is_display_colour() {
        // Alpha-128 red over white is pink, not opaque red
        // (quantize already samples display colour).
        let c = Canvas::new(2, 2, 0x80ff_0000);
        assert_eq!(
            extract_palette(&c, 4).colors,
            vec![0xffff_7f7f],
            "semi-transparent red extracted as opaque red"
        );
        let c = Canvas::new(2, 2, 0x8000_0000);
        assert_eq!(extract_palette(&c, 4).colors, vec![0xff7f_7f7f]);
        // Opaque extraction is unchanged.
        let c = Canvas::new(2, 2, 0xffff_0000);
        assert_eq!(extract_palette(&c, 4).colors, vec![0xffff_0000]);
    }

    #[test]
    fn proof30_palette_semi_alpha_swatch_consistent() {
        let p = Palette::new("p", vec![0x80ff_0000]);
        assert_eq!(p.colors, vec![0xffff_7f7f], "semi swatch promoted to red");
        assert!(
            p.to_gpl().contains("255 127 127"),
            "GPL export of semi swatch: {}",
            p.to_gpl()
        );
        // A semi-transparent probe is nearest its display
        // colour, and distance to it is zero.
        let p = Palette::new("p", vec![0xffff_0000, 0xffff_7f7f]);
        assert_eq!(p.nearest(0x80ff_0000), Some(0xffff_7f7f));
        assert_eq!(color_distance(0x80ff_0000, 0xffff_7f7f), 0);
    }

    #[test]
    fn proof30_palette_extract_mixed_alpha_averages_display() {
        // One semi red (display pink) + one opaque blue,
        // one swatch: the average of the display colours.
        let c = Canvas::from_pixels(2, 1, vec![0x80ff_0000, 0xff00_00ff]).unwrap();
        assert_eq!(
            extract_palette(&c, 1).colors,
            vec![0xff80_40bf],
            "mixed-alpha average used straight RGB"
        );
    }
}
