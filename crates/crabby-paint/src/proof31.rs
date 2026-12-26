//! Proof round 31: hostile-input / false-ready depth.
//!
//! Invariants pinned here (same family as rounds 1-30,
//! taking up the proof30 candidate list):
//! - ICC: a known tag's element type matches the tag
//!   (XYZ tags carry `XYZ `, TRCs `curv`/`para`, desc
//!   `desc`/`mluc`, cprt `text`/`mluc`, LUT tags
//!   `mft1`/`mft2`/`mAB `/`mBA `, ncl2 `ncl2`), a shared
//!   element must satisfy every tag sharing it, and a
//!   nonzero profile ID is the profile's MD5 fingerprint
//!   (flags/intent/ID zeroed), not arbitrary bytes;
//! - EXIF: known Exif/GPS sub-IFD tags carry their fixed
//!   type/count and in-range values (versions, datetimes,
//!   exposure rationals, program/ISO/flash, pixel
//!   dimensions, components, GPS version/refs/coordinate
//!   ranges/altitude/time/date, latitude/longitude paired
//!   with their refs) instead of any well-framed entry;
//! - JPEG: JFXX extension thumbnails are structurally
//!   validated and follow a JFIF header once; progressive
//!   (SOF2) files are multi-scan — DC scans (Ss=Se=0,
//!   interleaved) and single-component AC scans, tables
//!   and restart intervals redefinable between scans,
//!   restart sequences reset per scan, successive-
//!   approximation refinement follows its initial scan,
//!   and EOI only certifies a frame whose every component
//!   has DC plus full AC 1..=63 initial coverage;
//! - PNG: mDCv/cLLI HDR chunks are validated (length,
//!   singleton, before PLTE/IDAT, chromaticities and
//!   luminance ranges) instead of waved through as
//!   unknown ancillaries, and eXIf precedes IDAT;
//! - dither: a semi-transparent palette entry is its
//!   display colour over white and a transparent entry
//!   canonicalises to black (proof30 palette rule) in
//!   `quantize_dithered`/`dither_preview`, not its
//!   straight/hidden RGB promoted to opaque.

#[cfg(test)]
mod tests {
    use crate::canvas::Canvas;
    use crate::codecs::parse_png_metadata;
    use crate::color_mgmt::{icc_test_element, list_jpeg_segments, parse_exif_tiff, parse_icc};
    use crate::pro_tools::{dither_preview, quantize_dithered, DitherMethod};

    // --- ICC element types + profile ID ---

    fn honest_type(sig: &[u8; 4]) -> &'static [u8; 4] {
        match sig {
            b"desc" => b"desc",
            b"cprt" => b"text",
            b"wtpt" | b"rXYZ" | b"gXYZ" | b"bXYZ" | b"bkpt" | b"lumi" => b"XYZ ",
            b"rTRC" | b"gTRC" | b"bTRC" | b"kTRC" => b"curv",
            b"A2B0" | b"B2A0" => b"mft2",
            b"ncl2" => b"ncl2",
            b"chad" => b"sf32",
            b"tech" => b"sig ",
            _ => b"zzzz",
        }
    }

    /// Profile whose tags each own a whole element of
    /// the given type (honest type when `None` is patched
    /// in by the caller via `icc_typed`).
    fn icc_typed(class: &[u8; 4], space: &[u8; 4], tags: &[(&[u8; 4], &[u8; 4])]) -> Vec<u8> {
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
        for (i, (sig, ty)) in tags.iter().enumerate() {
            let at = 132 + i * 12;
            let off = table_end + i * 1664;
            b[at..at + 4].copy_from_slice(*sig);
            b[at + 4..at + 8].copy_from_slice(&(off as u32).to_be_bytes());
            let element = icc_test_element(ty);
            b[at + 8..at + 12].copy_from_slice(&(element.len() as u32).to_be_bytes());
            b[off..off + element.len()].copy_from_slice(&element);
        }
        b
    }

    fn icc(class: &[u8; 4], space: &[u8; 4], sigs: &[&[u8; 4]]) -> Vec<u8> {
        let tags: Vec<(&[u8; 4], &[u8; 4])> = sigs.iter().map(|s| (*s, honest_type(s))).collect();
        icc_typed(class, space, &tags)
    }

    const RGB_MATRIX: [&[u8; 4]; 9] = [
        b"desc", b"cprt", b"wtpt", b"rXYZ", b"gXYZ", b"bXYZ", b"rTRC", b"gTRC", b"bTRC",
    ];

    fn icc_with_type(sig: &[u8; 4], ty: &[u8; 4]) -> Vec<u8> {
        let tags: Vec<(&[u8; 4], &[u8; 4])> = RGB_MATRIX
            .iter()
            .map(|s| (*s, if *s == sig { ty } else { honest_type(s) }))
            .collect();
        icc_typed(b"mntr", b"RGB ", &tags)
    }

    #[test]
    fn proof31_icc_xyz_tags_require_xyz_type() {
        assert!(parse_icc(&icc(b"mntr", b"RGB ", &RGB_MATRIX)).is_ok());
        for sig in [b"wtpt", b"rXYZ", b"gXYZ", b"bXYZ"] {
            assert!(
                parse_icc(&icc_with_type(sig, b"desc")).is_err(),
                "{sig:?} carrying a desc element certified"
            );
        }
        // Optional known XYZ tags follow the same rule.
        let mut sigs = RGB_MATRIX.to_vec();
        sigs.push(b"bkpt");
        assert!(parse_icc(&icc(b"mntr", b"RGB ", &sigs)).is_ok());
        let tags: Vec<(&[u8; 4], &[u8; 4])> = sigs
            .iter()
            .map(|s| {
                (
                    *s,
                    if *s == b"bkpt" {
                        b"curv" as &[u8; 4]
                    } else {
                        honest_type(s)
                    },
                )
            })
            .collect();
        assert!(
            parse_icc(&icc_typed(b"mntr", b"RGB ", &tags)).is_err(),
            "bkpt carrying a curv element certified"
        );
    }

    #[test]
    fn proof31_icc_trc_tags_require_curv_or_para() {
        assert!(parse_icc(&icc_with_type(b"rTRC", b"para")).is_ok());
        for sig in [b"rTRC", b"gTRC", b"bTRC"] {
            assert!(
                parse_icc(&icc_with_type(sig, b"XYZ ")).is_err(),
                "{sig:?} carrying an XYZ element certified"
            );
        }
        // Gray kTRC likewise.
        let gray = |ty: &[u8; 4]| {
            icc_typed(
                b"mntr",
                b"GRAY",
                &[
                    (b"desc", b"desc"),
                    (b"cprt", b"text"),
                    (b"wtpt", b"XYZ "),
                    (b"kTRC", ty),
                ],
            )
        };
        assert!(parse_icc(&gray(b"curv")).is_ok());
        assert!(parse_icc(&gray(b"para")).is_ok());
        assert!(
            parse_icc(&gray(b"text")).is_err(),
            "kTRC carrying a text element certified"
        );
    }

    #[test]
    fn proof31_icc_desc_cprt_types() {
        assert!(parse_icc(&icc_with_type(b"desc", b"mluc")).is_ok());
        assert!(
            parse_icc(&icc_with_type(b"desc", b"XYZ ")).is_err(),
            "desc carrying an XYZ element certified"
        );
        assert!(parse_icc(&icc_with_type(b"cprt", b"mluc")).is_ok());
        assert!(
            parse_icc(&icc_with_type(b"cprt", b"XYZ ")).is_err(),
            "cprt carrying an XYZ element certified"
        );
    }

    #[test]
    fn proof31_icc_lut_and_named_colour_types() {
        for ty in [b"mft1", b"mft2", b"mAB ", b"mBA "] {
            let p = icc_typed(
                b"prtr",
                b"CMYK",
                &[
                    (b"desc", b"desc"),
                    (b"cprt", b"text"),
                    (b"wtpt", b"XYZ "),
                    (b"A2B0", ty),
                    (b"B2A0", b"mft2"),
                ],
            );
            assert!(parse_icc(&p).is_ok(), "A2B0 {ty:?} refused");
        }
        let bad = icc_typed(
            b"prtr",
            b"CMYK",
            &[
                (b"desc", b"desc"),
                (b"cprt", b"text"),
                (b"wtpt", b"XYZ "),
                (b"A2B0", b"desc"),
                (b"B2A0", b"curv"),
            ],
        );
        assert!(
            parse_icc(&bad).is_err(),
            "A2B0/B2A0 carrying desc/curv elements certified"
        );
        let bad = icc_typed(
            b"nmcl",
            b"RGB ",
            &[(b"desc", b"desc"), (b"cprt", b"text"), (b"ncl2", b"desc")],
        );
        assert!(
            parse_icc(&bad).is_err(),
            "ncl2 carrying a desc element certified"
        );
        let ok = icc(b"nmcl", b"RGB ", &[b"desc", b"cprt", b"ncl2"]);
        assert!(parse_icc(&ok).is_ok(), "honest ncl2 refused");
    }

    #[test]
    fn proof31_icc_optional_known_and_private_tag_types() {
        // chad is sf32, tech is sig; a private tag may
        // carry a private type.
        let mut sigs = RGB_MATRIX.to_vec();
        sigs.extend([b"chad" as &[u8; 4], b"tech", b"zzzz"]);
        assert!(parse_icc(&icc(b"mntr", b"RGB ", &sigs)).is_ok());
        for sig in [b"chad", b"tech"] {
            let tags: Vec<(&[u8; 4], &[u8; 4])> = sigs
                .iter()
                .map(|s| {
                    (
                        *s,
                        if *s == sig {
                            b"desc" as &[u8; 4]
                        } else {
                            honest_type(s)
                        },
                    )
                })
                .collect();
            assert!(
                parse_icc(&icc_typed(b"mntr", b"RGB ", &tags)).is_err(),
                "{sig:?} carrying a desc element certified"
            );
        }
    }

    #[test]
    fn proof31_icc_shared_element_satisfies_every_tag() {
        // rXYZ/gXYZ sharing one XYZ element is honest.
        let mut shared = icc(b"mntr", b"RGB ", &RGB_MATRIX);
        // Table entries: desc 132, cprt 144, wtpt 156,
        // rXYZ 168, gXYZ 180 (offset word at +4).
        let rxyz_off = u32::from_be_bytes(shared[172..176].try_into().unwrap());
        shared[184..188].copy_from_slice(&rxyz_off.to_be_bytes());
        assert!(
            parse_icc(&shared).is_ok(),
            "XYZ tags sharing an XYZ element refused"
        );
        // desc/wtpt sharing the desc element cannot be
        // both a description and a white point.
        let mut shared = icc(b"mntr", b"RGB ", &RGB_MATRIX);
        let desc_off = u32::from_be_bytes(shared[136..140].try_into().unwrap());
        shared[160..164].copy_from_slice(&desc_off.to_be_bytes());
        assert!(
            parse_icc(&shared).is_err(),
            "desc/wtpt sharing a desc element certified"
        );
    }

    #[test]
    fn proof31_icc_profile_id_is_md5_fingerprint() {
        let honest = icc(b"mntr", b"RGB ", &RGB_MATRIX);
        assert!(parse_icc(&honest).is_ok(), "zero profile ID refused");
        // MD5 of this exact profile with flags (44..48),
        // intent (64..68) and ID (84..100) zeroed, computed
        // independently (hashlib) for this fixture.
        const ID: [u8; 16] = [
            215, 99, 133, 38, 46, 135, 44, 230, 91, 176, 27, 108, 188, 222, 67, 14,
        ];
        let mut with_id = honest.clone();
        with_id[84..100].copy_from_slice(&ID);
        assert!(
            parse_icc(&with_id).is_ok(),
            "correct MD5 profile ID refused"
        );
        // Flags/intent do not enter the fingerprint.
        let mut flagged = with_id.clone();
        flagged[44..48].copy_from_slice(&1u32.to_be_bytes());
        flagged[64..68].copy_from_slice(&2u32.to_be_bytes());
        assert!(
            parse_icc(&flagged).is_ok(),
            "profile ID with flags/intent set refused"
        );
        let mut junk = honest;
        junk[84..100].copy_from_slice(&[0xab; 16]);
        assert!(
            parse_icc(&junk).is_err(),
            "arbitrary nonzero profile ID certified"
        );
        let mut almost = with_id;
        almost[99] ^= 1;
        assert!(
            parse_icc(&almost).is_err(),
            "profile ID one bit off certified"
        );
    }

    // --- EXIF sub-IFD known-tag semantics ---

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

    enum V {
        I([u8; 4]),
        X(Vec<u8>),
    }

    /// Sub-IFD bytes placed at offset 26 (after a one-entry
    /// IFD0); external values follow the IFD framing.
    fn sub(entries: &[(u16, u16, u32, V)]) -> Vec<u8> {
        let frame = 2 + entries.len() * 12 + 4;
        let mut ext_at = 26 + frame;
        let mut ext: Vec<u8> = Vec::new();
        let mut b = Vec::new();
        b.extend_from_slice(&(entries.len() as u16).to_le_bytes());
        for (tag, ty, count, value) in entries {
            b.extend_from_slice(&tag.to_le_bytes());
            b.extend_from_slice(&ty.to_le_bytes());
            b.extend_from_slice(&count.to_le_bytes());
            match value {
                V::I(bytes) => b.extend_from_slice(bytes),
                V::X(bytes) => {
                    b.extend_from_slice(&(ext_at as u32).to_le_bytes());
                    ext.extend_from_slice(bytes);
                    ext_at += bytes.len();
                    if ext_at % 2 != 0 {
                        ext.push(0);
                        ext_at += 1;
                    }
                }
            }
        }
        b.extend_from_slice(&0u32.to_le_bytes());
        b.extend_from_slice(&ext);
        b
    }

    fn in_exif(entries: &[(u16, u16, u32, V)]) -> Vec<u8> {
        exif(&[(0x8769, 4, 1, 26u32.to_le_bytes())], &sub(entries), 0)
    }

    fn in_gps(entries: &[(u16, u16, u32, V)]) -> Vec<u8> {
        exif(&[(0x8825, 4, 1, 26u32.to_le_bytes())], &sub(entries), 0)
    }

    fn rationals(pairs: &[(u32, u32)]) -> V {
        let mut bytes = Vec::new();
        for (num, den) in pairs {
            bytes.extend_from_slice(&num.to_le_bytes());
            bytes.extend_from_slice(&den.to_le_bytes());
        }
        V::X(bytes)
    }

    fn short(v: u16) -> V {
        V::I([v as u8, (v >> 8) as u8, 0, 0])
    }

    #[test]
    fn proof31_exif_version_tags() {
        for version in [b"0210", b"0232", b"0300"] {
            let ok = in_exif(&[(0x9000, 7, 4, V::I(*version))]);
            assert!(
                parse_exif_tiff(&ok).is_ok(),
                "ExifVersion {version:?} refused"
            );
        }
        for bad in [
            (0x9000u16, 2u16, 4u32, V::I(*b"0232")), // ASCII, not UNDEFINED
            (0x9000, 7, 4, V::I(*b"9999")),
            (0x9000, 7, 4, V::I(*b"023x")),
            (0x9000, 7, 3, V::I([b'0', b'2', b'3', 0])),
            (0xa000, 7, 4, V::I(*b"0200")), // FlashpixVersion is 0100
        ] {
            assert!(
                parse_exif_tiff(&in_exif(&[bad])).is_err(),
                "bad version tag certified"
            );
        }
        assert!(parse_exif_tiff(&in_exif(&[(0xa000, 7, 4, V::I(*b"0100"))])).is_ok());
    }

    #[test]
    fn proof31_exif_datetime_original_digitized() {
        for tag in [0x9003u16, 0x9004] {
            let ok = in_exif(&[(tag, 2, 20, V::X(b"2026:12:25 01:02:03\0".to_vec()))]);
            assert!(parse_exif_tiff(&ok).is_ok(), "honest datetime refused");
            let unknown = in_exif(&[(tag, 2, 20, V::X(b"0000:00:00 00:00:00\0".to_vec()))]);
            assert!(
                parse_exif_tiff(&unknown).is_ok(),
                "unknown datetime refused"
            );
            for bad in [
                (tag, 2u16, 20u32, V::X(b"2026:02:31 01:02:03\0".to_vec())),
                (tag, 2, 19, V::X(b"2026:12:25 01:02:03".to_vec())),
                (tag, 2, 20, V::X(b"not a date at all!!\0".to_vec())),
                (tag, 7, 20, V::X(b"2026:12:25 01:02:03\0".to_vec())),
            ] {
                assert!(
                    parse_exif_tiff(&in_exif(&[bad])).is_err(),
                    "bad sub-IFD datetime certified"
                );
            }
        }
    }

    #[test]
    fn proof31_exif_exposure_rationals() {
        for tag in [0x829au16, 0x829d] {
            assert!(
                parse_exif_tiff(&in_exif(&[(tag, 5, 1, rationals(&[(1, 125)]))])).is_ok(),
                "honest exposure rational refused"
            );
            for bad in [
                (tag, 5u16, 1u32, rationals(&[(1, 0)])), // zero denominator
                (tag, 5, 1, rationals(&[(0, 125)])),     // zero exposure
                (tag, 5, 2, rationals(&[(1, 125), (1, 60)])),
                (tag, 4, 1, V::I(125u32.to_le_bytes())), // LONG, not RATIONAL
            ] {
                assert!(
                    parse_exif_tiff(&in_exif(&[bad])).is_err(),
                    "bad exposure rational certified"
                );
            }
        }
    }

    #[test]
    fn proof31_exif_program_iso_flash() {
        assert!(parse_exif_tiff(&in_exif(&[(0x8822, 3, 1, short(3))])).is_ok());
        assert!(
            parse_exif_tiff(&in_exif(&[(0x8822, 3, 1, short(9))])).is_err(),
            "ExposureProgram 9 certified"
        );
        assert!(parse_exif_tiff(&in_exif(&[(0x8827, 3, 1, short(200))])).is_ok());
        assert!(
            parse_exif_tiff(&in_exif(&[(0x8827, 3, 1, short(0))])).is_err(),
            "ISO 0 certified"
        );
        assert!(
            parse_exif_tiff(&in_exif(&[(0x8827, 4, 1, V::I(200u32.to_le_bytes()))])).is_err(),
            "ISO as LONG certified"
        );
        // Flash bits 0..=6 are defined; reserved bits refuse.
        assert!(parse_exif_tiff(&in_exif(&[(0x9209, 3, 1, short(0x0059))])).is_ok());
        assert!(
            parse_exif_tiff(&in_exif(&[(0x9209, 3, 1, short(0x8000))])).is_err(),
            "Flash reserved bit certified"
        );
    }

    #[test]
    fn proof31_exif_pixel_dimensions_and_components() {
        for tag in [0xa002u16, 0xa003] {
            assert!(
                parse_exif_tiff(&in_exif(&[(tag, 4, 1, V::I(4000u32.to_le_bytes()))])).is_ok(),
                "LONG pixel dimension refused"
            );
            assert!(
                parse_exif_tiff(&in_exif(&[(tag, 3, 1, short(4000))])).is_ok(),
                "SHORT pixel dimension refused"
            );
            assert!(
                parse_exif_tiff(&in_exif(&[(tag, 4, 1, V::I(0u32.to_le_bytes()))])).is_err(),
                "zero pixel dimension certified"
            );
            assert!(
                parse_exif_tiff(&in_exif(&[(tag, 2, 4, V::I(*b"4000"))])).is_err(),
                "ASCII pixel dimension certified"
            );
        }
        assert!(
            parse_exif_tiff(&in_exif(&[(0x9101, 7, 4, V::I([1, 2, 3, 0]))])).is_ok(),
            "honest ComponentsConfiguration refused"
        );
        for bad in [[1u8, 1, 3, 0], [7, 2, 3, 0], [0, 0, 0, 0]] {
            assert!(
                parse_exif_tiff(&in_exif(&[(0x9101, 7, 4, V::I(bad))])).is_err(),
                "ComponentsConfiguration {bad:?} certified"
            );
        }
    }

    #[test]
    fn proof31_gps_version_and_refs() {
        assert!(
            parse_exif_tiff(&in_gps(&[(0x0000, 1, 4, V::I([2, 3, 0, 0]))])).is_ok(),
            "GPSVersionID refused"
        );
        for bad in [
            (0x0000u16, 7u16, 4u32, V::I([2, 3, 0, 0])), // UNDEFINED, not BYTE
            (0x0000, 1, 3, V::I([2, 3, 0, 0])),
        ] {
            assert!(
                parse_exif_tiff(&in_gps(&[bad])).is_err(),
                "bad GPSVersionID certified"
            );
        }
        // Ref values, each with its coordinate present.
        let lat = (
            0x0002u16,
            5u16,
            3u32,
            rationals(&[(37, 1), (46, 1), (30, 1)]),
        );
        let ok = in_gps(&[(0x0001, 2, 2, V::I([b'N', 0, 0, 0])), lat]);
        assert!(parse_exif_tiff(&ok).is_ok(), "honest GPS latitude refused");
        let lat = (
            0x0002u16,
            5u16,
            3u32,
            rationals(&[(37, 1), (46, 1), (30, 1)]),
        );
        let bad = in_gps(&[(0x0001, 2, 2, V::I([b'X', 0, 0, 0])), lat]);
        assert!(parse_exif_tiff(&bad).is_err(), "LatitudeRef X certified");
        let lon = (
            0x0004u16,
            5u16,
            3u32,
            rationals(&[(122, 1), (25, 1), (0, 1)]),
        );
        let bad = in_gps(&[(0x0003, 2, 2, V::I([b'N', 0, 0, 0])), lon]);
        assert!(parse_exif_tiff(&bad).is_err(), "LongitudeRef N certified");
    }

    #[test]
    fn proof31_gps_coordinate_ranges() {
        let with_lat = |pairs: &[(u32, u32)]| {
            in_gps(&[
                (0x0001, 2, 2, V::I([b'S', 0, 0, 0])),
                (0x0002, 5, 3, rationals(pairs)),
            ])
        };
        assert!(parse_exif_tiff(&with_lat(&[(90, 1), (0, 1), (0, 1)])).is_ok());
        for bad in [
            [(91, 1), (0, 1), (0, 1)],   // degrees past pole
            [(37, 1), (60, 1), (0, 1)],  // minutes
            [(37, 1), (46, 1), (60, 1)], // seconds
            [(37, 0), (46, 1), (30, 1)], // zero denominator
        ] {
            assert!(
                parse_exif_tiff(&with_lat(&bad)).is_err(),
                "GPS latitude {bad:?} certified"
            );
        }
        let with_lon = |pairs: &[(u32, u32)]| {
            in_gps(&[
                (0x0003, 2, 2, V::I([b'W', 0, 0, 0])),
                (0x0004, 5, 3, rationals(pairs)),
            ])
        };
        assert!(parse_exif_tiff(&with_lon(&[(180, 1), (0, 1), (0, 1)])).is_ok());
        assert!(
            parse_exif_tiff(&with_lon(&[(181, 1), (0, 1), (0, 1)])).is_err(),
            "GPS longitude 181 certified"
        );
        // Count is exactly 3 rationals.
        let bad = in_gps(&[
            (0x0001, 2, 2, V::I([b'N', 0, 0, 0])),
            (0x0002, 5, 2, rationals(&[(37, 1), (46, 1)])),
        ]);
        assert!(
            parse_exif_tiff(&bad).is_err(),
            "2-rational latitude certified"
        );
    }

    #[test]
    fn proof31_gps_altitude_time_date() {
        assert!(parse_exif_tiff(&in_gps(&[(0x0005, 1, 1, V::I([1, 0, 0, 0]))])).is_ok());
        assert!(
            parse_exif_tiff(&in_gps(&[(0x0005, 1, 1, V::I([2, 0, 0, 0]))])).is_err(),
            "AltitudeRef 2 certified"
        );
        assert!(
            parse_exif_tiff(&in_gps(&[(0x0006, 5, 1, rationals(&[(15, 1)]))])).is_ok(),
            "honest altitude refused"
        );
        assert!(
            parse_exif_tiff(&in_gps(&[(0x0006, 5, 1, rationals(&[(15, 0)]))])).is_err(),
            "altitude zero denominator certified"
        );
        assert!(
            parse_exif_tiff(&in_gps(&[(
                0x0007,
                5,
                3,
                rationals(&[(23, 1), (59, 1), (60, 1)])
            )]))
            .is_ok(),
            "GPS leap-second timestamp refused"
        );
        for bad in [
            [(24, 1), (0, 1), (0, 1)],
            [(12, 0), (0, 1), (0, 1)], // zero denominator
            [(12, 1), (60, 1), (0, 1)],
            [(12, 1), (0, 1), (61, 1)],
        ] {
            assert!(
                parse_exif_tiff(&in_gps(&[(0x0007, 5, 3, rationals(&bad))])).is_err(),
                "GPS timestamp {bad:?} certified"
            );
        }
        assert!(
            parse_exif_tiff(&in_gps(&[(0x001d, 2, 11, V::X(b"2026:12:25\0".to_vec()))])).is_ok(),
            "honest GPSDateStamp refused"
        );
        for bad in [
            (0x001du16, 2u16, 11u32, V::X(b"2026:02:31\0".to_vec())),
            (0x001d, 2, 10, V::X(b"2026:12:25".to_vec())),
            (0x001d, 2, 11, V::X(b"25/12/2026\0".to_vec())),
        ] {
            assert!(
                parse_exif_tiff(&in_gps(&[bad])).is_err(),
                "bad GPSDateStamp certified"
            );
        }
    }

    #[test]
    fn proof31_gps_coordinate_ref_pairing() {
        // A coordinate without its ref (or a ref without
        // its coordinate) is half a position.
        let lat_only = in_gps(&[(0x0002, 5, 3, rationals(&[(37, 1), (46, 1), (30, 1)]))]);
        assert!(
            parse_exif_tiff(&lat_only).is_err(),
            "latitude without ref certified"
        );
        let ref_only = in_gps(&[(0x0001, 2, 2, V::I([b'N', 0, 0, 0]))]);
        assert!(
            parse_exif_tiff(&ref_only).is_err(),
            "latitude ref without latitude certified"
        );
        let lon_only = in_gps(&[(0x0004, 5, 3, rationals(&[(122, 1), (25, 1), (0, 1)]))]);
        assert!(
            parse_exif_tiff(&lon_only).is_err(),
            "longitude without ref certified"
        );
        let both = in_gps(&[
            (0x0001, 2, 2, V::I([b'N', 0, 0, 0])),
            (0x0002, 5, 3, rationals(&[(37, 1), (46, 1), (30, 1)])),
            (0x0003, 2, 2, V::I([b'W', 0, 0, 0])),
            (0x0004, 5, 3, rationals(&[(122, 1), (25, 1), (0, 1)])),
        ]);
        assert!(
            parse_exif_tiff(&both).is_ok(),
            "complete GPS position refused"
        );
    }

    // --- JPEG JFXX + progressive ---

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

    fn sof2() -> Vec<u8> {
        sof(0xc2, &[(1, 0x22, 0), (2, 0x11, 1), (3, 0x11, 1)])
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

    fn jfif() -> Vec<u8> {
        let mut p = b"JFIF\0".to_vec();
        p.extend_from_slice(&[1, 1, 0, 0, 1, 0, 1, 0, 0]);
        seg(0xe0, &p)
    }

    fn jfxx(ext: u8, body: &[u8]) -> Vec<u8> {
        let mut p = b"JFXX\0".to_vec();
        p.push(ext);
        p.extend_from_slice(body);
        seg(0xe0, &p)
    }

    fn jfxx_rgb() -> Vec<u8> {
        jfxx(0x13, &[1, 1, 255, 0, 0])
    }

    #[test]
    fn proof31_jpeg_jfxx_follows_jfif_once() {
        assert!(
            list_jpeg_segments(&jpeg(&[jfif(), jfxx_rgb(), sof0(), sos_ok()])).is_ok(),
            "honest JFIF+JFXX refused"
        );
        assert!(
            list_jpeg_segments(&jpeg(&[jfxx_rgb(), sof0(), sos_ok()])).is_err(),
            "JFXX with no JFIF header certified"
        );
        assert!(
            list_jpeg_segments(&jpeg(&[jfxx_rgb(), jfif(), sof0(), sos_ok()])).is_err(),
            "JFXX before JFIF certified"
        );
        assert!(
            list_jpeg_segments(&jpeg(&[jfif(), jfxx_rgb(), jfxx_rgb(), sof0(), sos_ok()])).is_err(),
            "duplicate JFXX certified"
        );
    }

    #[test]
    fn proof31_jpeg_jfxx_thumbnail_structure() {
        let with = |thumb: Vec<u8>| jpeg(&[jfif(), thumb, sof0(), sos_ok()]);
        // 0x11 palette thumbnail: w, h, 768 palette, w*h.
        let mut pal = vec![2u8, 1];
        pal.extend_from_slice(&[7u8; 768]);
        pal.extend_from_slice(&[0, 1]);
        assert!(list_jpeg_segments(&with(jfxx(0x11, &pal))).is_ok());
        // 0x10 JPEG thumbnail: a whole embedded JPEG.
        assert!(list_jpeg_segments(&with(jfxx(0x10, &[0xff, 0xd8, 0xff, 0xd9]))).is_ok());
        for bad in [
            jfxx(0x12, &[1, 1, 0, 0, 0]),                // unknown extension code
            jfxx(0x13, &[2, 2, 255, 0, 0]),              // RGB thumbnail truncated
            jfxx(0x13, &[1, 1, 255, 0, 0, 9]),           // RGB thumbnail trailing byte
            jfxx(0x13, &[0, 1]),                         // zero width
            jfxx(0x11, &[1, 1, 7, 7, 7]),                // palette truncated
            jfxx(0x10, &[0xff, 0xd8, 0x11]),             // embedded JPEG, no EOI
            jfxx(0x10, &[0xff, 0xd8, 0xff, 0xd9, 0x00]), // trailing after EOI
            jfxx(0x10, &[0x11, 0x22]),                   // not a JPEG at all
            jfxx(0x13, &[]),                             // no dimensions
        ] {
            assert!(
                list_jpeg_segments(&with(bad)).is_err(),
                "malformed JFXX thumbnail certified"
            );
        }
    }

    fn dc_scan() -> Vec<u8> {
        sos(&[(1, 0x00), (2, 0x11), (3, 0x11)], [0, 0, 0], &[0x11])
    }

    fn ac_scan(id: u8, ss: u8, se: u8, ah_al: u8, last: bool) -> Vec<u8> {
        let scan: &[u8] = if last { &[0x22, 0xff, 0xd9] } else { &[0x22] };
        sos(&[(id, 0x11)], [ss, se, ah_al], scan)
    }

    fn complete_progressive() -> Vec<Vec<u8>> {
        vec![
            sof2(),
            dc_scan(),
            ac_scan(1, 1, 63, 0, false),
            ac_scan(2, 1, 63, 0, false),
            ac_scan(3, 1, 63, 0, true),
        ]
    }

    #[test]
    fn proof31_jpeg_progressive_multi_scan_honest() {
        assert!(
            list_jpeg_segments(&jpeg(&complete_progressive())).is_ok(),
            "complete progressive multi-scan refused"
        );
        // Split AC bands per component also complete it.
        let mut parts = vec![sof2(), dc_scan()];
        for id in [1u8, 2, 3] {
            parts.push(ac_scan(id, 1, 31, 0, false));
            parts.push(ac_scan(id, 32, 63, 0, id == 3));
        }
        assert!(
            list_jpeg_segments(&jpeg(&parts)).is_ok(),
            "split-band progressive refused"
        );
    }

    #[test]
    fn proof31_jpeg_progressive_scan_rules() {
        // One sequential-style scan is not progressive.
        let bad = jpeg(&[sof2(), sos_ok()]);
        assert!(
            list_jpeg_segments(&bad).is_err(),
            "progressive frame with one Ss=0/Se=63 scan certified"
        );
        // DC scan Se is 0.
        let bad = jpeg(&[
            sof2(),
            sos(
                &[(1, 0x00), (2, 0x11), (3, 0x11)],
                [0, 1, 0],
                &[0x11, 0xff, 0xd9],
            ),
        ]);
        assert!(list_jpeg_segments(&bad).is_err(), "DC scan Se=1 certified");
        // AC scans are single-component.
        let bad = jpeg(&[
            sof2(),
            dc_scan(),
            sos(&[(1, 0x11), (2, 0x11)], [1, 63, 0], &[0x22, 0xff, 0xd9]),
        ]);
        assert!(
            list_jpeg_segments(&bad).is_err(),
            "interleaved AC scan certified"
        );
        // A second frame / scan component outside the frame
        // stays refused between scans.
        let bad = jpeg(&[sof2(), dc_scan(), ac_scan(9, 1, 63, 0, true)]);
        assert!(
            list_jpeg_segments(&bad).is_err(),
            "progressive scan component outside frame certified"
        );
    }

    #[test]
    fn proof31_jpeg_progressive_completeness_at_eoi() {
        // DC only.
        let bad = jpeg(&[
            sof2(),
            sos(
                &[(1, 0x00), (2, 0x11), (3, 0x11)],
                [0, 0, 0],
                &[0x11, 0xff, 0xd9],
            ),
        ]);
        assert!(
            list_jpeg_segments(&bad).is_err(),
            "DC-only progressive certified"
        );
        // AC missing for component 3.
        let bad = jpeg(&[
            sof2(),
            dc_scan(),
            ac_scan(1, 1, 63, 0, false),
            ac_scan(2, 1, 63, 0, true),
        ]);
        assert!(
            list_jpeg_segments(&bad).is_err(),
            "progressive missing a component's AC certified"
        );
        // AC band stops at 31.
        let mut parts = vec![sof2(), dc_scan()];
        for id in [1u8, 2, 3] {
            parts.push(ac_scan(id, 1, 31, 0, id == 3));
        }
        assert!(
            list_jpeg_segments(&jpeg(&parts)).is_err(),
            "progressive AC coverage 1..=31 certified"
        );
        // AC with no DC at all.
        let bad = jpeg(&[
            sof2(),
            ac_scan(1, 1, 63, 0, false),
            ac_scan(2, 1, 63, 0, false),
            ac_scan(3, 1, 63, 0, true),
        ]);
        assert!(
            list_jpeg_segments(&bad).is_err(),
            "progressive with no DC certified"
        );
    }

    #[test]
    fn proof31_jpeg_progressive_tables_and_restart_between_scans() {
        let dht = |id: u8| {
            let mut p = vec![id];
            let mut counts = [0u8; 16];
            counts[0] = 1;
            p.extend_from_slice(&counts);
            p.push(0);
            seg(0xc4, &p)
        };
        // Same DHT id redefined between scans is honest
        // progressive; duplicated before the first scan is not.
        let mut parts = vec![sof2(), dc_scan(), dht(0x00)];
        parts.extend([
            ac_scan(1, 1, 63, 0, false),
            ac_scan(2, 1, 63, 0, false),
            ac_scan(3, 1, 63, 0, true),
        ]);
        assert!(
            list_jpeg_segments(&jpeg(&parts)).is_ok(),
            "DHT redefined between scans refused"
        );
        let bad = jpeg(&[sof2(), dht(0x00), dht(0x00), dc_scan()]);
        assert!(
            list_jpeg_segments(&bad).is_err(),
            "duplicate DHT before first scan certified"
        );
        // DRI redefined between scans; restart sequence
        // resets each scan (RST0 in DC and again in AC).
        let dc_rst = sos(
            &[(1, 0x00), (2, 0x11), (3, 0x11)],
            [0, 0, 0],
            &[0x11, 0xff, 0xd0, 0x12],
        );
        let ac_rst = sos(&[(1, 0x11)], [1, 63, 0], &[0x22, 0xff, 0xd0, 0x23]);
        let parts = vec![
            sof2(),
            seg(0xdd, &[0, 1]),
            dc_rst,
            seg(0xdd, &[0, 2]),
            ac_rst,
            ac_scan(2, 1, 63, 0, false),
            ac_scan(3, 1, 63, 0, true),
        ];
        assert!(
            list_jpeg_segments(&jpeg(&parts)).is_ok(),
            "DRI/restart reset between scans refused"
        );
        // But an AC scan still starts its sequence at RST0.
        let ac_bad_rst = sos(&[(1, 0x11)], [1, 63, 0], &[0x22, 0xff, 0xd1, 0x23]);
        let parts = vec![
            sof2(),
            seg(0xdd, &[0, 1]),
            dc_scan(),
            ac_bad_rst,
            ac_scan(2, 1, 63, 0, false),
            ac_scan(3, 1, 63, 0, true),
        ];
        assert!(
            list_jpeg_segments(&jpeg(&parts)).is_err(),
            "AC scan starting at RST1 certified"
        );
    }

    #[test]
    fn proof31_jpeg_progressive_successive_approximation() {
        // Initial scans at Al=1, refinement Ah=1/Al=0.
        let mut parts = vec![
            sof2(),
            sos(&[(1, 0x00), (2, 0x11), (3, 0x11)], [0, 0, 0x01], &[0x11]),
            sos(&[(1, 0x00), (2, 0x11), (3, 0x11)], [0, 0, 0x10], &[0x12]),
        ];
        for id in [1u8, 2, 3] {
            parts.push(ac_scan(id, 1, 63, 0x01, false));
            parts.push(ac_scan(id, 1, 63, 0x10, id == 3));
        }
        assert!(
            list_jpeg_segments(&jpeg(&parts)).is_ok(),
            "successive-approximation progressive refused"
        );
        // Refinement must step Al = Ah - 1.
        let mut bad = vec![sof2(), dc_scan()];
        for id in [1u8, 2, 3] {
            bad.push(ac_scan(id, 1, 63, 0, false));
        }
        bad.push(ac_scan(1, 1, 63, 0x20, true));
        assert!(
            list_jpeg_segments(&jpeg(&bad)).is_err(),
            "refinement Ah=2/Al=0 certified"
        );
        // A refinement scan is not initial coverage: AC
        // refinement with no initial AC does not complete.
        let mut bad = vec![sof2(), dc_scan()];
        for id in [1u8, 2, 3] {
            bad.push(ac_scan(id, 1, 63, 0x10, id == 3));
        }
        assert!(
            list_jpeg_segments(&jpeg(&bad)).is_err(),
            "AC refinement without initial AC certified complete"
        );
    }

    // --- PNG mDCv / cLLI / eXIf order ---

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

    fn mdcv(primaries: [u16; 8], max_lum: u32, min_lum: u32) -> Vec<u8> {
        let mut data = Vec::new();
        for v in primaries {
            data.extend_from_slice(&v.to_be_bytes());
        }
        data.extend_from_slice(&max_lum.to_be_bytes());
        data.extend_from_slice(&min_lum.to_be_bytes());
        png_chunk(b"mDCv", &data)
    }

    // BT.2020 primaries + D65 white, 0.00002 units.
    const BT2020: [u16; 8] = [35400, 14600, 8500, 39850, 6550, 2300, 15635, 16450];

    #[test]
    fn proof31_png_mdcv_structure_order() {
        let ok = mdcv(BT2020, 10_000_000, 50);
        assert!(parse_png_metadata(&png_with(&[ok.clone()])).is_ok());
        assert!(
            parse_png_metadata(&png_with(&[png_chunk(b"mDCv", &[0u8; 23])])).is_err(),
            "23-byte mDCv certified"
        );
        assert!(
            parse_png_metadata(&png_with(&[ok.clone(), ok.clone()])).is_err(),
            "duplicate mDCv certified"
        );
        let after_plte = png_with(&[png_chunk(b"PLTE", &[255, 0, 0]), ok.clone()]);
        assert!(
            parse_png_metadata(&after_plte).is_err(),
            "mDCv after PLTE certified"
        );
        let late = png(
            6,
            &[
                png_chunk(b"IDAT", &crate::codecs::png_test_idat(1, 1, 8, 6, false)),
                ok,
                png_chunk(b"IEND", &[]),
            ],
        );
        assert!(
            parse_png_metadata(&late).is_err(),
            "mDCv after IDAT certified"
        );
    }

    #[test]
    fn proof31_png_mdcv_values() {
        let mut zero = BT2020;
        zero[0] = 0;
        assert!(
            parse_png_metadata(&png_with(&[mdcv(zero, 10_000_000, 50)])).is_err(),
            "mDCv zero chromaticity certified"
        );
        let mut past = BT2020;
        past[0] = 40_001;
        past[1] = 10_000; // x + y > 1.0
        assert!(
            parse_png_metadata(&png_with(&[mdcv(past, 10_000_000, 50)])).is_err(),
            "mDCv x+y>1 certified"
        );
        for (max_lum, min_lum) in [(0u32, 0u32), (100, 200), (100, 100)] {
            assert!(
                parse_png_metadata(&png_with(&[mdcv(BT2020, max_lum, min_lum)])).is_err(),
                "mDCv luminance {max_lum}/{min_lum} certified"
            );
        }
    }

    fn clli(max_cll: u32, max_fall: u32) -> Vec<u8> {
        let mut data = max_cll.to_be_bytes().to_vec();
        data.extend_from_slice(&max_fall.to_be_bytes());
        png_chunk(b"cLLI", &data)
    }

    #[test]
    fn proof31_png_clli_structure_order_values() {
        let ok = clli(10_000_000, 4_000_000);
        assert!(parse_png_metadata(&png_with(&[ok.clone()])).is_ok());
        assert!(
            parse_png_metadata(&png_with(&[png_chunk(b"cLLI", &[0u8; 7])])).is_err(),
            "7-byte cLLI certified"
        );
        assert!(
            parse_png_metadata(&png_with(&[ok.clone(), ok.clone()])).is_err(),
            "duplicate cLLI certified"
        );
        let after_plte = png_with(&[png_chunk(b"PLTE", &[255, 0, 0]), ok.clone()]);
        assert!(
            parse_png_metadata(&after_plte).is_err(),
            "cLLI after PLTE certified"
        );
        let late = png(
            6,
            &[
                png_chunk(b"IDAT", &crate::codecs::png_test_idat(1, 1, 8, 6, false)),
                ok,
                png_chunk(b"IEND", &[]),
            ],
        );
        assert!(
            parse_png_metadata(&late).is_err(),
            "cLLI after IDAT certified"
        );
        // Frame-average cannot exceed the content maximum;
        // both-zero is no measurement at all.
        for (cll, fall) in [(100u32, 200u32), (0, 0), (0, 100)] {
            assert!(
                parse_png_metadata(&png_with(&[clli(cll, fall)])).is_err(),
                "cLLI {cll}/{fall} certified"
            );
        }
        // HDR pair together with cICP is the honest stack.
        let hdr = png_with(&[
            png_chunk(b"cICP", &[9, 16, 0, 1]),
            mdcv(BT2020, 10_000_000, 50),
            clli(10_000_000, 4_000_000),
        ]);
        assert!(parse_png_metadata(&hdr).is_ok(), "cICP+mDCv+cLLI refused");
    }

    #[test]
    fn proof31_png_exif_precedes_idat() {
        let tiff = exif(&[(0x0112, 3, 1, [6, 0, 0, 0])], &[], 0);
        let exif_chunk = png_chunk(b"eXIf", &tiff);
        assert!(
            parse_png_metadata(&png_with(&[exif_chunk.clone()])).is_ok(),
            "eXIf before IDAT refused"
        );
        let late = png(
            6,
            &[
                png_chunk(b"IDAT", &crate::codecs::png_test_idat(1, 1, 8, 6, false)),
                exif_chunk,
                png_chunk(b"IEND", &[]),
            ],
        );
        assert!(
            parse_png_metadata(&late).is_err(),
            "eXIf after IDAT certified"
        );
    }

    // --- dither semi-transparent palette entries ---

    #[test]
    fn proof31_dither_semi_palette_entry_is_display_colour() {
        // Alpha-128 red is pink on screen; quantizing a
        // pink pixel against it must keep pink, not snap
        // to opaque red (proof30 palette rule).
        for method in [DitherMethod::Atkinson, DitherMethod::Bayer2] {
            let mut c = Canvas::new(1, 1, 0xffff_7f7f);
            quantize_dithered(&mut c, &[0x80ff_0000, 0xff00_00ff], method, 1.0, false);
            assert_eq!(
                c.pixels,
                vec![0xffff_7f7f],
                "{method:?} semi palette entry promoted to red"
            );
        }
    }

    #[test]
    fn proof31_dither_transparent_palette_entry_is_black() {
        // Hidden RGB of a transparent entry is not a colour.
        let mut c = Canvas::new(1, 1, 0xffff_0000);
        quantize_dithered(&mut c, &[0x00ff_0000], DitherMethod::Atkinson, 1.0, false);
        assert_eq!(c.pixels, vec![0xff00_0000], "transparent entry leaked red");
    }

    #[test]
    fn proof31_dither_preview_semi_palette_zero_error() {
        let c = Canvas::new(2, 2, 0xffff_7f7f);
        let preview = dither_preview(&c, &[0x80ff_0000], DitherMethod::Atkinson, 1.0)
            .expect("preview refused");
        assert_eq!(preview.changed, 0, "pink vs semi-red counted changed");
        assert_eq!(preview.mean_abs_error, 0.0);
    }
}
