//! Proof/depth round 36: hostile / false-ready depth.
//!
//! Still-decoder structural parity, continued from
//! proof35 (WebP joined PNG/JPEG under the audit):
//! TIFF is the last structural-gate-only format. Its
//! directory audit errors all rendered as clean stills
//! -- out-of-order geometry tags, a duplicate tag in
//! a SubIFD or second page, nonzero inline padding,
//! unknown field types, value extents laid over pixel
//! directories, a corrupt second page, a truncated
//! Exif directory, a malformed SubIFDs pointer,
//! partially overlapping strips. (The decoder already
//! refuses duplicate tags, non-spec geometry types,
//! zero counts and overrunning values in the image
//! directory itself; the gate covers the directories
//! and shapes it does not judge.)
//! The metadata payload itself stays exempt, as it
//! must: bad, zero-count, overrunning or late
//! (out-of-order) ICC tag 34675, a duplicated Exif
//! tag, bad ASCII/datetime/resolution values, a zero
//! GPS pointer, a bad embedded thumbnail, and an
//! out-of-range orientation keep decoding while the
//! audit names them, so ICC/IRB handling is not
//! regressed. Extent confusion (a value laid over a
//! directory or pixel segment) is structure, not
//! payload, and refuses for every tag.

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

    type Entry = (u16, u16, u32, u32);

    /// Assemble a classic little-endian TIFF: header,
    /// then `tail` (external values + strip bytes, so
    /// external values live at offset 8), then the IFD
    /// at an even offset. `next` is the next-IFD field:
    /// 0, or `usize::MAX` for "this IFD" (a cycle).
    fn assemble(entries: &[Entry], tail: &[u8], next: usize) -> Vec<u8> {
        let mut ifd_at = 8 + tail.len();
        if ifd_at % 2 == 1 {
            ifd_at += 1;
        }
        let mut out = b"II*\0".to_vec();
        out.extend((ifd_at as u32).to_le_bytes());
        out.extend_from_slice(tail);
        out.resize(ifd_at, 0);
        out.extend((entries.len() as u16).to_le_bytes());
        for &(tag, typ, count, value) in entries {
            out.extend(tag.to_le_bytes());
            out.extend(typ.to_le_bytes());
            out.extend(count.to_le_bytes());
            out.extend(value.to_le_bytes());
        }
        let next = if next == usize::MAX { ifd_at } else { next };
        out.extend((next as u32).to_le_bytes());
        out
    }

    /// The clean 2x1 gray base image; `strip` is the
    /// strip offset (8 + external length).
    fn base_entries(strip: u32) -> Vec<Entry> {
        vec![
            (256, 4, 1, 2),     // ImageWidth
            (257, 4, 1, 1),     // ImageLength
            (258, 3, 1, 8),     // BitsPerSample
            (259, 3, 1, 1),     // Compression: none
            (262, 3, 1, 1),     // Photometric: BlackIsZero
            (273, 4, 1, strip), // StripOffsets
            (277, 3, 1, 1),     // SamplesPerPixel
            (278, 4, 1, 1),     // RowsPerStrip
            (279, 4, 1, 2),     // StripByteCounts
        ]
    }

    /// Base image plus `extra` entries (merged in tag
    /// order, stable) and `external` value bytes at
    /// offset 8, followed by the 2 strip bytes.
    fn build(extra: &[Entry], external: &[u8]) -> Vec<u8> {
        let strip = 8 + external.len() as u32;
        let mut entries = base_entries(strip);
        entries.extend_from_slice(extra);
        entries.sort_by_key(|e| e.0);
        let mut tail = external.to_vec();
        tail.extend([10, 200]);
        assemble(&entries, &tail, 0)
    }

    /// Base image with entries in exactly the given
    /// order (for tag-order cases); strip at 8.
    fn build_raw(entries: &[Entry]) -> Vec<u8> {
        assemble(entries, &[10, 200], 0)
    }

    fn bigtiff(reserved: u16) -> Vec<u8> {
        // Tail (strip) at 16, IFD after it at 18.
        let entries: [(u16, u16, u64, u64); 9] = [
            (256, 4, 1, 2),
            (257, 4, 1, 1),
            (258, 3, 1, 8),
            (259, 3, 1, 1),
            (262, 3, 1, 1),
            (273, 4, 1, 16),
            (277, 3, 1, 1),
            (278, 4, 1, 1),
            (279, 4, 1, 2),
        ];
        let mut out = b"II+\0".to_vec();
        out.extend(8u16.to_le_bytes());
        out.extend(reserved.to_le_bytes());
        out.extend(18u64.to_le_bytes());
        out.extend([10, 200]);
        out.extend((entries.len() as u64).to_le_bytes());
        for (tag, typ, count, value) in entries {
            out.extend(tag.to_le_bytes());
            out.extend(typ.to_le_bytes());
            out.extend(count.to_le_bytes());
            out.extend(value.to_le_bytes());
        }
        out.extend(0u64.to_le_bytes());
        out
    }

    #[test]
    fn tiff_clean_controls_decode() {
        assert_clean("base", &build(&[], &[]));
        // Valid descriptive metadata beside the image.
        assert_clean(
            "make+datetime",
            &build(
                &[(271, 2, 2, 0x0041), (306, 2, 20, 8)],
                b"2026:12:25 23:00:00\0",
            ),
        );
        assert_clean("bigtiff", &bigtiff(0));
        // Two clean pages: page 1 decodes too.
        let strip = 8u32;
        let entries = base_entries(strip);
        let ifd_len = 2 + entries.len() * 12 + 4;
        let ifd_at = 10usize;
        let mut data = assemble(&entries, &[10, 200], ifd_at + ifd_len);
        // Second IFD, same shape, appended after the
        // first (assemble's next points at it).
        data.extend((entries.len() as u16).to_le_bytes());
        for &(tag, typ, count, value) in &entries {
            data.extend(tag.to_le_bytes());
            data.extend(typ.to_le_bytes());
            data.extend(count.to_le_bytes());
            data.extend(value.to_le_bytes());
        }
        data.extend(0u32.to_le_bytes());
        assert!(
            !crate::hostile::audit_image(&data).has_errors(),
            "two-page must audit clean: {}",
            crate::hostile::audit_image(&data).summary()
        );
        assert!(crate::decode_still_page(&data, 1).is_ok(), "page 1 decodes");
    }

    #[test]
    fn tiff_disordered_and_subifd_duplicate_refused() {
        // Geometry tags out of ascending order
        // (binary-search readers miss the second).
        let mut entries = base_entries(8);
        entries.swap(3, 4); // 262 before 259
        assert_refused("disordered geometry", &build_raw(&entries));
        // Duplicate ImageWidth inside a SubIFD image:
        // the decoder never looks there, the audit does.
        // Sub-IFD (10 entries, 126 bytes) at 8, strip
        // after it at 134.
        let mut sub = base_entries(134);
        sub.push((256, 4, 1, 2));
        sub.sort_by_key(|e| e.0);
        let mut ext = Vec::new();
        ext.extend((sub.len() as u16).to_le_bytes());
        for &(tag, typ, count, value) in &sub {
            ext.extend(tag.to_le_bytes());
            ext.extend(typ.to_le_bytes());
            ext.extend(count.to_le_bytes());
            ext.extend(value.to_le_bytes());
        }
        ext.extend(0u32.to_le_bytes());
        assert_eq!(ext.len(), 126);
        assert_refused("subifd duplicate width", &build(&[(330, 4, 1, 8)], &ext));
    }

    #[test]
    fn tiff_padding_and_unknown_type_refused() {
        // Nonzero inline padding beside a SHORT width.
        let mut entries = base_entries(8);
        entries[0] = (256, 3, 1, 0xFFFF_0002);
        assert_refused("inline padding", &build_raw(&entries));
        // Unknown field type on a private tag: the
        // value cannot even be sized.
        assert_refused("unknown field type", &build(&[(65000, 99, 1, 0)], &[]));
    }

    #[test]
    fn tiff_value_extent_lies_refused() {
        // ImageDescription extent laid over the IFD
        // itself (IFD at 10): directory bytes read as
        // field data. The ASCII shape is also bad
        // (exempt); the overlap is structure.
        let entries = {
            let mut e = base_entries(8);
            e.push((270, 2, 8, 10));
            e.sort_by_key(|x| x.0);
            e
        };
        assert_refused("value overlaps ifd", &assemble(&entries, &[10, 200], 0));
        // Two external values partially sharing bytes
        // (Make over Model's tail).
        assert_refused(
            "value extents partially overlap",
            &build(
                &[(271, 2, 8, 8), (272, 2, 8, 12)],
                b"Make\0\0\0\0Model\0\0\0",
            ),
        );
    }

    #[test]
    fn tiff_directory_structure_lies_refused() {
        let entries = base_entries(8);
        // A corrupt second page (duplicate width)
        // refuses the file, page 0 included: the audit
        // walks every directory.
        let ifd_len = 2 + entries.len() * 12 + 4;
        let mut page2 = entries.clone();
        page2.push((256, 4, 1, 2));
        page2.sort_by_key(|e| e.0);
        let mut data = assemble(&entries, &[10, 200], 10 + ifd_len);
        data.extend((page2.len() as u16).to_le_bytes());
        for &(tag, typ, count, value) in &page2 {
            data.extend(tag.to_le_bytes());
            data.extend(typ.to_le_bytes());
            data.extend(count.to_le_bytes());
            data.extend(value.to_le_bytes());
        }
        data.extend(0u32.to_le_bytes());
        assert_refused("corrupt second page", &data);
        // Exif pointer at a directory claiming 100
        // entries in a 6-byte tail: directory structure,
        // not payload.
        assert_refused(
            "truncated exif directory",
            &build(&[(34665, 4, 1, 8)], &[100, 0, 1, 2, 3, 4]),
        );
        // SubIFDs in a non-pointer type/count shape.
        assert_refused("bad subifds pointer", &build(&[(330, 3, 1, 0)], &[]));
    }

    #[test]
    fn tiff_overlapping_strips_refused() {
        // Two strips partially sharing bytes: the same
        // bytes decode as two row ranges.
        // Tail: offsets array [24, 25], counts [2, 2],
        // strip bytes at 24..27.
        let mut tail = Vec::new();
        tail.extend(24u32.to_le_bytes());
        tail.extend(25u32.to_le_bytes());
        tail.extend(2u32.to_le_bytes());
        tail.extend(2u32.to_le_bytes());
        tail.extend([10, 200, 30]);
        let entries: Vec<Entry> = vec![
            (256, 4, 1, 2),
            (257, 4, 1, 2),
            (258, 3, 1, 8),
            (259, 3, 1, 1),
            (262, 3, 1, 1),
            (273, 4, 2, 8),
            (277, 3, 1, 1),
            (278, 4, 1, 1),
            (279, 4, 2, 16),
        ];
        assert_refused("strips overlap", &assemble(&entries, &tail, 0));
    }

    #[test]
    fn tiff_icc_family_stays_exempt() {
        // Bad profile bytes: the colour reader owns the
        // verdict; the still decodes (audits clean --
        // the TIFF audit does not judge profile content).
        let garbage = [0xA5u8; 16];
        assert_clean("bad icc payload", &build(&[(34675, 7, 16, 8)], &garbage));
        // (A duplicated ICC tag in the image directory
        // is already refused by the decoder's duplicate
        // check, like every duplicate there; the gate
        // does not relax that.)
        // Late ICC: placed after a higher tag, out of
        // ascending order -- the shape real encoders
        // produce when appending a profile.
        let mut entries = base_entries(24);
        entries.push((40092, 1, 4, 0x0042_0041));
        entries.push((34675, 7, 16, 8));
        let mut tail = garbage.to_vec();
        tail.extend([10, 200]);
        assert_exempt("late icc", &assemble(&entries, &tail, 0));
        // Zero-count ICC and an ICC extent past EOF.
        assert_exempt("zero-count icc", &build(&[(34675, 7, 0, 0)], &[]));
        assert_exempt(
            "icc extent past eof",
            &build(&[(34675, 7, 200, 10000)], &[]),
        );
    }

    #[test]
    fn tiff_metadata_payload_stays_exempt() {
        // Duplicated tag inside the Exif directory:
        // metadata duplication the decoder never sees.
        // Sub-IFD at 8 (2 entries), rationals after it
        // at 38 and 46.
        let mut ext = Vec::new();
        ext.extend(2u16.to_le_bytes());
        for v in [38u32, 46] {
            ext.extend(33434u16.to_le_bytes());
            ext.extend(5u16.to_le_bytes());
            ext.extend(1u32.to_le_bytes());
            ext.extend(v.to_le_bytes());
        }
        ext.extend(0u32.to_le_bytes());
        ext.extend([1, 0, 0, 0, 2, 0, 0, 0, 1, 0, 0, 0, 2, 0, 0, 0]);
        assert_exempt("duplicated exif tag", &build(&[(34665, 4, 1, 8)], &ext));
        // ASCII value with no NUL terminator.
        assert_exempt(
            "bad ascii description",
            &build(&[(270, 2, 4, 0x4443_4241)], &[]),
        );
        // Impossible DateTime.
        assert_exempt(
            "bad datetime",
            &build(&[(306, 2, 20, 8)], b"2026:13:40 25:61:61\0"),
        );
        // ResolutionUnit outside 1..=3 (pHYs analogue).
        assert_exempt("bad resolution unit", &build(&[(296, 3, 1, 9)], &[]));
        // Zero GPS pointer: a degenerate metadata
        // pointer, not directory structure.
        assert_exempt("zero gps pointer", &build(&[(34853, 4, 1, 0)], &[]));
    }

    #[test]
    fn tiff_thumbnail_and_orientation_stay_exempt() {
        // Embedded JPEG thumbnail extent that is not a
        // JPEG stream: preview payload, not the image.
        assert_exempt(
            "bad thumbnail extent",
            &build(&[(513, 4, 1, 8), (514, 4, 1, 4)], &[1, 2, 3, 4]),
        );
        // Orientation outside 1..=8: the orientation
        // reader drops it, at EXIF-carrier parity.
        assert_exempt("orientation 9", &build(&[(274, 3, 1, 9)], &[]));
    }
}
