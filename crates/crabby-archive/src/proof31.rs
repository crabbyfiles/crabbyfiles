//! Proof/depth round 31: hostile/false-ready shapes rounds
//! 1-30 did not reach, including the round-30 candidates
//! (RAR service names and main-header metadata record,
//! RAR4 old-header contents, ISO Joliet directory/path
//! table walk, duplicate boot descriptors, boot catalog
//! section headers, xz filter-chain terminal/alignment/
//! LZMA1 lc-lp judging, non-LZMA2-only chain chunk
//! judging, xz concatenated streams past 64, 7z
//! SubStreamsInfo CRC counts against folder CRC presence).
//! Tests were written first against the pre-fix behaviour;
//! the seeded-fail count is recorded in the round-31
//! commit/report.

use super::*;
use crate::analysis::looks_like_nested_archive;
use crate::probe::{detect_split_volume, probe_archive};
use crate::strict::{classify_entry_name, names_collide_windows, NameClass};

fn warn31(file: &str, data: &[u8], needles: &[&str]) -> bool {
    probe_archive(file, data)
        .warnings
        .iter()
        .any(|w| needles.iter().any(|n| w.to_lowercase().contains(n)))
}

// ------------------------------------------------------------ RAR5

fn vint31(out: &mut Vec<u8>, mut value: u64) {
    loop {
        let b = (value & 0x7f) as u8;
        value >>= 7;
        if value == 0 {
            out.push(b);
            break;
        }
        out.push(b | 0x80);
    }
}
fn rar5_block31(header_type: u64, fields: &[u8], extra: &[u8], data: &[u8]) -> Vec<u8> {
    let mut flags: u64 = 0;
    if !extra.is_empty() {
        flags |= 0x0001;
    }
    if !data.is_empty() {
        flags |= 0x0002;
    }
    let mut content = Vec::new();
    vint31(&mut content, header_type);
    vint31(&mut content, flags);
    if !extra.is_empty() {
        vint31(&mut content, extra.len() as u64);
    }
    if !data.is_empty() {
        vint31(&mut content, data.len() as u64);
    }
    content.extend_from_slice(fields);
    content.extend_from_slice(extra);
    let mut header = Vec::new();
    vint31(&mut header, content.len() as u64);
    header.extend_from_slice(&content);
    let crc = crate::strict::crc32(&header);
    let mut out = crc.to_le_bytes().to_vec();
    out.extend_from_slice(&header);
    out.extend_from_slice(data);
    out
}
fn rar5_31(blocks: Vec<Vec<u8>>) -> Vec<u8> {
    let mut out = b"Rar!\x1a\x07\x01\x00".to_vec();
    for b in blocks {
        out.extend_from_slice(&b);
    }
    out
}
fn rar5_extra31(record_type: u64, payload: &[u8]) -> Vec<u8> {
    let mut body = Vec::new();
    vint31(&mut body, record_type);
    body.extend_from_slice(payload);
    let mut out = Vec::new();
    vint31(&mut out, body.len() as u64);
    out.extend_from_slice(&body);
    out
}
fn rar5_file_fields31(name: &[u8]) -> Vec<u8> {
    let mut fields = Vec::new();
    vint31(&mut fields, 0); // file flags
    vint31(&mut fields, 0); // unpacked
    vint31(&mut fields, 0); // attributes
    vint31(&mut fields, 0); // compression
    vint31(&mut fields, 1); // host OS
    vint31(&mut fields, name.len() as u64);
    fields.extend_from_slice(name);
    fields
}
fn rar5_main31() -> Vec<u8> {
    rar5_block31(1, &[0], &[], &[])
}
fn rar5_end31() -> Vec<u8> {
    rar5_block31(5, &[0], &[], &[])
}
fn rar5_service31(name: &[u8]) -> Vec<u8> {
    rar5_block31(3, &rar5_file_fields31(name), &[], &[])
}

#[test]
fn proof31_rar5_known_service_names_not_unknown() {
    // ACL/STM/UOW/EA2 are assigned RAR service names
    // (NTFS ACL, NTFS streams, Unix owner, OS/2 EA); they
    // were false-flagged as unknown services.
    for name in [&b"ACL"[..], b"STM", b"UOW", b"EA2"] {
        let data = rar5_31(vec![rar5_main31(), rar5_service31(name), rar5_end31()]);
        assert!(
            !warn31("x.rar", &data, &["unknown service"]),
            "rar5 known service {name:?} flagged unknown: {:?}",
            probe_archive("x.rar", &data).warnings
        );
    }
    // A genuinely unknown service still warns.
    let data = rar5_31(vec![rar5_main31(), rar5_service31(b"EVIL"), rar5_end31()]);
    assert!(
        warn31("x.rar", &data, &["unknown service"]),
        "rar5 unknown service probed clean: {:?}",
        probe_archive("x.rar", &data).warnings
    );
}

#[test]
fn proof31_rar5_main_metadata_record() {
    // Main-header extra record type 2 is the metadata
    // record (flags: archive name present, creation time
    // present), not an unknown record.
    let mut payload = Vec::new();
    vint31(&mut payload, 0x01);
    vint31(&mut payload, 4);
    payload.extend_from_slice(b"name");
    let main = rar5_block31(1, &[0], &rar5_extra31(2, &payload), &[]);
    let data = rar5_31(vec![main, rar5_end31()]);
    assert!(
        !warn31("x.rar", &data, &["unknown extra", "metadata"]),
        "rar5 main metadata record flagged: {:?}",
        probe_archive("x.rar", &data).warnings
    );
    // Malformed metadata shapes are named: a name length
    // past the record, reserved flag bits, trailing bytes.
    for payload in [
        vec![0x01, 99, b'a'],
        vec![0x04],
        vec![0x01, 1, b'a', 0x55],
        vec![0x02],
    ] {
        let main = rar5_block31(1, &[0], &rar5_extra31(2, &payload), &[]);
        let data = rar5_31(vec![main, rar5_end31()]);
        assert!(
            warn31("x.rar", &data, &["metadata"]),
            "rar5 malformed metadata {payload:?} probed clean: {:?}",
            probe_archive("x.rar", &data).warnings
        );
    }
}

#[test]
fn proof31_rar5_duplicate_service_headers() {
    // Two quick-open or two comment service headers:
    // readers split on which one counts.
    for name in [&b"QO"[..], b"CMT", b"RR"] {
        let data = rar5_31(vec![
            rar5_main31(),
            rar5_service31(name),
            rar5_service31(name),
            rar5_end31(),
        ]);
        assert!(
            warn31(
                "x.rar",
                &data,
                &[
                    "duplicate service",
                    "duplicate quick",
                    "duplicate comment",
                    "duplicate recovery"
                ]
            ),
            "rar5 duplicate service {name:?} probed clean: {:?}",
            probe_archive("x.rar", &data).warnings
        );
    }
}

// ------------------------------------------------------------ RAR4

fn rar4_block31(header_type: u8, flags: u16, fields: &[u8], data: &[u8]) -> Vec<u8> {
    let size = 7 + fields.len();
    let mut header = vec![header_type];
    header.extend_from_slice(&flags.to_le_bytes());
    header.extend_from_slice(&(size as u16).to_le_bytes());
    header.extend_from_slice(fields);
    let crc = (crate::strict::crc32(&header) & 0xffff) as u16;
    let mut out = crc.to_le_bytes().to_vec();
    out.extend_from_slice(&header);
    out.extend_from_slice(data);
    out
}
fn rar4_main31() -> Vec<u8> {
    rar4_block31(0x73, 0, &[0; 6], &[])
}
fn rar4_end31() -> Vec<u8> {
    rar4_block31(0x7b, 0, &[], &[])
}
fn rar4_service31(name: &[u8]) -> Vec<u8> {
    let mut fields = Vec::new();
    fields.extend_from_slice(&0u32.to_le_bytes()); // pack
    fields.extend_from_slice(&0u32.to_le_bytes()); // unpacked
    fields.push(2); // host OS
    fields.extend_from_slice(&0u32.to_le_bytes()); // crc
    fields.extend_from_slice(&0u32.to_le_bytes()); // time
    fields.push(29); // unpack version
    fields.push(0x30); // method
    fields.extend_from_slice(&(name.len() as u16).to_le_bytes());
    fields.extend_from_slice(&0u32.to_le_bytes()); // attributes
    fields.extend_from_slice(name);
    rar4_block31(0x7a, 0x8000, &fields, &[])
}
fn rar4_31(blocks: Vec<Vec<u8>>) -> Vec<u8> {
    let mut out = b"Rar!\x1a\x07\x00".to_vec();
    for b in blocks {
        out.extend_from_slice(&b);
    }
    out
}

#[test]
fn proof31_rar4_known_service_names_not_unknown() {
    for name in [&b"ACL"[..], b"STM", b"UOW", b"EA2"] {
        let data = rar4_31(vec![rar4_main31(), rar4_service31(name), rar4_end31()]);
        assert!(
            !warn31("x.rar", &data, &["unknown service"]),
            "rar4 known service {name:?} flagged unknown: {:?}",
            probe_archive("x.rar", &data).warnings
        );
    }
    // Duplicate comment service headers split readers.
    let data = rar4_31(vec![
        rar4_main31(),
        rar4_service31(b"CMT"),
        rar4_service31(b"CMT"),
        rar4_end31(),
    ]);
    assert!(
        warn31("x.rar", &data, &["duplicate service", "duplicate comment"]),
        "rar4 duplicate CMT service probed clean: {:?}",
        probe_archive("x.rar", &data).warnings
    );
}

#[test]
fn proof31_rar4_old_header_exact_shapes() {
    // AV (0x76) and sign (0x79) headers are the common 7
    // bytes plus ADD_SIZE; extra header bytes are
    // unaccounted. Subblock (0x77) adds subtype+reserved,
    // recovery (0x78) adds the sector counts. All carry a
    // data area, so the ADD_SIZE flag (0x8000) is required
    // and other flag bits are reserved.
    let mut av_fields = 0u32.to_le_bytes().to_vec();
    av_fields.extend_from_slice(&[1, 2, 3]);
    let data = rar4_31(vec![
        rar4_main31(),
        rar4_block31(0x76, 0x8000, &av_fields, &[]),
        rar4_end31(),
    ]);
    assert!(
        warn31("x.rar", &data, &["authenticity header"]),
        "rar4 oversized AV header probed clean: {:?}",
        probe_archive("x.rar", &data).warnings
    );
    let mut sign_fields = 0u32.to_le_bytes().to_vec();
    sign_fields.push(9);
    let data = rar4_31(vec![
        rar4_main31(),
        rar4_block31(0x79, 0x8000, &sign_fields, &[]),
        rar4_end31(),
    ]);
    assert!(
        warn31("x.rar", &data, &["sign header"]),
        "rar4 oversized sign header probed clean: {:?}",
        probe_archive("x.rar", &data).warnings
    );
    // Recovery header without the ADD_SIZE flag: its data
    // area would be read as the next header.
    let mut rec_fields = Vec::new();
    rec_fields.extend_from_slice(&512u32.to_le_bytes());
    rec_fields.extend_from_slice(&1u16.to_le_bytes());
    rec_fields.extend_from_slice(&1u16.to_le_bytes());
    let data = rar4_31(vec![
        rar4_main31(),
        rar4_block31(0x78, 0, &rec_fields, &[0; 512]),
        rar4_end31(),
    ]);
    assert!(
        warn31("x.rar", &data, &["recovery header"]),
        "rar4 recovery header without add-size flag probed clean: {:?}",
        probe_archive("x.rar", &data).warnings
    );
    // Subblock header with reserved flag bits and a
    // non-zero reserved byte.
    let mut sub_fields = Vec::new();
    sub_fields.extend_from_slice(&0u32.to_le_bytes());
    sub_fields.extend_from_slice(&0x0100u16.to_le_bytes());
    sub_fields.push(7);
    let data = rar4_31(vec![
        rar4_main31(),
        rar4_block31(0x77, 0x8000 | 0x0001, &sub_fields, &[]),
        rar4_end31(),
    ]);
    assert!(
        warn31("x.rar", &data, &["subblock header"]),
        "rar4 subblock reserved shape probed clean: {:?}",
        probe_archive("x.rar", &data).warnings
    );
}

#[test]
fn proof31_rar4_recovery_sector_accounting() {
    // Recovery data is REC_SECTORS 512-byte sectors; an
    // ADD_SIZE that is not that product, or zero recovery
    // / data sector counts, is a shape no reader repairs.
    for (add, rec, data_sectors) in [(100u32, 2u16, 3u16), (0, 0, 3), (512, 1, 0)] {
        let mut fields = Vec::new();
        fields.extend_from_slice(&add.to_le_bytes());
        fields.extend_from_slice(&rec.to_le_bytes());
        fields.extend_from_slice(&data_sectors.to_le_bytes());
        let data = rar4_31(vec![
            rar4_main31(),
            rar4_block31(0x78, 0x8000, &fields, &vec![0; add as usize]),
            rar4_end31(),
        ]);
        assert!(
            warn31("x.rar", &data, &["recovery"]),
            "rar4 recovery accounting add={add} rec={rec} data={data_sectors} probed clean: {:?}",
            probe_archive("x.rar", &data).warnings
        );
    }
    // Agreeing accounting is not flagged as recovery.
    let mut fields = Vec::new();
    fields.extend_from_slice(&1024u32.to_le_bytes());
    fields.extend_from_slice(&2u16.to_le_bytes());
    fields.extend_from_slice(&3u16.to_le_bytes());
    let data = rar4_31(vec![
        rar4_main31(),
        rar4_block31(0x78, 0x8000, &fields, &[0; 1024]),
        rar4_end31(),
    ]);
    assert!(
        !warn31("x.rar", &data, &["recovery"]),
        "rar4 agreeing recovery flagged: {:?}",
        probe_archive("x.rar", &data).warnings
    );
}

// ------------------------------------------------------------ ISO

fn iso31(sectors: usize, mutate: &dyn Fn(&mut Vec<u8>, usize)) -> Vec<u8> {
    let mut data = vec![0u8; sectors * 2048];
    let at = 16 * 2048;
    data[at] = 1;
    data[at + 1..at + 6].copy_from_slice(b"CD001");
    data[at + 6] = 1;
    data[at + 80..at + 84].copy_from_slice(&(sectors as u32).to_le_bytes());
    data[at + 84..at + 88].copy_from_slice(&(sectors as u32).to_be_bytes());
    data[at + 120..at + 122].copy_from_slice(&1u16.to_le_bytes());
    data[at + 122..at + 124].copy_from_slice(&1u16.to_be_bytes());
    data[at + 124..at + 126].copy_from_slice(&1u16.to_le_bytes());
    data[at + 126..at + 128].copy_from_slice(&1u16.to_be_bytes());
    data[at + 128..at + 130].copy_from_slice(&2048u16.to_le_bytes());
    data[at + 130..at + 132].copy_from_slice(&2048u16.to_be_bytes());
    data[at + 132..at + 136].copy_from_slice(&10u32.to_le_bytes());
    data[at + 136..at + 140].copy_from_slice(&10u32.to_be_bytes());
    data[at + 140..at + 144].copy_from_slice(&17u32.to_le_bytes());
    data[at + 148..at + 152].copy_from_slice(&17u32.to_be_bytes());
    let root = at + 156;
    data[root] = 34;
    data[root + 2..root + 6].copy_from_slice(&18u32.to_le_bytes());
    data[root + 6..root + 10].copy_from_slice(&18u32.to_be_bytes());
    data[root + 10..root + 14].copy_from_slice(&2048u32.to_le_bytes());
    data[root + 14..root + 18].copy_from_slice(&2048u32.to_be_bytes());
    data[root + 18] = 126;
    data[root + 19] = 12;
    data[root + 20] = 23;
    data[root + 25] = 2;
    data[root + 28..root + 30].copy_from_slice(&1u16.to_le_bytes());
    data[root + 30..root + 32].copy_from_slice(&1u16.to_be_bytes());
    data[root + 32] = 1;
    data[at + 813..at + 829].copy_from_slice(b"2026122300000000");
    data[at + 881] = 1;
    let pt = 17 * 2048;
    data[pt] = 1;
    data[pt + 2..pt + 6].copy_from_slice(&18u32.to_le_bytes());
    data[pt + 6..pt + 8].copy_from_slice(&1u16.to_le_bytes());
    data[pt + 8] = 0;
    for (i, name) in [0u8, 1].iter().enumerate() {
        let rec = 18 * 2048 + i * 34;
        data[rec] = 34;
        data[rec + 2..rec + 6].copy_from_slice(&18u32.to_le_bytes());
        data[rec + 6..rec + 10].copy_from_slice(&18u32.to_be_bytes());
        data[rec + 10..rec + 14].copy_from_slice(&2048u32.to_le_bytes());
        data[rec + 14..rec + 18].copy_from_slice(&2048u32.to_be_bytes());
        data[rec + 18] = 126;
        data[rec + 19] = 12;
        data[rec + 20] = 23;
        data[rec + 25] = 2;
        data[rec + 28..rec + 30].copy_from_slice(&1u16.to_le_bytes());
        data[rec + 30..rec + 32].copy_from_slice(&1u16.to_be_bytes());
        data[rec + 32] = 1;
        data[rec + 33] = *name;
    }
    let term = (sectors - 1) * 2048;
    data[term] = 255;
    data[term + 1..term + 6].copy_from_slice(b"CD001");
    data[term + 6] = 1;
    mutate(&mut data, at);
    data
}
fn boot31(data: &mut [u8], desc_sector: usize, cat_sector: usize, load_sector: u32) {
    let desc = desc_sector * 2048;
    data[desc] = 0;
    data[desc + 1..desc + 6].copy_from_slice(b"CD001");
    data[desc + 6] = 1;
    data[desc + 7..desc + 39].copy_from_slice(b"EL TORITO SPECIFICATION\0\0\0\0\0\0\0\0\0");
    data[desc + 71..desc + 75].copy_from_slice(&(cat_sector as u32).to_le_bytes());
    let cat = cat_sector * 2048;
    data[cat] = 1;
    data[cat + 1] = 0;
    data[cat + 30] = 0x55;
    data[cat + 31] = 0xaa;
    let sum: u32 = (0..16)
        .map(|i| u16::from_le_bytes([data[cat + i * 2], data[cat + i * 2 + 1]]) as u32)
        .sum();
    let fix = (0u32.wrapping_sub(sum) & 0xffff) as u16;
    data[cat + 28..cat + 30].copy_from_slice(&fix.to_le_bytes());
    let init = cat + 32;
    data[init] = 0x88;
    data[init + 1] = 0;
    data[init + 6..init + 8].copy_from_slice(&4u16.to_le_bytes());
    data[init + 8..init + 12].copy_from_slice(&load_sector.to_le_bytes());
}

#[test]
fn proof31_iso_duplicate_boot_descriptor() {
    let data = iso31(24, &|data, _at| {
        boot31(data, 19, 21, 22);
        boot31(data, 20, 21, 22);
    });
    assert!(
        warn31("x.iso", &data, &["duplicate boot"]),
        "iso duplicate boot descriptor probed clean: {:?}",
        probe_archive("x.iso", &data).warnings
    );
}

#[test]
fn proof31_iso_boot_catalog_section_headers() {
    // A final section header (0x90, platform, id string,
    // checksum, key bytes) plus a section entry, after
    // the initial entry.
    let section = |data: &mut [u8]| {
        boot31(data, 19, 20, 21);
        let head = 20 * 2048 + 64;
        data[head] = 0x90;
        data[head + 1] = 0xef;
        data[head + 4..head + 8].copy_from_slice(b"UEFI");
        data[head + 30] = 0x55;
        data[head + 31] = 0xaa;
        let sum: u32 = (0..16)
            .map(|i| u16::from_le_bytes([data[head + i * 2], data[head + i * 2 + 1]]) as u32)
            .sum();
        let fix = (0u32.wrapping_sub(sum) & 0xffff) as u16;
        data[head + 28..head + 30].copy_from_slice(&fix.to_le_bytes());
        let entry = head + 32;
        data[entry] = 0x88;
        data[entry + 1] = 0;
        data[entry + 6..entry + 8].copy_from_slice(&4u16.to_le_bytes());
        data[entry + 8..entry + 12].copy_from_slice(&21u32.to_le_bytes());
    };
    let data = iso31(23, &|data, _at| section(data));
    assert!(
        !warn31("x.iso", &data, &["boot catalog"]),
        "iso valid boot section flagged: {:?}",
        probe_archive("x.iso", &data).warnings
    );
    for mutate in [
        &(|data: &mut [u8]| data[20 * 2048 + 64] = 0x42) as &dyn Fn(&mut [u8]),
        &(|data: &mut [u8]| data[20 * 2048 + 65] = 0x42),
        &(|data: &mut [u8]| data[20 * 2048 + 68] = 9),
        &(|data: &mut [u8]| data[20 * 2048 + 94] = 0),
        &(|data: &mut [u8]| data[20 * 2048 + 96] = 0x42),
        &(|data: &mut [u8]| data[20 * 2048 + 97] = 9),
        &(|data: &mut [u8]| {
            data[20 * 2048 + 102..20 * 2048 + 104].copy_from_slice(&0u16.to_le_bytes())
        }),
        &(|data: &mut [u8]| {
            data[20 * 2048 + 104..20 * 2048 + 108].copy_from_slice(&999u32.to_le_bytes())
        }),
    ] {
        let data = iso31(23, &|data, _at| {
            section(data);
            mutate(data);
        });
        assert!(
            warn31(
                "x.iso",
                &data,
                &["boot catalog", "boot section", "boot entry"]
            ),
            "iso boot section lie probed clean: {:?}",
            probe_archive("x.iso", &data).warnings
        );
    }
}

/// Joliet supplementary descriptor at sector 19. The
/// caller supplies its path-table size/location and root
/// extent; the rest agrees with the primary descriptor.
fn supp31(data: &mut [u8], sectors: u32, pt_size: u32, pt_loc: u32, root_extent: u32) {
    let desc = 19 * 2048;
    data[desc] = 2;
    data[desc + 1..desc + 6].copy_from_slice(b"CD001");
    data[desc + 6] = 1;
    data[desc + 80..desc + 84].copy_from_slice(&sectors.to_le_bytes());
    data[desc + 84..desc + 88].copy_from_slice(&sectors.to_be_bytes());
    data[desc + 88..desc + 91].copy_from_slice(b"%/E");
    data[desc + 120..desc + 122].copy_from_slice(&1u16.to_le_bytes());
    data[desc + 122..desc + 124].copy_from_slice(&1u16.to_be_bytes());
    data[desc + 124..desc + 126].copy_from_slice(&1u16.to_le_bytes());
    data[desc + 126..desc + 128].copy_from_slice(&1u16.to_be_bytes());
    data[desc + 128..desc + 130].copy_from_slice(&2048u16.to_le_bytes());
    data[desc + 130..desc + 132].copy_from_slice(&2048u16.to_be_bytes());
    data[desc + 132..desc + 136].copy_from_slice(&pt_size.to_le_bytes());
    data[desc + 136..desc + 140].copy_from_slice(&pt_size.to_be_bytes());
    data[desc + 140..desc + 144].copy_from_slice(&pt_loc.to_le_bytes());
    let root = desc + 156;
    data[root] = 34;
    data[root + 2..root + 6].copy_from_slice(&root_extent.to_le_bytes());
    data[root + 6..root + 10].copy_from_slice(&root_extent.to_be_bytes());
    data[root + 10..root + 14].copy_from_slice(&2048u32.to_le_bytes());
    data[root + 14..root + 18].copy_from_slice(&2048u32.to_be_bytes());
    data[root + 18] = 126;
    data[root + 19] = 12;
    data[root + 20] = 23;
    data[root + 25] = 2;
    data[root + 28..root + 30].copy_from_slice(&1u16.to_le_bytes());
    data[root + 30..root + 32].copy_from_slice(&1u16.to_be_bytes());
    data[root + 32] = 1;
    data[desc + 881] = 1;
}
fn joliet_pt31(data: &mut [u8]) {
    // Path table at sector 20: root record, then a
    // UCS-2BE "A" directory record; 20 bytes total,
    // deliberately unlike the primary table's 10. The
    // Joliet tree agrees: root at sector 21 holding the
    // "A" directory at sector 22 (round 34 judges
    // table-only directories, so the fixture carries the
    // agreeing tree it claimed).
    let pt = 20 * 2048;
    data[pt] = 1;
    data[pt + 2..pt + 6].copy_from_slice(&21u32.to_le_bytes());
    data[pt + 6..pt + 8].copy_from_slice(&1u16.to_le_bytes());
    data[pt + 8] = 0;
    let second = pt + 10;
    data[second] = 2;
    data[second + 2..second + 6].copy_from_slice(&22u32.to_le_bytes());
    data[second + 6..second + 8].copy_from_slice(&1u16.to_le_bytes());
    data[second + 8] = 0;
    data[second + 9] = b'A';
    let mut at = 21 * 2048;
    at += iso_record31(data, at, 21, 2048, 2, &[0]);
    at += iso_record31(data, at, 21, 2048, 2, &[1]);
    iso_record31(data, at, 22, 2048, 2, &[0, b'A']);
    let mut at = 22 * 2048;
    at += iso_record31(data, at, 22, 2048, 2, &[0]);
    iso_record31(data, at, 21, 2048, 2, &[1]);
}

#[test]
fn proof31_iso_joliet_path_table_walk() {
    // A Joliet path table legitimately differs in size
    // from the primary table (UCS-2 names); that alone is
    // not a disagreement.
    let data = iso31(24, &|data, _at| {
        supp31(data, 24, 20, 20, 21);
        joliet_pt31(data);
    });
    assert!(
        !warn31("x.iso", &data, &["joliet", "supplementary path table"]),
        "iso valid joliet path table flagged: {:?}",
        probe_archive("x.iso", &data).warnings
    );
    for mutate in [
        &(|data: &mut [u8]| {
            data[20 * 2048 + 16..20 * 2048 + 18].copy_from_slice(&9u16.to_le_bytes())
        }) as &dyn Fn(&mut [u8]),
        &(|data: &mut [u8]| {
            data[20 * 2048 + 12..20 * 2048 + 16].copy_from_slice(&999u32.to_le_bytes())
        }),
        &(|data: &mut [u8]| data[20 * 2048 + 9] = 1),
        &(|data: &mut [u8]| data[20 * 2048 + 8] = b'X'),
        &(|data: &mut [u8]| data[20 * 2048 + 10] = 3),
    ] {
        let data = iso31(24, &|data, _at| {
            supp31(data, 24, 20, 20, 21);
            joliet_pt31(data);
            mutate(data);
        });
        assert!(
            warn31("x.iso", &data, &["joliet path table"]),
            "iso joliet path table lie probed clean: {:?}",
            probe_archive("x.iso", &data).warnings
        );
    }
    // A declared size cutting a record in half.
    let data = iso31(24, &|data, _at| {
        supp31(data, 24, 19, 20, 21);
        joliet_pt31(data);
    });
    assert!(
        warn31("x.iso", &data, &["joliet path table"]),
        "iso joliet path table size lie probed clean: {:?}",
        probe_archive("x.iso", &data).warnings
    );
}

fn iso_record31(
    data: &mut [u8],
    at: usize,
    extent: u32,
    length: u32,
    flags: u8,
    name: &[u8],
) -> usize {
    let record_len = 33 + name.len() + usize::from(name.len() % 2 == 0);
    data[at] = record_len as u8;
    data[at + 2..at + 6].copy_from_slice(&extent.to_le_bytes());
    data[at + 6..at + 10].copy_from_slice(&extent.to_be_bytes());
    data[at + 10..at + 14].copy_from_slice(&length.to_le_bytes());
    data[at + 14..at + 18].copy_from_slice(&length.to_be_bytes());
    data[at + 18] = 126;
    data[at + 19] = 12;
    data[at + 20] = 23;
    data[at + 25] = flags;
    data[at + 28..at + 30].copy_from_slice(&1u16.to_le_bytes());
    data[at + 30..at + 32].copy_from_slice(&1u16.to_be_bytes());
    data[at + 32] = name.len() as u8;
    data[at + 33..at + 33 + name.len()].copy_from_slice(name);
    record_len
}
fn joliet_root31(data: &mut [u8], extra: &dyn Fn(&mut [u8], usize)) {
    // Supplementary root directory at sector 21; its path
    // table fields mirror the primary's to isolate the
    // directory walk.
    supp31(data, 24, 10, 17, 21);
    let dir = 21 * 2048;
    let mut at = dir;
    at += iso_record31(data, at, 21, 2048, 2, &[0]);
    at += iso_record31(data, at, 21, 2048, 2, &[1]);
    let name: Vec<u8> = "A.TXT"
        .encode_utf16()
        .flat_map(|u| u.to_be_bytes())
        .collect();
    at += iso_record31(data, at, 22, 5, 0, &name);
    extra(data, at);
}

#[test]
fn proof31_iso_joliet_root_directory_walk() {
    let data = iso31(24, &|data, _at| joliet_root31(data, &|_, _| {}));
    assert!(
        !warn31("x.iso", &data, &["joliet"]),
        "iso valid joliet root flagged: {:?}",
        probe_archive("x.iso", &data).warnings
    );
    // Duplicate UCS-2 names in the Joliet root.
    let data = iso31(24, &|data, _at| {
        joliet_root31(data, &|data, at| {
            let name: Vec<u8> = "A.TXT"
                .encode_utf16()
                .flat_map(|u| u.to_be_bytes())
                .collect();
            iso_record31(data, at, 22, 5, 0, &name);
        })
    });
    assert!(
        warn31("x.iso", &data, &["joliet"]),
        "iso joliet duplicate name probed clean: {:?}",
        probe_archive("x.iso", &data).warnings
    );
    // Odd-length (not UCS-2) name, unpaired surrogate,
    // extent past the volume, missing dot-dot record.
    for extra in [
        &(|data: &mut [u8], at: usize| {
            iso_record31(data, at, 22, 5, 0, b"B.TXT");
        }) as &dyn Fn(&mut [u8], usize),
        &(|data: &mut [u8], at: usize| {
            iso_record31(data, at, 22, 5, 0, &[0xd8, 0x00, 0x00, b'B']);
        }),
        &(|data: &mut [u8], at: usize| {
            let name: Vec<u8> = "B.TXT"
                .encode_utf16()
                .flat_map(|u| u.to_be_bytes())
                .collect();
            iso_record31(data, at, 999, 5, 0, &name);
        }),
    ] {
        let data = iso31(24, &|data, _at| joliet_root31(data, extra));
        assert!(
            warn31("x.iso", &data, &["joliet"]),
            "iso joliet root lie probed clean: {:?}",
            probe_archive("x.iso", &data).warnings
        );
    }
    let data = iso31(24, &|data, _at| {
        joliet_root31(data, &|_, _| {});
        data[21 * 2048 + 34 + 33] = 0;
    });
    assert!(
        warn31("x.iso", &data, &["joliet"]),
        "iso joliet missing dot-dot probed clean: {:?}",
        probe_archive("x.iso", &data).warnings
    );
}

// ------------------------------------------------------------ xz

fn xz_vli31(out: &mut Vec<u8>, mut value: u64) {
    loop {
        let b = (value & 0x7f) as u8;
        value >>= 7;
        if value == 0 {
            out.push(b);
            break;
        }
        out.push(b | 0x80);
    }
}
fn xz_block31(filters: &[(u64, &[u8])], chunks: &[u8], check: &[u8]) -> Vec<u8> {
    let mut header = vec![0u8, (filters.len() - 1) as u8];
    for (id, props) in filters {
        xz_vli31(&mut header, *id);
        xz_vli31(&mut header, props.len() as u64);
        header.extend_from_slice(props);
    }
    while header.len() + 4 < 12 || (header.len() + 4) % 4 != 0 {
        header.push(0);
    }
    header[0] = ((header.len() + 4) / 4 - 1) as u8;
    let crc = crate::strict::crc32(&header);
    header.extend_from_slice(&crc.to_le_bytes());
    let mut block = header;
    block.extend_from_slice(chunks);
    while block.len() % 4 != 0 {
        block.push(0);
    }
    block.extend_from_slice(check);
    block
}
fn xz_stream31(check_type: u8, blocks: &[(Vec<u8>, u64, u64)]) -> Vec<u8> {
    let mut out = vec![0xfd, 0x37, 0x7a, 0x58, 0x5a, 0x00, 0x00, check_type];
    let crc = crate::strict::crc32(&out[6..8]);
    out.extend_from_slice(&crc.to_le_bytes());
    let mut index = vec![0u8];
    xz_vli31(&mut index, blocks.len() as u64);
    for (block, unpadded, uncompressed) in blocks {
        out.extend_from_slice(block);
        xz_vli31(&mut index, *unpadded);
        xz_vli31(&mut index, *uncompressed);
    }
    while (index.len() + 4) % 4 != 0 {
        index.push(0);
    }
    let index_size = index.len() + 4;
    let crc = crate::strict::crc32(&index);
    index.extend_from_slice(&crc.to_le_bytes());
    out.extend_from_slice(&index);
    let backward = (index_size / 4 - 1) as u32;
    let mut footer = Vec::new();
    footer.extend_from_slice(&backward.to_le_bytes());
    footer.extend_from_slice(&[0, check_type]);
    let crc = crate::strict::crc32(&footer);
    out.extend_from_slice(&crc.to_le_bytes());
    out.extend_from_slice(&footer);
    out.extend_from_slice(b"YZ");
    out
}
fn xz_stored31(filters: &[(u64, &[u8])]) -> Vec<u8> {
    let good = crate::strict::crc32(b"hello").to_le_bytes();
    let mut chunks = vec![0x01, 0x00, 0x04];
    chunks.extend_from_slice(b"hello");
    chunks.push(0x00);
    let block = xz_block31(filters, &chunks, &good);
    let unpadded = block.len() as u64;
    xz_stream31(1, &[(block, unpadded, 5)])
}

#[test]
fn proof31_xz_lzma1_lclp_decode() {
    // LZMA1 property byte (pb*5+lp)*9+lc with lc<=4,
    // lp<=4, lc+lp<=4: bytes at most 224 can still spell
    // impossible lc/lp pairs.
    for props_byte in [8u8, 40, 13] {
        let props = [props_byte, 0, 0, 0x10, 0];
        let data = xz_stored31(&[(0x4000_0000_0000_0001, &props)]);
        assert!(
            warn31("x.xz", &data, &["lc/lp", "lzma1 filter properties"]),
            "xz lzma1 props byte {props_byte} probed clean: {:?}",
            probe_archive("x.xz", &data).warnings
        );
    }
    let props = [0x5d, 0, 0, 0x10, 0];
    let data = xz_stored31(&[(0x4000_0000_0000_0001, &props)]);
    assert!(
        !warn31("x.xz", &data, &["lc/lp", "lzma1 filter properties"]),
        "xz valid lzma1 props flagged: {:?}",
        probe_archive("x.xz", &data).warnings
    );
}

#[test]
fn proof31_xz_filter_chain_terminal() {
    // The chain must terminate in LZMA1/LZMA2; a Delta or
    // BCJ filter alone (or stacked) decodes nothing.
    for filters in [
        vec![(0x01u64, &[0u8][..])],
        vec![(0x04, &[][..])],
        vec![(0x01, &[0u8][..]), (0x04, &[][..])],
        vec![(0x04, &[][..]), (0x01, &[0u8][..])],
    ] {
        let data = xz_stored31(&filters);
        assert!(
            warn31("x.xz", &data, &["terminal", "last filter", "filter chain"]),
            "xz non-terminal chain {filters:?} probed clean: {:?}",
            probe_archive("x.xz", &data).warnings
        );
    }
    let data = xz_stored31(&[(0x04, &[]), (0x21, &[0])]);
    assert!(
        !warn31("x.xz", &data, &["terminal", "last filter"]),
        "xz bcj+lzma2 chain flagged terminal: {:?}",
        probe_archive("x.xz", &data).warnings
    );
}

#[test]
fn proof31_xz_bcj_start_offset_alignment() {
    // BCJ start offsets must respect the architecture
    // alignment (ARM/SPARC/PowerPC/ARM64 4, IA64 16,
    // ARM-Thumb 2).
    for (id, offset) in [(0x07u64, 2u32), (0x06, 8), (0x08, 1), (0x09, 2), (0x0a, 6)] {
        let props = offset.to_le_bytes();
        let data = xz_stored31(&[(id, &props), (0x21, &[0])]);
        assert!(
            warn31("x.xz", &data, &["alignment", "start offset"]),
            "xz bcj id {id:#x} offset {offset} probed clean: {:?}",
            probe_archive("x.xz", &data).warnings
        );
    }
    let props = 16u32.to_le_bytes();
    let data = xz_stored31(&[(0x06, &props), (0x21, &[0])]);
    assert!(
        !warn31("x.xz", &data, &["alignment", "start offset"]),
        "xz aligned bcj offset flagged: {:?}",
        probe_archive("x.xz", &data).warnings
    );
}

#[test]
fn proof31_xz_non_lzma2_only_chain_chunk_judging() {
    // A BCJ+LZMA2 chain's LZMA2 chunks are still judgeable
    // (dictionary reset, produced size); only the block
    // check needs the unfiltered bytes.
    let good = crate::strict::crc32(b"hello").to_le_bytes();
    let mut chunks = vec![0x02, 0x00, 0x04];
    chunks.extend_from_slice(b"hello");
    chunks.push(0x00);
    let block = xz_block31(&[(0x04, &[]), (0x21, &[0])], &chunks, &good);
    let unpadded = block.len() as u64;
    let data = xz_stream31(1, &[(block, unpadded, 5)]);
    assert!(
        warn31("x.xz", &data, &["dictionary reset"]),
        "xz bcj+lzma2 first chunk probed clean: {:?}",
        probe_archive("x.xz", &data).warnings
    );
    let mut chunks = vec![0x01, 0x00, 0x04];
    chunks.extend_from_slice(b"hello");
    chunks.push(0x00);
    let block = xz_block31(&[(0x04, &[]), (0x21, &[0])], &chunks, &good);
    let unpadded = block.len() as u64;
    let data = xz_stream31(1, &[(block, unpadded, 99)]);
    assert!(
        warn31("x.xz", &data, &["produced", "chunk uncompressed"]),
        "xz bcj+lzma2 produced-size lie probed clean: {:?}",
        probe_archive("x.xz", &data).warnings
    );
}

#[test]
fn proof31_xz_concatenated_streams_past_64() {
    // 65 concatenated streams; the 64th stream's block
    // check is wrong. Only 64 stream positions were
    // retained (the last replacing the 64th), so that
    // stream was never judged.
    let mut data = Vec::new();
    for i in 0..65 {
        let check = if i == 63 {
            [0xde, 0xad, 0xbe, 0xef]
        } else {
            crate::strict::crc32(b"hello").to_le_bytes()
        };
        let mut chunks = vec![0x01, 0x00, 0x04];
        chunks.extend_from_slice(b"hello");
        chunks.push(0x00);
        let block = xz_block31(&[(0x21, &[0])], &chunks, &check);
        let unpadded = block.len() as u64;
        data.extend_from_slice(&xz_stream31(1, &[(block, unpadded, 5)]));
    }
    assert!(
        warn31("x.xz", &data, &["block check"]),
        "xz stream 64 check probed clean: {:?}",
        probe_archive("x.xz", &data).warnings
    );
}

// ------------------------------------------------------------ 7z

fn sevenzip31(packed: &[u8], next: &[u8]) -> Vec<u8> {
    let mut data = Vec::new();
    data.extend_from_slice(&[0x37, 0x7a, 0xbc, 0xaf, 0x27, 0x1c, 0, 4]);
    data.extend_from_slice(&0u32.to_le_bytes());
    data.extend_from_slice(&(packed.len() as u64).to_le_bytes());
    data.extend_from_slice(&(next.len() as u64).to_le_bytes());
    data.extend_from_slice(&crate::strict::crc32(next).to_le_bytes());
    let crc = crate::strict::crc32(&data[12..32]);
    data[8..12].copy_from_slice(&crc.to_le_bytes());
    data.extend_from_slice(packed);
    data.extend_from_slice(next);
    data
}
/// One Copy folder (packed/unpack 5), optional folder
/// CRC vector in UnpackInfo, optional SubStreamsInfo
/// body, then one named file.
fn streams31(folder_crc: bool, substreams: Option<&[u8]>) -> Vec<u8> {
    let mut next = vec![0x01, 0x04];
    next.extend_from_slice(&[0x06, 0x00, 0x01, 0x09, 0x05, 0x00]);
    next.extend_from_slice(&[0x07, 0x0b, 0x01, 0x00, 0x01, 0x01, 0x00, 0x05, 0x0c, 0x05]);
    if folder_crc {
        next.push(0x0a);
        next.push(0x01);
        next.extend_from_slice(&crate::strict::crc32(b"hello").to_le_bytes());
    }
    next.push(0x00);
    if let Some(body) = substreams {
        next.push(0x08);
        next.extend_from_slice(body);
        next.push(0x00);
    }
    next.push(0x00);
    next.extend_from_slice(&[0x05, 0x01, 0x11, 0x05, 0x00, b'a', 0, 0, 0, 0x00]);
    next.push(0x00);
    sevenzip31(b"hello", &next)
}

#[test]
fn proof31_sevenzip_substream_crc_against_folder_crc() {
    // A single-substream folder whose CRC is defined in
    // UnpackInfo carries no CRC in SubStreamsInfo: the
    // kCRC vector is empty for that folder. Reading one
    // CRC anyway misaligns the whole header walk.
    let data = streams31(true, Some(&[0x0a, 0x01]));
    assert!(
        probe_archive("x.7z", &data).warnings.is_empty(),
        "7z folder-crc-covered substream crc flagged: {:?}",
        probe_archive("x.7z", &data).warnings
    );
    // Without a folder CRC, the same empty kCRC vector is
    // a truncated CRC claim.
    let data = streams31(false, Some(&[0x0a, 0x01]));
    assert!(
        warn31("x.7z", &data, &["crc", "substream", "truncated"]),
        "7z missing substream crc probed clean: {:?}",
        probe_archive("x.7z", &data).warnings
    );
    // Two substreams need two CRCs even when the folder
    // CRC is defined; one supplied CRC is short.
    let mut body = vec![0x0d, 0x02, 0x09, 0x02, 0x0a, 0x01];
    body.extend_from_slice(&crate::strict::crc32(b"he").to_le_bytes());
    let data = streams31(true, Some(&body));
    assert!(
        warn31("x.7z", &data, &["crc", "substream", "truncated"]),
        "7z short substream crc vector probed clean: {:?}",
        probe_archive("x.7z", &data).warnings
    );
}

// ------------------------------------------------------------ names / folds

#[test]
fn proof31_compatibility_fold_era_and_circled_katakana() {
    for (spelled, plain) in [
        ("\u{337b}.txt", "\u{5e73}\u{6210}.txt"),
        ("\u{337c}.txt", "\u{662d}\u{548c}.txt"),
        ("\u{337d}.txt", "\u{5927}\u{6b63}.txt"),
        ("\u{337e}.txt", "\u{660e}\u{6cbb}.txt"),
        ("\u{32ff}.txt", "\u{4ee4}\u{548c}.txt"),
        ("\u{32d0}.txt", "\u{30a2}.txt"),
        ("\u{32d5}.txt", "\u{30ab}.txt"),
        ("\u{32e9}.txt", "\u{30cf}.txt"),
        ("\u{32fe}.txt", "\u{30f2}.txt"),
    ] {
        assert!(
            names_collide_windows(spelled, plain),
            "{spelled:?} / {plain:?} do not collide"
        );
    }
}

#[test]
fn proof31_windows_mac_linux_planting_names_more() {
    for name in [
        "ntuser.pol",
        "registry.pol",
        "thumbcache_idx.db",
        "gdipfontcachev1.dat",
        "bootsect.bak",
        "$winre_backup_partition.marker",
        ".trash-1000/evil.txt",
        "lost+found/evil.txt",
    ] {
        assert_ne!(
            classify_entry_name(name),
            NameClass::Safe,
            "{name:?} classified safe"
        );
    }
}

#[test]
fn proof31_nested_archive_more_extensions() {
    for name in [
        "inner.mst",
        "inner.kar",
        "inner.iwd",
        "inner.sga",
        "inner.bsa",
        "inner.ba2",
        "inner.litemod",
        "inner.mcpack",
        "inner.mcaddon",
        "inner.mcworld",
        "inner.xltm",
        "inner.potm",
        "inner.ppsm",
        "inner.vstx",
        "inner.vssx",
        "inner.vsdm",
        "inner.pst",
        "inner.ost",
        "inner.edb",
        "inner.nsf",
        "inner.fig",
        "inner.afdesign",
        "inner.afphoto",
        "inner.afpub",
        "inner.clip",
    ] {
        assert!(looks_like_nested_archive(name), "{name} not nested-archive");
    }
}

#[test]
fn proof31_split_volume_new_bases() {
    for name in [
        "a.mst.001",
        "a.mcpack.001",
        "a.mcworld.001",
        "a.fig.001",
        "a.pst.001",
        "a.bsa.001",
        "a.iwd.001",
        "a.xltm.001",
    ] {
        let split = detect_split_volume(name);
        assert!(
            split.as_ref().is_some_and(|s| s.index == Some(1)),
            "{name:?} split detection: {split:?}"
        );
    }
}

#[test]
fn proof31_link_target_more_handler_schemes() {
    for target in [
        "ms-teams:evil",
        "zoomus:evil",
        "anydesk:evil",
        "rustdesk:evil",
        "epicgames:evil",
        "battlenet:evil",
        "roblox:evil",
        "minecraft:evil",
        "venmo:evil",
        "paypal:evil",
        "metamask:evil",
        "intent:evil",
        "figma:evil",
        "raycast:evil",
        "windsurf:evil",
    ] {
        assert_eq!(
            classify_link_target("link", Some("symlink"), target),
            LinkEscape::Absolute,
            "link target {target:?} not judged absolute"
        );
    }
}

#[test]
fn proof31_converted_strips_new_archive_extensions() {
    for name in ["a.zip.mcpack", "a.tar.fig", "a.7z.pst", "a.zip.mst"] {
        let converted = converted_name(name, CreateSpec::default());
        assert_eq!(converted, "a-converted.zip", "converted name for {name:?}");
    }
}
