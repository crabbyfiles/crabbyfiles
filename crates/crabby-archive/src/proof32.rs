//! Proof/depth round 32: hostile/false-ready shapes rounds
//! 1-31 did not reach, including the round-31 candidates
//! (RAR5 quick-open/recovery/comment service-data contents,
//! RAR4 old-header contents, ISO Joliet subdirectory walk,
//! boot catalog section-entry counts against the catalog
//! sector, 7z SubStreamsInfo size vectors against folder
//! unpack sizes). Tests were written first against the
//! pre-fix behaviour; the seeded-fail count is recorded in
//! the round-32 commit/report.

use super::*;
use crate::analysis::looks_like_nested_archive;
use crate::probe::{detect_split_volume, probe_archive};
use crate::strict::{classify_entry_name, names_collide_windows, NameClass};

fn warn32(file: &str, data: &[u8], needles: &[&str]) -> bool {
    probe_archive(file, data)
        .warnings
        .iter()
        .any(|w| needles.iter().any(|n| w.to_lowercase().contains(n)))
}

// ------------------------------------------------------------ RAR5

fn vint32(out: &mut Vec<u8>, mut value: u64) {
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
fn rar5_block32(header_type: u64, fields: &[u8], extra: &[u8], data: &[u8]) -> Vec<u8> {
    let mut flags: u64 = 0;
    if !extra.is_empty() {
        flags |= 0x0001;
    }
    if !data.is_empty() {
        flags |= 0x0002;
    }
    let mut content = Vec::new();
    vint32(&mut content, header_type);
    vint32(&mut content, flags);
    if !extra.is_empty() {
        vint32(&mut content, extra.len() as u64);
    }
    if !data.is_empty() {
        vint32(&mut content, data.len() as u64);
    }
    content.extend_from_slice(fields);
    content.extend_from_slice(extra);
    let mut header = Vec::new();
    vint32(&mut header, content.len() as u64);
    header.extend_from_slice(&content);
    let crc = crate::strict::crc32(&header);
    let mut out = crc.to_le_bytes().to_vec();
    out.extend_from_slice(&header);
    out.extend_from_slice(data);
    out
}
fn rar5_32(blocks: Vec<Vec<u8>>) -> Vec<u8> {
    let mut out = b"Rar!\x1a\x07\x01\x00".to_vec();
    for b in blocks {
        out.extend_from_slice(&b);
    }
    out
}
fn rar5_extra32(record_type: u64, payload: &[u8]) -> Vec<u8> {
    let mut body = Vec::new();
    vint32(&mut body, record_type);
    body.extend_from_slice(payload);
    let mut out = Vec::new();
    vint32(&mut out, body.len() as u64);
    out.extend_from_slice(&body);
    out
}
fn rar5_fields32(file_flags: u64, unpacked: u64, name: &[u8]) -> Vec<u8> {
    let mut fields = Vec::new();
    vint32(&mut fields, file_flags);
    vint32(&mut fields, unpacked);
    vint32(&mut fields, 0); // attributes
    vint32(&mut fields, 0); // compression (store)
    vint32(&mut fields, 1); // host OS
    vint32(&mut fields, name.len() as u64);
    fields.extend_from_slice(name);
    fields
}
fn rar5_main32() -> Vec<u8> {
    rar5_block32(1, &[0], &[], &[])
}
fn rar5_end32() -> Vec<u8> {
    rar5_block32(5, &[0], &[], &[])
}
fn rar5_service32(name: &[u8], data: &[u8]) -> Vec<u8> {
    rar5_block32(3, &rar5_fields32(0, data.len() as u64, name), &[], data)
}

#[test]
fn proof32_rar5_service_data_contents() {
    // A stored comment is UTF-8 text; quick-open, recovery,
    // and authenticity services with no data at all are
    // claims no reader can use.
    let data = rar5_32(vec![
        rar5_main32(),
        rar5_service32(b"CMT", &[0xff, 0xfe]),
        rar5_end32(),
    ]);
    assert!(
        warn32("x.rar", &data, &["comment service"]),
        "rar5 non-utf8 comment probed clean: {:?}",
        probe_archive("x.rar", &data).warnings
    );
    for (name, needle) in [
        (&b"QO"[..], "quick-open service"),
        (b"RR", "recovery service"),
        (b"AV", "authenticity service"),
    ] {
        let data = rar5_32(vec![rar5_main32(), rar5_service32(name, &[]), rar5_end32()]);
        assert!(
            warn32("x.rar", &data, &[needle]),
            "rar5 empty service {name:?} probed clean: {:?}",
            probe_archive("x.rar", &data).warnings
        );
    }
    // Agreeing service data is not flagged for its contents.
    let data = rar5_32(vec![
        rar5_main32(),
        rar5_service32(b"CMT", b"hi"),
        rar5_service32(b"QO", &[1, 2, 3]),
        rar5_end32(),
    ]);
    assert!(
        !warn32("x.rar", &data, &["comment service", "quick-open service"]),
        "rar5 agreeing service data flagged: {:?}",
        probe_archive("x.rar", &data).warnings
    );
}

#[test]
fn proof32_rar5_service_header_flags() {
    // Directory and split/unpacked-unknown file flags on a
    // service header: the service is neither a directory
    // nor a volume-split file.
    let dir = rar5_block32(3, &rar5_fields32(0x01, 0, b"QO"), &[], &[1]);
    let data = rar5_32(vec![rar5_main32(), dir, rar5_end32()]);
    assert!(
        warn32("x.rar", &data, &["service header directory"]),
        "rar5 directory service probed clean: {:?}",
        probe_archive("x.rar", &data).warnings
    );
    let split = rar5_block32(3, &rar5_fields32(0x08, 5, b"CMT"), &[], b"hello");
    let data = rar5_32(vec![rar5_main32(), split, rar5_end32()]);
    assert!(
        warn32("x.rar", &data, &["service header split"]),
        "rar5 split service probed clean: {:?}",
        probe_archive("x.rar", &data).warnings
    );
}

#[test]
fn proof32_rar5_service_header_file_records() {
    // Redirection (5), version (4), and owner (6) extra
    // records describe a file, not a service header.
    for (record, payload) in [(5u64, vec![1, 0, 1, b'x']), (4, vec![1, 3]), (6, vec![0])] {
        let service = rar5_block32(
            3,
            &rar5_fields32(0, 1, b"QO"),
            &rar5_extra32(record, &payload),
            &[1],
        );
        let data = rar5_32(vec![rar5_main32(), service, rar5_end32()]);
        assert!(
            warn32("x.rar", &data, &["service header carries"]),
            "rar5 service record {record} probed clean: {:?}",
            probe_archive("x.rar", &data).warnings
        );
    }
    // The same redirection record on a file header is fine.
    let file = rar5_block32(
        2,
        &rar5_fields32(0, 1, b"a.txt"),
        &rar5_extra32(5, &[1, 0, 1, b'x']),
        &[1],
    );
    let data = rar5_32(vec![rar5_main32(), file, rar5_end32()]);
    assert!(
        !warn32("x.rar", &data, &["service header carries"]),
        "rar5 file redirection flagged as service: {:?}",
        probe_archive("x.rar", &data).warnings
    );
}

// ------------------------------------------------------------ RAR4

fn rar4_block32(header_type: u8, flags: u16, fields: &[u8], data: &[u8]) -> Vec<u8> {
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
fn rar4_main32(flags: u16) -> Vec<u8> {
    rar4_block32(0x73, flags, &[0; 6], &[])
}
fn rar4_end32() -> Vec<u8> {
    rar4_block32(0x7b, 0, &[], &[])
}
fn rar4_comment32(comment: &[u8]) -> Vec<u8> {
    let mut fields = Vec::new();
    fields.extend_from_slice(&(comment.len() as u32).to_le_bytes());
    fields.extend_from_slice(&(comment.len() as u16).to_le_bytes());
    fields.push(29);
    fields.push(0x30);
    let crc = (crate::strict::crc32(comment) & 0xffff) as u16;
    fields.extend_from_slice(&crc.to_le_bytes());
    rar4_block32(0x75, 0x8000, &fields, comment)
}
fn rar4_32(blocks: Vec<Vec<u8>>) -> Vec<u8> {
    let mut out = b"Rar!\x1a\x07\x00".to_vec();
    for b in blocks {
        out.extend_from_slice(&b);
    }
    out
}

#[test]
fn proof32_rar4_duplicate_old_headers() {
    // Two comment / authenticity / recovery / sign headers:
    // readers split on which one counts, like services.
    let av = || rar4_block32(0x76, 0x8000, &1u32.to_le_bytes(), &[1]);
    let sign = || rar4_block32(0x79, 0x8000, &1u32.to_le_bytes(), &[1]);
    let recovery = || {
        let mut fields = Vec::new();
        fields.extend_from_slice(&512u32.to_le_bytes());
        fields.extend_from_slice(&1u16.to_le_bytes());
        fields.extend_from_slice(&1u16.to_le_bytes());
        rar4_block32(0x78, 0x8000, &fields, &[0; 512])
    };
    for (blocks, needle) in [
        (
            vec![rar4_comment32(b"hi"), rar4_comment32(b"yo")],
            "duplicate comment",
        ),
        (vec![av(), av()], "duplicate authenticity"),
        (vec![recovery(), recovery()], "duplicate recovery"),
        (vec![sign(), sign()], "duplicate sign"),
    ] {
        let mut all = vec![rar4_main32(0)];
        all.extend(blocks);
        all.push(rar4_end32());
        let data = rar4_32(all);
        assert!(
            warn32("x.rar", &data, &[needle]),
            "rar4 {needle} probed clean: {:?}",
            probe_archive("x.rar", &data).warnings
        );
    }
}

#[test]
fn proof32_rar4_comment_shape_and_main_claim() {
    // Comment header is an exact shape; reserved flag bits
    // and trailing header bytes are unaccounted. A main
    // header claiming a comment (0x0002) with none present
    // is the AV/recovery claim lie for comments.
    let mut fields = Vec::new();
    fields.extend_from_slice(&2u32.to_le_bytes());
    fields.extend_from_slice(&2u16.to_le_bytes());
    fields.push(29);
    fields.push(0x30);
    let crc = (crate::strict::crc32(b"hi") & 0xffff) as u16;
    fields.extend_from_slice(&crc.to_le_bytes());
    fields.push(9);
    let data = rar4_32(vec![
        rar4_main32(0),
        rar4_block32(0x75, 0x8000, &fields, b"hi"),
        rar4_end32(),
    ]);
    assert!(
        warn32("x.rar", &data, &["comment header"]),
        "rar4 oversized comment header probed clean: {:?}",
        probe_archive("x.rar", &data).warnings
    );
    let data = rar4_32(vec![
        rar4_main32(0),
        rar4_block32(0x75, 0x8001, &fields[..10], b"hi"),
        rar4_end32(),
    ]);
    assert!(
        warn32("x.rar", &data, &["comment header"]),
        "rar4 comment reserved flags probed clean: {:?}",
        probe_archive("x.rar", &data).warnings
    );
    let data = rar4_32(vec![rar4_main32(0x0002), rar4_end32()]);
    assert!(
        warn32("x.rar", &data, &["claims a comment"]),
        "rar4 claimed comment missing probed clean: {:?}",
        probe_archive("x.rar", &data).warnings
    );
    let data = rar4_32(vec![
        rar4_main32(0x0002),
        rar4_comment32(b"hi"),
        rar4_end32(),
    ]);
    assert!(
        !warn32("x.rar", &data, &["claims a comment", "comment header"]),
        "rar4 agreeing comment flagged: {:?}",
        probe_archive("x.rar", &data).warnings
    );
}

fn rar4_service32(
    pack: u32,
    unpacked: u32,
    crc: u32,
    unp_ver: u8,
    name: &[u8],
    name_size: u16,
    tail: &[u8],
    data: &[u8],
) -> Vec<u8> {
    let mut fields = Vec::new();
    fields.extend_from_slice(&pack.to_le_bytes());
    fields.extend_from_slice(&unpacked.to_le_bytes());
    fields.push(2); // host OS
    fields.extend_from_slice(&crc.to_le_bytes());
    fields.extend_from_slice(&0u32.to_le_bytes()); // time
    fields.push(unp_ver);
    fields.push(0x30); // method store
    fields.extend_from_slice(&name_size.to_le_bytes());
    fields.extend_from_slice(&0u32.to_le_bytes()); // attributes
    fields.extend_from_slice(name);
    fields.extend_from_slice(tail);
    rar4_block32(0x7a, 0x8000, &fields, data)
}

#[test]
fn proof32_rar4_service_header_fields() {
    // Service headers are file-shaped: name size past the
    // header, unknown unpack version, stored size lie,
    // stored CRC lie, and header fill after the name were
    // all silent for services.
    let hello_crc = crate::strict::crc32(b"hello");
    let cases = [
        rar4_service32(5, 5, hello_crc, 29, b"CMT", 99, &[], b"hello"),
        rar4_service32(5, 5, hello_crc, 99, b"CMT", 3, &[], b"hello"),
        rar4_service32(3, 5, 0, 29, b"CMT", 3, &[], b"hel"),
        rar4_service32(5, 5, 0, 29, b"CMT", 3, &[], b"hello"),
        rar4_service32(5, 5, hello_crc, 29, b"CMT", 3, &[9, 9], b"hello"),
    ];
    for service in cases {
        let data = rar4_32(vec![rar4_main32(0), service, rar4_end32()]);
        assert!(
            warn32("x.rar", &data, &["service header"]),
            "rar4 service field lie probed clean: {:?}",
            probe_archive("x.rar", &data).warnings
        );
    }
    let data = rar4_32(vec![
        rar4_main32(0),
        rar4_service32(5, 5, hello_crc, 29, b"CMT", 3, &[], b"hello"),
        rar4_end32(),
    ]);
    assert!(
        !warn32("x.rar", &data, &["service header"]),
        "rar4 agreeing service flagged: {:?}",
        probe_archive("x.rar", &data).warnings
    );
}

#[test]
fn proof32_rar4_subblock_subtype_and_empty_old_data() {
    // Subblock subtypes are the assigned EA/owner/ACL/stream
    // values; authenticity and sign headers with no data
    // authenticate nothing.
    for subtype in [0x0000u16, 0xffff] {
        let mut fields = Vec::new();
        fields.extend_from_slice(&1u32.to_le_bytes());
        fields.extend_from_slice(&subtype.to_le_bytes());
        fields.push(0);
        let data = rar4_32(vec![
            rar4_main32(0),
            rar4_block32(0x77, 0x8000, &fields, &[1]),
            rar4_end32(),
        ]);
        assert!(
            warn32("x.rar", &data, &["subblock subtype"]),
            "rar4 subblock subtype {subtype:#x} probed clean: {:?}",
            probe_archive("x.rar", &data).warnings
        );
    }
    for (header_type, needle) in [(0x76u8, "authenticity header"), (0x79, "sign header")] {
        let data = rar4_32(vec![
            rar4_main32(0),
            rar4_block32(header_type, 0x8000, &0u32.to_le_bytes(), &[]),
            rar4_end32(),
        ]);
        assert!(
            warn32("x.rar", &data, &[needle]),
            "rar4 empty {needle} probed clean: {:?}",
            probe_archive("x.rar", &data).warnings
        );
    }
    let mut fields = Vec::new();
    fields.extend_from_slice(&1u32.to_le_bytes());
    fields.extend_from_slice(&0x0100u16.to_le_bytes());
    fields.push(0);
    let data = rar4_32(vec![
        rar4_main32(0),
        rar4_block32(0x77, 0x8000, &fields, &[1]),
        rar4_end32(),
    ]);
    assert!(
        !warn32("x.rar", &data, &["subblock subtype"]),
        "rar4 known subblock subtype flagged: {:?}",
        probe_archive("x.rar", &data).warnings
    );
}

// ------------------------------------------------------------ ISO

fn iso32(sectors: usize, mutate: &dyn Fn(&mut Vec<u8>, usize)) -> Vec<u8> {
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
fn boot32(data: &mut [u8], desc_sector: usize, cat_sector: usize, load_sector: u32) {
    let desc = desc_sector * 2048;
    data[desc] = 0;
    data[desc + 1..desc + 6].copy_from_slice(b"CD001");
    data[desc + 6] = 1;
    data[desc + 7..desc + 39].copy_from_slice(b"EL TORITO SPECIFICATION\0\0\0\0\0\0\0\0\0");
    data[desc + 71..desc + 75].copy_from_slice(&(cat_sector as u32).to_le_bytes());
    let cat = cat_sector * 2048;
    data[cat] = 1;
    data[cat + 30] = 0x55;
    data[cat + 31] = 0xaa;
    let sum: u32 = (0..16)
        .map(|i| u16::from_le_bytes([data[cat + i * 2], data[cat + i * 2 + 1]]) as u32)
        .sum();
    let fix = (0u32.wrapping_sub(sum) & 0xffff) as u16;
    data[cat + 28..cat + 30].copy_from_slice(&fix.to_le_bytes());
    let init = cat + 32;
    data[init] = 0x88;
    data[init + 6..init + 8].copy_from_slice(&4u16.to_le_bytes());
    data[init + 8..init + 12].copy_from_slice(&load_sector.to_le_bytes());
}
fn boot_section32(data: &mut [u8], head: usize, header_id: u8) {
    data[head] = header_id;
    data[head + 1] = 0xef;
    data[head + 4..head + 8].copy_from_slice(b"UEFI");
    data[head + 30] = 0x55;
    data[head + 31] = 0xaa;
    let sum: u32 = (0..16)
        .map(|i| u16::from_le_bytes([data[head + i * 2], data[head + i * 2 + 1]]) as u32)
        .sum();
    let fix = (0u32.wrapping_sub(sum) & 0xffff) as u16;
    data[head + 28..head + 30].copy_from_slice(&fix.to_le_bytes());
}
fn boot_entry32(data: &mut [u8], at: usize, load_sector: u32) {
    data[at] = 0x88;
    data[at + 6..at + 8].copy_from_slice(&4u16.to_le_bytes());
    data[at + 8..at + 12].copy_from_slice(&load_sector.to_le_bytes());
}

#[test]
fn proof32_iso_boot_catalog_structure() {
    // Section entries need a section header, a 0x91 header
    // needs a final 0x90 section, a section header needs
    // entries, and the catalog needs its zero terminator
    // inside the catalog sector.
    let data = iso32(23, &|data, _at| {
        boot32(data, 19, 20, 21);
        boot_entry32(data, 20 * 2048 + 64, 21);
    });
    assert!(
        warn32("x.iso", &data, &["boot catalog", "boot section"]),
        "iso boot entry before section header probed clean: {:?}",
        probe_archive("x.iso", &data).warnings
    );
    let data = iso32(23, &|data, _at| {
        boot32(data, 19, 20, 21);
        boot_section32(data, 20 * 2048 + 64, 0x91);
        boot_entry32(data, 20 * 2048 + 96, 21);
    });
    assert!(
        warn32("x.iso", &data, &["boot catalog", "boot section"]),
        "iso boot 0x91 without final section probed clean: {:?}",
        probe_archive("x.iso", &data).warnings
    );
    let data = iso32(23, &|data, _at| {
        boot32(data, 19, 20, 21);
        boot_section32(data, 20 * 2048 + 64, 0x90);
    });
    assert!(
        warn32("x.iso", &data, &["boot catalog", "boot section"]),
        "iso boot section without entries probed clean: {:?}",
        probe_archive("x.iso", &data).warnings
    );
    let data = iso32(23, &|data, _at| {
        boot32(data, 19, 20, 21);
        boot_section32(data, 20 * 2048 + 64, 0x90);
        let mut at = 20 * 2048 + 96;
        while at + 32 <= 21 * 2048 {
            boot_entry32(data, at, 21);
            at += 32;
        }
    });
    assert!(
        warn32("x.iso", &data, &["boot catalog"]),
        "iso boot catalog without terminator probed clean: {:?}",
        probe_archive("x.iso", &data).warnings
    );
    let data = iso32(23, &|data, _at| {
        boot32(data, 19, 20, 21);
        boot_section32(data, 20 * 2048 + 64, 0x90);
        boot_entry32(data, 20 * 2048 + 96, 21);
    });
    assert!(
        !warn32("x.iso", &data, &["boot catalog", "boot section"]),
        "iso agreeing boot catalog flagged: {:?}",
        probe_archive("x.iso", &data).warnings
    );
}

#[test]
fn proof32_iso_boot_entry_load_extent_and_unused() {
    // The load size (512-byte virtual sectors) from the
    // load LBA must stay inside the volume; unused boot
    // entry / validation reserved bytes are zero.
    let data = iso32(23, &|data, _at| {
        boot32(data, 19, 20, 21);
        data[20 * 2048 + 38..20 * 2048 + 40].copy_from_slice(&0xffffu16.to_le_bytes());
    });
    assert!(
        warn32("x.iso", &data, &["boot catalog", "boot entry"]),
        "iso boot load extent past volume probed clean: {:?}",
        probe_archive("x.iso", &data).warnings
    );
    let data = iso32(23, &|data, _at| {
        boot32(data, 19, 20, 21);
        boot_section32(data, 20 * 2048 + 64, 0x90);
        boot_entry32(data, 20 * 2048 + 96, 21);
        data[20 * 2048 + 102..20 * 2048 + 104].copy_from_slice(&0xffffu16.to_le_bytes());
    });
    assert!(
        warn32(
            "x.iso",
            &data,
            &["boot catalog", "boot entry", "boot section"]
        ),
        "iso boot section load extent past volume probed clean: {:?}",
        probe_archive("x.iso", &data).warnings
    );
    let data = iso32(23, &|data, _at| {
        boot32(data, 19, 20, 21);
        data[20 * 2048 + 52] = 9;
    });
    assert!(
        warn32("x.iso", &data, &["boot catalog", "boot entry"]),
        "iso boot entry unused bytes probed clean: {:?}",
        probe_archive("x.iso", &data).warnings
    );
    let data = iso32(23, &|data, _at| {
        boot32(data, 19, 20, 21);
        let cat = 20 * 2048;
        data[cat + 2] = 9;
        data[cat + 28..cat + 30].copy_from_slice(&0u16.to_le_bytes());
        let sum: u32 = (0..16)
            .map(|i| u16::from_le_bytes([data[cat + i * 2], data[cat + i * 2 + 1]]) as u32)
            .sum();
        let fix = (0u32.wrapping_sub(sum) & 0xffff) as u16;
        data[cat + 28..cat + 30].copy_from_slice(&fix.to_le_bytes());
    });
    assert!(
        warn32("x.iso", &data, &["boot catalog"]),
        "iso boot validation reserved bytes probed clean: {:?}",
        probe_archive("x.iso", &data).warnings
    );
}

fn supp32(data: &mut [u8], sectors: u32, root_extent: u32) {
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
    data[desc + 132..desc + 136].copy_from_slice(&10u32.to_le_bytes());
    data[desc + 136..desc + 140].copy_from_slice(&10u32.to_be_bytes());
    data[desc + 140..desc + 144].copy_from_slice(&17u32.to_le_bytes());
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
fn iso_record32(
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
fn ucs2_32(text: &str) -> Vec<u8> {
    text.encode_utf16().flat_map(|u| u.to_be_bytes()).collect()
}
/// Joliet root at sector 21 with a SUB directory at 22
/// holding A.TXT at 23; `extra` appends to the subdir.
fn joliet_tree32(data: &mut [u8], extra: &dyn Fn(&mut [u8], usize)) {
    supp32(data, 25, 21);
    // Joliet path table at sector 20 naming root and SUB
    // (round 33 judges table/tree agreement below the
    // root; the fixture originally pointed at the primary
    // table, which names neither).
    let desc = 19 * 2048;
    data[desc + 132..desc + 136].copy_from_slice(&24u32.to_le_bytes());
    data[desc + 136..desc + 140].copy_from_slice(&24u32.to_be_bytes());
    data[desc + 140..desc + 144].copy_from_slice(&20u32.to_le_bytes());
    let table = 20 * 2048;
    data[table] = 1;
    data[table + 2..table + 6].copy_from_slice(&21u32.to_le_bytes());
    data[table + 6..table + 8].copy_from_slice(&1u16.to_le_bytes());
    let second = table + 10;
    data[second] = 6;
    data[second + 2..second + 6].copy_from_slice(&22u32.to_le_bytes());
    data[second + 6..second + 8].copy_from_slice(&1u16.to_le_bytes());
    data[second + 8..second + 14].copy_from_slice(&ucs2_32("SUB"));
    let mut at = 21 * 2048;
    at += iso_record32(data, at, 21, 2048, 2, &[0]);
    at += iso_record32(data, at, 21, 2048, 2, &[1]);
    iso_record32(data, at, 22, 2048, 2, &ucs2_32("SUB"));
    let mut at = 22 * 2048;
    at += iso_record32(data, at, 22, 2048, 2, &[0]);
    at += iso_record32(data, at, 21, 2048, 2, &[1]);
    at += iso_record32(data, at, 23, 5, 0, &ucs2_32("A.TXT"));
    extra(data, at);
}

#[test]
fn proof32_iso_joliet_subdirectory_walk() {
    let data = iso32(25, &|data, _at| joliet_tree32(data, &|_, _| {}));
    assert!(
        !warn32("x.iso", &data, &["joliet"]),
        "iso valid joliet tree flagged: {:?}",
        probe_archive("x.iso", &data).warnings
    );
    for extra in [
        &(|data: &mut [u8], at: usize| {
            iso_record32(data, at, 23, 5, 0, &ucs2_32("A.TXT"));
        }) as &dyn Fn(&mut [u8], usize),
        &(|data: &mut [u8], at: usize| {
            iso_record32(data, at, 23, 5, 0, b"B.TXT");
        }),
        &(|data: &mut [u8], at: usize| {
            iso_record32(data, at, 999, 5, 0, &ucs2_32("B.TXT"));
        }),
    ] {
        let data = iso32(25, &|data, _at| joliet_tree32(data, extra));
        assert!(
            warn32("x.iso", &data, &["joliet"]),
            "iso joliet subdirectory lie probed clean: {:?}",
            probe_archive("x.iso", &data).warnings
        );
    }
}

#[test]
fn proof32_iso_joliet_dot_extents_and_cycle() {
    // Dot names the directory itself, dot-dot its parent;
    // a subdirectory extent naming an ancestor is a cycle
    // no tree walk terminates on.
    let set_extent = |data: &mut [u8], at: usize, extent: u32| {
        data[at + 2..at + 6].copy_from_slice(&extent.to_le_bytes());
        data[at + 6..at + 10].copy_from_slice(&extent.to_be_bytes());
    };
    for mutate in [
        &(|data: &mut [u8]| set_extent(data, 21 * 2048, 22)) as &dyn Fn(&mut [u8]),
        &(|data: &mut [u8]| set_extent(data, 22 * 2048, 23)),
        &(|data: &mut [u8]| set_extent(data, 22 * 2048 + 34, 23)),
        &(|data: &mut [u8]| set_extent(data, 21 * 2048 + 68, 21)),
    ] {
        let data = iso32(25, &|data, _at| {
            joliet_tree32(data, &|_, _| {});
            mutate(data);
        });
        assert!(
            warn32("x.iso", &data, &["joliet"]),
            "iso joliet dot/cycle lie probed clean: {:?}",
            probe_archive("x.iso", &data).warnings
        );
    }
}

// ------------------------------------------------------------ 7z

fn sevenzip32(packed: &[u8], next: &[u8]) -> Vec<u8> {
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
/// One folder: PackInfo (optional packed CRC), UnpackInfo
/// with the given coder descriptor bytes / unpack size /
/// optional folder CRC, optional SubStreamsInfo body, then
/// FilesInfo for `names`.
#[allow(clippy::too_many_arguments)]
fn streams32(
    pack_crc: Option<u32>,
    coders: &[u8],
    unpack: u8,
    folder_crc: Option<u32>,
    substreams: Option<&[u8]>,
    names: &[&str],
) -> Vec<u8> {
    let mut next = vec![0x01, 0x04, 0x06, 0x00, 0x01, 0x09, 0x05];
    if let Some(crc) = pack_crc {
        next.push(0x0a);
        next.push(0x01);
        next.extend_from_slice(&crc.to_le_bytes());
    }
    next.push(0x00);
    next.extend_from_slice(&[0x07, 0x0b, 0x01, 0x00]);
    next.extend_from_slice(coders);
    next.extend_from_slice(&[0x0c, unpack]);
    if let Some(crc) = folder_crc {
        next.push(0x0a);
        next.push(0x01);
        next.extend_from_slice(&crc.to_le_bytes());
    }
    next.push(0x00);
    if let Some(body) = substreams {
        next.push(0x08);
        next.extend_from_slice(body);
        next.push(0x00);
    }
    next.push(0x00);
    next.push(0x05);
    next.push(names.len() as u8);
    next.push(0x11);
    let mut name_body = vec![0u8];
    for name in names {
        for unit in name.encode_utf16() {
            name_body.extend_from_slice(&unit.to_le_bytes());
        }
        name_body.extend_from_slice(&[0, 0]);
    }
    next.push(name_body.len() as u8);
    next.extend_from_slice(&name_body);
    next.push(0x00);
    next.push(0x00);
    sevenzip32(b"hello", &next)
}
const COPY32: &[u8] = &[0x01, 0x01, 0x00, 0x05];

#[test]
fn proof32_sevenzip_size_preserving_folder_sizes() {
    // A Copy (or BCJ-only) folder cannot change size: the
    // packed and unpack sizes are the same bytes.
    for coders in [COPY32, &[0x01, 0x04, 0x03, 0x03, 0x01, 0x03, 0x05][..]] {
        let data = streams32(None, coders, 6, None, None, &["a"]);
        assert!(
            warn32("x.7z", &data, &["size-preserving", "copy folder"]),
            "7z size-preserving size lie probed clean: {:?}",
            probe_archive("x.7z", &data).warnings
        );
    }
    let data = streams32(None, COPY32, 5, None, None, &["a"]);
    assert!(
        !warn32("x.7z", &data, &["size-preserving", "copy folder"]),
        "7z agreeing copy folder flagged: {:?}",
        probe_archive("x.7z", &data).warnings
    );
}

#[test]
fn proof32_sevenzip_substream_sizes_required() {
    // Two substreams in one folder with no kSize vector:
    // the file boundary inside the folder is undeclared.
    let mut body = vec![0x0d, 0x02, 0x0a, 0x01];
    body.extend_from_slice(&crate::strict::crc32(b"he").to_le_bytes());
    body.extend_from_slice(&crate::strict::crc32(b"llo").to_le_bytes());
    let data = streams32(None, COPY32, 5, None, Some(&body), &["a", "b"]);
    assert!(
        warn32("x.7z", &data, &["substream sizes", "substream size"]),
        "7z substreams without sizes probed clean: {:?}",
        probe_archive("x.7z", &data).warnings
    );
    let mut body = vec![0x0d, 0x02, 0x09, 0x02, 0x0a, 0x01];
    body.extend_from_slice(&crate::strict::crc32(b"he").to_le_bytes());
    body.extend_from_slice(&crate::strict::crc32(b"llo").to_le_bytes());
    let data = streams32(None, COPY32, 5, None, Some(&body), &["a", "b"]);
    assert!(
        !warn32("x.7z", &data, &["substream sizes"]),
        "7z substreams with sizes flagged: {:?}",
        probe_archive("x.7z", &data).warnings
    );
}

#[test]
fn proof32_sevenzip_packed_and_folder_crc_verified() {
    // PackInfo CRCs cover the packed bytes; a Copy folder's
    // folder CRC covers the same bytes. Neither was ever
    // compared with the data present.
    let hello_crc = crate::strict::crc32(b"hello");
    let data = streams32(Some(0xdead_beef), COPY32, 5, None, None, &["a"]);
    assert!(
        warn32("x.7z", &data, &["packed crc", "packinfo crc"]),
        "7z packinfo crc lie probed clean: {:?}",
        probe_archive("x.7z", &data).warnings
    );
    let data = streams32(None, COPY32, 5, Some(0xdead_beef), None, &["a"]);
    assert!(
        warn32("x.7z", &data, &["folder crc"]),
        "7z folder crc lie probed clean: {:?}",
        probe_archive("x.7z", &data).warnings
    );
    let data = streams32(Some(hello_crc), COPY32, 5, Some(hello_crc), None, &["a"]);
    assert!(
        !warn32("x.7z", &data, &["crc"]),
        "7z agreeing crcs flagged: {:?}",
        probe_archive("x.7z", &data).warnings
    );
}

#[test]
fn proof32_sevenzip_substream_crc_verified() {
    // Substream CRCs of a Copy folder cover the packed
    // bytes sliced by the declared substream sizes.
    let mut body = vec![0x0d, 0x02, 0x09, 0x02, 0x0a, 0x01];
    body.extend_from_slice(&crate::strict::crc32(b"he").to_le_bytes());
    body.extend_from_slice(&0xdead_beefu32.to_le_bytes());
    let data = streams32(None, COPY32, 5, None, Some(&body), &["a", "b"]);
    assert!(
        warn32("x.7z", &data, &["substream crc"]),
        "7z substream crc lie probed clean: {:?}",
        probe_archive("x.7z", &data).warnings
    );
    let mut body = vec![0x0d, 0x02, 0x09, 0x02, 0x0a, 0x01];
    body.extend_from_slice(&crate::strict::crc32(b"he").to_le_bytes());
    body.extend_from_slice(&crate::strict::crc32(b"llo").to_le_bytes());
    let data = streams32(None, COPY32, 5, None, Some(&body), &["a", "b"]);
    assert!(
        !warn32("x.7z", &data, &["crc"]),
        "7z agreeing substream crcs flagged: {:?}",
        probe_archive("x.7z", &data).warnings
    );
}

// ------------------------------------------------------------ names / folds

#[test]
fn proof32_compatibility_fold_enclosed_ideographs() {
    for (spelled, plain) in [
        ("\u{1f201}.txt", "\u{30b3}\u{30b3}.txt"),
        ("\u{1f202}.txt", "\u{30b5}.txt"),
        ("\u{1f21a}.txt", "\u{7121}.txt"),
        ("\u{1f22f}.txt", "\u{6307}.txt"),
        ("\u{1f232}.txt", "\u{7981}.txt"),
        ("\u{1f233}.txt", "\u{7a7a}.txt"),
        ("\u{1f234}.txt", "\u{5408}.txt"),
        ("\u{1f235}.txt", "\u{6e80}.txt"),
        ("\u{1f236}.txt", "\u{6709}.txt"),
        ("\u{1f237}.txt", "\u{6708}.txt"),
        ("\u{1f238}.txt", "\u{7533}.txt"),
        ("\u{1f239}.txt", "\u{5272}.txt"),
        ("\u{1f23a}.txt", "\u{55b6}.txt"),
        ("\u{1f250}.txt", "\u{5f97}.txt"),
        ("\u{1f251}.txt", "\u{53ef}.txt"),
    ] {
        assert!(
            names_collide_windows(spelled, plain),
            "{spelled:?} / {plain:?} do not collide"
        );
    }
}

#[test]
fn proof32_windows_mac_linux_planting_names_more() {
    for name in [
        "._evil.txt",
        ".trash/evil.txt",
        "thumbcache.db",
        "amcache.hve",
        "srudb.dat",
        "webcachev01.dat",
        "activitiescache.db",
        "bootmgfw.efi",
        "bootx64.efi",
        "shimx64.efi",
        "wpsettings.dat",
        "bootstat.dat",
    ] {
        assert_ne!(
            classify_entry_name(name),
            NameClass::Safe,
            "{name:?} classified safe"
        );
    }
}

#[test]
fn proof32_nested_archive_more_extensions() {
    for name in [
        "inner.mhtml",
        "inner.mht",
        "inner.msg",
        "inner.one",
        "inner.onepkg",
        "inner.pub",
        "inner.accdb",
        "inner.mdb",
        "inner.oxt",
        "inner.thmx",
        "inner.deskthemepack",
        "inner.themepack",
        "inner.gadget",
        "inner.nbm",
        "inner.glb",
        "inner.upk",
        "inner.xlam",
        "inner.ppam",
    ] {
        assert!(looks_like_nested_archive(name), "{name} not nested-archive");
    }
}

#[test]
fn proof32_split_volume_new_bases() {
    for name in [
        "a.mhtml.001",
        "a.msg.001",
        "a.onepkg.001",
        "a.accdb.001",
        "a.oxt.001",
        "a.glb.001",
        "a.upk.001",
        "a.xlam.001",
    ] {
        let split = detect_split_volume(name);
        assert!(
            split.as_ref().is_some_and(|s| s.index == Some(1)),
            "{name:?} split detection: {split:?}"
        );
    }
}

#[test]
fn proof32_link_target_more_handler_schemes() {
    for target in [
        "sgnl:evil",
        "element:evil",
        "threema:evil",
        "brave:evil",
        "arc:evil",
        "opera:evil",
        "vivaldi:evil",
        "thunderbird:evil",
        "calshow:evil",
        "comgooglemaps:evil",
        "xbox:evil",
        "ms-screenclip:evil",
    ] {
        assert_eq!(
            classify_link_target("link", Some("symlink"), target),
            LinkEscape::Absolute,
            "link target {target:?} not judged absolute"
        );
    }
}

#[test]
fn proof32_converted_strips_new_archive_extensions() {
    for name in ["a.zip.mhtml", "a.tar.msg", "a.7z.onepkg", "a.zip.glb"] {
        let converted = converted_name(name, CreateSpec::default());
        assert_eq!(converted, "a-converted.zip", "converted name for {name:?}");
    }
}
