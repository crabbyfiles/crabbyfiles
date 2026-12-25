//! Proof/depth round 34: hostile/false-ready shapes rounds
//! 1-33 did not reach, including the round-33 candidates
//! (7z folder CRC verification for BCJ x86/ARMT/IA64 and
//! size-preserving coder chains, ISO primary
//! path-table/directory agreement below the root and
//! path-table-only directories, boot catalog bootability,
//! RAR5 quick-open service-data contents, RAR4 subblock
//! data contents per subtype). Tests were written first
//! against the pre-fix behaviour; the seeded-fail count is
//! recorded in the round-34 commit/report.

use super::*;
use crate::analysis::looks_like_nested_archive;
use crate::probe::{detect_split_volume, probe_archive};
use crate::strict::{classify_entry_name, names_collide_windows, NameClass};

fn warn34(file: &str, data: &[u8], needles: &[&str]) -> bool {
    probe_archive(file, data)
        .warnings
        .iter()
        .any(|w| needles.iter().any(|n| w.to_lowercase().contains(n)))
}

// ------------------------------------------------------------ RAR5

fn vint34(out: &mut Vec<u8>, mut value: u64) {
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
fn rar5_block34(header_type: u64, fields: &[u8], extra: &[u8], data: &[u8]) -> Vec<u8> {
    let mut flags: u64 = 0;
    if !extra.is_empty() {
        flags |= 0x0001;
    }
    if !data.is_empty() {
        flags |= 0x0002;
    }
    let mut content = Vec::new();
    vint34(&mut content, header_type);
    vint34(&mut content, flags);
    if !extra.is_empty() {
        vint34(&mut content, extra.len() as u64);
    }
    if !data.is_empty() {
        vint34(&mut content, data.len() as u64);
    }
    content.extend_from_slice(fields);
    content.extend_from_slice(extra);
    let mut header = Vec::new();
    vint34(&mut header, content.len() as u64);
    header.extend_from_slice(&content);
    let crc = crate::strict::crc32(&header);
    let mut out = crc.to_le_bytes().to_vec();
    out.extend_from_slice(&header);
    out.extend_from_slice(data);
    out
}
fn rar5_34(blocks: Vec<Vec<u8>>) -> Vec<u8> {
    let mut out = b"Rar!\x1a\x07\x01\x00".to_vec();
    for b in blocks {
        out.extend_from_slice(&b);
    }
    out
}
fn rar5_extra34(record_type: u64, payload: &[u8]) -> Vec<u8> {
    let mut body = Vec::new();
    vint34(&mut body, record_type);
    body.extend_from_slice(payload);
    let mut out = Vec::new();
    vint34(&mut out, body.len() as u64);
    out.extend_from_slice(&body);
    out
}
fn rar5_fields34(file_flags: u64, unpacked: u64, name: &[u8]) -> Vec<u8> {
    let mut fields = Vec::new();
    vint34(&mut fields, file_flags);
    vint34(&mut fields, unpacked);
    vint34(&mut fields, 0); // attributes
    vint34(&mut fields, 0); // compression (store)
    vint34(&mut fields, 1); // host OS
    vint34(&mut fields, name.len() as u64);
    fields.extend_from_slice(name);
    fields
}
fn rar5_main34() -> Vec<u8> {
    rar5_block34(1, &[0], &[], &[])
}
fn rar5_end34() -> Vec<u8> {
    rar5_block34(5, &[0], &[], &[])
}
/// One quick-open record: a vint size covering the record
/// body (header type, header flags, header fields), the
/// same shape as the block header it copies.
fn qo_record34(header_type: u64, flags: u64, fields: &[u8]) -> Vec<u8> {
    let mut body = Vec::new();
    vint34(&mut body, header_type);
    vint34(&mut body, flags);
    body.extend_from_slice(fields);
    let mut out = Vec::new();
    vint34(&mut out, body.len() as u64);
    out.extend_from_slice(&body);
    out
}
fn qo_good34() -> Vec<u8> {
    qo_record34(2, 0, &rar5_fields34(0, 1, b"a.txt"))
}
fn rar5_qo34(data: &[u8], extra: &[u8]) -> Vec<u8> {
    rar5_34(vec![
        rar5_main34(),
        rar5_block34(3, &rar5_fields34(0, data.len() as u64, b"QO"), extra, data),
        rar5_end34(),
    ])
}

#[test]
fn proof34_rar5_quick_open_record_contents() {
    // Stored quick-open data is a sequence of header-copy
    // records tiling the data area: a record overrunning
    // the area, an unknown header type, or reserved header
    // flags send quick-open readers to bytes that are not
    // the headers they claim to copy.
    for bad in [
        vec![1u8, 2, 3],
        qo_record34(9, 0, &rar5_fields34(0, 1, b"a.txt")),
        qo_record34(2, 0x80, &rar5_fields34(0, 1, b"a.txt")),
        {
            let mut v = qo_good34();
            v.push(4);
            v
        },
    ] {
        let data = rar5_qo34(&bad, &[]);
        assert!(
            warn34("x.rar", &data, &["quick-open"]),
            "rar5 quick-open contents {bad:02x?} probed clean: {:?}",
            probe_archive("x.rar", &data).warnings
        );
    }
    let data = rar5_qo34(&qo_good34(), &[]);
    assert!(
        !warn34("x.rar", &data, &["quick-open"]),
        "rar5 agreeing quick-open records flagged: {:?}",
        probe_archive("x.rar", &data).warnings
    );
}

#[test]
fn proof34_rar5_quick_open_service_data_record() {
    // The service-data extra record on a quick-open header
    // carries the same record sequence as its data area.
    let data = rar5_qo34(&qo_good34(), &rar5_extra34(7, &[1, 2, 3]));
    assert!(
        warn34("x.rar", &data, &["quick-open"]),
        "rar5 quick-open service-data record probed clean: {:?}",
        probe_archive("x.rar", &data).warnings
    );
    let data = rar5_qo34(&qo_good34(), &rar5_extra34(7, &qo_good34()));
    assert!(
        !warn34("x.rar", &data, &["quick-open"]),
        "rar5 agreeing quick-open service-data record flagged: {:?}",
        probe_archive("x.rar", &data).warnings
    );
}

// ------------------------------------------------------------ RAR4

fn rar4_block34(header_type: u8, flags: u16, fields: &[u8], data: &[u8]) -> Vec<u8> {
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
fn rar4_main34() -> Vec<u8> {
    rar4_block34(0x73, 0, &[0; 6], &[])
}
fn rar4_end34() -> Vec<u8> {
    rar4_block34(0x7b, 0, &[], &[])
}
fn rar4_34(blocks: Vec<Vec<u8>>) -> Vec<u8> {
    let mut out = b"Rar!\x1a\x07\x00".to_vec();
    for b in blocks {
        out.extend_from_slice(&b);
    }
    out
}
fn rar4_file34(name: &[u8]) -> Vec<u8> {
    let mut fields = Vec::new();
    fields.extend_from_slice(&1u32.to_le_bytes()); // pack size
    fields.extend_from_slice(&1u32.to_le_bytes()); // unpacked
    fields.push(2); // host OS
    fields.extend_from_slice(&crate::strict::crc32(&[1]).to_le_bytes());
    fields.extend_from_slice(&0u32.to_le_bytes()); // time
    fields.push(29); // unpack version
    fields.push(0x30); // method store
    fields.extend_from_slice(&(name.len() as u16).to_le_bytes());
    fields.extend_from_slice(&0u32.to_le_bytes()); // attributes
    fields.extend_from_slice(name);
    rar4_block34(0x74, 0x8000, &fields, &[1])
}
fn rar4_subblock34(subtype: u16, data: &[u8]) -> Vec<u8> {
    let mut fields = Vec::new();
    fields.extend_from_slice(&(data.len() as u32).to_le_bytes());
    fields.extend_from_slice(&subtype.to_le_bytes());
    fields.push(0);
    rar4_block34(0x77, 0x8000, &fields, data)
}

#[test]
fn proof34_rar4_subblock_owner_stream_contents() {
    // The owner subblock (0x0101) carries NUL-terminated
    // user/group names and the stream subblock (0x0103) a
    // NUL-terminated stream name before its data: an empty
    // or unterminated name describes no owner/stream.
    for (subtype, bad) in [
        (0x0101u16, &b"\0\0"[..]),
        (0x0101, b"user"),
        (0x0101, b"user\0"),
        (0x0103, b"\0data"),
        (0x0103, b"stream"),
    ] {
        let data = rar4_34(vec![
            rar4_main34(),
            rar4_file34(b"a.txt"),
            rar4_subblock34(subtype, bad),
            rar4_end34(),
        ]);
        assert!(
            warn34("x.rar", &data, &["subblock"]),
            "rar4 subblock {subtype:#06x} contents {bad:?} probed clean: {:?}",
            probe_archive("x.rar", &data).warnings
        );
    }
    for (subtype, good) in [
        (0x0101u16, &b"user\0group\0"[..]),
        (0x0103, b"stream\0data"),
    ] {
        let data = rar4_34(vec![
            rar4_main34(),
            rar4_file34(b"a.txt"),
            rar4_subblock34(subtype, good),
            rar4_end34(),
        ]);
        assert!(
            !warn34("x.rar", &data, &["subblock"]),
            "rar4 agreeing subblock {subtype:#06x} flagged: {:?}",
            probe_archive("x.rar", &data).warnings
        );
    }
}

// ------------------------------------------------------------ ISO

fn iso34(sectors: usize, mutate: &dyn Fn(&mut Vec<u8>, usize)) -> Vec<u8> {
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
fn iso_record34(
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
fn ucs2_34(text: &str) -> Vec<u8> {
    text.encode_utf16().flat_map(|u| u.to_be_bytes()).collect()
}
/// Primary root at sector 18 with a SUB directory at 21
/// holding A.TXT;1 at 23, and a type-L path table at
/// sector 17 naming root and SUB; `extra` appends to the
/// subdir, `pt` rewrites the path table/descriptor.
fn primary_tree34(data: &mut [u8], extra: &dyn Fn(&mut [u8], usize), pt: &dyn Fn(&mut [u8])) {
    let at = 16 * 2048;
    // Path table: root record (10 bytes) + SUB record
    // (8 + 3 + 1 padding = 12) = 22 bytes at sector 17.
    data[at + 132..at + 136].copy_from_slice(&22u32.to_le_bytes());
    data[at + 136..at + 140].copy_from_slice(&22u32.to_be_bytes());
    let table = 17 * 2048;
    let second = table + 10;
    data[second] = 3;
    data[second + 2..second + 6].copy_from_slice(&21u32.to_le_bytes());
    data[second + 6..second + 8].copy_from_slice(&1u16.to_le_bytes());
    data[second + 8..second + 11].copy_from_slice(b"SUB");
    pt(data);
    iso_record34(data, 18 * 2048 + 68, 21, 2048, 2, b"SUB");
    let mut at = 21 * 2048;
    at += iso_record34(data, at, 21, 2048, 2, &[0]);
    at += iso_record34(data, at, 18, 2048, 2, &[1]);
    at += iso_record34(data, at, 23, 5, 0, b"A.TXT;1");
    extra(data, at);
}
fn supp34(data: &mut [u8], sectors: u32, root_extent: u32) {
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
/// Joliet root at sector 21 with a SUB directory at 22
/// holding A.TXT at 23, and a Joliet path table at sector
/// 20 naming root and SUB; `pt` rewrites the path table.
fn joliet_tree34(data: &mut [u8], pt: &dyn Fn(&mut [u8])) {
    supp34(data, 25, 21);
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
    data[second + 8..second + 14].copy_from_slice(&ucs2_34("SUB"));
    pt(data);
    let mut at = 21 * 2048;
    at += iso_record34(data, at, 21, 2048, 2, &[0]);
    at += iso_record34(data, at, 21, 2048, 2, &[1]);
    iso_record34(data, at, 22, 2048, 2, &ucs2_34("SUB"));
    let mut at = 22 * 2048;
    at += iso_record34(data, at, 22, 2048, 2, &[0]);
    at += iso_record34(data, at, 21, 2048, 2, &[1]);
    iso_record34(data, at, 23, 5, 0, &ucs2_34("A.TXT"));
}
fn boot34(data: &mut [u8], desc_sector: usize, cat_sector: usize, load_sector: u32) {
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
    boot_fix34(data, cat);
    boot_entry34(data, cat + 32, load_sector);
}
fn boot_fix34(data: &mut [u8], head: usize) {
    data[head + 28..head + 30].copy_from_slice(&0u16.to_le_bytes());
    let sum: u32 = (0..16)
        .map(|i| u16::from_le_bytes([data[head + i * 2], data[head + i * 2 + 1]]) as u32)
        .sum();
    let fix = (0u32.wrapping_sub(sum) & 0xffff) as u16;
    data[head + 28..head + 30].copy_from_slice(&fix.to_le_bytes());
}
fn boot_section34(data: &mut [u8], head: usize, header_id: u8, platform: u8, id: &[u8]) {
    data[head] = header_id;
    data[head + 1] = platform;
    data[head + 4..head + 4 + id.len()].copy_from_slice(id);
    data[head + 30] = 0x55;
    data[head + 31] = 0xaa;
    boot_fix34(data, head);
}
fn boot_entry34(data: &mut [u8], at: usize, load_sector: u32) {
    data[at] = 0x88;
    data[at + 6..at + 8].copy_from_slice(&4u16.to_le_bytes());
    data[at + 8..at + 12].copy_from_slice(&load_sector.to_le_bytes());
}

#[test]
fn proof34_iso_primary_subdirectory_walk() {
    // Below the root, the primary tree was never walked:
    // a duplicate name, a dot-dot naming another directory,
    // or a broken multi-extent chain inside a subdirectory
    // probed as clean as the agreeing tree.
    let data = iso34(25, &|data, _at| primary_tree34(data, &|_, _| {}, &|_| {}));
    assert!(
        !warn34("x.iso", &data, &["iso"]),
        "iso agreeing primary tree flagged: {:?}",
        probe_archive("x.iso", &data).warnings
    );
    let data = iso34(25, &|data, _at| {
        primary_tree34(
            data,
            &|data, at| {
                iso_record34(data, at, 23, 5, 0, b"A.TXT;1");
            },
            &|_| {},
        )
    });
    assert!(
        warn34("x.iso", &data, &["duplicate"]),
        "iso primary subdirectory duplicate probed clean: {:?}",
        probe_archive("x.iso", &data).warnings
    );
    let data = iso34(25, &|data, _at| {
        primary_tree34(
            data,
            &|data, _at| {
                // Dot-dot record names the subdir itself,
                // not the root parent.
                let rec = 21 * 2048 + 34;
                data[rec + 2..rec + 6].copy_from_slice(&21u32.to_le_bytes());
                data[rec + 6..rec + 10].copy_from_slice(&21u32.to_be_bytes());
            },
            &|_| {},
        )
    });
    assert!(
        warn34("x.iso", &data, &["dot-dot"]),
        "iso primary subdirectory dot-dot lie probed clean: {:?}",
        probe_archive("x.iso", &data).warnings
    );
    for extra in [
        &(|data: &mut [u8], at: usize| {
            iso_record34(data, at, 23, 5, 0, b"B.TXT;1");
        }) as &dyn Fn(&mut [u8], usize),
        &(|_data: &mut [u8], _at: usize| {}),
    ] {
        let data = iso34(25, &|data, _at| {
            primary_tree34(data, extra, &|_| {});
            // A.TXT;1 record sits after the dot records.
            data[21 * 2048 + 68 + 25] = 0x80;
        });
        assert!(
            warn34("x.iso", &data, &["multi-extent"]),
            "iso primary subdirectory multi-extent lie probed clean: {:?}",
            probe_archive("x.iso", &data).warnings
        );
    }
}

#[test]
fn proof34_iso_primary_path_table_agreement() {
    // The primary type-L path table and the directory tree
    // describe the same directories below the root, like
    // the Joliet pair judged in round 33.
    for pt in [
        // Table shrinks to the root record only: SUB is
        // in the tree but not the table.
        &(|data: &mut [u8]| {
            let at = 16 * 2048;
            data[at + 132..at + 136].copy_from_slice(&10u32.to_le_bytes());
            data[at + 136..at + 140].copy_from_slice(&10u32.to_be_bytes());
        }) as &dyn Fn(&mut [u8]),
        // SUB extent in the table names the file sector.
        &(|data: &mut [u8]| {
            data[17 * 2048 + 12..17 * 2048 + 16].copy_from_slice(&23u32.to_le_bytes());
        }),
        // SUB parent index names SUB itself.
        &(|data: &mut [u8]| {
            data[17 * 2048 + 16..17 * 2048 + 18].copy_from_slice(&2u16.to_le_bytes());
        }),
    ] {
        let data = iso34(25, &|data, _at| primary_tree34(data, &|_, _| {}, pt));
        assert!(
            warn34("x.iso", &data, &["path table"]),
            "iso primary table/tree disagreement probed clean: {:?}",
            probe_archive("x.iso", &data).warnings
        );
    }
}

#[test]
fn proof34_iso_primary_path_table_only_directory() {
    // A path-table record naming a directory the tree does
    // not carry sends table readers to a directory tree
    // readers never see.
    let data = iso34(25, &|data, _at| {
        primary_tree34(data, &|_, _| {}, &|data| {
            let at = 16 * 2048;
            data[at + 132..at + 136].copy_from_slice(&36u32.to_le_bytes());
            data[at + 136..at + 140].copy_from_slice(&36u32.to_be_bytes());
            let ghost = 17 * 2048 + 22;
            data[ghost] = 5;
            data[ghost + 2..ghost + 6].copy_from_slice(&22u32.to_le_bytes());
            data[ghost + 6..ghost + 8].copy_from_slice(&1u16.to_le_bytes());
            data[ghost + 8..ghost + 13].copy_from_slice(b"GHOST");
        })
    });
    assert!(
        warn34("x.iso", &data, &["path table"]),
        "iso primary path-table-only directory probed clean: {:?}",
        probe_archive("x.iso", &data).warnings
    );
}

#[test]
fn proof34_iso_joliet_path_table_only_directory() {
    // The Joliet agreement judged in round 33 was
    // one-directional; a Joliet table-only directory is
    // the same split in the other direction.
    let data = iso34(25, &|data, _at| {
        joliet_tree34(data, &|data| {
            let desc = 19 * 2048;
            data[desc + 132..desc + 136].copy_from_slice(&42u32.to_le_bytes());
            data[desc + 136..desc + 140].copy_from_slice(&42u32.to_be_bytes());
            let ghost = 20 * 2048 + 24;
            data[ghost] = 10;
            data[ghost + 2..ghost + 6].copy_from_slice(&23u32.to_le_bytes());
            data[ghost + 6..ghost + 8].copy_from_slice(&1u16.to_le_bytes());
            data[ghost + 8..ghost + 18].copy_from_slice(&ucs2_34("GHOST"));
        })
    });
    assert!(
        warn34("x.iso", &data, &["joliet path table"]),
        "iso joliet path-table-only directory probed clean: {:?}",
        probe_archive("x.iso", &data).warnings
    );
    let data = iso34(25, &|data, _at| joliet_tree34(data, &|_| {}));
    assert!(
        !warn34("x.iso", &data, &["joliet"]),
        "iso agreeing joliet tree/table flagged: {:?}",
        probe_archive("x.iso", &data).warnings
    );
}

#[test]
fn proof34_iso_boot_catalog_no_bootable_entry() {
    // A catalog whose initial entry is not bootable and
    // which carries no bootable section entry boots
    // nothing; a section whose entries are all
    // non-bootable boots nothing on its platform.
    let data = iso34(23, &|data, _at| {
        boot34(data, 19, 20, 21);
        data[20 * 2048 + 32] = 0x00;
    });
    assert!(
        warn34("x.iso", &data, &["bootable"]),
        "iso boot catalog with no bootable entry probed clean: {:?}",
        probe_archive("x.iso", &data).warnings
    );
    let data = iso34(23, &|data, _at| {
        boot34(data, 19, 20, 21);
        boot_section34(data, 20 * 2048 + 64, 0x90, 0xef, b"UEFI");
        boot_entry34(data, 20 * 2048 + 96, 21);
        data[20 * 2048 + 96] = 0x00;
    });
    assert!(
        warn34("x.iso", &data, &["bootable"]),
        "iso boot section with no bootable entry probed clean: {:?}",
        probe_archive("x.iso", &data).warnings
    );
    let data = iso34(23, &|data, _at| {
        boot34(data, 19, 20, 21);
        boot_section34(data, 20 * 2048 + 64, 0x90, 0xef, b"UEFI");
        boot_entry34(data, 20 * 2048 + 96, 21);
    });
    assert!(
        !warn34("x.iso", &data, &["bootable"]),
        "iso agreeing boot catalog flagged: {:?}",
        probe_archive("x.iso", &data).warnings
    );
}

// ------------------------------------------------------------ 7z

fn sevenzip34(packed: &[u8], next: &[u8]) -> Vec<u8> {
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
#[allow(clippy::too_many_arguments)]
fn streams34(
    packed: &[u8],
    coders: &[u8],
    unpack_sizes: &[u8],
    folder_crc: Option<u32>,
    substreams: Option<&[u8]>,
    names: &[&str],
) -> Vec<u8> {
    let mut next = vec![0x01, 0x04, 0x06, 0x00, 0x01, 0x09, packed.len() as u8, 0x00];
    next.extend_from_slice(&[0x07, 0x0b, 0x01, 0x00]);
    next.extend_from_slice(coders);
    next.push(0x0c);
    next.extend_from_slice(unpack_sizes);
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
    sevenzip34(packed, &next)
}

#[test]
fn proof34_sevenzip_bcj_folder_crc_verified() {
    // A BCJ x86 folder stores call/jump targets absolute
    // (little-endian, only when the target's top byte is
    // 0x00/0xff); the folder CRC covers the decoded
    // relative form.
    let plain: [u8; 13] = [0xe8, 8, 0, 0, 0, 1, 2, 3, 0xe9, 0xf3, 0xff, 0xff, 0xff];
    let packed: [u8; 13] = [0xe8, 13, 0, 0, 0, 1, 2, 3, 0xe9, 0, 0, 0, 0];
    let coders = [0x01, 0x04, 0x03, 0x03, 0x01, 0x03, 13];
    let data = streams34(&packed, &coders, &[13], Some(0xdead_beef), None, &["a"]);
    assert!(
        warn34("x.7z", &data, &["folder crc"]),
        "7z bcj folder crc lie probed clean: {:?}",
        probe_archive("x.7z", &data).warnings
    );
    let data = streams34(
        &packed,
        &coders,
        &[13],
        Some(crate::strict::crc32(&plain)),
        None,
        &["a"],
    );
    assert!(
        !warn34("x.7z", &data, &["crc"]),
        "7z agreeing bcj folder crc flagged: {:?}",
        probe_archive("x.7z", &data).warnings
    );
    // A target whose top byte is neither 0x00 nor 0xff is
    // not converted by the filter: packed equals plain.
    let plain: [u8; 5] = [0xe8, 0x0d, 0, 0, 0x01];
    let coders = [0x01, 0x04, 0x03, 0x03, 0x01, 0x03, 5];
    let data = streams34(
        &plain,
        &coders,
        &[5],
        Some(crate::strict::crc32(&plain)),
        None,
        &["a"],
    );
    assert!(
        !warn34("x.7z", &data, &["crc"]),
        "7z unconverted bcj operand flagged: {:?}",
        probe_archive("x.7z", &data).warnings
    );
}

#[test]
fn proof34_sevenzip_armt_folder_crc_verified() {
    // An ARMT folder stores Thumb BL targets absolute in
    // the split immediate fields (pc+4 base); the folder
    // CRC covers the decoded relative form.
    let plain: [u8; 8] = [0x00, 0xf0, 0x08, 0xf8, 0x00, 0xf0, 0x08, 0xf8];
    let packed: [u8; 8] = [0x00, 0xf0, 0x0a, 0xf8, 0x00, 0xf0, 0x0c, 0xf8];
    let coders = [0x01, 0x04, 0x03, 0x03, 0x07, 0x01, 8];
    let data = streams34(&packed, &coders, &[8], Some(0xdead_beef), None, &["a"]);
    assert!(
        warn34("x.7z", &data, &["folder crc"]),
        "7z armt folder crc lie probed clean: {:?}",
        probe_archive("x.7z", &data).warnings
    );
    let data = streams34(
        &packed,
        &coders,
        &[8],
        Some(crate::strict::crc32(&plain)),
        None,
        &["a"],
    );
    assert!(
        !warn34("x.7z", &data, &["crc"]),
        "7z agreeing armt folder crc flagged: {:?}",
        probe_archive("x.7z", &data).warnings
    );
}

#[test]
fn proof34_sevenzip_ia64_folder_crc_verified() {
    // An IA64 folder stores branch targets absolute in
    // the 20-bit immediate of B-slot instructions in
    // branch templates; the folder CRC covers the decoded
    // relative form (immediate minus bundle index).
    let bundle = |imm: u128| -> [u8; 16] {
        let slot: u128 = (5 << 37) | (imm << 13);
        (0x16u128 | (slot << 5)).to_le_bytes()
    };
    let mut plain = bundle(4).to_vec();
    plain.extend_from_slice(&bundle(4));
    let mut packed = bundle(4).to_vec();
    packed.extend_from_slice(&bundle(5));
    let coders = [0x01, 0x04, 0x03, 0x03, 0x04, 0x01, 32];
    let data = streams34(&packed, &coders, &[32], Some(0xdead_beef), None, &["a"]);
    assert!(
        warn34("x.7z", &data, &["folder crc"]),
        "7z ia64 folder crc lie probed clean: {:?}",
        probe_archive("x.7z", &data).warnings
    );
    let data = streams34(
        &packed,
        &coders,
        &[32],
        Some(crate::strict::crc32(&plain)),
        None,
        &["a"],
    );
    assert!(
        !warn34("x.7z", &data, &["crc"]),
        "7z agreeing ia64 folder crc flagged: {:?}",
        probe_archive("x.7z", &data).warnings
    );
}

/// BCJ+Delta chain folder: packed bytes decode through
/// BCJ first, then Delta (bind pair 1<-0), so the folder
/// CRC covers neither stage's bytes alone.
fn chain34(folder_crc: Option<u32>, substreams: Option<&[u8]>, names: &[&str]) -> Vec<u8> {
    // Intermediate (after BCJ decode): e8 08 00 00 00 09 09 09.
    // Plain (after Delta decode): cumulative sums.
    let packed: [u8; 8] = [0xe8, 13, 0, 0, 0, 9, 9, 9];
    let coders = [
        0x02, // two coders
        0x04, 0x03, 0x03, 0x01, 0x03, // BCJ x86
        0x41, 0x03, 0x01, 0x00, // Delta, distance 1
        0x01, 0x00, // bind: input 1 from output 0
        0x08, // packed size
    ];
    streams34(&packed, &coders, &[8, 8], folder_crc, substreams, names)
}
fn chain_plain34() -> [u8; 8] {
    let intermediate: [u8; 8] = [0xe8, 8, 0, 0, 0, 9, 9, 9];
    let mut plain = [0u8; 8];
    let mut state = 0u8;
    for (i, &b) in intermediate.iter().enumerate() {
        state = state.wrapping_add(b);
        plain[i] = state;
    }
    plain
}

#[test]
fn proof34_sevenzip_size_preserving_chain_folder_crc() {
    let plain = chain_plain34();
    let data = chain34(Some(0xdead_beef), None, &["a"]);
    assert!(
        warn34("x.7z", &data, &["folder crc"]),
        "7z bcj+delta chain folder crc lie probed clean: {:?}",
        probe_archive("x.7z", &data).warnings
    );
    let data = chain34(Some(crate::strict::crc32(&plain)), None, &["a"]);
    assert!(
        !warn34("x.7z", &data, &["crc"]),
        "7z agreeing bcj+delta chain folder crc flagged: {:?}",
        probe_archive("x.7z", &data).warnings
    );
}

#[test]
fn proof34_sevenzip_size_preserving_chain_substream_crc() {
    let plain = chain_plain34();
    let mut body = vec![0x0d, 0x02, 0x09, 0x03, 0x0a, 0x01];
    body.extend_from_slice(&crate::strict::crc32(&plain[..3]).to_le_bytes());
    body.extend_from_slice(&0xdead_beefu32.to_le_bytes());
    let data = chain34(None, Some(&body), &["a", "b"]);
    assert!(
        warn34("x.7z", &data, &["substream crc"]),
        "7z chain substream crc lie probed clean: {:?}",
        probe_archive("x.7z", &data).warnings
    );
    let mut body = vec![0x0d, 0x02, 0x09, 0x03, 0x0a, 0x01];
    body.extend_from_slice(&crate::strict::crc32(&plain[..3]).to_le_bytes());
    body.extend_from_slice(&crate::strict::crc32(&plain[3..]).to_le_bytes());
    let data = chain34(None, Some(&body), &["a", "b"]);
    assert!(
        !warn34("x.7z", &data, &["crc"]),
        "7z agreeing chain substream crcs flagged: {:?}",
        probe_archive("x.7z", &data).warnings
    );
}

// ------------------------------------------------------------ names / folds

#[test]
fn proof34_compatibility_fold_square_and_enclosed_ideographs() {
    for (spelled, plain) in [
        ("\u{3300}.txt", "\u{30a2}\u{30d1}\u{30fc}\u{30c8}.txt"),
        ("\u{3305}.txt", "\u{30a4}\u{30f3}\u{30c1}.txt"),
        ("\u{3314}.txt", "\u{30ad}\u{30ed}.txt"),
        ("\u{3322}.txt", "\u{30bb}\u{30f3}\u{30c1}.txt"),
        ("\u{333b}.txt", "\u{30da}\u{30fc}\u{30b8}.txt"),
        ("\u{334d}.txt", "\u{30e1}\u{30fc}\u{30c8}\u{30eb}.txt"),
        ("\u{3357}.txt", "\u{30ef}\u{30c3}\u{30c8}.txt"),
        ("\u{3358}.txt", "\u{30}\u{70b9}.txt"),
        ("\u{3220}.txt", "\u{28}\u{4e00}\u{29}.txt"),
        ("\u{322a}.txt", "\u{28}\u{6708}\u{29}.txt"),
        ("\u{3233}.txt", "\u{28}\u{793e}\u{29}.txt"),
        ("\u{323a}.txt", "\u{28}\u{547c}\u{29}.txt"),
        ("\u{3240}.txt", "\u{28}\u{796d}\u{29}.txt"),
        ("\u{3244}.txt", "\u{554f}.txt"),
        ("\u{3280}.txt", "\u{4e00}.txt"),
        ("\u{328a}.txt", "\u{6708}.txt"),
        ("\u{3291}.txt", "\u{682a}.txt"),
        ("\u{3299}.txt", "\u{79d8}.txt"),
        ("\u{32a0}.txt", "\u{9805}.txt"),
        ("\u{32c0}.txt", "\u{31}\u{6708}.txt"),
        ("\u{32c9}.txt", "\u{31}\u{30}\u{6708}.txt"),
        ("\u{1f100}.txt", "\u{30}\u{2e}.txt"),
        ("\u{1f101}.txt", "\u{30}\u{2c}.txt"),
        ("\u{1f12a}.txt", "\u{3014}\u{73}\u{3015}.txt"),
    ] {
        assert!(
            names_collide_windows(spelled, plain),
            "{spelled:?} / {plain:?} do not collide"
        );
    }
}

#[test]
fn proof34_windows_mac_linux_planting_names_more() {
    for name in [
        "bootia32.efi",
        "grubia32.efi",
        "shimia32.efi",
        "bootaa64.efi",
        "grubaa64.efi",
        "syslinux.cfg",
        "isolinux.cfg",
        "ldlinux.sys",
        "vesamenu.c32",
        ".ecryptfs",
        ".fuse_hidden0001",
        ".pkinstallsandboxmanager",
        ".mobilebackups",
        ".xsession-errors",
        ".iceauthority",
        ".xauthority",
    ] {
        assert_ne!(
            classify_entry_name(name),
            NameClass::Safe,
            "{name:?} classified safe"
        );
    }
}

#[test]
fn proof34_nested_archive_more_extensions() {
    for name in [
        "inner.npz",
        "inner.kepub",
        "inner.prc",
        "inner.pdb",
        "inner.xcf",
        "inner.fla",
        "inner.swf",
        "inner.air",
        "inner.als",
        "inner.logicx",
        "inner.aup3",
        "inner.dawproject",
        "inner.h5",
        "inner.hdf5",
        "inner.parquet",
        "inner.avro",
        "inner.orc",
        "inner.snappy",
    ] {
        assert!(looks_like_nested_archive(name), "{name} not nested-archive");
    }
}

#[test]
fn proof34_split_volume_new_bases() {
    for name in [
        "a.npz.001",
        "a.kepub.001",
        "a.xcf.001",
        "a.fla.001",
        "a.als.001",
        "a.logicx.001",
        "a.h5.001",
        "a.parquet.001",
    ] {
        let split = detect_split_volume(name);
        assert!(
            split.as_ref().is_some_and(|s| s.index == Some(1)),
            "{name:?} split detection: {split:?}"
        );
    }
}

#[test]
fn proof34_link_target_more_handler_schemes() {
    for target in [
        "instagram:evil",
        "youtube:evil",
        "netflix:evil",
        "audible:evil",
        "kindle:evil",
        "viber:evil",
        "weixin:evil",
        "snapchat:evil",
        "ms-lync:evil",
        "bluejeans:evil",
        "jitsi:evil",
        "calculator:evil",
        "music:evil",
        "podcasts:evil",
        "maps:evil",
        "wallet:evil",
    ] {
        assert_eq!(
            classify_link_target("link", Some("symlink"), target),
            LinkEscape::Absolute,
            "link target {target:?} not judged absolute"
        );
    }
}

#[test]
fn proof34_converted_strips_new_archive_extensions() {
    for name in ["a.zip.npz", "a.tar.kepub", "a.7z.xcf", "a.zip.als"] {
        let converted = converted_name(name, CreateSpec::default());
        assert_eq!(converted, "a-converted.zip", "converted name for {name:?}");
    }
}
