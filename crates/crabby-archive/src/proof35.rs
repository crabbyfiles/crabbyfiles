//! Proof/depth round 35: hostile/false-ready shapes rounds
//! 1-34 did not reach, including the round-34 candidates
//! (7z ARM64 folder/substream CRC verification, ISO
//! type-M/optional path-table agreement against the
//! type-L table, boot catalog entry system-type/media
//! shape and bytes after the terminator, RAR5 ACL/STM/UOW
//! service-data contents, RAR4 ACL subblock contents).
//! Tests were written first against the pre-fix
//! behaviour; the seeded-fail count is recorded in the
//! round-35 commit/report.

use super::*;
use crate::analysis::looks_like_nested_archive;
use crate::probe::{detect_split_volume, probe_archive};
use crate::strict::{classify_entry_name, names_collide_windows, NameClass};

fn warn35(file: &str, data: &[u8], needles: &[&str]) -> bool {
    probe_archive(file, data)
        .warnings
        .iter()
        .any(|w| needles.iter().any(|n| w.to_lowercase().contains(n)))
}

// ------------------------------------------------------------ RAR5

fn vint35(out: &mut Vec<u8>, mut value: u64) {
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
fn rar5_block35(header_type: u64, fields: &[u8], extra: &[u8], data: &[u8]) -> Vec<u8> {
    let mut flags: u64 = 0;
    if !extra.is_empty() {
        flags |= 0x0001;
    }
    if !data.is_empty() {
        flags |= 0x0002;
    }
    let mut content = Vec::new();
    vint35(&mut content, header_type);
    vint35(&mut content, flags);
    if !extra.is_empty() {
        vint35(&mut content, extra.len() as u64);
    }
    if !data.is_empty() {
        vint35(&mut content, data.len() as u64);
    }
    content.extend_from_slice(fields);
    content.extend_from_slice(extra);
    let mut header = Vec::new();
    vint35(&mut header, content.len() as u64);
    header.extend_from_slice(&content);
    let crc = crate::strict::crc32(&header);
    let mut out = crc.to_le_bytes().to_vec();
    out.extend_from_slice(&header);
    out.extend_from_slice(data);
    out
}
fn rar5_35(blocks: Vec<Vec<u8>>) -> Vec<u8> {
    let mut out = b"Rar!\x1a\x07\x01\x00".to_vec();
    for b in blocks {
        out.extend_from_slice(&b);
    }
    out
}
fn rar5_extra35(record_type: u64, payload: &[u8]) -> Vec<u8> {
    let mut body = Vec::new();
    vint35(&mut body, record_type);
    body.extend_from_slice(payload);
    let mut out = Vec::new();
    vint35(&mut out, body.len() as u64);
    out.extend_from_slice(&body);
    out
}
#[allow(clippy::too_many_arguments)]
fn rar5_fields35(
    file_flags: u64,
    unpacked: u64,
    attributes: u64,
    host_os: u64,
    name: &[u8],
) -> Vec<u8> {
    let mut fields = Vec::new();
    vint35(&mut fields, file_flags);
    vint35(&mut fields, unpacked);
    vint35(&mut fields, attributes);
    vint35(&mut fields, 0); // compression (store)
    vint35(&mut fields, host_os);
    vint35(&mut fields, name.len() as u64);
    fields.extend_from_slice(name);
    fields
}
fn rar5_main35() -> Vec<u8> {
    rar5_block35(1, &[0], &[], &[])
}
fn rar5_end35() -> Vec<u8> {
    rar5_block35(5, &[0], &[], &[])
}
fn rar5_service35(service: &[u8], data: &[u8], extra: &[u8]) -> Vec<u8> {
    rar5_35(vec![
        rar5_main35(),
        rar5_block35(
            3,
            &rar5_fields35(0, data.len() as u64, 0, 1, service),
            extra,
            data,
        ),
        rar5_end35(),
    ])
}
/// A self-relative Windows security descriptor: revision
/// 1, control with SE_SELF_RELATIVE, owner SID at offset
/// 20, no group/SACL/DACL.
fn acl_good35() -> Vec<u8> {
    let mut sd = vec![1u8, 0];
    sd.extend_from_slice(&0x8000u16.to_le_bytes());
    sd.extend_from_slice(&20u32.to_le_bytes()); // owner
    sd.extend_from_slice(&0u32.to_le_bytes()); // group
    sd.extend_from_slice(&0u32.to_le_bytes()); // sacl
    sd.extend_from_slice(&0u32.to_le_bytes()); // dacl
    sd.extend_from_slice(&[1, 1, 0, 0, 0, 0, 0, 5]); // SID rev/count/authority
    sd.extend_from_slice(&18u32.to_le_bytes()); // sub-authority
    sd
}

#[test]
fn proof35_rar5_acl_service_data_shape() {
    // ACL service data is a self-relative Windows security
    // descriptor; a forged revision, a non-self-relative
    // control, or an owner/group/ACL offset outside the
    // data describes no descriptor readers agree on.
    let mut bad_revision = acl_good35();
    bad_revision[0] = 2;
    let mut bad_control = acl_good35();
    bad_control[2..4].copy_from_slice(&0x0004u16.to_le_bytes());
    let mut bad_offset = acl_good35();
    bad_offset[4..8].copy_from_slice(&999u32.to_le_bytes());
    let mut header_offset = acl_good35();
    header_offset[16..20].copy_from_slice(&8u32.to_le_bytes());
    for bad in [
        bad_revision,
        bad_control,
        bad_offset,
        header_offset,
        vec![1u8; 10],
    ] {
        let data = rar5_service35(b"ACL", &bad, &[]);
        assert!(
            warn35("x.rar", &data, &["acl"]),
            "rar5 acl service data {bad:?} probed clean: {:?}",
            probe_archive("x.rar", &data).warnings
        );
    }
    let data = rar5_service35(b"ACL", &acl_good35(), &[]);
    assert!(
        !warn35("x.rar", &data, &["acl"]),
        "rar5 agreeing acl service data flagged: {:?}",
        probe_archive("x.rar", &data).warnings
    );
}

#[test]
fn proof35_rar5_stm_uow_service_data_contents() {
    // STM service data carries a NUL-terminated stream
    // name before its bytes and UOW NUL-terminated
    // user/group names, like the RAR4 subblocks judged in
    // round 34; an empty or unterminated name describes
    // no stream/owner.
    for (service, bad) in [
        (&b"STM"[..], &b"\0data"[..]),
        (b"STM", b"stream"),
        (b"UOW", b"\0\0"),
        (b"UOW", b"user"),
        (b"UOW", b"user\0"),
    ] {
        let data = rar5_service35(service, bad, &[]);
        assert!(
            warn35("x.rar", &data, &["stream", "owner"]),
            "rar5 service {service:?} contents {bad:?} probed clean: {:?}",
            probe_archive("x.rar", &data).warnings
        );
    }
    for (service, good) in [
        (&b"STM"[..], &b"stream\0data"[..]),
        (b"UOW", b"user\0group\0"),
    ] {
        let data = rar5_service35(service, good, &[]);
        assert!(
            !warn35("x.rar", &data, &["stream", "owner"]),
            "rar5 agreeing service {service:?} flagged: {:?}",
            probe_archive("x.rar", &data).warnings
        );
    }
}

#[test]
fn proof35_rar5_service_data_record_acl_stm_uow() {
    // The service-data extra record on an ACL/STM/UOW
    // header carries the same contents as its data area,
    // like the quick-open record judged in round 34.
    for (service, good, bad) in [
        (&b"ACL"[..], acl_good35(), vec![1u8; 10]),
        (b"STM", b"stream\0data".to_vec(), b"stream".to_vec()),
        (b"UOW", b"user\0group\0".to_vec(), b"user".to_vec()),
    ] {
        let data = rar5_service35(service, &good, &rar5_extra35(7, &bad));
        assert!(
            warn35("x.rar", &data, &["acl", "stream", "owner"]),
            "rar5 service {service:?} service-data record probed clean: {:?}",
            probe_archive("x.rar", &data).warnings
        );
        let data = rar5_service35(service, &good, &rar5_extra35(7, &good));
        assert!(
            !warn35("x.rar", &data, &["acl", "stream", "owner"]),
            "rar5 agreeing service {service:?} service-data record flagged: {:?}",
            probe_archive("x.rar", &data).warnings
        );
    }
}

#[test]
fn proof35_rar5_attributes_host_shape() {
    // File attributes are a Unix mode or Windows attribute
    // bits by host OS: an unassigned mode type, a directory
    // flag disagreeing with the mode/attribute directory
    // bit, or reserved Windows attribute bits were never
    // judged (attributes were parsed and dropped).
    let file = |file_flags: u64, attributes: u64, host_os: u64| {
        rar5_35(vec![
            rar5_main35(),
            rar5_block35(
                2,
                &rar5_fields35(file_flags, 1, attributes, host_os, b"a.txt"),
                &[],
                &[1],
            ),
            rar5_end35(),
        ])
    };
    for (flags, attributes, host) in [
        (0u64, 0o030644u64, 1u64), // unassigned Unix mode type
        (0, 0o040755, 1),          // mode says directory, flag does not
        (1, 0o100644, 1),          // flag says directory, mode regular
        (0, 0x0040_0020, 0),       // reserved Windows attribute bits
        (0, 0x10, 0),              // Windows directory attribute, no flag
        (1, 0x20, 0),              // directory flag, archive attribute only
    ] {
        let data = file(flags, attributes, host);
        assert!(
            warn35("x.rar", &data, &["attribute", "mode"]),
            "rar5 attributes flags={flags} attributes={attributes:#x} host={host} probed clean: {:?}",
            probe_archive("x.rar", &data).warnings
        );
    }
    for (flags, attributes, host) in [
        (0u64, 0o100644u64, 1u64),
        (1, 0o040755, 1),
        (0, 0, 1), // no mode recorded
        (0, 0x20, 0),
        (1, 0x10, 0),
        (0, 0, 0),
    ] {
        let data = file(flags, attributes, host);
        assert!(
            !warn35("x.rar", &data, &["attribute", "mode"]),
            "rar5 agreeing attributes flags={flags} attributes={attributes:#x} host={host} flagged: {:?}",
            probe_archive("x.rar", &data).warnings
        );
    }
}

// ------------------------------------------------------------ RAR4

fn rar4_block35(header_type: u8, flags: u16, fields: &[u8], data: &[u8]) -> Vec<u8> {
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
fn rar4_35(blocks: Vec<Vec<u8>>) -> Vec<u8> {
    let mut out = b"Rar!\x1a\x07\x00".to_vec();
    for b in blocks {
        out.extend_from_slice(&b);
    }
    out
}
fn rar4_file35(name: &[u8]) -> Vec<u8> {
    let mut fields = Vec::new();
    fields.extend_from_slice(&1u32.to_le_bytes());
    fields.extend_from_slice(&1u32.to_le_bytes());
    fields.push(2);
    fields.extend_from_slice(&crate::strict::crc32(&[1]).to_le_bytes());
    fields.extend_from_slice(&0u32.to_le_bytes());
    fields.push(29);
    fields.push(0x30);
    fields.extend_from_slice(&(name.len() as u16).to_le_bytes());
    fields.extend_from_slice(&0u32.to_le_bytes());
    fields.extend_from_slice(name);
    rar4_block35(0x74, 0x8000, &fields, &[1])
}
fn rar4_subblock35(subtype: u16, data: &[u8]) -> Vec<u8> {
    let mut fields = Vec::new();
    fields.extend_from_slice(&(data.len() as u32).to_le_bytes());
    fields.extend_from_slice(&subtype.to_le_bytes());
    fields.push(0);
    rar4_block35(0x77, 0x8000, &fields, data)
}

#[test]
fn proof35_rar4_acl_subblock_contents() {
    // The ACL subblock (0x0102) carries the same
    // self-relative security descriptor as the RAR5 ACL
    // service; forged contents probed clean.
    let mut bad = acl_good35();
    bad[0] = 2;
    for payload in [bad, vec![1u8; 10]] {
        let data = rar4_35(vec![
            rar4_block35(0x73, 0, &[0; 6], &[]),
            rar4_file35(b"a.txt"),
            rar4_subblock35(0x0102, &payload),
            rar4_block35(0x7b, 0, &[], &[]),
        ]);
        assert!(
            warn35("x.rar", &data, &["acl", "subblock"]),
            "rar4 acl subblock contents probed clean: {:?}",
            probe_archive("x.rar", &data).warnings
        );
    }
    let data = rar4_35(vec![
        rar4_block35(0x73, 0, &[0; 6], &[]),
        rar4_file35(b"a.txt"),
        rar4_subblock35(0x0102, &acl_good35()),
        rar4_block35(0x7b, 0, &[], &[]),
    ]);
    assert!(
        !warn35("x.rar", &data, &["acl", "subblock"]),
        "rar4 agreeing acl subblock flagged: {:?}",
        probe_archive("x.rar", &data).warnings
    );
}

// ------------------------------------------------------------ ISO

fn iso35(sectors: usize, mutate: &dyn Fn(&mut Vec<u8>, usize)) -> Vec<u8> {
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
fn iso_record35(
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
fn ucs2_35(text: &str) -> Vec<u8> {
    text.encode_utf16().flat_map(|u| u.to_be_bytes()).collect()
}
/// Primary root at sector 18 with a SUB directory at 21
/// and a type-L path table at sector 17 naming root/SUB.
fn primary_tree35(data: &mut [u8]) {
    let at = 16 * 2048;
    data[at + 132..at + 136].copy_from_slice(&22u32.to_le_bytes());
    data[at + 136..at + 140].copy_from_slice(&22u32.to_be_bytes());
    let second = 17 * 2048 + 10;
    data[second] = 3;
    data[second + 2..second + 6].copy_from_slice(&21u32.to_le_bytes());
    data[second + 6..second + 8].copy_from_slice(&1u16.to_le_bytes());
    data[second + 8..second + 11].copy_from_slice(b"SUB");
    iso_record35(data, 18 * 2048 + 68, 21, 2048, 2, b"SUB");
    let mut at = 21 * 2048;
    at += iso_record35(data, at, 21, 2048, 2, &[0]);
    at += iso_record35(data, at, 18, 2048, 2, &[1]);
    iso_record35(data, at, 23, 5, 0, b"A.TXT;1");
}
/// A second copy of the primary table (root 18, SUB) at
/// `sector`, in the table's own endian spelling.
fn primary_table_copy35(data: &mut [u8], sector: usize, big_endian: bool, sub_extent: u32) {
    let table = sector * 2048;
    data[table] = 1;
    let second = table + 10;
    data[second] = 3;
    data[second + 8..second + 11].copy_from_slice(b"SUB");
    if big_endian {
        data[table + 2..table + 6].copy_from_slice(&18u32.to_be_bytes());
        data[table + 6..table + 8].copy_from_slice(&1u16.to_be_bytes());
        data[second + 2..second + 6].copy_from_slice(&sub_extent.to_be_bytes());
        data[second + 6..second + 8].copy_from_slice(&1u16.to_be_bytes());
    } else {
        data[table + 2..table + 6].copy_from_slice(&18u32.to_le_bytes());
        data[table + 6..table + 8].copy_from_slice(&1u16.to_le_bytes());
        data[second + 2..second + 6].copy_from_slice(&sub_extent.to_le_bytes());
        data[second + 6..second + 8].copy_from_slice(&1u16.to_le_bytes());
    }
}

#[test]
fn proof35_iso_primary_type_m_path_table_disagreement() {
    // The type-M table is the type-L table in big-endian
    // spelling: same records, same extents/parents. A
    // type-M table naming SUB at another extent sends
    // big-endian readers to a different directory.
    let data = iso35(25, &|data, at| {
        primary_tree35(data);
        data[at + 148..at + 152].copy_from_slice(&22u32.to_be_bytes());
        primary_table_copy35(data, 22, true, 23);
    });
    assert!(
        warn35("x.iso", &data, &["type-m path table"]),
        "iso type-m/type-l disagreement probed clean: {:?}",
        probe_archive("x.iso", &data).warnings
    );
    let data = iso35(25, &|data, at| {
        primary_tree35(data);
        data[at + 148..at + 152].copy_from_slice(&22u32.to_be_bytes());
        primary_table_copy35(data, 22, true, 21);
    });
    assert!(
        !warn35("x.iso", &data, &["path table"]),
        "iso agreeing type-m table flagged: {:?}",
        probe_archive("x.iso", &data).warnings
    );
}

#[test]
fn proof35_iso_primary_optional_path_table_disagreement() {
    // Optional tables are further copies of the same
    // table; an optional table disagreeing with the
    // type-L records is the same split.
    let data = iso35(25, &|data, at| {
        primary_tree35(data);
        data[at + 144..at + 148].copy_from_slice(&22u32.to_le_bytes());
        primary_table_copy35(data, 22, false, 23);
    });
    assert!(
        warn35("x.iso", &data, &["optional path table"]),
        "iso optional/type-l disagreement probed clean: {:?}",
        probe_archive("x.iso", &data).warnings
    );
    let data = iso35(25, &|data, at| {
        primary_tree35(data);
        data[at + 144..at + 148].copy_from_slice(&22u32.to_le_bytes());
        primary_table_copy35(data, 22, false, 21);
        data[at + 152..at + 156].copy_from_slice(&20u32.to_be_bytes());
        primary_table_copy35(data, 20, true, 21);
    });
    assert!(
        !warn35("x.iso", &data, &["path table"]),
        "iso agreeing optional tables flagged: {:?}",
        probe_archive("x.iso", &data).warnings
    );
}

fn supp35(data: &mut [u8], sectors: u32, root_extent: u32) {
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
/// Joliet root at sector 21 with SUB at 22 and a Joliet
/// type-L path table at sector 20 naming root/SUB.
fn joliet_tree35(data: &mut [u8]) {
    supp35(data, 26, 21);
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
    data[second + 8..second + 14].copy_from_slice(&ucs2_35("SUB"));
    let mut at = 21 * 2048;
    at += iso_record35(data, at, 21, 2048, 2, &[0]);
    at += iso_record35(data, at, 21, 2048, 2, &[1]);
    iso_record35(data, at, 22, 2048, 2, &ucs2_35("SUB"));
    let mut at = 22 * 2048;
    at += iso_record35(data, at, 22, 2048, 2, &[0]);
    at += iso_record35(data, at, 21, 2048, 2, &[1]);
    iso_record35(data, at, 23, 5, 0, &ucs2_35("A.TXT"));
}
fn joliet_table_copy35(data: &mut [u8], sector: usize, sub_extent: u32) {
    let table = sector * 2048;
    data[table] = 1;
    data[table + 2..table + 6].copy_from_slice(&21u32.to_be_bytes());
    data[table + 6..table + 8].copy_from_slice(&1u16.to_be_bytes());
    let second = table + 10;
    data[second] = 6;
    data[second + 2..second + 6].copy_from_slice(&sub_extent.to_be_bytes());
    data[second + 6..second + 8].copy_from_slice(&1u16.to_be_bytes());
    data[second + 8..second + 14].copy_from_slice(&ucs2_35("SUB"));
}

#[test]
fn proof35_iso_joliet_type_m_path_table_disagreement() {
    // The Joliet type-M/optional tables are copies of the
    // Joliet type-L table, like the primary pair.
    let data = iso35(26, &|data, _at| {
        joliet_tree35(data);
        let desc = 19 * 2048;
        data[desc + 148..desc + 152].copy_from_slice(&24u32.to_be_bytes());
        joliet_table_copy35(data, 24, 23);
    });
    assert!(
        warn35("x.iso", &data, &["joliet path table"]),
        "iso joliet type-m/type-l disagreement probed clean: {:?}",
        probe_archive("x.iso", &data).warnings
    );
    let data = iso35(26, &|data, _at| {
        joliet_tree35(data);
        let desc = 19 * 2048;
        data[desc + 148..desc + 152].copy_from_slice(&24u32.to_be_bytes());
        joliet_table_copy35(data, 24, 22);
    });
    assert!(
        !warn35("x.iso", &data, &["joliet"]),
        "iso agreeing joliet type-m table flagged: {:?}",
        probe_archive("x.iso", &data).warnings
    );
}

fn boot_fix35(data: &mut [u8], head: usize) {
    data[head + 28..head + 30].copy_from_slice(&0u16.to_le_bytes());
    let sum: u32 = (0..16)
        .map(|i| u16::from_le_bytes([data[head + i * 2], data[head + i * 2 + 1]]) as u32)
        .sum();
    let fix = (0u32.wrapping_sub(sum) & 0xffff) as u16;
    data[head + 28..head + 30].copy_from_slice(&fix.to_le_bytes());
}
fn boot35(data: &mut [u8], desc_sector: usize, cat_sector: usize, load_sector: u32) {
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
    boot_fix35(data, cat);
    data[cat + 32] = 0x88;
    data[cat + 38..cat + 40].copy_from_slice(&4u16.to_le_bytes());
    data[cat + 40..cat + 44].copy_from_slice(&load_sector.to_le_bytes());
}

#[test]
fn proof35_iso_boot_catalog_bytes_after_terminator() {
    // The catalog ends at its all-zero terminator entry;
    // non-zero entries after it are a second, hidden
    // catalog firmware may or may not read.
    let data = iso35(23, &|data, _at| {
        boot35(data, 19, 20, 21);
        data[20 * 2048 + 96] = 0x88;
        data[20 * 2048 + 104..20 * 2048 + 108].copy_from_slice(&21u32.to_le_bytes());
    });
    assert!(
        warn35("x.iso", &data, &["terminator"]),
        "iso boot catalog bytes after terminator probed clean: {:?}",
        probe_archive("x.iso", &data).warnings
    );
    let data = iso35(23, &|data, _at| boot35(data, 19, 20, 21));
    assert!(
        !warn35("x.iso", &data, &["boot catalog"]),
        "iso agreeing boot catalog flagged: {:?}",
        probe_archive("x.iso", &data).warnings
    );
}

#[test]
fn proof35_iso_boot_entry_system_type_media() {
    // A boot entry's system type byte copies the boot
    // image partition type for hard-disk emulation
    // (media 4) and is zero for the other media; the
    // byte was never judged.
    for (media, system_type) in [(0u8, 0x83u8), (1, 0x83), (4, 0)] {
        let data = iso35(23, &|data, _at| {
            boot35(data, 19, 20, 21);
            data[20 * 2048 + 33] = media;
            data[20 * 2048 + 36] = system_type;
        });
        assert!(
            warn35(
                "x.iso",
                &data,
                &["system type", "boot catalog initial entry"]
            ),
            "iso boot entry media={media} system={system_type:#x} probed clean: {:?}",
            probe_archive("x.iso", &data).warnings
        );
    }
    for (media, system_type) in [(0u8, 0u8), (4, 0x83)] {
        let data = iso35(23, &|data, _at| {
            boot35(data, 19, 20, 21);
            data[20 * 2048 + 33] = media;
            data[20 * 2048 + 36] = system_type;
        });
        assert!(
            !warn35("x.iso", &data, &["boot catalog"]),
            "iso agreeing boot entry media={media} system={system_type:#x} flagged: {:?}",
            probe_archive("x.iso", &data).warnings
        );
    }
}

// ------------------------------------------------------------ 7z

fn num35(out: &mut Vec<u8>, value: u64) {
    if value < 0x80 {
        out.push(value as u8);
        return;
    }
    for i in 1..8u32 {
        if value >> (8 * i) < (1u64 << (7 - i)) {
            out.push((0xffu16 << (8 - i)) as u8 | (value >> (8 * i)) as u8);
            for j in 0..i {
                out.push((value >> (8 * j)) as u8);
            }
            return;
        }
    }
    out.push(0xff);
    out.extend_from_slice(&value.to_le_bytes());
}
fn sevenzip35(packed: &[u8], next: &[u8]) -> Vec<u8> {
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
fn streams35(
    packed: &[u8],
    coders: &[u8],
    unpack_sizes: &[u64],
    folder_crc: Option<u32>,
    substreams: Option<&[u8]>,
    names: &[&str],
) -> Vec<u8> {
    let mut next = vec![0x01, 0x04, 0x06, 0x00, 0x01, 0x09];
    num35(&mut next, packed.len() as u64);
    next.push(0x00);
    next.extend_from_slice(&[0x07, 0x0b, 0x01, 0x00]);
    next.extend_from_slice(coders);
    next.push(0x0c);
    for size in unpack_sizes {
        num35(&mut next, *size);
    }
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
    num35(&mut next, names.len() as u64);
    next.push(0x11);
    let mut name_body = vec![0u8];
    for name in names {
        for unit in name.encode_utf16() {
            name_body.extend_from_slice(&unit.to_le_bytes());
        }
        name_body.extend_from_slice(&[0, 0]);
    }
    num35(&mut next, name_body.len() as u64);
    next.extend_from_slice(&name_body);
    next.push(0x00);
    next.push(0x00);
    sevenzip35(packed, &next)
}
fn arm64_coders35(packed_len: usize) -> Vec<u8> {
    let mut coders = vec![0x01, 0x04, 0x03, 0x03, 0x08, 0x01];
    num35(&mut coders, packed_len as u64);
    coders
}

#[test]
fn proof35_sevenzip_arm64_folder_crc_verified() {
    // An ARM64 folder stores BL targets absolute
    // (immediate plus pc/4) and ADRP page immediates
    // absolute (immediate plus pc page, only for
    // sign-extended-18-bit immediates); the folder CRC
    // covers the decoded relative form. B (not BL) and
    // out-of-range ADRP immediates pass through.
    let mut plain = vec![0u8; 4108];
    let mut packed = vec![0u8; 4108];
    let put = |buf: &mut [u8], at: usize, word: u32| {
        buf[at..at + 4].copy_from_slice(&word.to_le_bytes());
    };
    put(&mut plain, 0, 0xd65f_03c0); // ret
    put(&mut packed, 0, 0xd65f_03c0);
    put(&mut plain, 8, 0x9400_0010); // BL +0x40 at pc 8
    put(&mut packed, 8, 0x9400_0012); // imm 16 + 8/4
    put(&mut plain, 12, 0x1400_0010); // B, not BL
    put(&mut packed, 12, 0x1400_0010);
    put(&mut plain, 4096, 0x9000_0020); // ADRP x0, imm21=4, page 1
    put(&mut packed, 4096, 0xb000_0020); // imm21=5
    put(&mut plain, 4100, 0x9010_0001); // ADRP x1, imm21=131072
    put(&mut packed, 4100, 0x9010_0001); // out of range: unconverted
    put(&mut plain, 4104, 0x97ff_fff0); // BL -0x40
    put(&mut packed, 4104, 0x9400_03f2); // imm wraps by pc/4
    let coders = arm64_coders35(packed.len());
    let data = streams35(
        &packed,
        &coders,
        &[packed.len() as u64],
        Some(0xdead_beef),
        None,
        &["a"],
    );
    assert!(
        warn35("x.7z", &data, &["folder crc"]),
        "7z arm64 folder crc lie probed clean: {:?}",
        probe_archive("x.7z", &data).warnings
    );
    let data = streams35(
        &packed,
        &coders,
        &[packed.len() as u64],
        Some(crate::strict::crc32(&plain)),
        None,
        &["a"],
    );
    assert!(
        !warn35("x.7z", &data, &["crc"]),
        "7z agreeing arm64 folder crc flagged: {:?}",
        probe_archive("x.7z", &data).warnings
    );
}

#[test]
fn proof35_sevenzip_arm64_substream_crc_verified() {
    let plain: [u8; 16] = [
        0xc0, 0x03, 0x5f, 0xd6, // ret
        0x10, 0x00, 0x00, 0x94, // BL imm 16 at pc 4
        0x20, 0x00, 0x00, 0x90, // ADRP imm21=4 at page 0
        0xc0, 0x03, 0x5f, 0xd6,
    ];
    let mut packed = plain;
    packed[4] = 0x11; // BL imm 16 + 4/4
    let coders = arm64_coders35(packed.len());
    let mut body = vec![0x0d, 0x02, 0x09, 0x08, 0x0a, 0x01];
    body.extend_from_slice(&crate::strict::crc32(&plain[..8]).to_le_bytes());
    body.extend_from_slice(&0xdead_beefu32.to_le_bytes());
    let data = streams35(&packed, &coders, &[16], None, Some(&body), &["a", "b"]);
    assert!(
        warn35("x.7z", &data, &["substream crc"]),
        "7z arm64 substream crc lie probed clean: {:?}",
        probe_archive("x.7z", &data).warnings
    );
    let mut body = vec![0x0d, 0x02, 0x09, 0x08, 0x0a, 0x01];
    body.extend_from_slice(&crate::strict::crc32(&plain[..8]).to_le_bytes());
    body.extend_from_slice(&crate::strict::crc32(&plain[8..]).to_le_bytes());
    let data = streams35(&packed, &coders, &[16], None, Some(&body), &["a", "b"]);
    assert!(
        !warn35("x.7z", &data, &["crc"]),
        "7z agreeing arm64 substream crcs flagged: {:?}",
        probe_archive("x.7z", &data).warnings
    );
}

#[test]
fn proof35_sevenzip_arm64_delta_chain_folder_crc() {
    // ARM64+Delta chain: packed bytes decode through
    // ARM64 first, then Delta (bind pair 1<-0).
    let intermediate: [u8; 8] = [0xc0, 0x03, 0x5f, 0xd6, 0x10, 0x00, 0x00, 0x94];
    let packed: [u8; 8] = [0xc0, 0x03, 0x5f, 0xd6, 0x11, 0x00, 0x00, 0x94];
    let mut plain = [0u8; 8];
    let mut state = 0u8;
    for (i, &b) in intermediate.iter().enumerate() {
        state = state.wrapping_add(b);
        plain[i] = state;
    }
    let coders = [
        0x02, // two coders
        0x04, 0x03, 0x03, 0x08, 0x01, // ARM64
        0x41, 0x03, 0x01, 0x00, // Delta, distance 1
        0x01, 0x00, // bind: input 1 from output 0
        0x08, // packed size
    ];
    let data = streams35(&packed, &coders, &[8, 8], Some(0xdead_beef), None, &["a"]);
    assert!(
        warn35("x.7z", &data, &["folder crc"]),
        "7z arm64+delta chain folder crc lie probed clean: {:?}",
        probe_archive("x.7z", &data).warnings
    );
    let data = streams35(
        &packed,
        &coders,
        &[8, 8],
        Some(crate::strict::crc32(&plain)),
        None,
        &["a"],
    );
    assert!(
        !warn35("x.7z", &data, &["crc"]),
        "7z agreeing arm64+delta chain folder crc flagged: {:?}",
        probe_archive("x.7z", &data).warnings
    );
}

// ------------------------------------------------------------ names / folds

#[test]
fn proof35_compatibility_fold_enclosed_and_operator_forms() {
    for (spelled, plain) in [
        ("\u{1f12b}.txt", "c.txt"),
        ("\u{1f12c}.txt", "r.txt"),
        ("\u{1f12d}.txt", "cd.txt"),
        ("\u{1f12e}.txt", "wz.txt"),
        ("\u{1f14a}.txt", "hv.txt"),
        ("\u{1f14b}.txt", "mv.txt"),
        ("\u{1f14c}.txt", "sd.txt"),
        ("\u{1f14d}.txt", "ss.txt"),
        ("\u{1f14e}.txt", "ppv.txt"),
        ("\u{1f14f}.txt", "wc.txt"),
        ("\u{1f16a}.txt", "mc.txt"),
        ("\u{1f16b}.txt", "md.txt"),
        ("\u{1f16c}.txt", "mr.txt"),
        ("\u{1f190}.txt", "dj.txt"),
        ("\u{203c}.txt", "!!.txt"),
        ("\u{2047}.txt", "??.txt"),
        ("\u{2048}.txt", "?! .txt"),
        ("\u{2049}.txt", "!? .txt"),
        ("\u{207a}.txt", "+.txt"),
        ("\u{207c}.txt", "=.txt"),
        ("\u{207d}.txt", "(.txt"),
        ("\u{207e}.txt", ").txt"),
        ("\u{208a}.txt", "+.txt"),
        ("\u{208c}.txt", "=.txt"),
        ("\u{208d}.txt", "(.txt"),
        ("\u{208e}.txt", ").txt"),
        ("\u{2103}.txt", "\u{b0}c.txt"),
        ("\u{2109}.txt", "\u{b0}f.txt"),
        ("\u{2126}.txt", "\u{3c9}.txt"),
        ("\u{2139}.txt", "i.txt"),
        ("\u{213b}.txt", "fax.txt"),
        ("\u{fe58}.txt", "\u{2014}.txt"),
        ("\u{fe5d}.txt", "\u{3014}.txt"),
        ("\u{fe5e}.txt", "\u{3015}.txt"),
        ("\u{fb29}.txt", "+.txt"),
        ("\u{37e}.txt", ";.txt"),
        ("\u{387}.txt", "\u{b7}.txt"),
        ("\u{1d2d}.txt", "\u{e6}.txt"),
    ] {
        let plain = plain.replace(" .", ".");
        assert!(
            names_collide_windows(spelled, &plain),
            "{spelled:?} / {plain:?} do not collide"
        );
    }
}

#[test]
fn proof35_shell_boot_config_planting_names() {
    for name in [
        ".bashrc",
        ".zshrc",
        ".profile",
        ".bash_profile",
        ".zprofile",
        ".bash_login",
        ".bash_logout",
        ".zshenv",
        ".zlogin",
        ".login",
        ".logout",
        ".cshrc",
        ".tcshrc",
        ".kshrc",
        ".inputrc",
        ".screenrc",
        ".tmux.conf",
        ".vimrc",
        ".gvimrc",
        ".nanorc",
        ".emacs",
        ".xinitrc",
        ".xprofile",
        "grub.cfg",
        "grubenv",
        "menu.lst",
        "pxelinux.cfg",
        "mokmanager.efi",
        "vmlinuz",
        "initrd.img",
        "initramfs.img",
        "kernel.img",
        "uimage",
        "zimage",
    ] {
        assert_ne!(
            classify_entry_name(name),
            NameClass::Safe,
            "{name:?} classified safe"
        );
    }
}

#[test]
fn proof35_nested_archive_more_extensions() {
    for name in [
        "inner.blend",
        "inner.psd",
        "inner.indd",
        "inner.djvu",
        "inner.mpq",
        "inner.w3x",
        "inner.sc2map",
        "inner.bsp",
        "inner.ytd",
        "inner.yft",
        "inner.oiv",
        "inner.hipnc",
        "inner.mdp",
        "inner.sldprt",
        "inner.sldasm",
        "inner.rvt",
        "inner.nwd",
        "inner.nwc",
        "inner.dae",
        "inner.gltf",
        "inner.vrm",
        "inner.pmx",
        "inner.tr2",
        "inner.tr3",
        "inner.opf",
        "inner.pdg",
        "inner.lrf",
        "inner.azw1",
        "inner.tpz",
        "inner.dwp",
        "inner.blend1",
    ] {
        assert!(looks_like_nested_archive(name), "{name} not nested-archive");
    }
}

#[test]
fn proof35_split_volume_new_bases() {
    for name in [
        "a.blend.001",
        "a.psd.001",
        "a.djvu.001",
        "a.mpq.001",
        "a.sc2map.001",
        "a.ytd.001",
        "a.rvt.001",
        "a.gltf.001",
    ] {
        let split = detect_split_volume(name);
        assert!(
            split.as_ref().is_some_and(|s| s.index == Some(1)),
            "{name:?} split detection: {split:?}"
        );
    }
}

#[test]
fn proof35_link_target_more_handler_schemes() {
    for target in [
        "uplay:evil",
        "gog:evil",
        "imessage:evil",
        "telegram:evil",
        "bitbucket:evil",
        "sublime:evil",
        "idea:evil",
        "pycharm:evil",
        "webstorm:evil",
        "phpstorm:evil",
        "rubymine:evil",
        "goland:evil",
        "clion:evil",
        "rider:evil",
        "datagrip:evil",
        "android-studio:evil",
        "xcode:evil",
        "eclipse:evil",
        "netbeans:evil",
        "photos:evil",
        "camera:evil",
        "ms-photos:evil",
        "ms-clock:evil",
        "ms-people:evil",
        "ms-mail:evil",
        "ms-calendar:evil",
        "ms-todo:evil",
        "ms-onenote:evil",
        "ulysses:evil",
        "omnifocus:evil",
        "todoist:evil",
        "ticktick:evil",
        "waze:evil",
        "uber:evil",
        "lyft:evil",
        "doordash:evil",
        "grubhub:evil",
        "ubereats:evil",
        "airbnb:evil",
        "booking:evil",
        "expedia:evil",
        "kayak:evil",
        "skyscanner:evil",
        "tripadvisor:evil",
        "yelp:evil",
        "shazam:evil",
        "soundcloud:evil",
        "bandcamp:evil",
        "mixcloud:evil",
        "deezer:evil",
        "pandora:evil",
        "tunein:evil",
        "overcast:evil",
        "pocketcasts:evil",
        "nook:evil",
        "kobo:evil",
        "applebooks:evil",
        "scribd:evil",
        "issuu:evil",
        "slideshare:evil",
        "prezi:evil",
        "canva:evil",
        "miro:evil",
        "microsoft-to-do:evil",
        "itunes:evil",
        "telprompt:evil",
    ] {
        assert_eq!(
            classify_link_target("link", Some("symlink"), target),
            LinkEscape::Absolute,
            "link target {target:?} not judged absolute"
        );
    }
}

#[test]
fn proof35_converted_strips_new_archive_extensions() {
    for name in [
        "a.zip.blend",
        "a.tar.psd",
        "a.7z.djvu",
        "a.zip.mpq",
        "a.zip.sc2map",
        "a.zip.ytd",
        "a.zip.rvt",
        "a.zip.gltf",
    ] {
        let converted = converted_name(name, CreateSpec::default());
        assert_eq!(converted, "a-converted.zip", "converted name for {name:?}");
    }
}
