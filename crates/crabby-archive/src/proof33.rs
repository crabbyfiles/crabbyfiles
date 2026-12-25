//! Proof/depth round 33: hostile/false-ready shapes rounds
//! 1-32 did not reach, including the round-32 candidates
//! (RAR5 service-data extra record contents per service,
//! RAR4 subblock data contents per subtype, ISO Joliet
//! multi-extent directory records and path-table/directory
//! agreement below the root, boot catalog validation-entry
//! id string against platform, 7z folder CRC verification
//! for Delta/branch-only folders). Tests were written first
//! against the pre-fix behaviour; the seeded-fail count is
//! recorded in the round-33 commit/report.

use super::*;
use crate::analysis::looks_like_nested_archive;
use crate::probe::{detect_split_volume, probe_archive};
use crate::strict::{classify_entry_name, names_collide_windows, NameClass};

fn warn33(file: &str, data: &[u8], needles: &[&str]) -> bool {
    probe_archive(file, data)
        .warnings
        .iter()
        .any(|w| needles.iter().any(|n| w.to_lowercase().contains(n)))
}

// ------------------------------------------------------------ RAR5

fn vint33(out: &mut Vec<u8>, mut value: u64) {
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
fn rar5_block33(header_type: u64, fields: &[u8], extra: &[u8], data: &[u8]) -> Vec<u8> {
    let mut flags: u64 = 0;
    if !extra.is_empty() {
        flags |= 0x0001;
    }
    if !data.is_empty() {
        flags |= 0x0002;
    }
    let mut content = Vec::new();
    vint33(&mut content, header_type);
    vint33(&mut content, flags);
    if !extra.is_empty() {
        vint33(&mut content, extra.len() as u64);
    }
    if !data.is_empty() {
        vint33(&mut content, data.len() as u64);
    }
    content.extend_from_slice(fields);
    content.extend_from_slice(extra);
    let mut header = Vec::new();
    vint33(&mut header, content.len() as u64);
    header.extend_from_slice(&content);
    let crc = crate::strict::crc32(&header);
    let mut out = crc.to_le_bytes().to_vec();
    out.extend_from_slice(&header);
    out.extend_from_slice(data);
    out
}
fn rar5_33(blocks: Vec<Vec<u8>>) -> Vec<u8> {
    let mut out = b"Rar!\x1a\x07\x01\x00".to_vec();
    for b in blocks {
        out.extend_from_slice(&b);
    }
    out
}
fn rar5_extra33(record_type: u64, payload: &[u8]) -> Vec<u8> {
    let mut body = Vec::new();
    vint33(&mut body, record_type);
    body.extend_from_slice(payload);
    let mut out = Vec::new();
    vint33(&mut out, body.len() as u64);
    out.extend_from_slice(&body);
    out
}
fn rar5_fields33(file_flags: u64, unpacked: u64, name: &[u8]) -> Vec<u8> {
    let mut fields = Vec::new();
    vint33(&mut fields, file_flags);
    vint33(&mut fields, unpacked);
    vint33(&mut fields, 0); // attributes
    vint33(&mut fields, 0); // compression (store)
    vint33(&mut fields, 1); // host OS
    vint33(&mut fields, name.len() as u64);
    fields.extend_from_slice(name);
    fields
}
fn rar5_main33() -> Vec<u8> {
    rar5_block33(1, &[0], &[], &[])
}
fn rar5_end33() -> Vec<u8> {
    rar5_block33(5, &[0], &[], &[])
}
fn rar5_service33(name: &[u8], data: &[u8]) -> Vec<u8> {
    rar5_block33(3, &rar5_fields33(0, data.len() as u64, name), &[], data)
}

#[test]
fn proof33_rar5_service_data_record_contents() {
    // The service-data extra record (type 7) carries the
    // service's own data: an empty record names nothing,
    // and a comment service's record is UTF-8 text like
    // its data area.
    let service = rar5_block33(3, &rar5_fields33(0, 1, b"QO"), &rar5_extra33(7, &[]), &[1]);
    let data = rar5_33(vec![rar5_main33(), service, rar5_end33()]);
    assert!(
        warn33("x.rar", &data, &["service-data record"]),
        "rar5 empty service-data record probed clean: {:?}",
        probe_archive("x.rar", &data).warnings
    );
    let service = rar5_block33(
        3,
        &rar5_fields33(0, 2, b"CMT"),
        &rar5_extra33(7, &[0xff, 0xfe]),
        b"hi",
    );
    let data = rar5_33(vec![rar5_main33(), service, rar5_end33()]);
    assert!(
        warn33("x.rar", &data, &["service-data record"]),
        "rar5 non-utf8 comment service-data record probed clean: {:?}",
        probe_archive("x.rar", &data).warnings
    );
    let service = rar5_block33(
        3,
        &rar5_fields33(0, 2, b"CMT"),
        &rar5_extra33(7, b"hi"),
        b"hi",
    );
    let data = rar5_33(vec![rar5_main33(), service, rar5_end33()]);
    assert!(
        !warn33("x.rar", &data, &["service-data record"]),
        "rar5 agreeing service-data record flagged: {:?}",
        probe_archive("x.rar", &data).warnings
    );
}

#[test]
fn proof33_rar5_empty_service_data_more() {
    // Round 32 named empty QO/RR/AV data; the comment,
    // ACL, stream, owner, and EA services likewise exist
    // only for their data area.
    for name in [&b"CMT"[..], b"ACL", b"STM", b"UOW", b"EA2"] {
        let data = rar5_33(vec![rar5_main33(), rar5_service33(name, &[]), rar5_end33()]);
        assert!(
            warn33("x.rar", &data, &["service header carries no"]),
            "rar5 empty service {name:?} probed clean: {:?}",
            probe_archive("x.rar", &data).warnings
        );
    }
    let data = rar5_33(vec![
        rar5_main33(),
        rar5_service33(b"ACL", &[1]),
        rar5_end33(),
    ]);
    assert!(
        !warn33("x.rar", &data, &["service header carries no"]),
        "rar5 agreeing ACL service flagged: {:?}",
        probe_archive("x.rar", &data).warnings
    );
}

#[test]
fn proof33_rar5_empty_extra_records() {
    // Extra records whose flags claim nothing (owner with
    // no names/ids, time with no times, version with no
    // version, locator/metadata with neither half) are
    // claims no reader can use.
    let file = |record: u64, payload: &[u8]| {
        rar5_33(vec![
            rar5_main33(),
            rar5_block33(
                2,
                &rar5_fields33(0, 1, b"a.txt"),
                &rar5_extra33(record, payload),
                &[1],
            ),
            rar5_end33(),
        ])
    };
    for (record, payload, needle) in [
        (6u64, &[0u8][..], "owner record carries no"),
        (3, &[1][..], "time record carries no"),
        (4, &[0][..], "version record carries no"),
    ] {
        let data = file(record, payload);
        assert!(
            warn33("x.rar", &data, &[needle]),
            "rar5 empty record {record} probed clean: {:?}",
            probe_archive("x.rar", &data).warnings
        );
    }
    for (record, needle) in [
        (1u64, "locator record carries no"),
        (2, "metadata record carries no"),
    ] {
        let main = rar5_block33(1, &[0], &rar5_extra33(record, &[0]), &[]);
        let data = rar5_33(vec![main, rar5_end33()]);
        assert!(
            warn33("x.rar", &data, &[needle]),
            "rar5 empty main record {record} probed clean: {:?}",
            probe_archive("x.rar", &data).warnings
        );
    }
    // Agreeing records are not flagged for emptiness.
    let data = file(6, &[1, 1, b'x']);
    assert!(
        !warn33("x.rar", &data, &["carries no"]),
        "rar5 agreeing owner record flagged: {:?}",
        probe_archive("x.rar", &data).warnings
    );
}

#[test]
fn proof33_rar5_version_zero_and_redirection_flags() {
    // A version record claiming version zero, and a
    // redirection record setting flag bits past the
    // directory bit, are values no writer emits.
    let data = rar5_33(vec![
        rar5_main33(),
        rar5_block33(
            2,
            &rar5_fields33(0, 1, b"a.txt"),
            &rar5_extra33(4, &[1, 0]),
            &[1],
        ),
        rar5_end33(),
    ]);
    assert!(
        warn33("x.rar", &data, &["version record"]),
        "rar5 version zero probed clean: {:?}",
        probe_archive("x.rar", &data).warnings
    );
    let data = rar5_33(vec![
        rar5_main33(),
        rar5_block33(
            2,
            &rar5_fields33(0, 1, b"a.txt"),
            &rar5_extra33(5, &[1, 0x02, 1, b'x']),
            &[1],
        ),
        rar5_end33(),
    ]);
    assert!(
        warn33("x.rar", &data, &["redirection record"]),
        "rar5 redirection reserved flags probed clean: {:?}",
        probe_archive("x.rar", &data).warnings
    );
    let data = rar5_33(vec![
        rar5_main33(),
        rar5_block33(
            2,
            &rar5_fields33(0, 1, b"a.txt"),
            &rar5_extra33(5, &[1, 0x01, 1, b'x']),
            &[1],
        ),
        rar5_end33(),
    ]);
    assert!(
        !warn33("x.rar", &data, &["redirection record"]),
        "rar5 agreeing redirection flagged: {:?}",
        probe_archive("x.rar", &data).warnings
    );
}

#[test]
fn proof33_rar5_encryption_kdf_count() {
    // The KDF count byte is a log2 iteration count; past
    // the writer range it is a derivation denial of
    // service no reader should start.
    let mut payload = vec![0u8, 0, 99];
    payload.extend_from_slice(&[0u8; 16]);
    let data = rar5_33(vec![
        rar5_main33(),
        rar5_block33(
            2,
            &rar5_fields33(0, 1, b"a.txt"),
            &rar5_extra33(1, &payload),
            &[1],
        ),
        rar5_end33(),
    ]);
    assert!(
        warn33("x.rar", &data, &["kdf"]),
        "rar5 encryption record kdf probed clean: {:?}",
        probe_archive("x.rar", &data).warnings
    );
    let mut fields = vec![0u8, 0, 99];
    fields.extend_from_slice(&[0u8; 16]);
    let data = rar5_33(vec![
        rar5_main33(),
        rar5_block33(4, &fields, &[], &[]),
        rar5_end33(),
    ]);
    assert!(
        warn33("x.rar", &data, &["kdf"]),
        "rar5 encryption header kdf probed clean: {:?}",
        probe_archive("x.rar", &data).warnings
    );
    let mut payload = vec![0u8, 0, 15];
    payload.extend_from_slice(&[0u8; 16]);
    let data = rar5_33(vec![
        rar5_main33(),
        rar5_block33(
            2,
            &rar5_fields33(0, 1, b"a.txt"),
            &rar5_extra33(1, &payload),
            &[1],
        ),
        rar5_end33(),
    ]);
    assert!(
        !warn33("x.rar", &data, &["kdf"]),
        "rar5 agreeing kdf flagged: {:?}",
        probe_archive("x.rar", &data).warnings
    );
}

// ------------------------------------------------------------ RAR4

fn rar4_block33(header_type: u8, flags: u16, fields: &[u8], data: &[u8]) -> Vec<u8> {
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
fn rar4_main33() -> Vec<u8> {
    rar4_block33(0x73, 0, &[0; 6], &[])
}
fn rar4_end33() -> Vec<u8> {
    rar4_block33(0x7b, 0, &[], &[])
}
fn rar4_33(blocks: Vec<Vec<u8>>) -> Vec<u8> {
    let mut out = b"Rar!\x1a\x07\x00".to_vec();
    for b in blocks {
        out.extend_from_slice(&b);
    }
    out
}
fn rar4_file33(name: &[u8]) -> Vec<u8> {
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
    rar4_block33(0x74, 0x8000, &fields, &[1])
}
fn rar4_subblock33(subtype: u16, data: &[u8]) -> Vec<u8> {
    let mut fields = Vec::new();
    fields.extend_from_slice(&(data.len() as u32).to_le_bytes());
    fields.extend_from_slice(&subtype.to_le_bytes());
    fields.push(0);
    rar4_block33(0x77, 0x8000, &fields, data)
}

#[test]
fn proof33_rar4_subblock_empty_and_orphan() {
    // A subblock describes the file header before it; one
    // with no preceding file, or with no data, describes
    // nothing.
    let data = rar4_33(vec![
        rar4_main33(),
        rar4_subblock33(0x0100, &[1]),
        rar4_end33(),
    ]);
    assert!(
        warn33("x.rar", &data, &["subblock"]),
        "rar4 orphan subblock probed clean: {:?}",
        probe_archive("x.rar", &data).warnings
    );
    let data = rar4_33(vec![
        rar4_main33(),
        rar4_file33(b"a.txt"),
        rar4_subblock33(0x0100, &[]),
        rar4_end33(),
    ]);
    assert!(
        warn33("x.rar", &data, &["subblock"]),
        "rar4 empty subblock probed clean: {:?}",
        probe_archive("x.rar", &data).warnings
    );
    let data = rar4_33(vec![
        rar4_main33(),
        rar4_file33(b"a.txt"),
        rar4_subblock33(0x0100, &[1]),
        rar4_end33(),
    ]);
    assert!(
        !warn33("x.rar", &data, &["subblock"]),
        "rar4 agreeing subblock flagged: {:?}",
        probe_archive("x.rar", &data).warnings
    );
}

#[test]
fn proof33_rar4_subblock_duplicate_same_file() {
    // Two subblocks of one subtype for one file split
    // readers on which counts; the same subtype for two
    // files is ordinary.
    let data = rar4_33(vec![
        rar4_main33(),
        rar4_file33(b"a.txt"),
        rar4_subblock33(0x0100, &[1]),
        rar4_subblock33(0x0100, &[2]),
        rar4_end33(),
    ]);
    assert!(
        warn33("x.rar", &data, &["duplicate subblock"]),
        "rar4 duplicate subblock probed clean: {:?}",
        probe_archive("x.rar", &data).warnings
    );
    let data = rar4_33(vec![
        rar4_main33(),
        rar4_file33(b"a.txt"),
        rar4_subblock33(0x0100, &[1]),
        rar4_file33(b"b.txt"),
        rar4_subblock33(0x0100, &[2]),
        rar4_end33(),
    ]);
    assert!(
        !warn33("x.rar", &data, &["duplicate subblock", "subblock"]),
        "rar4 per-file subblocks flagged: {:?}",
        probe_archive("x.rar", &data).warnings
    );
}

#[test]
fn proof33_rar4_service_empty_data() {
    // RAR4 service headers are file-shaped; a comment /
    // quick-open / recovery / authenticity / ACL service
    // with no packed data carries nothing.
    let service = |name: &[u8]| {
        let mut fields = Vec::new();
        fields.extend_from_slice(&0u32.to_le_bytes());
        fields.extend_from_slice(&0u32.to_le_bytes());
        fields.push(2);
        fields.extend_from_slice(&0u32.to_le_bytes());
        fields.extend_from_slice(&0u32.to_le_bytes());
        fields.push(29);
        fields.push(0x30);
        fields.extend_from_slice(&(name.len() as u16).to_le_bytes());
        fields.extend_from_slice(&0u32.to_le_bytes());
        fields.extend_from_slice(name);
        rar4_block33(0x7a, 0x8000, &fields, &[])
    };
    for name in [&b"CMT"[..], b"QO", b"RR", b"AV", b"ACL"] {
        let data = rar4_33(vec![rar4_main33(), service(name), rar4_end33()]);
        assert!(
            warn33("x.rar", &data, &["service header carries no"]),
            "rar4 empty service {name:?} probed clean: {:?}",
            probe_archive("x.rar", &data).warnings
        );
    }
}

// ------------------------------------------------------------ ISO

fn iso33(sectors: usize, mutate: &dyn Fn(&mut Vec<u8>, usize)) -> Vec<u8> {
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
fn boot33(data: &mut [u8], desc_sector: usize, cat_sector: usize, load_sector: u32) {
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
    boot_fix33(data, cat);
    let init = cat + 32;
    data[init] = 0x88;
    data[init + 6..init + 8].copy_from_slice(&4u16.to_le_bytes());
    data[init + 8..init + 12].copy_from_slice(&load_sector.to_le_bytes());
}
fn boot_fix33(data: &mut [u8], head: usize) {
    data[head + 28..head + 30].copy_from_slice(&0u16.to_le_bytes());
    let sum: u32 = (0..16)
        .map(|i| u16::from_le_bytes([data[head + i * 2], data[head + i * 2 + 1]]) as u32)
        .sum();
    let fix = (0u32.wrapping_sub(sum) & 0xffff) as u16;
    data[head + 28..head + 30].copy_from_slice(&fix.to_le_bytes());
}
fn boot_section33(data: &mut [u8], head: usize, header_id: u8, platform: u8, id: &[u8]) {
    data[head] = header_id;
    data[head + 1] = platform;
    data[head + 4..head + 4 + id.len()].copy_from_slice(id);
    data[head + 30] = 0x55;
    data[head + 31] = 0xaa;
    boot_fix33(data, head);
}
fn boot_entry33(data: &mut [u8], at: usize, load_sector: u32) {
    data[at] = 0x88;
    data[at + 6..at + 8].copy_from_slice(&4u16.to_le_bytes());
    data[at + 8..at + 12].copy_from_slice(&load_sector.to_le_bytes());
}

#[test]
fn proof33_iso_boot_id_string() {
    // The validation/section id string is printable ASCII,
    // zero-padded; a UEFI-named id belongs to the EFI
    // platform byte.
    let data = iso33(23, &|data, _at| {
        boot33(data, 19, 20, 21);
        data[20 * 2048 + 4] = 0xff;
        boot_fix33(data, 20 * 2048);
    });
    assert!(
        warn33("x.iso", &data, &["boot catalog", "id string"]),
        "iso boot id non-printable probed clean: {:?}",
        probe_archive("x.iso", &data).warnings
    );
    let data = iso33(23, &|data, _at| {
        boot33(data, 19, 20, 21);
        data[20 * 2048 + 4..20 * 2048 + 8].copy_from_slice(b"UEFI");
        boot_fix33(data, 20 * 2048);
    });
    assert!(
        warn33("x.iso", &data, &["boot catalog", "id string"]),
        "iso boot UEFI id on x86 platform probed clean: {:?}",
        probe_archive("x.iso", &data).warnings
    );
    let data = iso33(23, &|data, _at| {
        boot33(data, 19, 20, 21);
        data[20 * 2048 + 4] = b'A';
        data[20 * 2048 + 6] = b'B';
        boot_fix33(data, 20 * 2048);
    });
    assert!(
        warn33("x.iso", &data, &["boot catalog", "id string"]),
        "iso boot id nonzero after NUL probed clean: {:?}",
        probe_archive("x.iso", &data).warnings
    );
    let data = iso33(23, &|data, _at| {
        boot33(data, 19, 20, 21);
        boot_section33(data, 20 * 2048 + 64, 0x90, 0xef, &[0xff]);
        boot_entry33(data, 20 * 2048 + 96, 21);
    });
    assert!(
        warn33(
            "x.iso",
            &data,
            &["boot catalog", "boot section", "id string"]
        ),
        "iso boot section id non-printable probed clean: {:?}",
        probe_archive("x.iso", &data).warnings
    );
    let data = iso33(23, &|data, _at| {
        boot33(data, 19, 20, 21);
        boot_section33(data, 20 * 2048 + 64, 0x90, 0xef, b"UEFI");
        boot_entry33(data, 20 * 2048 + 96, 21);
    });
    assert!(
        !warn33(
            "x.iso",
            &data,
            &["boot catalog", "boot section", "id string"]
        ),
        "iso agreeing boot id flagged: {:?}",
        probe_archive("x.iso", &data).warnings
    );
}

#[test]
fn proof33_iso_boot_duplicate_platform_section() {
    // Two sections for one platform split firmware on
    // which section's entries boot.
    let data = iso33(23, &|data, _at| {
        boot33(data, 19, 20, 21);
        boot_section33(data, 20 * 2048 + 64, 0x91, 0xef, b"UEFI");
        boot_entry33(data, 20 * 2048 + 96, 21);
        boot_section33(data, 20 * 2048 + 128, 0x90, 0xef, b"UEFI");
        boot_entry33(data, 20 * 2048 + 160, 21);
    });
    assert!(
        warn33("x.iso", &data, &["boot section", "boot catalog"]),
        "iso boot duplicate platform probed clean: {:?}",
        probe_archive("x.iso", &data).warnings
    );
    let data = iso33(23, &|data, _at| {
        boot33(data, 19, 20, 21);
        boot_section33(data, 20 * 2048 + 64, 0x91, 0xef, b"UEFI");
        boot_entry33(data, 20 * 2048 + 96, 21);
        boot_section33(data, 20 * 2048 + 128, 0x90, 0, b"");
        boot_entry33(data, 20 * 2048 + 160, 21);
    });
    assert!(
        !warn33("x.iso", &data, &["boot section", "boot catalog"]),
        "iso boot distinct platforms flagged: {:?}",
        probe_archive("x.iso", &data).warnings
    );
}

fn supp33(data: &mut [u8], sectors: u32, root_extent: u32) {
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
fn iso_record33(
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
fn ucs2_33(text: &str) -> Vec<u8> {
    text.encode_utf16().flat_map(|u| u.to_be_bytes()).collect()
}
/// Joliet root at sector 21 with a SUB directory at 22
/// holding A.TXT at 23, and a Joliet path table at sector
/// 20 naming root and SUB; `extra` appends to the subdir,
/// `pt` rewrites the path table.
fn joliet_tree33(data: &mut [u8], extra: &dyn Fn(&mut [u8], usize), pt: &dyn Fn(&mut [u8])) {
    supp33(data, 25, 21);
    let desc = 19 * 2048;
    // Path table: root record (10 bytes) + SUB record
    // (8 + 6 UCS-2 bytes = 14) = 24 bytes at sector 20.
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
    data[second + 8..second + 14].copy_from_slice(&ucs2_33("SUB"));
    pt(data);
    let mut at = 21 * 2048;
    at += iso_record33(data, at, 21, 2048, 2, &[0]);
    at += iso_record33(data, at, 21, 2048, 2, &[1]);
    iso_record33(data, at, 22, 2048, 2, &ucs2_33("SUB"));
    let mut at = 22 * 2048;
    at += iso_record33(data, at, 22, 2048, 2, &[0]);
    at += iso_record33(data, at, 21, 2048, 2, &[1]);
    at += iso_record33(data, at, 23, 5, 0, &ucs2_33("A.TXT"));
    extra(data, at);
}

#[test]
fn proof33_iso_joliet_multi_extent() {
    // A multi-extent Joliet file repeats its name on the
    // continuation record by design; a continuation naming
    // another file, or no continuation at all, is a lie
    // the primary walk already names.
    let set_flags = |data: &mut [u8], at: usize, flags: u8| data[at + 25] = flags;
    // Agreeing continuation: A.TXT multi-extent, then
    // A.TXT again as the final extent.
    let data = iso33(25, &|data, _at| {
        joliet_tree33(
            data,
            &|data, at| {
                iso_record33(data, at, 23, 5, 0, &ucs2_33("A.TXT"));
            },
            &|_| {},
        );
        // A.TXT record sits after the two dot records.
        set_flags(data, 22 * 2048 + 68, 0x80);
    });
    assert!(
        !warn33("x.iso", &data, &["joliet"]),
        "iso joliet multi-extent continuation flagged: {:?}",
        probe_archive("x.iso", &data).warnings
    );
    for extra in [
        &(|data: &mut [u8], at: usize| {
            iso_record33(data, at, 23, 5, 0, &ucs2_33("B.TXT"));
        }) as &dyn Fn(&mut [u8], usize),
        &(|_data: &mut [u8], _at: usize| {}),
    ] {
        let data = iso33(25, &|data, _at| {
            joliet_tree33(data, extra, &|_| {});
            set_flags(data, 22 * 2048 + 68, 0x80);
        });
        assert!(
            warn33("x.iso", &data, &["joliet"]),
            "iso joliet multi-extent lie probed clean: {:?}",
            probe_archive("x.iso", &data).warnings
        );
    }
}

#[test]
fn proof33_iso_joliet_path_table_agreement() {
    // Below the root, the Joliet path table and the
    // directory tree describe the same directories: a
    // tree directory missing from the table, a table
    // extent naming other bytes, or a table parent naming
    // the directory itself splits readers.
    let data = iso33(25, &|data, _at| joliet_tree33(data, &|_, _| {}, &|_| {}));
    assert!(
        !warn33("x.iso", &data, &["joliet"]),
        "iso agreeing joliet tree/table flagged: {:?}",
        probe_archive("x.iso", &data).warnings
    );
    for pt in [
        // Table shrinks to the root record only: SUB is
        // in the tree but not the table.
        &(|data: &mut [u8]| {
            let desc = 19 * 2048;
            data[desc + 132..desc + 136].copy_from_slice(&10u32.to_le_bytes());
            data[desc + 136..desc + 140].copy_from_slice(&10u32.to_be_bytes());
        }) as &dyn Fn(&mut [u8]),
        // SUB extent in the table names the file sector.
        &(|data: &mut [u8]| {
            data[20 * 2048 + 12..20 * 2048 + 16].copy_from_slice(&23u32.to_le_bytes());
        }),
        // SUB parent index names SUB itself.
        &(|data: &mut [u8]| {
            data[20 * 2048 + 16..20 * 2048 + 18].copy_from_slice(&2u16.to_le_bytes());
        }),
    ] {
        let data = iso33(25, &|data, _at| joliet_tree33(data, &|_, _| {}, pt));
        assert!(
            warn33("x.iso", &data, &["joliet path table", "joliet directory"]),
            "iso joliet table/tree disagreement probed clean: {:?}",
            probe_archive("x.iso", &data).warnings
        );
    }
}

// ------------------------------------------------------------ 7z

fn sevenzip33(packed: &[u8], next: &[u8]) -> Vec<u8> {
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
fn streams33(
    packed: &[u8],
    coders: &[u8],
    unpack: u8,
    folder_crc: Option<u32>,
    substreams: Option<&[u8]>,
    names: &[&str],
) -> Vec<u8> {
    let mut next = vec![0x01, 0x04, 0x06, 0x00, 0x01, 0x09, packed.len() as u8, 0x00];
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
    sevenzip33(packed, &next)
}

#[test]
fn proof33_sevenzip_delta_folder_crc_verified() {
    // A Delta folder's folder CRC covers the decoded
    // bytes: cumulative sums at the declared distance.
    // Distance 1 over "hello" packs the byte differences.
    let plain = b"hello";
    let mut packed = Vec::new();
    let mut prev = 0u8;
    for &b in plain {
        packed.push(b.wrapping_sub(prev));
        prev = b;
    }
    let coders = [0x01, 0x41, 0x03, 0x01, 0x00, 0x05];
    let data = streams33(&packed, &coders, 5, Some(0xdead_beef), None, &["a"]);
    assert!(
        warn33("x.7z", &data, &["folder crc"]),
        "7z delta folder crc lie probed clean: {:?}",
        probe_archive("x.7z", &data).warnings
    );
    let data = streams33(
        &packed,
        &coders,
        5,
        Some(crate::strict::crc32(plain)),
        None,
        &["a"],
    );
    assert!(
        !warn33("x.7z", &data, &["crc"]),
        "7z agreeing delta folder crc flagged: {:?}",
        probe_archive("x.7z", &data).warnings
    );
    // Distance 2: two interleaved cumulative channels.
    let plain = b"abcdef";
    let mut packed = Vec::new();
    let mut state = [0u8; 2];
    for (i, &b) in plain.iter().enumerate() {
        packed.push(b.wrapping_sub(state[i % 2]));
        state[i % 2] = b;
    }
    let coders = [0x01, 0x41, 0x03, 0x01, 0x01, 0x06];
    let data = streams33(
        &packed,
        &coders,
        6,
        Some(crate::strict::crc32(plain)),
        None,
        &["a"],
    );
    assert!(
        !warn33("x.7z", &data, &["crc"]),
        "7z agreeing delta-2 folder crc flagged: {:?}",
        probe_archive("x.7z", &data).warnings
    );
    let data = streams33(&packed, &coders, 6, Some(0xdead_beef), None, &["a"]);
    assert!(
        warn33("x.7z", &data, &["folder crc"]),
        "7z delta-2 folder crc lie probed clean: {:?}",
        probe_archive("x.7z", &data).warnings
    );
}

#[test]
fn proof33_sevenzip_branch_folder_crc_verified() {
    // Branch-filter folders (PPC/SPARC/ARM) store branch
    // targets absolute; the folder CRC covers the decoded
    // relative form. Each case: a branch at offset 4 with
    // a +8 relative target.
    // PPC BL: original 0x48000009, stored dest 12.
    // SPARC CALL: original imm 2, stored imm 3.
    // ARM BL: original imm 2, stored imm 5 (pc+8 pipeline).
    for (coder, original, packed) in [
        (
            [0x03u8, 0x03, 0x02, 0x05],
            [0, 0, 0, 0, 0x48, 0, 0, 0x09],
            [0, 0, 0, 0, 0x48, 0, 0, 0x0d],
        ),
        (
            [0x03, 0x03, 0x08, 0x05],
            [0, 0, 0, 0, 0x40, 0, 0, 0x02],
            [0, 0, 0, 0, 0x40, 0, 0, 0x03],
        ),
        (
            [0x03, 0x03, 0x05, 0x01],
            [0, 0, 0, 0, 0x02, 0, 0, 0xeb],
            [0, 0, 0, 0, 0x05, 0, 0, 0xeb],
        ),
    ] {
        let mut coders = vec![0x01, 0x04];
        coders.extend_from_slice(&coder);
        coders.push(0x08);
        let data = streams33(&packed, &coders, 8, Some(0xdead_beef), None, &["a"]);
        assert!(
            warn33("x.7z", &data, &["folder crc"]),
            "7z branch {coder:02x?} folder crc lie probed clean: {:?}",
            probe_archive("x.7z", &data).warnings
        );
        let data = streams33(
            &packed,
            &coders,
            8,
            Some(crate::strict::crc32(&original)),
            None,
            &["a"],
        );
        assert!(
            !warn33("x.7z", &data, &["crc"]),
            "7z agreeing branch {coder:02x?} folder crc flagged: {:?}",
            probe_archive("x.7z", &data).warnings
        );
    }
}

#[test]
fn proof33_sevenzip_delta_substream_crc_verified() {
    // Substream CRCs of a Delta folder slice the decoded
    // bytes by the declared substream sizes.
    let plain = b"hello";
    let mut packed = Vec::new();
    let mut prev = 0u8;
    for &b in plain {
        packed.push(b.wrapping_sub(prev));
        prev = b;
    }
    let coders = [0x01, 0x41, 0x03, 0x01, 0x00, 0x05];
    let mut body = vec![0x0d, 0x02, 0x09, 0x02, 0x0a, 0x01];
    body.extend_from_slice(&crate::strict::crc32(b"he").to_le_bytes());
    body.extend_from_slice(&0xdead_beefu32.to_le_bytes());
    let data = streams33(&packed, &coders, 5, None, Some(&body), &["a", "b"]);
    assert!(
        warn33("x.7z", &data, &["substream crc"]),
        "7z delta substream crc lie probed clean: {:?}",
        probe_archive("x.7z", &data).warnings
    );
    let mut body = vec![0x0d, 0x02, 0x09, 0x02, 0x0a, 0x01];
    body.extend_from_slice(&crate::strict::crc32(b"he").to_le_bytes());
    body.extend_from_slice(&crate::strict::crc32(b"llo").to_le_bytes());
    let data = streams33(&packed, &coders, 5, None, Some(&body), &["a", "b"]);
    assert!(
        !warn33("x.7z", &data, &["crc"]),
        "7z agreeing delta substream crcs flagged: {:?}",
        probe_archive("x.7z", &data).warnings
    );
}

// ------------------------------------------------------------ names / folds

#[test]
fn proof33_compatibility_fold_squared_words_and_ideographs() {
    for (spelled, plain) in [
        ("\u{1f18e}.txt", "ab.txt"),
        ("\u{1f191}.txt", "cl.txt"),
        ("\u{1f192}.txt", "cool.txt"),
        ("\u{1f193}.txt", "free.txt"),
        ("\u{1f194}.txt", "id.txt"),
        ("\u{1f195}.txt", "new.txt"),
        ("\u{1f196}.txt", "ng.txt"),
        ("\u{1f197}.txt", "ok.txt"),
        ("\u{1f198}.txt", "sos.txt"),
        ("\u{1f199}.txt", "up!.txt"),
        ("\u{1f19a}.txt", "vs.txt"),
        ("\u{3231}.txt", "(\u{682a}).txt"),
        ("\u{3232}.txt", "(\u{6709}).txt"),
        ("\u{3239}.txt", "(\u{4ee3}).txt"),
        ("\u{32a3}.txt", "\u{6b63}.txt"),
        ("\u{32a4}.txt", "\u{4e0a}.txt"),
        ("\u{32a5}.txt", "\u{4e2d}.txt"),
        ("\u{32a6}.txt", "\u{4e0b}.txt"),
        ("\u{32a7}.txt", "\u{5de6}.txt"),
        ("\u{32a8}.txt", "\u{53f3}.txt"),
        ("\u{32a9}.txt", "\u{533b}.txt"),
        ("\u{32aa}.txt", "\u{5b97}.txt"),
        ("\u{32ab}.txt", "\u{5b66}.txt"),
        ("\u{32ac}.txt", "\u{76e3}.txt"),
        ("\u{32ad}.txt", "\u{4f01}.txt"),
        ("\u{32ae}.txt", "\u{8cc7}.txt"),
        ("\u{32af}.txt", "\u{5354}.txt"),
        ("\u{32b0}.txt", "\u{591c}.txt"),
    ] {
        assert!(
            names_collide_windows(spelled, plain),
            "{spelled:?} / {plain:?} do not collide"
        );
    }
}

#[test]
fn proof33_windows_mac_linux_planting_names_more() {
    for name in [
        "grubx64.efi",
        "mmx64.efi",
        "fbx64.efi",
        "shellx64.efi",
        "systemd-bootx64.efi",
        "memtest86.efi",
        ".apdisk",
        ".lsoverride",
        "recentfilecache.bcf",
        "grldr",
        "bootsect.dos",
        ".quarantine/evil.txt",
    ] {
        assert_ne!(
            classify_entry_name(name),
            NameClass::Safe,
            "{name:?} classified safe"
        );
    }
}

#[test]
fn proof33_nested_archive_more_extensions() {
    for name in [
        "inner.mtz",
        "inner.hwt",
        "inner.lottie",
        "inner.skp",
        "inner.amf",
        "inner.reality",
        "inner.litematic",
        "inner.mca",
        "inner.ncf",
        "inner.mst",
        "inner.tot",
        "inner.sin",
        "inner.ozip",
        "inner.ofp",
        "inner.pac",
        "inner.scriv",
    ] {
        assert!(looks_like_nested_archive(name), "{name} not nested-archive");
    }
}

#[test]
fn proof33_split_volume_new_bases() {
    for name in [
        "a.mtz.001",
        "a.hwt.001",
        "a.lottie.001",
        "a.skp.001",
        "a.amf.001",
        "a.litematic.001",
        "a.mca.001",
        "a.ozip.001",
    ] {
        let split = detect_split_volume(name);
        assert!(
            split.as_ref().is_some_and(|s| s.index == Some(1)),
            "{name:?} split detection: {split:?}"
        );
    }
}

#[test]
fn proof33_link_target_more_handler_schemes() {
    for target in [
        "webex:evil",
        "gotomeeting:evil",
        "ringcentral:evil",
        "h323:evil",
        "ms-outlook:evil",
        "ms-project:evil",
        "onedrive:evil",
        "sharepoint:evil",
        "googlechrome:evil",
        "firefox:evil",
        "safari:evil",
        "tidal:evil",
        "twitch:evil",
        "github:evil",
    ] {
        assert_eq!(
            classify_link_target("link", Some("symlink"), target),
            LinkEscape::Absolute,
            "link target {target:?} not judged absolute"
        );
    }
}

#[test]
fn proof33_converted_strips_new_archive_extensions() {
    for name in ["a.zip.mtz", "a.tar.lottie", "a.7z.skp", "a.zip.amf"] {
        let converted = converted_name(name, CreateSpec::default());
        assert_eq!(converted, "a-converted.zip", "converted name for {name:?}");
    }
}
