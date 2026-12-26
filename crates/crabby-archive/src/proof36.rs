//! Proof/depth round 36: hostile/false-ready shapes rounds
//! 1-35 did not reach, including the round-35 candidates
//! (ISO boot image load extent against descriptor/catalog
//! sectors, 7z BCJ2 folder CRC in its bounded four-stream
//! form, RAR5 solid-flag agreement across a solid set).
//! RAR5 EA2 / RAR4 EA contents stay unjudged: their internal
//! binary shape is not confirmed in-repo, so only their
//! placement (orphan file service) is judged here.
//! Tests were written first against the pre-fix
//! behaviour; the seeded-fail count is recorded in the
//! round-36 commit/report.

use super::*;
use crate::analysis::looks_like_nested_archive;
use crate::probe::probe_archive;
use crate::strict::{classify_entry_name, names_collide_windows, NameClass};

fn warn36(file: &str, data: &[u8], needles: &[&str]) -> bool {
    probe_archive(file, data)
        .warnings
        .iter()
        .any(|w| needles.iter().any(|n| w.to_lowercase().contains(n)))
}

// ------------------------------------------------------------ RAR5

fn vint36(out: &mut Vec<u8>, mut value: u64) {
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
fn rar5_block36(
    header_type: u64,
    header_flags: u64,
    fields: &[u8],
    extra: &[u8],
    data: &[u8],
) -> Vec<u8> {
    let mut flags = header_flags;
    if !extra.is_empty() {
        flags |= 0x0001;
    }
    if !data.is_empty() {
        flags |= 0x0002;
    }
    let mut content = Vec::new();
    vint36(&mut content, header_type);
    vint36(&mut content, flags);
    if !extra.is_empty() {
        vint36(&mut content, extra.len() as u64);
    }
    if !data.is_empty() {
        vint36(&mut content, data.len() as u64);
    }
    content.extend_from_slice(fields);
    content.extend_from_slice(extra);
    let mut header = Vec::new();
    vint36(&mut header, content.len() as u64);
    header.extend_from_slice(&content);
    let crc = crate::strict::crc32(&header);
    let mut out = crc.to_le_bytes().to_vec();
    out.extend_from_slice(&header);
    out.extend_from_slice(data);
    out
}
fn rar5_36(blocks: Vec<Vec<u8>>) -> Vec<u8> {
    let mut out = b"Rar!\x1a\x07\x01\x00".to_vec();
    for b in blocks {
        out.extend_from_slice(&b);
    }
    out
}
fn rar5_fields36(file_flags: u64, unpacked: u64, compression: u64, name: &[u8]) -> Vec<u8> {
    let mut fields = Vec::new();
    vint36(&mut fields, file_flags);
    vint36(&mut fields, unpacked);
    vint36(&mut fields, 0); // attributes
    vint36(&mut fields, compression);
    vint36(&mut fields, 1); // host OS unix
    vint36(&mut fields, name.len() as u64);
    fields.extend_from_slice(name);
    fields
}
fn rar5_main36(archive_flags: u64) -> Vec<u8> {
    let mut fields = Vec::new();
    vint36(&mut fields, archive_flags);
    if archive_flags & 0x02 != 0 {
        vint36(&mut fields, 1); // volume number
    }
    rar5_block36(1, 0, &fields, &[], &[])
}
fn rar5_end36() -> Vec<u8> {
    rar5_block36(5, 0, &[0], &[], &[])
}
/// A compressed (method 1) file; `solid` sets the solid
/// bit and `dict` the dictionary-size bits of the
/// compression info.
fn rar5_file36(name: &[u8], solid: bool, dict: u64) -> Vec<u8> {
    let compression = (1 << 7) | (dict << 10) | if solid { 0x40 } else { 0 };
    rar5_block36(
        2,
        0,
        &rar5_fields36(0, 4, compression, name),
        &[],
        &[1, 2, 3, 4],
    )
}
fn rar5_service36(service: &[u8], data: &[u8]) -> Vec<u8> {
    rar5_block36(
        3,
        0,
        &rar5_fields36(0, data.len() as u64, 0, service),
        &[],
        data,
    )
}
fn acl_good36() -> Vec<u8> {
    let mut sd = vec![1u8, 0];
    sd.extend_from_slice(&0x8000u16.to_le_bytes());
    sd.extend_from_slice(&20u32.to_le_bytes());
    sd.extend_from_slice(&0u32.to_le_bytes());
    sd.extend_from_slice(&0u32.to_le_bytes());
    sd.extend_from_slice(&0u32.to_le_bytes());
    sd.extend_from_slice(&[1, 1, 0, 0, 0, 0, 0, 5]);
    sd.extend_from_slice(&18u32.to_le_bytes());
    sd
}

#[test]
fn proof36_rar5_solid_flag_without_archive_solid() {
    // A per-file solid flag claims the dictionary of the
    // files before it; the main header's archive solid
    // flag is what declares that set. Solid files under a
    // non-solid main header split readers on whether the
    // dictionary continues.
    let data = rar5_36(vec![
        rar5_main36(0),
        rar5_file36(b"a.txt", false, 0),
        rar5_file36(b"b.txt", true, 0),
        rar5_end36(),
    ]);
    assert!(
        warn36("x.rar", &data, &["solid"]),
        "rar5 solid file under non-solid main probed clean: {:?}",
        probe_archive("x.rar", &data).warnings
    );
    // Agreeing set: archive solid, later file solid.
    let data = rar5_36(vec![
        rar5_main36(0x04),
        rar5_file36(b"a.txt", false, 0),
        rar5_file36(b"b.txt", true, 0),
        rar5_end36(),
    ]);
    assert!(
        !warn36("x.rar", &data, &["solid"]),
        "rar5 agreeing solid set flagged: {:?}",
        probe_archive("x.rar", &data).warnings
    );
    // A writer may omit the per-file flag inside a solid
    // archive (the archive flag still marks it solid);
    // that omission is not judged.
    let data = rar5_36(vec![
        rar5_main36(0x04),
        rar5_file36(b"a.txt", false, 0),
        rar5_file36(b"b.txt", false, 0),
        rar5_end36(),
    ]);
    assert!(
        !warn36("x.rar", &data, &["solid"]),
        "rar5 solid archive with omitted per-file flag flagged: {:?}",
        probe_archive("x.rar", &data).warnings
    );
}

#[test]
fn proof36_rar5_first_data_entry_solid() {
    // The first data entry has no predecessor dictionary
    // to continue, unless this volume continues an
    // earlier one (split-before header flag or a non-zero
    // volume number).
    let data = rar5_36(vec![
        rar5_main36(0x04),
        rar5_file36(b"a.txt", true, 0),
        rar5_end36(),
    ]);
    assert!(
        warn36("x.rar", &data, &["solid"]),
        "rar5 solid first entry probed clean: {:?}",
        probe_archive("x.rar", &data).warnings
    );
    // A directory before it contributes no dictionary, so
    // the first file after it is still the first data
    // entry.
    let dir = rar5_block36(2, 0, &rar5_fields36(1, 0, 0, b"dir"), &[], &[]);
    let data = rar5_36(vec![
        rar5_main36(0x04),
        dir,
        rar5_file36(b"a.txt", true, 0),
        rar5_end36(),
    ]);
    assert!(
        warn36("x.rar", &data, &["solid"]),
        "rar5 solid first file after directory probed clean: {:?}",
        probe_archive("x.rar", &data).warnings
    );
    // Continuation volume: split-before first entry.
    let compression = (1 << 7) | 0x40;
    let first = rar5_block36(
        2,
        0x0008,
        &rar5_fields36(0, 4, compression, b"a.txt"),
        &[],
        &[1, 2, 3, 4],
    );
    let data = rar5_36(vec![rar5_main36(0x04), first, rar5_end36()]);
    assert!(
        !warn36("x.rar", &data, &["solid"]),
        "rar5 split-before solid first entry flagged: {:?}",
        probe_archive("x.rar", &data).warnings
    );
    // Continuation volume: volume number present.
    let data = rar5_36(vec![
        rar5_main36(0x04 | 0x02),
        rar5_file36(b"a.txt", true, 0),
        rar5_end36(),
    ]);
    assert!(
        !warn36("x.rar", &data, &["solid"]),
        "rar5 later-volume solid first entry flagged: {:?}",
        probe_archive("x.rar", &data).warnings
    );
}

#[test]
fn proof36_rar5_solid_directory_and_service() {
    // Directories and service headers carry no dictionary
    // stream; a solid flag on either is a claim no reader
    // can honour the same way.
    let dir = rar5_block36(2, 0, &rar5_fields36(1, 0, 0x40, b"dir"), &[], &[]);
    let data = rar5_36(vec![rar5_main36(0x04), dir, rar5_end36()]);
    assert!(
        warn36("x.rar", &data, &["solid"]),
        "rar5 solid directory probed clean: {:?}",
        probe_archive("x.rar", &data).warnings
    );
    let service = rar5_block36(3, 0, &rar5_fields36(0, 2, 0x40, b"CMT"), &[], b"hi");
    let data = rar5_36(vec![
        rar5_main36(0x04),
        rar5_file36(b"a.txt", false, 0),
        service,
        rar5_end36(),
    ]);
    assert!(
        warn36("x.rar", &data, &["solid"]),
        "rar5 solid service header probed clean: {:?}",
        probe_archive("x.rar", &data).warnings
    );
}

#[test]
fn proof36_rar5_solid_dictionary_size_change() {
    // One solid set is compressed against one dictionary
    // size; a later solid file declaring another size
    // trims (or extends) the window readers rebuild.
    let data = rar5_36(vec![
        rar5_main36(0x04),
        rar5_file36(b"a.txt", false, 0),
        rar5_file36(b"b.txt", true, 5),
        rar5_end36(),
    ]);
    assert!(
        warn36("x.rar", &data, &["solid"]),
        "rar5 solid dictionary change probed clean: {:?}",
        probe_archive("x.rar", &data).warnings
    );
    let data = rar5_36(vec![
        rar5_main36(0x04),
        rar5_file36(b"a.txt", false, 3),
        rar5_file36(b"b.txt", true, 3),
        rar5_end36(),
    ]);
    assert!(
        !warn36("x.rar", &data, &["solid"]),
        "rar5 agreeing solid dictionary flagged: {:?}",
        probe_archive("x.rar", &data).warnings
    );
    // Outside a solid set each file may pick its own size.
    let data = rar5_36(vec![
        rar5_main36(0),
        rar5_file36(b"a.txt", false, 0),
        rar5_file36(b"b.txt", false, 5),
        rar5_end36(),
    ]);
    assert!(
        !warn36("x.rar", &data, &["solid"]),
        "rar5 non-solid dictionary sizes flagged: {:?}",
        probe_archive("x.rar", &data).warnings
    );
}

#[test]
fn proof36_rar5_file_service_orphan() {
    // ACL/STM/UOW/EA2 describe the file header before
    // them; before any file they describe nothing (the
    // RAR4 subblock orphan shape, one generation on).
    for (service, payload) in [
        (&b"ACL"[..], acl_good36()),
        (b"STM", b"stream\0data".to_vec()),
        (b"UOW", b"user\0group\0".to_vec()),
        (b"EA2", vec![1, 2, 3]),
    ] {
        let data = rar5_36(vec![
            rar5_main36(0),
            rar5_service36(service, &payload),
            rar5_end36(),
        ]);
        assert!(
            warn36("x.rar", &data, &["orphan", "preceding"]),
            "rar5 orphan service {service:?} probed clean: {:?}",
            probe_archive("x.rar", &data).warnings
        );
        let data = rar5_36(vec![
            rar5_main36(0),
            rar5_file36(b"a.txt", false, 0),
            rar5_service36(service, &payload),
            rar5_end36(),
        ]);
        assert!(
            !warn36("x.rar", &data, &["orphan", "preceding"]),
            "rar5 agreeing service {service:?} flagged: {:?}",
            probe_archive("x.rar", &data).warnings
        );
    }
    // Archive-level services need no preceding file.
    let data = rar5_36(vec![
        rar5_main36(0),
        rar5_service36(b"CMT", b"hi"),
        rar5_end36(),
    ]);
    assert!(
        !warn36("x.rar", &data, &["orphan", "preceding"]),
        "rar5 comment service flagged orphan: {:?}",
        probe_archive("x.rar", &data).warnings
    );
}

// ------------------------------------------------------------ RAR4

fn rar4_block36(header_type: u8, flags: u16, fields: &[u8], data: &[u8]) -> Vec<u8> {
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
fn rar4_36(blocks: Vec<Vec<u8>>) -> Vec<u8> {
    let mut out = b"Rar!\x1a\x07\x00".to_vec();
    for b in blocks {
        out.extend_from_slice(&b);
    }
    out
}
fn rar4_fields36(name: &[u8], data: &[u8], method: u8) -> Vec<u8> {
    let mut fields = Vec::new();
    fields.extend_from_slice(&(data.len() as u32).to_le_bytes());
    fields.extend_from_slice(&(data.len() as u32).to_le_bytes());
    fields.push(2); // host OS
    fields.extend_from_slice(&crate::strict::crc32(data).to_le_bytes());
    fields.extend_from_slice(&0u32.to_le_bytes());
    fields.push(29); // unpack version
    fields.push(method);
    fields.extend_from_slice(&(name.len() as u16).to_le_bytes());
    fields.extend_from_slice(&0u32.to_le_bytes());
    fields.extend_from_slice(name);
    fields
}
fn rar4_file36(name: &[u8], flags: u16) -> Vec<u8> {
    rar4_block36(0x74, 0x8000 | flags, &rar4_fields36(name, &[1], 0x31), &[1])
}
fn rar4_service36(service: &[u8], data: &[u8], flags: u16) -> Vec<u8> {
    rar4_block36(
        0x7a,
        0x8000 | flags,
        &rar4_fields36(service, data, 0x30),
        data,
    )
}
fn rar4_main36(flags: u16) -> Vec<u8> {
    rar4_block36(0x73, flags, &[0; 6], &[])
}
fn rar4_end36() -> Vec<u8> {
    rar4_block36(0x7b, 0, &[], &[])
}

#[test]
fn proof36_rar4_solid_flag_agreement() {
    // MHD_SOLID in the main header declares the solid
    // set and LHD_SOLID marks its later files, like the
    // RAR5 pair: a solid file under a non-solid main, or
    // a solid first file, was never judged.
    let data = rar4_36(vec![
        rar4_main36(0),
        rar4_file36(b"a.txt", 0),
        rar4_file36(b"b.txt", 0x0010),
        rar4_end36(),
    ]);
    assert!(
        warn36("x.rar", &data, &["solid"]),
        "rar4 solid file under non-solid main probed clean: {:?}",
        probe_archive("x.rar", &data).warnings
    );
    let data = rar4_36(vec![
        rar4_main36(0x0008),
        rar4_file36(b"a.txt", 0x0010),
        rar4_end36(),
    ]);
    assert!(
        warn36("x.rar", &data, &["solid"]),
        "rar4 solid first file probed clean: {:?}",
        probe_archive("x.rar", &data).warnings
    );
    let data = rar4_36(vec![
        rar4_main36(0x0008),
        rar4_file36(b"a.txt", 0),
        rar4_file36(b"b.txt", 0x0010),
        rar4_end36(),
    ]);
    assert!(
        !warn36("x.rar", &data, &["solid"]),
        "rar4 agreeing solid set flagged: {:?}",
        probe_archive("x.rar", &data).warnings
    );
    // Split-before first file continues an earlier volume.
    let data = rar4_36(vec![
        rar4_main36(0x0008),
        rar4_file36(b"a.txt", 0x0010 | 0x0001),
        rar4_end36(),
    ]);
    assert!(
        !warn36("x.rar", &data, &["solid"]),
        "rar4 split-before solid first file flagged: {:?}",
        probe_archive("x.rar", &data).warnings
    );
}

#[test]
fn proof36_rar4_service_contents() {
    // The RAR4 service header (0x7a) carries the same
    // ACL/STM/UOW contents as the RAR5 service and the
    // RAR4 subblocks; its stored data was never judged.
    for (service, good, bad) in [
        (&b"ACL"[..], acl_good36(), vec![1u8; 10]),
        (b"STM", b"stream\0data".to_vec(), b"stream".to_vec()),
        (b"UOW", b"user\0group\0".to_vec(), b"user".to_vec()),
    ] {
        let data = rar4_36(vec![
            rar4_main36(0),
            rar4_file36(b"a.txt", 0),
            rar4_service36(service, &bad, 0),
            rar4_end36(),
        ]);
        assert!(
            warn36("x.rar", &data, &["acl", "stream", "owner"]),
            "rar4 service {service:?} contents probed clean: {:?}",
            probe_archive("x.rar", &data).warnings
        );
        let data = rar4_36(vec![
            rar4_main36(0),
            rar4_file36(b"a.txt", 0),
            rar4_service36(service, &good, 0),
            rar4_end36(),
        ]);
        assert!(
            !warn36("x.rar", &data, &["acl", "stream", "owner"]),
            "rar4 agreeing service {service:?} flagged: {:?}",
            probe_archive("x.rar", &data).warnings
        );
    }
}

#[test]
fn proof36_rar4_service_header_flags() {
    // A service header is not a solid or directory
    // file; those file flags on it split
    // readers on what its data area is.
    for flags in [0x0010u16, 0xe000] {
        let data = rar4_36(vec![
            rar4_main36(0),
            rar4_file36(b"a.txt", 0),
            rar4_service36(b"CMT", b"hi", flags),
            rar4_end36(),
        ]);
        assert!(
            warn36("x.rar", &data, &["service header"]),
            "rar4 service flags {flags:#06x} probed clean: {:?}",
            probe_archive("x.rar", &data).warnings
        );
    }
    let data = rar4_36(vec![
        rar4_main36(0),
        rar4_file36(b"a.txt", 0),
        rar4_service36(b"CMT", b"hi", 0),
        rar4_end36(),
    ]);
    assert!(
        !warn36("x.rar", &data, &["service header"]),
        "rar4 agreeing service header flagged: {:?}",
        probe_archive("x.rar", &data).warnings
    );
}

// ------------------------------------------------------------ ISO

fn iso36(sectors: usize, mutate: &dyn Fn(&mut Vec<u8>)) -> Vec<u8> {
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
    mutate(&mut data);
    data
}
fn boot_fix36(data: &mut [u8], head: usize) {
    data[head + 28..head + 30].copy_from_slice(&0u16.to_le_bytes());
    let sum: u32 = (0..16)
        .map(|i| u16::from_le_bytes([data[head + i * 2], data[head + i * 2 + 1]]) as u32)
        .sum();
    let fix = (0u32.wrapping_sub(sum) & 0xffff) as u16;
    data[head + 28..head + 30].copy_from_slice(&fix.to_le_bytes());
}
fn boot_desc36(data: &mut [u8], desc_sector: usize, cat_sector: usize) {
    let desc = desc_sector * 2048;
    data[desc] = 0;
    data[desc + 1..desc + 6].copy_from_slice(b"CD001");
    data[desc + 6] = 1;
    data[desc + 7..desc + 39].copy_from_slice(b"EL TORITO SPECIFICATION\0\0\0\0\0\0\0\0\0");
    data[desc + 71..desc + 75].copy_from_slice(&(cat_sector as u32).to_le_bytes());
}
fn boot_entry36(data: &mut [u8], at: usize, load_sector: u32) {
    data[at] = 0x88;
    data[at + 6..at + 8].copy_from_slice(&4u16.to_le_bytes());
    data[at + 8..at + 12].copy_from_slice(&load_sector.to_le_bytes());
}
fn boot36(data: &mut [u8], desc_sector: usize, cat_sector: usize, load_sector: u32) {
    boot_desc36(data, desc_sector, cat_sector);
    let cat = cat_sector * 2048;
    data[cat] = 1;
    data[cat + 30] = 0x55;
    data[cat + 31] = 0xaa;
    boot_fix36(data, cat);
    boot_entry36(data, cat + 32, load_sector);
}

#[test]
fn proof36_iso_boot_load_extent_overlaps() {
    // The boot image load extent (load LBA plus the
    // sector count) must not cover the system area, a
    // volume descriptor sector, or the boot catalog
    // itself: firmware would load that metadata as the
    // boot image.
    for (load, count) in [(20u32, 4u16), (19, 4), (16, 4), (4, 4), (18, 16)] {
        let data = iso36(23, &|data| {
            boot36(data, 19, 20, load);
            data[20 * 2048 + 38..20 * 2048 + 40].copy_from_slice(&count.to_le_bytes());
        });
        assert!(
            warn36("x.iso", &data, &["overlap"]),
            "iso boot load {load}+{count} probed clean: {:?}",
            probe_archive("x.iso", &data).warnings
        );
    }
    let data = iso36(23, &|data| boot36(data, 19, 20, 21));
    assert!(
        !warn36("x.iso", &data, &["overlap"]),
        "iso agreeing boot load extent flagged: {:?}",
        probe_archive("x.iso", &data).warnings
    );
}

#[test]
fn proof36_iso_boot_catalog_extent_overlaps() {
    // The catalog extent itself must not name the system
    // area or a descriptor sector.
    for cat in [16usize, 19, 4] {
        let data = iso36(23, &|data| boot_desc36(data, 19, cat));
        assert!(
            warn36("x.iso", &data, &["overlap"]),
            "iso boot catalog at {cat} probed clean: {:?}",
            probe_archive("x.iso", &data).warnings
        );
    }
    let data = iso36(23, &|data| boot36(data, 19, 20, 21));
    assert!(
        !warn36("x.iso", &data, &["overlap"]),
        "iso agreeing boot catalog extent flagged: {:?}",
        probe_archive("x.iso", &data).warnings
    );
}

#[test]
fn proof36_iso_boot_section_entry_load_extent() {
    // Section entries carry load extents like the
    // initial entry: one naming the catalog sector
    // itself, or loading past a floppy medium, is the
    // same forged shape one entry later.
    let data = iso36(23, &|data| {
        boot36(data, 19, 20, 21);
        let head = 20 * 2048 + 64;
        data[head] = 0x90;
        data[head + 1] = 0xef;
        data[head + 4..head + 8].copy_from_slice(b"UEFI");
        data[head + 30] = 0x55;
        data[head + 31] = 0xaa;
        boot_fix36(data, head);
        boot_entry36(data, head + 32, 20);
    });
    assert!(
        warn36("x.iso", &data, &["overlap"]),
        "iso boot section entry load overlap probed clean: {:?}",
        probe_archive("x.iso", &data).warnings
    );
    let data = iso36(1500, &|data| {
        boot36(data, 19, 20, 21);
        let head = 20 * 2048 + 64;
        data[head] = 0x90;
        data[head + 1] = 0xef;
        data[head + 4..head + 8].copy_from_slice(b"UEFI");
        data[head + 30] = 0x55;
        data[head + 31] = 0xaa;
        boot_fix36(data, head);
        boot_entry36(data, head + 32, 21);
        data[head + 33] = 2;
        data[head + 38..head + 40].copy_from_slice(&2881u16.to_le_bytes());
    });
    assert!(
        warn36("x.iso", &data, &["capacity", "floppy"]),
        "iso boot section entry floppy capacity probed clean: {:?}",
        probe_archive("x.iso", &data).warnings
    );
}

#[test]
fn proof36_iso_boot_floppy_sector_count_capacity() {
    // Floppy emulation media have fixed image sizes
    // (1.2M/1.44M/2.88M); a virtual sector count past
    // the medium loads bytes the image does not hold.
    for (media, count) in [(1u8, 2401u16), (2, 2881), (3, 5761)] {
        let data = iso36(1500, &|data| {
            boot36(data, 19, 20, 21);
            data[20 * 2048 + 33] = media;
            data[20 * 2048 + 38..20 * 2048 + 40].copy_from_slice(&count.to_le_bytes());
        });
        assert!(
            warn36("x.iso", &data, &["capacity", "floppy"]),
            "iso boot media {media} count {count} probed clean: {:?}",
            probe_archive("x.iso", &data).warnings
        );
    }
    for (media, count) in [(1u8, 2400u16), (2, 2880), (3, 5760), (0, 5761)] {
        let data = iso36(1500, &|data| {
            boot36(data, 19, 20, 21);
            data[20 * 2048 + 33] = media;
            data[20 * 2048 + 38..20 * 2048 + 40].copy_from_slice(&count.to_le_bytes());
        });
        assert!(
            !warn36("x.iso", &data, &["capacity", "floppy"]),
            "iso agreeing boot media {media} count {count} flagged: {:?}",
            probe_archive("x.iso", &data).warnings
        );
    }
}

// ------------------------------------------------------------ 7z BCJ2

fn num36(out: &mut Vec<u8>, value: u64) {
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
fn sevenzip36(packed: &[u8], next: &[u8]) -> Vec<u8> {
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
fn streams36(
    packed_streams: &[&[u8]],
    coders: &[u8],
    unpack_sizes: &[u64],
    folder_crc: Option<u32>,
    substreams: Option<&[u8]>,
    names: &[&str],
) -> Vec<u8> {
    let mut packed = Vec::new();
    for stream in packed_streams {
        packed.extend_from_slice(stream);
    }
    let mut next = vec![0x01, 0x04, 0x06, 0x00];
    num36(&mut next, packed_streams.len() as u64);
    next.push(0x09);
    for stream in packed_streams {
        num36(&mut next, stream.len() as u64);
    }
    next.push(0x00);
    next.extend_from_slice(&[0x07, 0x0b, 0x01, 0x00]);
    next.extend_from_slice(coders);
    next.push(0x0c);
    for size in unpack_sizes {
        num36(&mut next, *size);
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
    num36(&mut next, names.len() as u64);
    next.push(0x11);
    let mut name_body = vec![0u8];
    for name in names {
        for unit in name.encode_utf16() {
            name_body.extend_from_slice(&unit.to_le_bytes());
        }
        name_body.extend_from_slice(&[0, 0]);
    }
    num36(&mut next, name_body.len() as u64);
    next.extend_from_slice(&name_body);
    next.push(0x00);
    next.push(0x00);
    sevenzip36(&packed, &next)
}
/// BCJ2 alone: one complex coder (4 in / 1 out), no bind
/// pairs, four packed streams (main/call/jump/range).
fn bcj2_coders36(sizes: [usize; 4]) -> Vec<u8> {
    let mut coders = vec![0x01, 0x24, 0x03, 0x03, 0x01, 0x1b, 0x04, 0x01];
    for size in sizes {
        num36(&mut coders, size as u64);
    }
    coders
}
const BCJ2_MAIN36: &[u8] = b"hello bcj2 world!!";

#[test]
fn proof36_sevenzip_bcj2_folder_crc_bounded() {
    // Bounded BCJ2: a main stream with no E8/E9 consumes
    // no call/jump operands, so with those streams empty
    // the folder output is the main stream and its CRC
    // is directly checkable.
    let streams: [&[u8]; 4] = [BCJ2_MAIN36, &[], &[], &[0; 5]];
    let coders = bcj2_coders36([BCJ2_MAIN36.len(), 0, 0, 5]);
    let data = streams36(
        &streams,
        &coders,
        &[BCJ2_MAIN36.len() as u64],
        Some(0xdead_beef),
        None,
        &["a"],
    );
    assert!(
        warn36("x.7z", &data, &["folder crc"]),
        "7z bcj2 folder crc lie probed clean: {:?}",
        probe_archive("x.7z", &data).warnings
    );
    let data = streams36(
        &streams,
        &coders,
        &[BCJ2_MAIN36.len() as u64],
        Some(crate::strict::crc32(BCJ2_MAIN36)),
        None,
        &["a"],
    );
    assert!(
        !warn36("x.7z", &data, &["crc"]),
        "7z agreeing bcj2 folder crc flagged: {:?}",
        probe_archive("x.7z", &data).warnings
    );
}

#[test]
fn proof36_sevenzip_bcj2_substream_crc_bounded() {
    let streams: [&[u8]; 4] = [BCJ2_MAIN36, &[], &[], &[0; 5]];
    let coders = bcj2_coders36([BCJ2_MAIN36.len(), 0, 0, 5]);
    let mut body = vec![0x0d, 0x02, 0x09, 0x08, 0x0a, 0x01];
    body.extend_from_slice(&crate::strict::crc32(&BCJ2_MAIN36[..8]).to_le_bytes());
    body.extend_from_slice(&0xdead_beefu32.to_le_bytes());
    let data = streams36(
        &streams,
        &coders,
        &[BCJ2_MAIN36.len() as u64],
        None,
        Some(&body),
        &["a", "b"],
    );
    assert!(
        warn36("x.7z", &data, &["substream crc"]),
        "7z bcj2 substream crc lie probed clean: {:?}",
        probe_archive("x.7z", &data).warnings
    );
    let mut body = vec![0x0d, 0x02, 0x09, 0x08, 0x0a, 0x01];
    body.extend_from_slice(&crate::strict::crc32(&BCJ2_MAIN36[..8]).to_le_bytes());
    body.extend_from_slice(&crate::strict::crc32(&BCJ2_MAIN36[8..]).to_le_bytes());
    let data = streams36(
        &streams,
        &coders,
        &[BCJ2_MAIN36.len() as u64],
        None,
        Some(&body),
        &["a", "b"],
    );
    assert!(
        !warn36("x.7z", &data, &["crc"]),
        "7z agreeing bcj2 substream crcs flagged: {:?}",
        probe_archive("x.7z", &data).warnings
    );
}

#[test]
fn proof36_sevenzip_bcj2_size_and_unconsumed_side_streams() {
    // With no E8/E9 in the main stream the output size
    // is the main size and call/jump bytes are consumed
    // by nothing: a size lie or leftover side-stream
    // bytes describe a folder no decoder reproduces.
    let coders = bcj2_coders36([BCJ2_MAIN36.len(), 0, 0, 5]);
    let streams: [&[u8]; 4] = [BCJ2_MAIN36, &[], &[], &[0; 5]];
    let data = streams36(
        &streams,
        &coders,
        &[BCJ2_MAIN36.len() as u64 + 1],
        Some(crate::strict::crc32(BCJ2_MAIN36)),
        None,
        &["a"],
    );
    assert!(
        warn36("x.7z", &data, &["bcj2"]),
        "7z bcj2 unpack size lie probed clean: {:?}",
        probe_archive("x.7z", &data).warnings
    );
    for side in [1usize, 2] {
        let mut sizes = [BCJ2_MAIN36.len(), 0, 0, 5];
        sizes[side] = 4;
        let coders = bcj2_coders36(sizes);
        let mut streams: [&[u8]; 4] = [BCJ2_MAIN36, &[], &[], &[0; 5]];
        streams[side] = &[1, 2, 3, 4];
        let data = streams36(
            &streams,
            &coders,
            &[BCJ2_MAIN36.len() as u64],
            Some(crate::strict::crc32(BCJ2_MAIN36)),
            None,
            &["a"],
        );
        assert!(
            warn36("x.7z", &data, &["bcj2"]),
            "7z bcj2 unconsumed side stream {side} probed clean: {:?}",
            probe_archive("x.7z", &data).warnings
        );
    }
}

#[test]
fn proof36_sevenzip_bcj2_branch_without_range_stream() {
    // An E8/E9 in the main stream is judged by a
    // range-coded bit; a range stream shorter than the
    // decoder's five-byte initialisation cannot carry
    // that bit.
    let main: &[u8] = b"\xe8\x01\x02\x03\x04rest";
    for rc in [&[][..], &[0u8; 4][..]] {
        let coders = bcj2_coders36([main.len(), 0, 0, rc.len()]);
        let streams: [&[u8]; 4] = [main, &[], &[], rc];
        let data = streams36(&streams, &coders, &[13], None, None, &["a"]);
        assert!(
            warn36("x.7z", &data, &["bcj2"]),
            "7z bcj2 branch with {}-byte range stream probed clean: {:?}",
            rc.len(),
            probe_archive("x.7z", &data).warnings
        );
    }
    // With a full range stream the folder stays
    // unverified (the general decode is not bounded
    // here), not flagged.
    let coders = bcj2_coders36([main.len(), 4, 0, 5]);
    let streams: [&[u8]; 4] = [main, &[1, 2, 3, 4], &[], &[0; 5]];
    let data = streams36(&streams, &coders, &[13], None, None, &["a"]);
    assert!(
        !warn36("x.7z", &data, &["bcj2"]),
        "7z bcj2 branch with range stream flagged: {:?}",
        probe_archive("x.7z", &data).warnings
    );
}

#[test]
fn proof36_sevenzip_bcj2_size_preserving_chains() {
    // BCJ2 fed by Copy coders, and BCJ2 feeding a Delta
    // coder, keep the bounded decode: the folder CRC
    // covers the main stream (through Delta) when the
    // main stream has no E8/E9 and call/jump are empty.
    let streams: [&[u8]; 4] = [BCJ2_MAIN36, &[], &[], &[0; 5]];
    // Four Copy coders bound into BCJ2's four inputs.
    let mut coders = vec![0x05];
    for _ in 0..4 {
        coders.extend_from_slice(&[0x01, 0x00]);
    }
    coders.extend_from_slice(&[0x24, 0x03, 0x03, 0x01, 0x1b, 0x04, 0x01]);
    coders.extend_from_slice(&[0x04, 0x00, 0x05, 0x01, 0x06, 0x02, 0x07, 0x03]);
    for size in [BCJ2_MAIN36.len(), 0, 0, 5] {
        num36(&mut coders, size as u64);
    }
    let unpack = [BCJ2_MAIN36.len() as u64, 0, 0, 5, BCJ2_MAIN36.len() as u64];
    let data = streams36(&streams, &coders, &unpack, Some(0xdead_beef), None, &["a"]);
    assert!(
        warn36("x.7z", &data, &["folder crc"]),
        "7z copy-fed bcj2 folder crc lie probed clean: {:?}",
        probe_archive("x.7z", &data).warnings
    );
    let data = streams36(
        &streams,
        &coders,
        &unpack,
        Some(crate::strict::crc32(BCJ2_MAIN36)),
        None,
        &["a"],
    );
    assert!(
        !warn36("x.7z", &data, &["crc"]),
        "7z agreeing copy-fed bcj2 folder crc flagged: {:?}",
        probe_archive("x.7z", &data).warnings
    );
    // BCJ2 feeding Delta (bind input 4 from output 0).
    let mut plain = Vec::new();
    let mut state = 0u8;
    for &b in BCJ2_MAIN36 {
        state = state.wrapping_add(b);
        plain.push(state);
    }
    let mut coders = vec![0x02, 0x24, 0x03, 0x03, 0x01, 0x1b, 0x04, 0x01];
    coders.extend_from_slice(&[0x41, 0x03, 0x01, 0x00]);
    coders.extend_from_slice(&[0x04, 0x00]);
    for size in [BCJ2_MAIN36.len(), 0, 0, 5] {
        num36(&mut coders, size as u64);
    }
    let unpack = [BCJ2_MAIN36.len() as u64, BCJ2_MAIN36.len() as u64];
    let data = streams36(&streams, &coders, &unpack, Some(0xdead_beef), None, &["a"]);
    assert!(
        warn36("x.7z", &data, &["folder crc"]),
        "7z bcj2+delta folder crc lie probed clean: {:?}",
        probe_archive("x.7z", &data).warnings
    );
    let data = streams36(
        &streams,
        &coders,
        &unpack,
        Some(crate::strict::crc32(&plain)),
        None,
        &["a"],
    );
    assert!(
        !warn36("x.7z", &data, &["crc"]),
        "7z agreeing bcj2+delta folder crc flagged: {:?}",
        probe_archive("x.7z", &data).warnings
    );
}

// ------------------------------------------------------------ names / folds

#[test]
fn proof36_compatibility_fold_slash_and_letterlike_forms() {
    for (spelled, plain) in [
        ("a\u{2044}b.txt", "a/b.txt"),
        ("a\u{2215}b.txt", "a/b.txt"),
        ("a\u{29f8}b.txt", "a/b.txt"),
        ("a\u{29f5}b.txt", "a\\b.txt"),
        ("\u{215f}2.txt", "1/2.txt"),
        ("\u{213a}.txt", "q.txt"),
        ("\u{2123}.txt", "v.txt"),
        ("\u{2141}.txt", "g.txt"),
        ("\u{2142}.txt", "l.txt"),
        ("\u{2144}.txt", "y.txt"),
        ("\u{ff3f}.txt", "_.txt"),
        ("a\u{2027}b.txt", "a\u{b7}b.txt"),
    ] {
        assert!(
            names_collide_windows(spelled, plain),
            "{spelled:?} / {plain:?} do not collide"
        );
    }
}

#[test]
fn proof36_config_planting_names() {
    for name in [
        ".gitconfig",
        ".npmrc",
        ".yarnrc",
        ".condarc",
        ".gemrc",
        ".irbrc",
        ".pryrc",
        ".pythonrc",
        ".curlrc",
        ".wgetrc",
        "authorized_keys",
        "known_hosts",
        "crontab",
        "sudoers",
        ".lesshst",
        ".node_repl_history",
        ".sqlite_history",
        ".mysql_history",
        ".psql_history",
        ".rediscli_history",
    ] {
        assert_ne!(
            classify_entry_name(name),
            NameClass::Safe,
            "{name:?} classified safe"
        );
    }
}

#[test]
fn proof36_nested_extensions_and_link_schemes() {
    for name in [
        "inner.sai",
        "inner.vsd",
        "inner.graffle",
        "inner.drawio",
        "inner.excalidraw",
        "inner.max",
        "inner.c4d",
        "inner.fbx",
        "inner.usd",
        "inner.abc",
        "inner.aep",
        "inner.prproj",
        "inner.drp",
        "inner.rpp",
        "inner.ptx",
        "inner.sesx",
        "inner.nk",
        "inner.hip",
        "inner.ma",
        "inner.mb",
    ] {
        assert!(looks_like_nested_archive(name), "{name} not nested-archive");
    }
    for target in [
        "logseq:evil",
        "bear:evil",
        "craft:evil",
        "things:evil",
        "fantastical:evil",
        "goodnotes:evil",
        "notability:evil",
        "mendeley:evil",
        "readwise:evil",
        "instapaper:evil",
        "pocket:evil",
        "feedly:evil",
        "inoreader:evil",
        "netnewswire:evil",
        "reeder:evil",
        "castro:evil",
        "downcast:evil",
        "antennapod:evil",
        "qobuz:evil",
        "boomplay:evil",
        "origin:evil",
        "ubisoftconnect:evil",
        "riotclient:evil",
        "itchio:evil",
        "zed:evil",
        "rstudio:evil",
        "jupyter:evil",
        "matlab:evil",
        "wolfram:evil",
    ] {
        assert_eq!(
            classify_link_target("link", Some("symlink"), target),
            LinkEscape::Absolute,
            "link target {target:?} not judged absolute"
        );
    }
}
