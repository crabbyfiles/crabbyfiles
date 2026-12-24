//! Proof/depth round 28: hostile/false-ready shapes rounds
//! 1-27 did not reach, including the round-27 candidates
//! (ISO supplementary/Joliet and Rock Ridge walks, 7z
//! ArchiveProperties/AdditionalStreamsInfo sections, RAR4
//! comment/AV/subblock shapes, xz block check fields).
//! Tests were written first against the pre-fix behaviour;
//! the seeded-fail count is recorded in the round-28
//! commit/report.

use super::*;
use crate::analysis::looks_like_nested_archive;
use crate::probe::{detect_split_volume, probe_archive};
use crate::strict::{classify_entry_name, names_collide_windows, NameClass};

fn item28(name: &str, data: &[u8]) -> CreateItem {
    CreateItem {
        archive_name: name.into(),
        data: data.to_vec(),
        is_dir: false,
        modified_unix: None,
    }
}
fn forged28(index: usize, name: &str, size: u64) -> EntryView {
    EntryView {
        index,
        name: name.into(),
        size,
        packed_size: Some(size),
        is_dir: name.ends_with('/'),
        modified_unix: None,
        method: "Stored".into(),
        encryption: Encryption::No,
        decryptable: false,
        is_link: false,
        link_kind: None,
        link_target: None,
        special: None,
        crc32: None,
        solid: false,
        split: false,
        detail: String::new(),
    }
}
fn doc28(entries: Vec<EntryView>) -> ArchiveDoc {
    let bytes = create_archive(CreateSpec::default(), &[item28("a.txt", b"hi")]).unwrap();
    let mut doc = ArchiveDoc::open_bytes("x.zip".into(), bytes).unwrap();
    doc.entries = entries;
    doc
}
fn tempdir28(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "crabby-archive-proof28-{tag}-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}
fn warn28(file: &str, data: &[u8], needles: &[&str]) -> bool {
    probe_archive(file, data)
        .warnings
        .iter()
        .any(|w| needles.iter().any(|n| w.to_lowercase().contains(n)))
}
fn agent28(doc: ArchiveDoc, dir: &Path) -> crate::agent::AgentApi {
    crate::agent::AgentApi::new(
        doc,
        Some(dir.to_path_buf()),
        crate::agent::AgentPermissions {
            can_read: true,
            can_read_content: true,
            can_control: true,
            can_overwrite: true,
            require_confirmation: false,
        },
    )
}
fn agent_refuses28(names: &[String], tag: &str) {
    let dir = tempdir28(tag);
    for name in names {
        let mut api = agent28(doc28(vec![forged28(0, name, 4)]), &dir);
        assert!(
            api.read_entry(0, 0).is_err(),
            "agent read sensitive name {name:?}"
        );
        assert!(
            !api.actions()
                .iter()
                .find(|a| a.name == "read_entry")
                .is_some_and(|a| a.allowed),
            "catalog allowed sensitive name {name:?}"
        );
    }
    let _ = std::fs::remove_dir_all(&dir);
}
fn sens28(parts: &[&str]) -> String {
    parts.concat()
}

// ------------------------------------------------------------ CAB

fn cab28(rows: &[(&str, u32, u32)], block: (u16, u16)) -> Vec<u8> {
    let coff_files = 36 + 8;
    let files_len: usize = rows.iter().map(|(n, ..)| 16 + n.len() + 1).sum();
    let data_at = coff_files + files_len;
    let total = data_at + 8 + block.0 as usize;
    let mut out = Vec::new();
    out.extend_from_slice(b"MSCF");
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&(total as u32).to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&(coff_files as u32).to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out.push(3);
    out.push(1);
    out.extend_from_slice(&1u16.to_le_bytes());
    out.extend_from_slice(&(rows.len() as u16).to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes()); // flags
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&(data_at as u32).to_le_bytes());
    out.extend_from_slice(&1u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    let dos_date: u16 = ((2023 - 1980) << 9) | (11 << 5) | 14;
    let dos_time: u16 = (22 << 11) | (13 << 5) | 10;
    for (name, size, offset) in rows {
        out.extend_from_slice(&size.to_le_bytes());
        out.extend_from_slice(&offset.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&dos_date.to_le_bytes());
        out.extend_from_slice(&dos_time.to_le_bytes());
        out.extend_from_slice(&0x80u16.to_le_bytes());
        out.extend_from_slice(name.as_bytes());
        out.push(0);
    }
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&block.0.to_le_bytes());
    out.extend_from_slice(&block.1.to_le_bytes());
    out.extend_from_slice(&vec![b'C'; block.0 as usize]);
    out
}

#[test]
fn proof28_cab_coff_files_lie() {
    // coffFiles inside the header: the whole record walk
    // used to skip silently.
    let mut data = cab28(&[("a.txt", 5, 0)], (5, 5));
    data[16..20].copy_from_slice(&20u32.to_le_bytes());
    assert!(
        warn28("x.cab", &data, &["cofffiles", "file record offset"]),
        "cab coffFiles inside header probed clean: {:?}",
        probe_archive("x.cab", &data).warnings
    );
    // coffFiles past end of file.
    let mut data = cab28(&[("a.txt", 5, 0)], (5, 5));
    data[16..20].copy_from_slice(&60000u32.to_le_bytes());
    assert!(
        warn28("x.cab", &data, &["cofffiles", "file record offset"]),
        "cab coffFiles past EOF probed clean: {:?}",
        probe_archive("x.cab", &data).warnings
    );
    // coffFiles pointing into the folder records.
    let mut data = cab28(&[("a.txt", 5, 0)], (5, 5));
    data[16..20].copy_from_slice(&38u32.to_le_bytes());
    assert!(
        warn28("x.cab", &data, &["cofffiles", "file record offset"]),
        "cab coffFiles inside folder records probed clean: {:?}",
        probe_archive("x.cab", &data).warnings
    );
}

#[test]
fn proof28_cab_duplicate_fold_names() {
    // Duplicate judging folded ASCII case only: the
    // cabinet namespace is Windows', where these pairs
    // are one destination.
    for rows in [
        vec![("\u{00c4}.txt", 5, 0), ("\u{00e4}.txt", 5, 0)],
        vec![("a.txt", 5, 0), ("a.txt.", 5, 0)],
        vec![("\u{212a}.txt", 5, 0), ("k.txt", 5, 0)],
    ] {
        let data = cab28(&rows, (5, 5));
        assert!(
            warn28("x.cab", &data, &["duplicate entry name"]),
            "cab fold-duplicate {rows:?} probed clean: {:?}",
            probe_archive("x.cab", &data).warnings
        );
    }
}

// ------------------------------------------------------------ 7z

fn sevenzip28(packed: &[u8], next: &[u8]) -> Vec<u8> {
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
fn streams28() -> Vec<u8> {
    vec![
        0x04, // MainStreamsInfo
        0x06, 0x00, 0x01, 0x09, 0x05, 0x00, // PackInfo
        0x07, 0x0b, 0x01, 0x00, 0x01, 0x01, 0x00, 0x05, 0x0c, 0x05, 0x00, // UnpackInfo
        0x00, // StreamsInfo end
    ]
}

#[test]
fn proof28_sevenzip_archive_properties_additional_streams() {
    // A well-formed ArchiveProperties section before
    // FilesInfo is a defined header section, not an
    // unknown id.
    let mut next = vec![0x01, 0x02, 0x09, 0x02, 0xaa, 0xbb, 0x00];
    next.extend_from_slice(&[0x05, 0x01, 0x00, 0x00]);
    let data = sevenzip28(b"hello", &next);
    assert!(
        !warn28("x.7z", &data, &["unknown header id", "archiveproperties"]),
        "7z valid ArchiveProperties flagged: {:?}",
        probe_archive("x.7z", &data).warnings
    );
    // Duplicate archive property id.
    let mut next = vec![0x01, 0x02, 0x09, 0x01, 0xaa, 0x09, 0x01, 0xbb, 0x00];
    next.extend_from_slice(&[0x05, 0x01, 0x00, 0x00]);
    let data = sevenzip28(b"hello", &next);
    assert!(
        warn28("x.7z", &data, &["duplicate archiveproperties"]),
        "7z duplicate ArchiveProperties property probed clean: {:?}",
        probe_archive("x.7z", &data).warnings
    );
    // Archive property size running past the header.
    let mut next = vec![0x01, 0x02, 0x09, 0x7f, 0xaa, 0x00];
    next.extend_from_slice(&[0x05, 0x01, 0x00, 0x00]);
    let data = sevenzip28(b"hello", &next);
    assert!(
        warn28("x.7z", &data, &["archiveproperties"]),
        "7z ArchiveProperties size lie probed clean: {:?}",
        probe_archive("x.7z", &data).warnings
    );
    // AdditionalStreamsInfo before MainStreamsInfo is a
    // defined section; its streams are judged too (here
    // a duplicate PackInfo property inside it).
    let mut next = vec![0x01, 0x03];
    next.extend_from_slice(&[0x06, 0x00, 0x01, 0x09, 0x05, 0x09, 0x05, 0x00, 0x00]);
    next.extend_from_slice(&streams28());
    next.extend_from_slice(&[0x05, 0x01, 0x00, 0x00]);
    let data = sevenzip28(b"hello", &next);
    assert!(
        warn28("x.7z", &data, &["duplicate packinfo property"]),
        "7z AdditionalStreamsInfo contents probed clean: {:?}",
        probe_archive("x.7z", &data).warnings
    );
}

#[test]
fn proof28_sevenzip_trailing_sections_and_packinfo_size() {
    // Junk section after FilesInfo, before the header end.
    let mut next = vec![0x01];
    next.extend_from_slice(&streams28());
    next.extend_from_slice(&[0x05, 0x01, 0x00, 0x02, 0x09, 0x09, 0x00]);
    let data = sevenzip28(b"hello", &next);
    assert!(
        warn28(
            "x.7z",
            &data,
            &["after filesinfo", "trailing", "section after"]
        ),
        "7z section after FilesInfo probed clean: {:?}",
        probe_archive("x.7z", &data).warnings
    );
    // Junk after the header End marker.
    let data = sevenzip28(b"hello", &[0x01, 0x00, 0x09, 0x09, 0x00]);
    assert!(
        warn28("x.7z", &data, &["after the header end", "trailing"]),
        "7z junk after header end probed clean: {:?}",
        probe_archive("x.7z", &data).warnings
    );
    // Junk after an encoded header's StreamsInfo.
    let mut next = vec![0x17];
    next.extend_from_slice(&streams28());
    next.extend_from_slice(&[0x09, 0x09, 0x00]);
    let data = sevenzip28(b"hello", &next);
    assert!(
        warn28("x.7z", &data, &["encoded header", "trailing"]),
        "7z junk after encoded header probed clean: {:?}",
        probe_archive("x.7z", &data).warnings
    );
    // PackInfo with no kSize property: the packed sizes
    // the folders claim are never cross-checked.
    let mut next = vec![0x01, 0x04];
    next.extend_from_slice(&[
        0x06, 0x00, 0x01, 0x00, // PackInfo, no kSize
        0x07, 0x0b, 0x01, 0x00, 0x01, 0x01, 0x00, 0x05, 0x0c, 0x05, 0x00, 0x00,
    ]);
    next.extend_from_slice(&[0x05, 0x01, 0x00, 0x00]);
    let data = sevenzip28(b"hello", &next);
    assert!(
        warn28("x.7z", &data, &["packinfo carries no size", "no ksize"]),
        "7z PackInfo without kSize probed clean: {:?}",
        probe_archive("x.7z", &data).warnings
    );
}

#[test]
fn proof28_sevenzip_coder_property_shapes() {
    // Folder with one coder carrying properties.
    let folder = |main: u8, id: &[u8], props: &[u8]| -> Vec<u8> {
        let mut next = vec![0x01, 0x04];
        next.extend_from_slice(&[0x06, 0x00, 0x01, 0x09, 0x05, 0x00]);
        next.extend_from_slice(&[0x07, 0x0b, 0x01, 0x00, 0x01, main]);
        next.extend_from_slice(id);
        next.push(props.len() as u8);
        next.extend_from_slice(props);
        next.extend_from_slice(&[0x05, 0x0c, 0x05, 0x00, 0x00]);
        next.extend_from_slice(&[0x05, 0x01, 0x00, 0x00]);
        sevenzip28(b"hello", &next)
    };
    // Copy coder with a property byte.
    let data = folder(0x41, &[0x00], &[0xff]);
    assert!(
        warn28("x.7z", &data, &["coder properties"]),
        "7z Copy coder properties probed clean: {:?}",
        probe_archive("x.7z", &data).warnings
    );
    // LZMA coder with short properties.
    let data = folder(0x43, &[0x03, 0x01, 0x01], &[0x5d, 0x00]);
    assert!(
        warn28("x.7z", &data, &["coder properties", "lzma coder"]),
        "7z short LZMA properties probed clean: {:?}",
        probe_archive("x.7z", &data).warnings
    );
    // LZMA lc/lp byte encoding lc=8, lp=4 (lc+lp > 4).
    let data = folder(0x43, &[0x03, 0x01, 0x01], &[44, 0, 0, 0, 0]);
    assert!(
        warn28("x.7z", &data, &["coder properties", "lzma coder"]),
        "7z LZMA lc/lp lie probed clean: {:?}",
        probe_archive("x.7z", &data).warnings
    );
    // BCJ coder with a property byte.
    let data = folder(0x44, &[0x03, 0x03, 0x01, 0x03], &[0x01]);
    assert!(
        warn28("x.7z", &data, &["coder properties"]),
        "7z BCJ coder properties probed clean: {:?}",
        probe_archive("x.7z", &data).warnings
    );
    // Delta coder with two property bytes.
    let data = folder(0x41, &[0x03], &[0x01, 0x02]);
    assert!(
        warn28("x.7z", &data, &["coder properties", "delta coder"]),
        "7z Delta coder properties probed clean: {:?}",
        probe_archive("x.7z", &data).warnings
    );
}

// ------------------------------------------------------------ RAR

fn rar4_block28(header_type: u8, flags: u16, fields: &[u8], data: &[u8]) -> Vec<u8> {
    let size = (7 + fields.len()) as u16;
    let mut block = Vec::new();
    block.extend_from_slice(&[0, 0]);
    block.push(header_type);
    block.extend_from_slice(&flags.to_le_bytes());
    block.extend_from_slice(&size.to_le_bytes());
    block.extend_from_slice(fields);
    let crc = (crate::strict::crc32(&block[2..]) & 0xffff) as u16;
    block[0..2].copy_from_slice(&crc.to_le_bytes());
    block.extend_from_slice(data);
    block
}
fn rar4_main28() -> Vec<u8> {
    rar4_block28(0x73, 0, &[0; 6], &[])
}
fn rar4_end28() -> Vec<u8> {
    rar4_block28(0x7b, 0, &[], &[])
}
fn rar4_file28(flags: u16, name: &[u8], pack: u32, unpacked: u32, method: u8) -> Vec<u8> {
    let mut fields = Vec::new();
    fields.extend_from_slice(&pack.to_le_bytes());
    fields.extend_from_slice(&unpacked.to_le_bytes());
    fields.push(2);
    fields.extend_from_slice(&crate::strict::crc32(b"hello").to_le_bytes());
    let date: u32 = ((2023 - 1980) << 9) | (11 << 5) | 14;
    let time: u32 = (22 << 11) | (13 << 5) | 10;
    fields.extend_from_slice(&((date << 16) | time).to_le_bytes());
    fields.push(29);
    fields.push(method);
    fields.extend_from_slice(&(name.len() as u16).to_le_bytes());
    fields.extend_from_slice(&0u32.to_le_bytes());
    fields.extend_from_slice(name);
    rar4_block28(0x74, flags | 0x8000, &fields, b"hello")
}
fn rar4_28(blocks: Vec<Vec<u8>>) -> Vec<u8> {
    let mut out = b"Rar!\x1a\x07\x00".to_vec();
    for b in blocks {
        out.extend_from_slice(&b);
    }
    out
}

#[test]
fn proof28_rar4_declared_ratio_and_reserved_flags() {
    // Compressed entry declaring ~4 GiB unpacked from 5
    // packed bytes: RAR5 judged the ratio budget, RAR4
    // never did.
    let data = rar4_28(vec![
        rar4_main28(),
        rar4_file28(0, b"a.txt", 5, 0xffff_ffff, 0x35),
        rar4_end28(),
    ]);
    assert!(
        warn28("x.rar", &data, &["declared unpacked", "ratio budget"]),
        "rar4 declared ratio lie probed clean: {:?}",
        probe_archive("x.rar", &data).warnings
    );
    // Reserved file-header flag bits.
    let data = rar4_28(vec![
        rar4_main28(),
        rar4_file28(0x2000, b"a.txt", 5, 5, 0x30),
        rar4_end28(),
    ]);
    assert!(
        warn28("x.rar", &data, &["file header flags", "reserved"]),
        "rar4 reserved file flags probed clean: {:?}",
        probe_archive("x.rar", &data).warnings
    );
    // Reserved end-block flag bits.
    let data = rar4_28(vec![rar4_main28(), rar4_block28(0x7b, 0x4000, &[], &[])]);
    assert!(
        warn28("x.rar", &data, &["end block flags", "reserved"]),
        "rar4 reserved end flags probed clean: {:?}",
        probe_archive("x.rar", &data).warnings
    );
}

#[test]
fn proof28_rar4_service_and_old_block_shapes() {
    // Service (subblock) header naming an unknown
    // service, in file-header shape.
    let mut fields = Vec::new();
    fields.extend_from_slice(&0u32.to_le_bytes());
    fields.extend_from_slice(&0u32.to_le_bytes());
    fields.push(2);
    fields.extend_from_slice(&0u32.to_le_bytes());
    fields.extend_from_slice(&0u32.to_le_bytes());
    fields.push(29);
    fields.push(0x30);
    fields.extend_from_slice(&4u16.to_le_bytes());
    fields.extend_from_slice(&0u32.to_le_bytes());
    fields.extend_from_slice(b"EVIL");
    let data = rar4_28(vec![
        rar4_main28(),
        rar4_block28(0x7a, 0x8000, &fields, &[]),
        rar4_end28(),
    ]);
    assert!(
        warn28("x.rar", &data, &["service header", "unknown service"]),
        "rar4 unknown service probed clean: {:?}",
        probe_archive("x.rar", &data).warnings
    );
    // Old comment / AV / subblock / recovery / sign
    // headers too short for their fixed fields.
    for header_type in [0x75u8, 0x76, 0x77, 0x78, 0x79, 0x7a] {
        let data = rar4_28(vec![
            rar4_main28(),
            rar4_block28(header_type, 0, &[], &[]),
            rar4_end28(),
        ]);
        assert!(
            warn28(
                "x.rar",
                &data,
                &["header is truncated", "too short", "service header"]
            ),
            "rar4 short {header_type:#04x} header probed clean: {:?}",
            probe_archive("x.rar", &data).warnings
        );
    }
    // Main header claiming an authenticity/recovery
    // record that never appears.
    let data = rar4_28(vec![rar4_block28(0x73, 0x0020, &[0; 6], &[]), rar4_end28()]);
    assert!(
        warn28("x.rar", &data, &["authenticity", "av record"]),
        "rar4 AV claim without AV block probed clean: {:?}",
        probe_archive("x.rar", &data).warnings
    );
}

fn vint28(out: &mut Vec<u8>, mut value: u64) {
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
fn rar5_block28(header_type: u64, fields: &[u8], extra: &[u8], data: &[u8]) -> Vec<u8> {
    let mut flags: u64 = 0;
    if !extra.is_empty() {
        flags |= 0x0001;
    }
    if !data.is_empty() {
        flags |= 0x0002;
    }
    let mut content = Vec::new();
    vint28(&mut content, header_type);
    vint28(&mut content, flags);
    if !extra.is_empty() {
        vint28(&mut content, extra.len() as u64);
    }
    if !data.is_empty() {
        vint28(&mut content, data.len() as u64);
    }
    content.extend_from_slice(fields);
    content.extend_from_slice(extra);
    let mut header = Vec::new();
    vint28(&mut header, content.len() as u64);
    header.extend_from_slice(&content);
    let crc = crate::strict::crc32(&header);
    let mut out = crc.to_le_bytes().to_vec();
    out.extend_from_slice(&header);
    out.extend_from_slice(data);
    out
}
fn rar5_28(blocks: Vec<Vec<u8>>) -> Vec<u8> {
    let mut out = b"Rar!\x1a\x07\x01\x00".to_vec();
    for b in blocks {
        out.extend_from_slice(&b);
    }
    out
}
fn rar5_extra28(record_type: u64, payload: &[u8]) -> Vec<u8> {
    let mut body = Vec::new();
    vint28(&mut body, record_type);
    body.extend_from_slice(payload);
    let mut out = Vec::new();
    vint28(&mut out, body.len() as u64);
    out.extend_from_slice(&body);
    out
}

#[test]
fn proof28_rar5_main_end_fill_and_extra_records() {
    let main = rar5_block28(1, &[0], &[], &[]);
    let end = rar5_block28(5, &[0], &[], &[]);
    // Junk after the main archive flags.
    let data = rar5_28(vec![rar5_block28(1, &[0, 9, 9], &[], &[]), end.clone()]);
    assert!(
        warn28("x.rar", &data, &["main header fields", "unaccounted"]),
        "rar5 main header fill probed clean: {:?}",
        probe_archive("x.rar", &data).warnings
    );
    // Volume-number flag with no volume number.
    let data = rar5_28(vec![rar5_block28(1, &[0x02], &[], &[]), end.clone()]);
    assert!(
        warn28("x.rar", &data, &["volume number"]),
        "rar5 missing volume number probed clean: {:?}",
        probe_archive("x.rar", &data).warnings
    );
    // Junk after the end flags.
    let data = rar5_28(vec![main.clone(), rar5_block28(5, &[0, 9], &[], &[])]);
    assert!(
        warn28("x.rar", &data, &["end header fields", "unaccounted"]),
        "rar5 end header fill probed clean: {:?}",
        probe_archive("x.rar", &data).warnings
    );
    // Locator extra record claiming a quick-open offset
    // it does not carry.
    let data = rar5_28(vec![
        rar5_block28(1, &[0], &rar5_extra28(1, &[0x01]), &[]),
        end.clone(),
    ]);
    assert!(
        warn28("x.rar", &data, &["locator"]),
        "rar5 locator record lie probed clean: {:?}",
        probe_archive("x.rar", &data).warnings
    );
    // Unknown extra record on the end header.
    let data = rar5_28(vec![
        main.clone(),
        rar5_block28(5, &[0], &rar5_extra28(9, &[1, 2]), &[]),
    ]);
    assert!(
        warn28("x.rar", &data, &["unknown extra record"]),
        "rar5 end extra record probed clean: {:?}",
        probe_archive("x.rar", &data).warnings
    );
    // File encryption extra record too short for its
    // version/flags/kdf/salt shape.
    let mut fields = Vec::new();
    vint28(&mut fields, 0); // file flags
    vint28(&mut fields, 0); // unpacked
    vint28(&mut fields, 0); // attributes
    vint28(&mut fields, 0); // compression
    vint28(&mut fields, 1); // host OS
    vint28(&mut fields, 5); // name length
    fields.extend_from_slice(b"a.txt");
    let data = rar5_28(vec![
        main,
        rar5_block28(2, &fields, &rar5_extra28(1, &[0, 0, 1]), &[]),
        end,
    ]);
    assert!(
        warn28("x.rar", &data, &["encryption record"]),
        "rar5 short encryption record probed clean: {:?}",
        probe_archive("x.rar", &data).warnings
    );
}

// ------------------------------------------------------------ ISO

fn iso28(sectors: usize, mutate: &dyn Fn(&mut Vec<u8>, usize)) -> Vec<u8> {
    let mut data = vec![0u8; sectors * 2048];
    let at = 16 * 2048;
    data[at] = 1;
    data[at + 1..at + 6].copy_from_slice(b"CD001");
    data[at + 6] = 1;
    data[at + 80..at + 84].copy_from_slice(&(sectors as u32).to_le_bytes());
    data[at + 84..at + 88].copy_from_slice(&(sectors as u32).to_be_bytes());
    data[at + 120..at + 122].copy_from_slice(&1u16.to_le_bytes());
    data[at + 122..at + 124].copy_from_slice(&1u16.to_be_bytes());
    data[at + 124..at + 126].copy_from_slice(&1u16.to_be_bytes());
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
fn descriptor28(data: &mut [u8], sector: usize, kind: u8) -> usize {
    let desc = sector * 2048;
    data[desc] = kind;
    data[desc + 1..desc + 6].copy_from_slice(b"CD001");
    data[desc + 6] = 1;
    desc
}

#[test]
fn proof28_iso_supplementary_descriptor_walk() {
    // Supplementary (Joliet) descriptor at sector 19
    // with a non-Joliet escape sequence.
    let data = iso28(21, &|data, _at| {
        let desc = descriptor28(data, 19, 2);
        data[desc + 88..desc + 91].copy_from_slice(b"XXY");
    });
    assert!(
        warn28("x.iso", &data, &["supplementary", "escape sequence"]),
        "iso supplementary escape lie probed clean: {:?}",
        probe_archive("x.iso", &data).warnings
    );
    // Supplementary volume size disagreeing with the
    // primary descriptor.
    let data = iso28(21, &|data, _at| {
        let desc = descriptor28(data, 19, 2);
        data[desc + 88..desc + 91].copy_from_slice(b"%/@");
        data[desc + 80..desc + 84].copy_from_slice(&999u32.to_le_bytes());
        data[desc + 84..desc + 88].copy_from_slice(&999u32.to_be_bytes());
    });
    assert!(
        warn28("x.iso", &data, &["supplementary volume size"]),
        "iso supplementary size lie probed clean: {:?}",
        probe_archive("x.iso", &data).warnings
    );
    // Supplementary root extent past the volume.
    let data = iso28(21, &|data, _at| {
        let desc = descriptor28(data, 19, 2);
        data[desc + 88..desc + 91].copy_from_slice(b"%/C");
        data[desc + 80..desc + 84].copy_from_slice(&21u32.to_le_bytes());
        data[desc + 84..desc + 88].copy_from_slice(&21u32.to_be_bytes());
        let root = desc + 156;
        data[root] = 34;
        data[root + 2..root + 6].copy_from_slice(&999u32.to_le_bytes());
        data[root + 6..root + 10].copy_from_slice(&999u32.to_be_bytes());
        data[root + 25] = 2;
        data[root + 32] = 1;
    });
    assert!(
        warn28("x.iso", &data, &["supplementary root"]),
        "iso supplementary root lie probed clean: {:?}",
        probe_archive("x.iso", &data).warnings
    );
    // Non-zero reserved tail in the supplementary
    // descriptor.
    let data = iso28(21, &|data, _at| {
        let desc = descriptor28(data, 19, 2);
        data[desc + 88..desc + 91].copy_from_slice(b"%/E");
        data[desc + 80..desc + 84].copy_from_slice(&21u32.to_le_bytes());
        data[desc + 84..desc + 88].copy_from_slice(&21u32.to_be_bytes());
        data[desc + 1500] = 0xaa;
    });
    assert!(
        warn28("x.iso", &data, &["supplementary", "reserved tail"]),
        "iso supplementary tail junk probed clean: {:?}",
        probe_archive("x.iso", &data).warnings
    );
}

#[test]
fn proof28_iso_boot_and_partition_descriptors() {
    // Boot record whose catalog extent is past the volume.
    let data = iso28(21, &|data, _at| {
        let desc = descriptor28(data, 19, 0);
        data[desc + 7..desc + 30].copy_from_slice(b"EL TORITO SPECIFICATION");
        data[desc + 71..desc + 75].copy_from_slice(&999u32.to_le_bytes());
    });
    assert!(
        warn28("x.iso", &data, &["boot catalog"]),
        "iso boot catalog lie probed clean: {:?}",
        probe_archive("x.iso", &data).warnings
    );
    // Boot record unused bytes carrying junk.
    let data = iso28(21, &|data, _at| {
        let desc = descriptor28(data, 19, 0);
        data[desc + 7..desc + 30].copy_from_slice(b"EL TORITO SPECIFICATION");
        data[desc + 71..desc + 75].copy_from_slice(&19u32.to_le_bytes());
        data[desc + 50] = 0xaa;
    });
    assert!(
        warn28("x.iso", &data, &["boot record", "unused"]),
        "iso boot record junk probed clean: {:?}",
        probe_archive("x.iso", &data).warnings
    );
    // Volume partition descriptor extent past the volume.
    let data = iso28(21, &|data, _at| {
        let desc = descriptor28(data, 19, 3);
        data[desc + 72..desc + 76].copy_from_slice(&999u32.to_le_bytes());
        data[desc + 76..desc + 80].copy_from_slice(&4u32.to_le_bytes());
    });
    assert!(
        warn28("x.iso", &data, &["partition"]),
        "iso partition extent lie probed clean: {:?}",
        probe_archive("x.iso", &data).warnings
    );
}

#[test]
fn proof28_iso_directory_record_fields_and_system_use() {
    let file_rec = |data: &mut [u8]| -> usize {
        let rec = 18 * 2048 + 68;
        data[rec] = 40;
        data[rec + 2..rec + 6].copy_from_slice(&19u32.to_le_bytes());
        data[rec + 6..rec + 10].copy_from_slice(&19u32.to_be_bytes());
        data[rec + 10..rec + 14].copy_from_slice(&100u32.to_le_bytes());
        data[rec + 14..rec + 18].copy_from_slice(&100u32.to_be_bytes());
        data[rec + 18] = 126;
        data[rec + 19] = 12;
        data[rec + 20] = 23;
        data[rec + 28..rec + 30].copy_from_slice(&1u16.to_le_bytes());
        data[rec + 30..rec + 32].copy_from_slice(&1u16.to_be_bytes());
        data[rec + 32] = 7;
        data[rec + 33..rec + 40].copy_from_slice(b"A.TXT;1");
        rec
    };
    // Data length little/big-endian disagreement.
    let data = iso28(20, &|data, _at| {
        let rec = file_rec(data);
        data[rec + 14..rec + 18].copy_from_slice(&999u32.to_be_bytes());
    });
    assert!(
        warn28("x.iso", &data, &["directory record length"]),
        "iso directory length BE lie probed clean: {:?}",
        probe_archive("x.iso", &data).warnings
    );
    // Volume sequence disagreement + interleave bytes.
    let data = iso28(20, &|data, _at| {
        let rec = file_rec(data);
        data[rec + 30..rec + 32].copy_from_slice(&7u16.to_be_bytes());
    });
    assert!(
        warn28("x.iso", &data, &["directory record volume sequence"]),
        "iso directory sequence BE lie probed clean: {:?}",
        probe_archive("x.iso", &data).warnings
    );
    let data = iso28(20, &|data, _at| {
        let rec = file_rec(data);
        data[rec + 26] = 2;
    });
    assert!(
        warn28("x.iso", &data, &["directory record interleave"]),
        "iso directory interleave probed clean: {:?}",
        probe_archive("x.iso", &data).warnings
    );
    // Invalid recording date (month 13).
    let data = iso28(20, &|data, _at| {
        let rec = file_rec(data);
        data[rec + 19] = 13;
    });
    assert!(
        warn28("x.iso", &data, &["directory record recording date"]),
        "iso directory date lie probed clean: {:?}",
        probe_archive("x.iso", &data).warnings
    );
    // Rock Ridge system-use area whose entry length
    // overruns the record.
    let data = iso28(20, &|data, _at| {
        let rec = file_rec(data);
        data[rec] = 48;
        data[rec + 40..rec + 42].copy_from_slice(b"NM");
        data[rec + 42] = 200;
        data[rec + 43] = 1;
    });
    assert!(
        warn28("x.iso", &data, &["system-use", "system use"]),
        "iso system-use length lie probed clean: {:?}",
        probe_archive("x.iso", &data).warnings
    );
    // Duplicate directory record name in the root.
    let data = iso28(20, &|data, _at| {
        let rec = file_rec(data);
        let rec2 = rec + 40;
        data.copy_within(rec..rec + 40, rec2);
    });
    assert!(
        warn28("x.iso", &data, &["duplicate directory record"]),
        "iso duplicate directory name probed clean: {:?}",
        probe_archive("x.iso", &data).warnings
    );
}

// ------------------------------------------------------------ xz

fn xz_vli28(out: &mut Vec<u8>, mut value: u64) {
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
/// One stored-LZMA2 block; `declared` optionally carries
/// (compressed, uncompressed) header size fields.
fn xz_block28(payload: &[u8], declared: Option<(u64, u64)>, check: &[u8]) -> Vec<u8> {
    let mut header = vec![0u8, if declared.is_some() { 0xc0 } else { 0x00 }];
    if let Some((compressed, uncompressed)) = declared {
        xz_vli28(&mut header, compressed);
        xz_vli28(&mut header, uncompressed);
    }
    header.extend_from_slice(&[0x21, 0x01, 0x00]);
    while header.len() + 4 < 12 || (header.len() + 4) % 4 != 0 {
        header.push(0);
    }
    header[0] = ((header.len() + 4) / 4 - 1) as u8;
    let crc = crate::strict::crc32(&header);
    header.extend_from_slice(&crc.to_le_bytes());
    let mut block = header;
    block.push(0x01);
    block.extend_from_slice(&((payload.len() - 1) as u16).to_be_bytes());
    block.extend_from_slice(payload);
    block.push(0x00);
    while block.len() % 4 != 0 {
        block.push(0);
    }
    block.extend_from_slice(check);
    block
}
fn xz_stream28(check_type: u8, blocks: &[(Vec<u8>, u64, u64)]) -> Vec<u8> {
    // (padded block, unpadded size, uncompressed size)
    let mut out = vec![0xfd, 0x37, 0x7a, 0x58, 0x5a, 0x00, 0x00, check_type];
    let crc = crate::strict::crc32(&out[6..8]);
    out.extend_from_slice(&crc.to_le_bytes());
    let mut index = vec![0u8];
    xz_vli28(&mut index, blocks.len() as u64);
    for (block, unpadded, uncompressed) in blocks {
        out.extend_from_slice(block);
        xz_vli28(&mut index, *unpadded);
        xz_vli28(&mut index, *uncompressed);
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

#[test]
fn proof28_xz_block_check_field() {
    // CRC32 check type, stored payload, wrong check bytes.
    let block = xz_block28(b"hello", None, &[0xde, 0xad, 0xbe, 0xef]);
    let unpadded = 25; // header 12 + data 9 + CRC32 check 4 (padding excluded)
    let data = xz_stream28(1, &[(block, unpadded, 5)]);
    assert!(
        warn28("x.xz", &data, &["block check"]),
        "xz wrong CRC32 block check probed clean: {:?}",
        probe_archive("x.xz", &data).warnings
    );
    // CRC64 check type, wrong check bytes.
    let block = xz_block28(b"hello", None, &[0xde; 8]);
    let unpadded = 29; // header 12 + data 9 + CRC64 check 8
    let data = xz_stream28(4, &[(block, unpadded, 5)]);
    assert!(
        warn28("x.xz", &data, &["block check"]),
        "xz wrong CRC64 block check probed clean: {:?}",
        probe_archive("x.xz", &data).warnings
    );
    // Check type CRC32 but the index unpadded size
    // leaves no room for the check field at all.
    let block = xz_block28(b"hello", None, &[]);
    let data = xz_stream28(1, &[(block, 21, 5)]);
    assert!(
        warn28("x.xz", &data, &["block check", "unpadded"]),
        "xz missing block check probed clean: {:?}",
        probe_archive("x.xz", &data).warnings
    );
}

#[test]
fn proof28_xz_declared_sizes_vs_index() {
    // Block header declares compressed/uncompressed
    // sizes the index records disagree with.
    let block = xz_block28(b"hello", Some((99, 77)), &[]);
    let unpadded = (block.len() - 3) as u64;
    let data = xz_stream28(0, &[(block, unpadded, 5)]);
    assert!(
        warn28(
            "x.xz",
            &data,
            &["declared compressed size", "declared uncompressed size"]
        ),
        "xz declared/index size lie probed clean: {:?}",
        probe_archive("x.xz", &data).warnings
    );
    // Index record with zero unpadded size beside a
    // real record (the total still tiles).
    let block = xz_block28(b"hello", None, &[]);
    let data = xz_stream28(0, &[(block, 21, 5), (Vec::new(), 0, 5)]);
    assert!(
        warn28("x.xz", &data, &["index record", "unpadded size is zero"]),
        "xz zero index record probed clean: {:?}",
        probe_archive("x.xz", &data).warnings
    );
}

// ------------------------------------------------------------ names / folds

#[test]
fn proof28_compatibility_fold_square_units_fractions() {
    for (spelled, plain) in [
        ("\u{3391}.txt", "khz.txt"),
        ("\u{3392}.txt", "mhz.txt"),
        ("\u{3393}.txt", "ghz.txt"),
        ("\u{338e}.txt", "mg.txt"),
        ("\u{339f}.txt", "mm2.txt"),
        ("\u{33a0}.txt", "cm2.txt"),
        ("\u{33a9}.txt", "pa.txt"),
        ("\u{33aa}.txt", "kpa.txt"),
        ("\u{33b3}.txt", "ms.txt"),
        ("\u{33b7}.txt", "mv.txt"),
        ("\u{33b8}.txt", "kv.txt"),
        ("\u{33be}.txt", "kw.txt"),
        ("\u{33bf}.txt", "mw.txt"),
        ("\u{33c3}.txt", "bq.txt"),
        ("\u{33c9}.txt", "gy.txt"),
        ("\u{33cf}.txt", "kt.txt"),
        ("\u{33d0}.txt", "lm.txt"),
        ("\u{33d5}.txt", "ppm.txt"),
        ("\u{2155}.txt", "1/5.txt"),
        ("\u{2156}.txt", "2/5.txt"),
        ("\u{2157}.txt", "3/5.txt"),
        ("\u{2158}.txt", "4/5.txt"),
        ("\u{2159}.txt", "1/6.txt"),
        ("\u{215a}.txt", "5/6.txt"),
    ] {
        assert!(
            names_collide_windows(spelled, plain),
            "{spelled:?} / {plain:?} do not collide"
        );
    }
}

#[test]
fn proof28_windows_mac_planting_names() {
    for name in [
        "Documents and Settings/evil.txt",
        "dir/AppData/evil.txt",
        "dir/Local Settings/evil.txt",
        "dir/Application Data/evil.txt",
        "dir/Start Menu/evil.txt",
        "ntuser.ini",
        "iconcache.db",
        "dir/.AppleDB/evil.txt",
        "dir/.AppleDesktop/evil.txt",
        "dir/.AppleSetupDone",
    ] {
        assert_ne!(
            classify_entry_name(name),
            NameClass::Safe,
            "{name:?} classified safe"
        );
    }
}

#[test]
fn proof28_nested_archive_new_extensions() {
    for name in [
        "inner.mobi",
        "inner.fb2",
        "inner.lit",
        "inner.cia",
        "inner.gcf",
        "inner.big",
        "inner.mix",
        "inner.st",
        "inner.msa",
        "inner.woz",
        "inner.2mg",
        "inner.sna",
    ] {
        assert!(looks_like_nested_archive(name), "{name} not nested-archive");
    }
}

#[test]
fn proof28_split_volume_dingbat_digits_new_bases() {
    for (name, index) in [
        ("a.mobi.001", Some(1)),
        ("a.fb2.002", Some(2)),
        ("a.part1.mobi", Some(1)),
        ("a.zip.\u{2776}\u{2776}", Some(11)),
        ("a.part\u{2780}.rar", Some(1)),
    ] {
        let split = detect_split_volume(name);
        assert!(
            split.as_ref().is_some_and(|s| s.index == index),
            "{name:?} split detection: {split:?}"
        );
    }
}

#[test]
fn proof28_link_target_handler_schemes() {
    for target in [
        "https:evil",
        "http:evil",
        "ws:evil",
        "wss:evil",
        "git:evil",
        "irc:evil",
        "mailto:evil",
        "tel:evil",
        "sms:evil",
        "geo:evil",
        "chrome-extension:evil",
        "moz-extension:evil",
        "vscode:evil",
        "ms-excel:evil",
        "ms-word:evil",
    ] {
        assert_eq!(
            classify_link_target("link", Some("symlink"), target),
            LinkEscape::Absolute,
            "link target {target:?} not judged absolute"
        );
    }
}

// ------------------------------------------------------------ query / converted

#[test]
fn proof28_query_forged_kind_parity() {
    // A folder-shaped file (name ends in a separator,
    // kind claims file) is refused by health/create;
    // the file filters must not present it as a file.
    let mut shaped = forged28(0, "folder/", 0);
    shaped.is_dir = false;
    assert!(
        !entry_matches_query(&shaped, "type:file"),
        "type:file matched a folder-shaped file"
    );
    assert!(
        !entry_matches_query(&shaped, "type:empty"),
        "type:empty matched a folder-shaped file"
    );
    let mut shaped = forged28(1, "a.txt/", 4);
    shaped.is_dir = false;
    assert!(
        !entry_matches_query(&shaped, "ext:txt"),
        "ext:txt matched a folder-shaped file"
    );
    assert!(
        !entry_matches_query(&shaped, "size:>1"),
        "size: matched a folder-shaped file"
    );
    let mut shaped = forged28(2, "secret/", 4);
    shaped.is_dir = false;
    shaped.encryption = Encryption::Yes;
    assert!(
        !entry_matches_query(&shaped, "type:encrypted"),
        "type:encrypted matched a folder-shaped file"
    );
}

#[test]
fn proof28_converted_new_stacked_leading() {
    for name in ["a.tar.mobi", "a.zip.fb2", "a.7z.lit"] {
        let converted = converted_name(name, CreateSpec::default());
        assert_eq!(converted, "a-converted.zip", "converted name for {name:?}");
    }
    for name in [")evil.zip", "]evil.zip", "}evil.zip", "\"evil.zip"] {
        let converted = converted_name(name, CreateSpec::default());
        assert!(
            !converted.starts_with([')', ']', '}', '"']),
            "converted name is shell-shaped: {converted:?}"
        );
    }
}

// ------------------------------------------------------------ agent

#[test]
fn proof28_agent_sensitive_stores_and_history() {
    agent_refuses28(
        &[
            sens28(&["service-account.j", "son"]),
            sens28(&["service_account.j", "son"]),
            sens28(&["client_secret.j", "son"]),
            sens28(&["client_secrets.j", "son"]),
            sens28(&["google-credentials.j", "son"]),
            sens28(&[".irb_", "history"]),
            sens28(&[".sqlite_", "history"]),
            sens28(&[".less", "hst"]),
            sens28(&[".wget-", "hsts"]),
            sens28(&[".linode-", "cli"]),
        ],
        "agent-stores-28",
    );
}

#[test]
fn proof28_agent_parent_pair_new() {
    agent_refuses28(
        &[
            sens28(&["configstore/firebase-tools.j", "son"]),
            sens28(&["Bitwarden/data.j", "son"]),
            sens28(&["gcloud/legacy_credentials/", "x.json"]),
            sens28(&["azure/accessTokens.j", "son"]),
        ],
        "agent-pair-28",
    );
}
