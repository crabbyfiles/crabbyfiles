//! Proof/depth round 27: hostile/false-ready shapes rounds
//! 1-26 did not reach, including the round-26 candidates
//! (CAB reserved-area walk, 7z SubStreamsInfo/FilesInfo
//! property semantics, RAR4 header fill/ext-time/salt, ISO
//! path-table and directory-record walks, xz second-block
//! header judging). Tests were written first against the
//! pre-fix behaviour; the seeded-fail count is recorded in
//! the round-27 commit/report.

use super::*;
use crate::analysis::looks_like_nested_archive;
use crate::probe::{detect_split_volume, probe_archive};
use crate::strict::{classify_entry_name, names_collide_windows, NameClass};

fn item27(name: &str, data: &[u8]) -> CreateItem {
    CreateItem {
        archive_name: name.into(),
        data: data.to_vec(),
        is_dir: false,
        modified_unix: None,
    }
}
fn forged27(index: usize, name: &str, size: u64) -> EntryView {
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
fn doc27(entries: Vec<EntryView>) -> ArchiveDoc {
    let bytes = create_archive(CreateSpec::default(), &[item27("a.txt", b"hi")]).unwrap();
    let mut doc = ArchiveDoc::open_bytes("x.zip".into(), bytes).unwrap();
    doc.entries = entries;
    doc
}
fn tempdir27(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "crabby-archive-proof27-{tag}-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}
fn warn27(file: &str, data: &[u8], needles: &[&str]) -> bool {
    probe_archive(file, data)
        .warnings
        .iter()
        .any(|w| needles.iter().any(|n| w.to_lowercase().contains(n)))
}
fn agent27(doc: ArchiveDoc, dir: &Path) -> crate::agent::AgentApi {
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
fn agent_refuses27(names: &[String], tag: &str) {
    let dir = tempdir27(tag);
    for name in names {
        let mut api = agent27(doc27(vec![forged27(0, name, 4)]), &dir);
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
fn sens27(parts: &[&str]) -> String {
    parts.concat()
}

// ------------------------------------------------------------ CAB reserved area

/// Reserved-area cabinet: flag 0x0004, then cbCFHeader /
/// cbCFFolder / cbCFData, the reserved header area, any
/// prev/next names, folder records with reserved tails,
/// file records, data blocks with reserved tails.
fn cab_reserved27(
    flags: u16,
    prev_names: &[&str],
    cb_header: u16,
    cb_folder: u8,
    cb_data_res: u8,
    c_folders_declared: u16,
    rows: &[(&str, u32, u32, u16)],
    block: (u16, u16),
) -> Vec<u8> {
    let names_len: usize = prev_names.iter().map(|n| n.len() + 1).sum();
    let folder_at = 36 + 4 + cb_header as usize + names_len;
    let coff_files = folder_at + 8 + cb_folder as usize;
    let files_len: usize = rows.iter().map(|(n, ..)| 16 + n.len() + 1).sum();
    let data_at = coff_files + files_len;
    let total = data_at + 8 + cb_data_res as usize + block.0 as usize;
    let mut out = Vec::new();
    out.extend_from_slice(b"MSCF");
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&(total as u32).to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&(coff_files as u32).to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out.push(3);
    out.push(1);
    out.extend_from_slice(&c_folders_declared.to_le_bytes());
    out.extend_from_slice(&(rows.len() as u16).to_le_bytes());
    out.extend_from_slice(&flags.to_le_bytes());
    out.extend_from_slice(&1u16.to_le_bytes());
    out.extend_from_slice(&1u16.to_le_bytes());
    out.extend_from_slice(&cb_header.to_le_bytes());
    out.push(cb_folder);
    out.push(cb_data_res);
    out.extend_from_slice(&vec![0u8; cb_header as usize]);
    for name in prev_names {
        out.extend_from_slice(name.as_bytes());
        out.push(0);
    }
    out.extend_from_slice(&(data_at as u32).to_le_bytes());
    out.extend_from_slice(&1u16.to_le_bytes()); // one block
    out.extend_from_slice(&0u16.to_le_bytes()); // stored
    out.extend_from_slice(&vec![0u8; cb_folder as usize]);
    let dos_date: u16 = ((2023 - 1980) << 9) | (11 << 5) | 14;
    let dos_time: u16 = (22 << 11) | (13 << 5) | 10;
    for (name, size, offset, folder) in rows {
        out.extend_from_slice(&size.to_le_bytes());
        out.extend_from_slice(&offset.to_le_bytes());
        out.extend_from_slice(&folder.to_le_bytes());
        out.extend_from_slice(&dos_date.to_le_bytes());
        out.extend_from_slice(&dos_time.to_le_bytes());
        out.extend_from_slice(&0x80u16.to_le_bytes());
        out.extend_from_slice(name.as_bytes());
        out.push(0);
    }
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&block.0.to_le_bytes());
    out.extend_from_slice(&block.1.to_le_bytes());
    out.extend_from_slice(&vec![0u8; cb_data_res as usize]);
    out.extend_from_slice(&vec![b'C'; block.0 as usize]);
    out
}

#[test]
fn proof27_cab_reserved_area_walk() {
    // Folder count lie inside a reserved-area cabinet:
    // the whole layout walk used to skip these cabinets.
    let data = cab_reserved27(0x0004, &[], 4, 2, 2, 2, &[("a.txt", 5, 0, 0)], (5, 5));
    assert!(
        warn27("x.cab", &data, &["folder count"]),
        "cab reserved-area folder count lie probed clean: {:?}",
        probe_archive("x.cab", &data).warnings
    );
    // Traversal previous-cabinet name in the reserved
    // layout (names follow the reserved header area).
    let data = cab_reserved27(
        0x0005,
        &["disk1", "../evil.cab"],
        4,
        0,
        0,
        1,
        &[("a.txt", 5, 0, 0)],
        (5, 5),
    );
    assert!(
        warn27(
            "x.cab",
            &data,
            &["previous cabinet name", "cabinet name is unsafe"]
        ),
        "cab reserved-area traversal prev name probed clean: {:?}",
        probe_archive("x.cab", &data).warnings
    );
    // Stored block size lie behind a reserved data area.
    let data = cab_reserved27(0x0004, &[], 0, 0, 3, 1, &[("a.txt", 5, 0, 0)], (5, 9));
    assert!(
        warn27("x.cab", &data, &["cbdata"]),
        "cab reserved-area block size lie probed clean: {:?}",
        probe_archive("x.cab", &data).warnings
    );
    // Entry extent past the folder stream, reserved layout.
    let data = cab_reserved27(0x0004, &[], 2, 1, 1, 1, &[("a.txt", 50, 0, 0)], (5, 5));
    assert!(
        warn27("x.cab", &data, &["runs past its", "folder stream"]),
        "cab reserved-area entry extent lie probed clean: {:?}",
        probe_archive("x.cab", &data).warnings
    );
}

#[test]
fn proof27_cab_reserved_area_truncated() {
    // cbCFHeader claims a reserved header area that runs
    // past the file records / end of file.
    let mut data = cab_reserved27(0x0004, &[], 4, 0, 0, 1, &[("a.txt", 5, 0, 0)], (5, 5));
    data[36..38].copy_from_slice(&60000u16.to_le_bytes());
    assert!(
        warn27(
            "x.cab",
            &data,
            &["reserved-area layout", "reserved area runs past"]
        ),
        "cab reserved area past EOF probed clean: {:?}",
        probe_archive("x.cab", &data).warnings
    );
}

// ------------------------------------------------------------ 7z

fn sevenzip27(packed: &[u8], next: &[u8]) -> Vec<u8> {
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
fn streams27() -> Vec<u8> {
    vec![
        0x04, // MainStreamsInfo
        0x06, 0x00, 0x01, 0x09, 0x05, 0x00, // PackInfo
        0x07, 0x0b, 0x01, 0x00, 0x01, 0x01, 0x00, 0x05, 0x0c, 0x05, 0x00, // UnpackInfo
        0x00, // StreamsInfo end
    ]
}
fn files27(props: &[u8]) -> Vec<u8> {
    let mut next = vec![0x01];
    next.extend_from_slice(&streams27());
    next.extend_from_slice(props);
    next.push(0x00);
    sevenzip27(b"hello", &next)
}

#[test]
fn proof27_sevenzip_packinfo_substreams_duplicates() {
    // Duplicate kSize property in PackInfo.
    let mut next = vec![0x01, 0x04];
    next.extend_from_slice(&[
        0x06, 0x00, 0x01, 0x09, 0x05, 0x09, 0x05, 0x00, // PackInfo x2 kSize
        0x07, 0x0b, 0x01, 0x00, 0x01, 0x01, 0x00, 0x05, 0x0c, 0x05, 0x00, 0x00,
    ]);
    next.extend_from_slice(&[0x05, 0x01, 0x00, 0x00]);
    let data = sevenzip27(b"hello", &next);
    assert!(
        warn27(
            "x.7z",
            &data,
            &["duplicate packinfo property", "packinfo repeats"]
        ),
        "7z duplicate PackInfo kSize probed clean: {:?}",
        probe_archive("x.7z", &data).warnings
    );
    // Duplicate kNumUnpackStream in SubStreamsInfo.
    let mut streams = streams27();
    streams.pop();
    streams.extend_from_slice(&[0x08, 0x0d, 0x01, 0x0d, 0x01, 0x00, 0x00]);
    let mut next = vec![0x01];
    next.extend_from_slice(&streams);
    next.extend_from_slice(&[0x05, 0x01, 0x00, 0x00]);
    let data = sevenzip27(b"hello", &next);
    assert!(
        warn27(
            "x.7z",
            &data,
            &[
                "duplicate substreamsinfo property",
                "substreamsinfo repeats"
            ]
        ),
        "7z duplicate SubStreamsInfo property probed clean: {:?}",
        probe_archive("x.7z", &data).warnings
    );
    // SubStreamsInfo kSize before kNumUnpackStream: the
    // size count is judged against the wrong substream
    // count by readers that split on property order.
    let mut streams = streams27();
    streams.pop();
    streams.extend_from_slice(&[0x08, 0x09, 0x0d, 0x02, 0x00, 0x00]);
    let mut next = vec![0x01];
    next.extend_from_slice(&streams);
    next.extend_from_slice(&[0x05, 0x01, 0x00, 0x00]);
    let data = sevenzip27(b"hello", &next);
    assert!(
        warn27(
            "x.7z",
            &data,
            &["substreamsinfo property order", "out of order"]
        ),
        "7z SubStreamsInfo property order lie probed clean: {:?}",
        probe_archive("x.7z", &data).warnings
    );
}

#[test]
fn proof27_sevenzip_substream_sizes_and_crc_padding() {
    // Two substreams of a 5-byte folder, the first alone
    // declared 9 bytes: the sizes cannot tile the folder.
    let mut streams = streams27();
    streams.pop();
    streams.extend_from_slice(&[0x08, 0x0d, 0x02, 0x09, 0x09, 0x00, 0x00]);
    let mut next = vec![0x01];
    next.extend_from_slice(&streams);
    next.extend_from_slice(&[0x05, 0x01, 0x00, 0x00]);
    let data = sevenzip27(b"hello", &next);
    assert!(
        warn27("x.7z", &data, &["substream sizes"]),
        "7z substream sizes past folder probed clean: {:?}",
        probe_archive("x.7z", &data).warnings
    );
    // CRC bit vector with padding bits set: one packed
    // stream, vector byte 0xfe (defined bit + 6 padding
    // bits). The padding bits are not CRCs.
    let mut next = vec![0x01, 0x04];
    next.extend_from_slice(&[
        0x06, 0x00, 0x01, 0x09, 0x05, 0x0a, 0x00, 0xfe, 0x11, 0x22, 0x33, 0x44, 0x00, 0x07, 0x0b,
        0x01, 0x00, 0x01, 0x01, 0x00, 0x05, 0x0c, 0x05, 0x00, 0x00,
    ]);
    next.extend_from_slice(&[0x05, 0x01, 0x00, 0x00]);
    let data = sevenzip27(b"hello", &next);
    assert!(
        warn27("x.7z", &data, &["padding bits"]),
        "7z CRC vector padding bits probed clean: {:?}",
        probe_archive("x.7z", &data).warnings
    );
}

#[test]
fn proof27_sevenzip_filesinfo_dummy_encoded_startpos() {
    // kDummy payload must be zero padding; non-zero bytes
    // are hidden data in the header.
    let data = files27(&[0x05, 0x01, 0x19, 0x03, 0x01, 0x02, 0x03, 0x00]);
    assert!(
        warn27("x.7z", &data, &["dummy"]),
        "7z non-zero kDummy probed clean: {:?}",
        probe_archive("x.7z", &data).warnings
    );
    // kEncodedHeader is not a FilesInfo property.
    let data = files27(&[0x05, 0x01, 0x17, 0x01, 0x00, 0x00]);
    assert!(
        warn27("x.7z", &data, &["encodedheader", "encoded header property"]),
        "7z kEncodedHeader in FilesInfo probed clean: {:?}",
        probe_archive("x.7z", &data).warnings
    );
    // kStartPos carries one 8-byte position per file
    // (all-defined vector shape); 3 bytes is neither.
    let data = files27(&[0x05, 0x01, 0x18, 0x03, 0x01, 0x02, 0x03, 0x00]);
    assert!(
        warn27("x.7z", &data, &["startpos"]),
        "7z short kStartPos probed clean: {:?}",
        probe_archive("x.7z", &data).warnings
    );
    // kComment: external byte then UTF-16; an odd tail is
    // not whole code units.
    let data = files27(&[0x05, 0x01, 0x16, 0x04, 0x00, b'a', 0x00, b'b', 0x00]);
    assert!(
        warn27("x.7z", &data, &["comment property"]),
        "7z odd kComment probed clean: {:?}",
        probe_archive("x.7z", &data).warnings
    );
}

#[test]
fn proof27_sevenzip_filesinfo_empty_and_time_vectors() {
    // kEmptyFile with no kEmptyStream before it: there is
    // no empty-stream set for it to describe.
    let data = files27(&[0x05, 0x02, 0x0f, 0x01, 0x80, 0x00]);
    assert!(
        warn27("x.7z", &data, &["emptyfile"]),
        "7z kEmptyFile without kEmptyStream probed clean: {:?}",
        probe_archive("x.7z", &data).warnings
    );
    // 16 files, 1 empty stream, but a 2-byte kEmptyFile
    // vector (sized for all files, not the empty set).
    let data = files27(&[
        0x05, 0x10, 0x0e, 0x02, 0x80, 0x00, 0x0f, 0x02, 0x00, 0x00, 0x00,
    ]);
    assert!(
        warn27("x.7z", &data, &["emptyfile bit vector"]),
        "7z kEmptyFile vector size lie probed clean: {:?}",
        probe_archive("x.7z", &data).warnings
    );
    // kEmptyStream padding bits set (2 files, byte 0x3f).
    let data = files27(&[0x05, 0x02, 0x0e, 0x01, 0x3f, 0x00]);
    assert!(
        warn27("x.7z", &data, &["padding bits"]),
        "7z kEmptyStream padding bits probed clean: {:?}",
        probe_archive("x.7z", &data).warnings
    );
    // MTime all-defined=0, one of two defined, but the
    // payload holds no timestamp bytes.
    let data = files27(&[0x05, 0x02, 0x14, 0x03, 0x00, 0x80, 0x00, 0x00]);
    assert!(
        warn27("x.7z", &data, &["mtime time property size"]),
        "7z short MTime vector probed clean: {:?}",
        probe_archive("x.7z", &data).warnings
    );
    // WinAttrib all-defined=0, one defined, no attribute
    // bytes behind it.
    let data = files27(&[0x05, 0x02, 0x15, 0x03, 0x00, 0x80, 0x00, 0x00]);
    assert!(
        warn27("x.7z", &data, &["winattrib attribute property size"]),
        "7z short WinAttrib vector probed clean: {:?}",
        probe_archive("x.7z", &data).warnings
    );
}

// ------------------------------------------------------------ RAR4

fn rar4_block27(header_type: u8, flags: u16, fields: &[u8], data: &[u8]) -> Vec<u8> {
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
fn rar4_main27() -> Vec<u8> {
    rar4_block27(0x73, 0, &[0; 6], &[])
}
fn rar4_end27() -> Vec<u8> {
    rar4_block27(0x7b, 0, &[], &[])
}
fn rar4_file27(flags: u16, name: &[u8], tail: &[u8], dos: u32) -> Vec<u8> {
    let mut fields = Vec::new();
    fields.extend_from_slice(&5u32.to_le_bytes()); // pack size (add size)
    fields.extend_from_slice(&5u32.to_le_bytes()); // unpacked
    fields.push(2); // host OS Unix
    fields.extend_from_slice(&crate::strict::crc32(b"hello").to_le_bytes());
    fields.extend_from_slice(&dos.to_le_bytes());
    fields.push(29); // unpack version
    fields.push(0x30); // store
    fields.extend_from_slice(&(name.len() as u16).to_le_bytes());
    fields.extend_from_slice(&0u32.to_le_bytes()); // attributes
    fields.extend_from_slice(name);
    fields.extend_from_slice(tail);
    rar4_block27(0x74, flags | 0x8000, &fields, b"hello")
}
fn rar4_27(blocks: Vec<Vec<u8>>) -> Vec<u8> {
    let mut out = b"Rar!\x1a\x07\x00".to_vec();
    for b in blocks {
        out.extend_from_slice(&b);
    }
    out
}
fn dos27() -> u32 {
    let date: u32 = ((2023 - 1980) << 9) | (11 << 5) | 14;
    let time: u32 = (22 << 11) | (13 << 5) | 10;
    (date << 16) | time
}

#[test]
fn proof27_rar4_header_sizes_and_reserved_flags() {
    // Main header larger than its 13-byte shape: the
    // extra bytes are header fill no field names.
    let data = rar4_27(vec![rar4_block27(0x73, 0, &[0; 12], &[]), rar4_end27()]);
    assert!(
        warn27("x.rar", &data, &["main header size"]),
        "rar4 oversized main header probed clean: {:?}",
        probe_archive("x.rar", &data).warnings
    );
    // Reserved main-header flag bit.
    let data = rar4_27(vec![rar4_block27(0x73, 0x0200, &[0; 6], &[]), rar4_end27()]);
    assert!(
        warn27("x.rar", &data, &["main header flags"]),
        "rar4 reserved main flags probed clean: {:?}",
        probe_archive("x.rar", &data).warnings
    );
    // End block larger than 7 bytes.
    let data = rar4_27(vec![rar4_main27(), rar4_block27(0x7b, 0, &[1, 2, 3], &[])]);
    assert!(
        warn27("x.rar", &data, &["end block size", "end header size"]),
        "rar4 oversized end block probed clean: {:?}",
        probe_archive("x.rar", &data).warnings
    );
}

#[test]
fn proof27_rar4_file_header_tail_salt_exttime_unicode() {
    // Junk after the file name with no salt/ext-time flag
    // to account for it.
    let data = rar4_27(vec![
        rar4_main27(),
        rar4_file27(0, b"a.txt", &[9, 9, 9], dos27()),
        rar4_end27(),
    ]);
    assert!(
        warn27(
            "x.rar",
            &data,
            &["file header fill", "after the file name", "header tail"]
        ),
        "rar4 file header tail junk probed clean: {:?}",
        probe_archive("x.rar", &data).warnings
    );
    // Salt flag set but only 3 of the 8 salt bytes present.
    let data = rar4_27(vec![
        rar4_main27(),
        rar4_file27(0x0400, b"a.txt", &[1, 2, 3], dos27()),
        rar4_end27(),
    ]);
    assert!(
        warn27("x.rar", &data, &["salt"]),
        "rar4 short salt probed clean: {:?}",
        probe_archive("x.rar", &data).warnings
    );
    // Ext-time flag set with no ext-time bytes at all.
    let data = rar4_27(vec![
        rar4_main27(),
        rar4_file27(0x1000, b"a.txt", &[], dos27()),
        rar4_end27(),
    ]);
    assert!(
        warn27("x.rar", &data, &["ext-time", "ext time", "extended time"]),
        "rar4 missing ext-time probed clean: {:?}",
        probe_archive("x.rar", &data).warnings
    );
    // Unicode-name flag set but the name carries no NUL
    // separator between the plain and encoded spellings.
    let data = rar4_27(vec![
        rar4_main27(),
        rar4_file27(0x0200, b"a.txt", &[], dos27()),
        rar4_end27(),
    ]);
    assert!(
        warn27("x.rar", &data, &["unicode name"]),
        "rar4 unicode name without separator probed clean: {:?}",
        probe_archive("x.rar", &data).warnings
    );
    // DOS date with month 13.
    let bad_date: u32 = ((2023 - 1980) << 9) | (13 << 5) | 14;
    let data = rar4_27(vec![
        rar4_main27(),
        rar4_file27(0, b"a.txt", &[], (bad_date << 16) | 0),
        rar4_end27(),
    ]);
    assert!(
        warn27(
            "x.rar",
            &data,
            &["dos date/time", "file header time", "dos time"]
        ),
        "rar4 month-13 DOS date probed clean: {:?}",
        probe_archive("x.rar", &data).warnings
    );
}

// ------------------------------------------------------------ ISO

fn iso27(sectors: usize, mutate: &dyn Fn(&mut Vec<u8>, usize)) -> Vec<u8> {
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
    // Type-L path table at sector 17: one root record.
    let pt = 17 * 2048;
    data[pt] = 1; // name length
    data[pt + 2..pt + 6].copy_from_slice(&18u32.to_le_bytes());
    data[pt + 6..pt + 8].copy_from_slice(&1u16.to_le_bytes());
    data[pt + 8] = 0; // root name
                      // Root directory at sector 18: "." and ".." records.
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

#[test]
fn proof27_iso_path_table_walk() {
    // Parent index past the records present.
    let data = iso27(20, &|data, _at| {
        data[17 * 2048 + 6..17 * 2048 + 8].copy_from_slice(&5u16.to_le_bytes());
    });
    assert!(
        warn27("x.iso", &data, &["path table parent", "path table record"]),
        "iso path table parent lie probed clean: {:?}",
        probe_archive("x.iso", &data).warnings
    );
    // Record extent past the declared volume.
    let data = iso27(20, &|data, _at| {
        data[17 * 2048 + 2..17 * 2048 + 6].copy_from_slice(&999u32.to_le_bytes());
    });
    assert!(
        warn27("x.iso", &data, &["path table extent", "path table record"]),
        "iso path table extent lie probed clean: {:?}",
        probe_archive("x.iso", &data).warnings
    );
    // Non-zero padding byte after the odd-length name.
    let data = iso27(20, &|data, _at| {
        data[17 * 2048 + 9] = 0xaa;
    });
    assert!(
        warn27("x.iso", &data, &["path table padding", "path table record"]),
        "iso path table padding junk probed clean: {:?}",
        probe_archive("x.iso", &data).warnings
    );
    // Declared size leaves two bytes no record tiles.
    let data = iso27(20, &|data, at| {
        data[at + 132..at + 136].copy_from_slice(&12u32.to_le_bytes());
        data[at + 136..at + 140].copy_from_slice(&12u32.to_be_bytes());
    });
    assert!(
        warn27(
            "x.iso",
            &data,
            &["path table records do not tile", "path table record"]
        ),
        "iso path table size lie probed clean: {:?}",
        probe_archive("x.iso", &data).warnings
    );
}

#[test]
fn proof27_iso_directory_record_walk() {
    // ".." record renamed to a second ".".
    let data = iso27(20, &|data, _at| {
        data[18 * 2048 + 34 + 33] = 0;
    });
    assert!(
        warn27("x.iso", &data, &["directory record", "dot-dot", "\"..\""]),
        "iso missing dot-dot record probed clean: {:?}",
        probe_archive("x.iso", &data).warnings
    );
    // File record whose extent is past the volume.
    let data = iso27(20, &|data, _at| {
        let rec = 18 * 2048 + 68;
        data[rec] = 40;
        data[rec + 2..rec + 6].copy_from_slice(&999u32.to_le_bytes());
        data[rec + 6..rec + 10].copy_from_slice(&999u32.to_be_bytes());
        data[rec + 10..rec + 14].copy_from_slice(&100u32.to_le_bytes());
        data[rec + 14..rec + 18].copy_from_slice(&100u32.to_be_bytes());
        data[rec + 18] = 126;
        data[rec + 19] = 12;
        data[rec + 20] = 23;
        data[rec + 28..rec + 30].copy_from_slice(&1u16.to_le_bytes());
        data[rec + 30..rec + 32].copy_from_slice(&1u16.to_be_bytes());
        data[rec + 32] = 7;
        data[rec + 33..rec + 40].copy_from_slice(b"A.TXT;1");
    });
    assert!(
        warn27(
            "x.iso",
            &data,
            &["directory record extent", "directory record"]
        ),
        "iso directory extent lie probed clean: {:?}",
        probe_archive("x.iso", &data).warnings
    );
    // Reserved file-flag bits on a directory record.
    let data = iso27(20, &|data, _at| {
        data[18 * 2048 + 25] = 0x62;
    });
    assert!(
        warn27(
            "x.iso",
            &data,
            &["directory record flags", "directory record"]
        ),
        "iso directory reserved flags probed clean: {:?}",
        probe_archive("x.iso", &data).warnings
    );
    // Non-zero junk in the padding after the last record.
    let data = iso27(20, &|data, _at| {
        data[18 * 2048 + 500] = 0xaa;
    });
    assert!(
        warn27("x.iso", &data, &["directory padding", "directory record"]),
        "iso directory padding junk probed clean: {:?}",
        probe_archive("x.iso", &data).warnings
    );
    // Name length that does not fit the record length.
    let data = iso27(20, &|data, _at| {
        data[18 * 2048 + 32] = 5;
    });
    assert!(
        warn27(
            "x.iso",
            &data,
            &["directory record name", "directory record"]
        ),
        "iso directory name length lie probed clean: {:?}",
        probe_archive("x.iso", &data).warnings
    );
}

// ------------------------------------------------------------ xz

fn xz_vli27(out: &mut Vec<u8>, mut value: u64) {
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
fn xz_block27(filter_body: &[u8], payload: &[u8]) -> Vec<u8> {
    // Block header (12 bytes) + LZMA2 uncompressed chunk
    // + end marker; check type none. Returns the padded
    // block; unpadded size is header + chunk bytes.
    let mut header = vec![0u8, 0x00];
    header.extend_from_slice(filter_body);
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
    block
}
fn xz_stream27(blocks: &[Vec<u8>], uncomp_each: u64, index_pad_extra: usize) -> Vec<u8> {
    let mut out = vec![0xfd, 0x37, 0x7a, 0x58, 0x5a, 0x00, 0x00, 0x00];
    let crc = crate::strict::crc32(&out[6..8]);
    out.extend_from_slice(&crc.to_le_bytes());
    let mut index = vec![0u8];
    xz_vli27(&mut index, blocks.len() as u64);
    for block in blocks {
        out.extend_from_slice(block);
        // Unpadded: padded length minus the alignment pad
        // the builder added (payload 5 => 21 unpadded).
        xz_vli27(&mut index, (block.len() - 3) as u64);
        xz_vli27(&mut index, uncomp_each);
    }
    while (index.len() + 4) % 4 != 0 {
        index.push(0);
    }
    for _ in 0..index_pad_extra {
        index.push(0);
    }
    let index_size = index.len() + 4;
    let crc = crate::strict::crc32(&index);
    index.extend_from_slice(&crc.to_le_bytes());
    out.extend_from_slice(&index);
    let backward = (index_size / 4 - 1) as u32;
    let mut footer = Vec::new();
    footer.extend_from_slice(&backward.to_le_bytes());
    footer.extend_from_slice(&[0, 0]);
    let crc = crate::strict::crc32(&footer);
    out.extend_from_slice(&crc.to_le_bytes());
    out.extend_from_slice(&footer);
    out.extend_from_slice(b"YZ");
    out
}

#[test]
fn proof27_xz_second_block_header() {
    let good = xz_block27(&[0x21, 0x01, 0x00], b"hello");
    let bad = xz_block27(&[0x7f, 0x00], b"world");
    // Unknown filter in the SECOND block of one stream:
    // only the first block header was judged.
    let data = xz_stream27(&[good.clone(), bad.clone()], 5, 0);
    assert!(
        warn27("x.xz", &data, &["unknown filter"]),
        "xz second-block unknown filter probed clean: {:?}",
        probe_archive("x.xz", &data).warnings
    );
    // Unknown filter in the first block of a concatenated
    // second stream.
    let mut data = xz_stream27(&[good], 5, 0);
    data.extend_from_slice(&xz_stream27(&[bad], 5, 0));
    assert!(
        warn27("x.xz", &data, &["unknown filter"]),
        "xz concatenated-stream unknown filter probed clean: {:?}",
        probe_archive("x.xz", &data).warnings
    );
}

#[test]
fn proof27_xz_index_padding_shape() {
    // Four extra zero padding bytes in the index: index
    // padding is 0-3 bytes to the 4-byte boundary; a
    // whole extra word is a non-canonical index size.
    let good = xz_block27(&[0x21, 0x01, 0x00], b"hello");
    let data = xz_stream27(&[good], 5, 4);
    assert!(
        warn27("x.xz", &data, &["index padding"]),
        "xz over-long index padding probed clean: {:?}",
        probe_archive("x.xz", &data).warnings
    );
}

// ------------------------------------------------------------ names / folds

#[test]
fn proof27_compatibility_fold_square_units() {
    for (spelled, plain) in [
        ("\u{3390}.txt", "hz.txt"),  // square Hz
        ("\u{3396}.txt", "ml.txt"),  // square ml
        ("\u{33c8}.txt", "db.txt"),  // square dB
        ("\u{33d2}.txt", "log.txt"), // square log
        ("\u{3385}.txt", "kb.txt"),  // square KB
        ("\u{3386}.txt", "mb.txt"),  // square MB
        ("\u{3387}.txt", "gb.txt"),  // square GB
        ("\u{33a2}.txt", "km2.txt"), // square km squared
        ("\u{33c4}.txt", "cc.txt"),  // square cc
        ("\u{33c5}.txt", "cd.txt"),  // square cd
        ("\u{33ca}.txt", "ha.txt"),  // square ha
        ("\u{33cb}.txt", "hp.txt"),  // square HP
        ("\u{33cc}.txt", "in.txt"),  // square in
        ("\u{33d3}.txt", "lx.txt"),  // square lx
        ("\u{33db}.txt", "sr.txt"),  // square sr
        ("\u{33dc}.txt", "sv.txt"),  // square Sv
        ("\u{33dd}.txt", "wb.txt"),  // square Wb
        ("\u{2474}.txt", "1.txt"),   // parenthesized digit 1 (plain-digit fold, proof23)
        ("\u{2488}.txt", "1..txt"),  // digit one full stop
        ("\u{24f5}.txt", "1.txt"),   // double circled digit 1
    ] {
        assert!(
            names_collide_windows(spelled, plain),
            "{spelled:?} / {plain:?} do not collide"
        );
    }
}

#[test]
fn proof27_windows_planting_root_and_mac() {
    for name in [
        "Windows/evil.txt",
        "Windows.old/evil.txt",
        "Program Files/evil.txt",
        "Program Files (x86)/evil.txt",
        "ProgramData/evil.txt",
        "Users/evil.txt",
        "PerfLogs/evil.txt",
        "$SysReset/evil.txt",
        "$GetCurrent/evil.txt",
        "$Windows.~WS/evil.txt",
        "Windows10Upgrade/evil.txt",
        "OneDriveTemp/evil.txt",
        "bootnxt",
        "DumpStack.log.tmp",
        "dir/.fseventsd/evil.txt",
        "dir/.Spotlight-V100/evil.txt",
        "dir/.Trashes/evil.txt",
        "dir/.TemporaryItems/evil.txt",
        "dir/.AppleDouble/evil.txt",
        "dir/.DocumentRevisions-V100/evil.txt",
    ] {
        assert_ne!(
            classify_entry_name(name),
            NameClass::Safe,
            "{name:?} classified safe"
        );
    }
}

#[test]
fn proof27_nested_archive_new_extensions() {
    for name in [
        "inner.pk3",
        "inner.pk4",
        "inner.vpk",
        "inner.wad",
        "inner.rpf",
        "inner.pck",
        "inner.ddeb",
        "inner.eopkg",
        "inner.chm",
        "inner.oxps",
        "inner.cba",
        "inner.azw3",
        "inner.kfx",
        "inner.ibooks",
    ] {
        assert!(looks_like_nested_archive(name), "{name} not nested-archive");
    }
}

#[test]
fn proof27_split_volume_circled_digits_new_bases() {
    for (name, index) in [
        ("a.pk3.001", Some(1)),
        ("a.chm.002", Some(2)),
        ("a.part1.pk3", Some(1)),
        ("a.zip.\u{24ea}\u{24ea}\u{2460}", Some(1)),
        ("a.part\u{2474}.rar", Some(1)),
    ] {
        let split = detect_split_volume(name);
        assert!(
            split.as_ref().is_some_and(|s| s.index == index),
            "{name:?} split detection: {split:?}"
        );
    }
}

#[test]
fn proof27_link_target_network_schemes() {
    for target in [
        "ftp:evil",
        "ssh:evil",
        "smb:evil",
        "nfs:evil",
        "afp:evil",
        "dav:evil",
        "sftp:evil",
        "telnet:evil",
        "ldap:evil",
        "urn:evil",
        "magnet:evil",
        "view-source:evil",
        "jar:evil",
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
fn proof27_query_link_folder_forged() {
    // A folder carrying a forged link kind is not a link.
    let mut dir = forged27(0, "folder/", 0);
    dir.is_dir = true;
    dir.link_kind = Some("symlink");
    assert!(
        !entry_matches_query(&dir, "type:symlink"),
        "type:symlink matched a folder with a forged kind"
    );
    assert!(
        !entry_matches_query(&dir, "type:link"),
        "type:link matched a folder with a forged kind"
    );
    dir.link_kind = Some("hardlink");
    assert!(
        !entry_matches_query(&dir, "type:hardlink"),
        "type:hardlink matched a folder with a forged kind"
    );
    // A link carrying a forged special kind is not a
    // special file either.
    let mut link = forged27(1, "link", 0);
    link.is_link = true;
    link.link_kind = Some("symlink");
    link.special = Some("fifo");
    assert!(
        !entry_matches_query(&link, "type:special"),
        "type:special matched a link with a forged kind"
    );
}

#[test]
fn proof27_converted_new_stacked_leading() {
    for name in ["a.tar.pk3", "a.zip.chm", "a.7z.ddeb"] {
        let converted = converted_name(name, CreateSpec::default());
        assert_eq!(converted, "a-converted.zip", "converted name for {name:?}");
    }
    for name in [
        "(evil.zip",
        "[evil.zip",
        "{evil.zip",
        "'evil.zip",
        "`evil.zip",
    ] {
        let converted = converted_name(name, CreateSpec::default());
        assert!(
            !converted.starts_with(['(', '[', '{', '\'', '`']),
            "converted name is shell-shaped: {converted:?}"
        );
    }
}

// ------------------------------------------------------------ agent

#[test]
fn proof27_agent_sensitive_history_and_stores() {
    agent_refuses27(
        &[
            sens27(&["vault.k", "dbx"]),
            sens27(&[".bash_", "history"]),
            sens27(&[".zsh_", "history"]),
            sens27(&["logins.j", "son"]),
            sens27(&["key4.d", "b"]),
            sens27(&["places.sql", "ite"]),
            sens27(&["Login", " Data"]),
            sens27(&[".git-", "credentials"]),
            sens27(&["tarsnap", ".key"]),
        ],
        "agent-history-27",
    );
}

#[test]
fn proof27_agent_parent_pair_new() {
    agent_refuses27(
        &[
            sens27(&["vercel/auth", ".json"]),
            sens27(&[".pulumi/credentials", ".json"]),
            sens27(&["rancher/cli2", ".json"]),
            sens27(&["kopia/repository", ".config"]),
            sens27(&["stripe/config", ".toml"]),
            sens27(&["PSReadLine/ConsoleHost_", "history.txt"]),
        ],
        "agent-pair-27",
    );
}
