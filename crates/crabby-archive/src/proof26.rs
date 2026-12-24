//! Proof/depth round 26: hostile/false-ready shapes rounds
//! 1-25 did not reach. Tests were written first against the
//! pre-fix behaviour; the seeded-fail count is recorded in
//! the round-26 commit/report. Includes the round-25 owed
//! item: 7z FilesInfo judging in the normal
//! MainStreamsInfo-then-FilesInfo layout.

use super::*;
use crate::analysis::looks_like_nested_archive;
use crate::probe::{detect_split_volume, probe_archive};
use crate::strict::{classify_entry_name, names_collide_windows, NameClass};

fn item26(name: &str, data: &[u8]) -> CreateItem {
    CreateItem {
        archive_name: name.into(),
        data: data.to_vec(),
        is_dir: false,
        modified_unix: None,
    }
}
fn forged26(index: usize, name: &str, size: u64) -> EntryView {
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
fn doc26(entries: Vec<EntryView>) -> ArchiveDoc {
    let bytes = create_archive(CreateSpec::default(), &[item26("a.txt", b"hi")]).unwrap();
    let mut doc = ArchiveDoc::open_bytes("x.zip".into(), bytes).unwrap();
    doc.entries = entries;
    doc
}
fn tempdir26(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "crabby-archive-proof26-{tag}-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}
fn warn26(file: &str, data: &[u8], needles: &[&str]) -> bool {
    probe_archive(file, data)
        .warnings
        .iter()
        .any(|w| needles.iter().any(|n| w.to_lowercase().contains(n)))
}
fn agent26(doc: ArchiveDoc, dir: &Path) -> crate::agent::AgentApi {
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
fn agent_refuses26(names: &[String], tag: &str) {
    let dir = tempdir26(tag);
    for name in names {
        let mut api = agent26(doc26(vec![forged26(0, name, 4)]), &dir);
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
fn sens26(parts: &[&str]) -> String {
    parts.concat()
}

// ------------------------------------------------------------ 7z

fn sevenzip26(packed: &[u8], next: &[u8]) -> Vec<u8> {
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
/// MainStreamsInfo: PackInfo (pos 0, one packed stream of
/// 5), UnpackInfo (one folder, Copy coder, packed size 5,
/// unpack size 5), StreamsInfo end.
fn streams26() -> Vec<u8> {
    vec![
        0x04, // MainStreamsInfo
        0x06, 0x00, 0x01, 0x09, 0x05, 0x00, // PackInfo
        0x07, 0x0b, 0x01, 0x00, 0x01, 0x01, 0x00, 0x05, 0x0c, 0x05,
        0x00, // UnpackInfo
        0x00, // StreamsInfo end
    ]
}

#[test]
fn proof26_sevenzip_filesinfo_after_mainstreams() {
    // The normal layout: MainStreamsInfo first, then
    // FilesInfo. Round 25 only judged FilesInfo when it
    // was the first section, so every name/property lie
    // below probed clean in a real archive shape.
    let mut next = vec![0x01];
    next.extend_from_slice(&streams26());
    // Two files declared, one name present.
    next.extend_from_slice(&[
        0x05, 0x02, 0x11, 0x05, 0x00, b'a', 0x00, 0x00, 0x00, 0x00, 0x00,
    ]);
    let data = sevenzip26(b"hello", &next);
    assert!(
        warn26("x.7z", &data, &["name count", "names for"]),
        "7z short name list after MainStreamsInfo probed clean: {:?}",
        probe_archive("x.7z", &data).warnings
    );
    // Unpaired surrogate in the name.
    let mut next = vec![0x01];
    next.extend_from_slice(&streams26());
    next.extend_from_slice(&[
        0x05, 0x01, 0x11, 0x05, 0x00, 0x00, 0xd8, 0x00, 0x00, 0x00, 0x00,
    ]);
    let data = sevenzip26(b"hello", &next);
    assert!(
        warn26("x.7z", &data, &["surrogate"]),
        "7z unpaired surrogate after MainStreamsInfo probed clean: {:?}",
        probe_archive("x.7z", &data).warnings
    );
    // Short WinAttrib property.
    let mut next = vec![0x01];
    next.extend_from_slice(&streams26());
    next.extend_from_slice(&[0x05, 0x01, 0x15, 0x02, 0x01, 0x00, 0x00, 0x00]);
    let data = sevenzip26(b"hello", &next);
    assert!(
        warn26("x.7z", &data, &["winattrib", "attribute property size"]),
        "7z short WinAttrib after MainStreamsInfo probed clean: {:?}",
        probe_archive("x.7z", &data).warnings
    );
    // Duplicate FilesInfo after MainStreamsInfo.
    let mut next = vec![0x01];
    next.extend_from_slice(&streams26());
    next.extend_from_slice(&[0x05, 0x00, 0x00, 0x05, 0x00, 0x00, 0x00]);
    let data = sevenzip26(b"hello", &next);
    assert!(
        warn26(
            "x.7z",
            &data,
            &["duplicate filesinfo", "duplicate header section"]
        ),
        "7z duplicate FilesInfo after MainStreamsInfo probed clean: {:?}",
        probe_archive("x.7z", &data).warnings
    );
}

#[test]
fn proof26_sevenzip_streamsinfo_semantics() {
    // Unknown coder id in the folder.
    let mut streams = streams26();
    streams[13] = 0x7f; // coder id byte (Copy 0x00 -> 0x7f)
    let mut next = vec![0x01];
    next.extend_from_slice(&streams);
    next.extend_from_slice(&[0x05, 0x01, 0x11, 0x05, 0x00, b'a', 0x00, 0x00, 0x00, 0x00, 0x00]);
    let data = sevenzip26(b"hello", &next);
    assert!(
        warn26("x.7z", &data, &["unknown coder", "coder id"]),
        "7z unknown coder probed clean: {:?}",
        probe_archive("x.7z", &data).warnings
    );
    // PackInfo declares two packed streams; the folders
    // carry one packed stream between them.
    let streams = vec![
        0x04, 0x06, 0x00, 0x02, 0x09, 0x05, 0x05, 0x00, 0x07, 0x0b, 0x01, 0x00, 0x01, 0x01, 0x00,
        0x05, 0x0c, 0x05, 0x00, 0x00,
    ];
    let mut next = vec![0x01];
    next.extend_from_slice(&streams);
    next.extend_from_slice(&[0x05, 0x01, 0x00, 0x00]);
    let data = sevenzip26(b"hellohello", &next);
    assert!(
        warn26("x.7z", &data, &["packed stream count", "packinfo"]),
        "7z pack-stream count lie probed clean: {:?}",
        probe_archive("x.7z", &data).warnings
    );
    // Packed data claims 5 bytes but only 2 precede the
    // next header.
    let mut next = vec![0x01];
    next.extend_from_slice(&streams26());
    next.extend_from_slice(&[0x05, 0x01, 0x00, 0x00]);
    let data = sevenzip26(b"hi", &next);
    assert!(
        warn26(
            "x.7z",
            &data,
            &["packed data runs past", "packpos", "packed streams run past"]
        ),
        "7z packed data past header probed clean: {:?}",
        probe_archive("x.7z", &data).warnings
    );
    // Duplicate PackInfo section inside StreamsInfo.
    let streams = vec![
        0x04, 0x06, 0x00, 0x01, 0x09, 0x05, 0x00, 0x06, 0x00, 0x01, 0x09, 0x05, 0x00, 0x07, 0x0b,
        0x01, 0x00, 0x01, 0x01, 0x00, 0x05, 0x0c, 0x05, 0x00, 0x00,
    ];
    let mut next = vec![0x01];
    next.extend_from_slice(&streams);
    next.extend_from_slice(&[0x05, 0x01, 0x00, 0x00]);
    let data = sevenzip26(b"hello", &next);
    assert!(
        warn26("x.7z", &data, &["duplicate packinfo", "duplicate streamsinfo"]),
        "7z duplicate PackInfo probed clean: {:?}",
        probe_archive("x.7z", &data).warnings
    );
    // Folder unpack size past the ratio budget (2^40
    // declared behind 5 packed bytes), 7z REAL_UINT64
    // encoding of 1<<40.
    let streams = vec![
        0x04, 0x06, 0x00, 0x01, 0x09, 0x05, 0x00, 0x07, 0x0b, 0x01, 0x00, 0x01, 0x01, 0x00, 0x05,
        0x0c, 0xfe, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00,
    ];
    let mut next = vec![0x01];
    next.extend_from_slice(&streams);
    next.extend_from_slice(&[0x05, 0x01, 0x00, 0x00]);
    let data = sevenzip26(b"hello", &next);
    assert!(
        warn26(
            "x.7z",
            &data,
            &["unpack size", "ratio budget", "declared uncompressed"]
        ),
        "7z huge folder unpack size probed clean: {:?}",
        probe_archive("x.7z", &data).warnings
    );
}

// ------------------------------------------------------------ CAB / gzip / xz

fn cab26(
    flags: u16,
    prev_next: &[&str],
    folders: &[(u32, u16, u16)],
    rows: &[(&str, u32, u32, u16)],
    blocks: &[(u16, u16)],
) -> Vec<u8> {
    // prev_next names sit between the header and the
    // folder records; folder offsets are patched by the
    // caller through `folders` (0 = the single data area).
    let names_len: usize = prev_next.iter().map(|n| n.len() + 1).sum();
    let coff_files = 36 + names_len + folders.len() * 8;
    let files_len: usize = rows.iter().map(|(n, ..)| 16 + n.len() + 1).sum();
    let data_at = coff_files + files_len;
    let stream_len: usize = blocks.iter().map(|(d, _)| 8 + *d as usize).sum();
    let total = data_at + stream_len;
    let mut out = Vec::new();
    out.extend_from_slice(b"MSCF");
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&(total as u32).to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&(coff_files as u32).to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out.push(3);
    out.push(1);
    out.extend_from_slice(&(folders.len() as u16).to_le_bytes());
    out.extend_from_slice(&(rows.len() as u16).to_le_bytes());
    out.extend_from_slice(&flags.to_le_bytes());
    out.extend_from_slice(&1u16.to_le_bytes()); // setID
    out.extend_from_slice(&1u16.to_le_bytes()); // iCabinet
    for name in prev_next {
        out.extend_from_slice(name.as_bytes());
        out.push(0);
    }
    for (coff, block_count, compress) in folders {
        let coff = if *coff == 0 { data_at as u32 } else { *coff };
        out.extend_from_slice(&coff.to_le_bytes());
        out.extend_from_slice(&block_count.to_le_bytes());
        out.extend_from_slice(&compress.to_le_bytes());
    }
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
    for (cb_data, cb_uncomp) in blocks {
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(&cb_data.to_le_bytes());
        out.extend_from_slice(&cb_uncomp.to_le_bytes());
        out.extend_from_slice(&vec![b'C'; *cb_data as usize]);
    }
    out
}

#[test]
fn proof26_cab_folder_overlap_and_set_names() {
    // Two folders whose data areas are the same bytes:
    // each entry aliases the other folder's stream.
    let data = cab26(
        0,
        &[],
        &[(0, 1, 0), (0, 1, 0)],
        &[("a.txt", 5, 0, 0), ("b.txt", 5, 0, 1)],
        &[(5, 5)],
    );
    assert!(
        warn26(
            "x.cab",
            &data,
            &["folder data areas overlap", "data areas overlap", "overlap"]
        ),
        "cab overlapping folder data areas probed clean: {:?}",
        probe_archive("x.cab", &data).warnings
    );
    // Previous-cabinet name is a traversal path: a reader
    // that follows the set leaves the destination.
    let data = cab26(
        0x0001,
        &["disk1", "../evil.cab"],
        &[(0, 1, 0)],
        &[("a.txt", 5, 0, 0)],
        &[(5, 5)],
    );
    assert!(
        warn26(
            "x.cab",
            &data,
            &["previous cabinet name", "cabinet name is unsafe"]
        ),
        "cab traversal prev-cabinet name probed clean: {:?}",
        probe_archive("x.cab", &data).warnings
    );
    // Next-cabinet name is absolute.
    let data = cab26(
        0x0002,
        &["disk2", "/tmp/evil.cab"],
        &[(0, 1, 0)],
        &[("a.txt", 5, 0, 0)],
        &[(5, 5)],
    );
    assert!(
        warn26(
            "x.cab",
            &data,
            &["next cabinet name", "cabinet name is unsafe"]
        ),
        "cab absolute next-cabinet name probed clean: {:?}",
        probe_archive("x.cab", &data).warnings
    );
}

#[test]
fn proof26_gzip_first_member_fhcrc() {
    // FHCRC set on the FIRST member with a wrong value:
    // only later members were judged.
    let payload = b"hello";
    let mut data = vec![0x1f, 0x8b, 8, 0x02, 0, 0, 0, 0, 0, 255];
    let wrong = ((crate::strict::crc32(&data) & 0xffff) as u16) ^ 0xffff;
    data.extend_from_slice(&wrong.to_le_bytes());
    data.push(0x01);
    data.extend_from_slice(&(payload.len() as u16).to_le_bytes());
    data.extend_from_slice(&(!(payload.len() as u16)).to_le_bytes());
    data.extend_from_slice(payload);
    data.extend_from_slice(&crate::strict::crc32(payload).to_le_bytes());
    data.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    assert!(
        warn26("x.gz", &data, &["fhcrc", "header crc"]),
        "gzip first-member FHCRC lie probed clean: {:?}",
        probe_archive("x.gz", &data).warnings
    );
}

fn xz26(block_header: &[u8]) -> Vec<u8> {
    let mut out = vec![0xfd, 0x37, 0x7a, 0x58, 0x5a, 0x00, 0x00, 0x00];
    let crc = crate::strict::crc32(&out[6..8]);
    out.extend_from_slice(&crc.to_le_bytes());
    out.extend_from_slice(block_header);
    out
}
fn xz_block26(flags: u8, body: &[u8]) -> Vec<u8> {
    let mut header = vec![0u8, flags];
    header.extend_from_slice(body);
    while (header.len() + 4) % 4 != 0 || header.len() + 4 < 12 {
        header.push(0);
    }
    header[0] = ((header.len() + 4) / 4 - 1) as u8;
    let crc = crate::strict::crc32(&header);
    header.extend_from_slice(&crc.to_le_bytes());
    header
}
fn xz_vli26(out: &mut Vec<u8>, mut value: u64) {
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

#[test]
fn proof26_xz_filter_props_and_chain_order() {
    // BCJ properties are absent or a 4-byte start offset;
    // a 2-byte property is neither.
    let data = xz26(&xz_block26(0x00, &[0x04, 0x02, 0x00, 0x00]));
    assert!(
        warn26("x.xz", &data, &["bcj filter properties"]),
        "xz BCJ 2-byte properties probed clean: {:?}",
        probe_archive("x.xz", &data).warnings
    );
    // LZMA1 is a terminal filter like LZMA2: a Delta
    // filter after it names a chain no decoder runs.
    let mut body = Vec::new();
    xz_vli26(&mut body, 0x4000_0000_0000_0001);
    body.push(0x05);
    body.extend_from_slice(&[0x00, 0x00, 0x00, 0x00, 0x00]);
    body.extend_from_slice(&[0x01, 0x01, 0x00]);
    let data = xz26(&xz_block26(0x01, &body));
    assert!(
        warn26("x.xz", &data, &["lzma1 filter is not last"]),
        "xz LZMA1-not-last chain probed clean: {:?}",
        probe_archive("x.xz", &data).warnings
    );
}

// ------------------------------------------------------------ DEB / RPM / ISO

fn ar_member26(name: &str, body: &[u8], size_text: Option<&str>) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(format!("{name:<16}").as_bytes());
    out.extend_from_slice(format!("{:<12}", "0").as_bytes());
    out.extend_from_slice(format!("{:<6}", "0").as_bytes());
    out.extend_from_slice(format!("{:<6}", "0").as_bytes());
    out.extend_from_slice(format!("{:<8}", "100644").as_bytes());
    let size = size_text
        .map(|s| s.to_string())
        .unwrap_or_else(|| body.len().to_string());
    out.extend_from_slice(format!("{size:<10}").as_bytes());
    out.extend_from_slice(b"`\n");
    out.extend_from_slice(body);
    if body.len() % 2 == 1 {
        out.push(b'\n');
    }
    out
}
fn deb26(members: &[Vec<u8>]) -> Vec<u8> {
    let mut data = b"!<arch>\n".to_vec();
    for m in members {
        data.extend_from_slice(m);
    }
    data
}

#[test]
fn proof26_deb_member_name_and_size_canonical() {
    // Member names without the trailing slash dpkg writes
    // and expects: other ar readers name these members
    // differently (GNU long-name table spellings).
    let data = deb26(&[
        ar_member26("debian-binary", b"2.0\n", None),
        ar_member26("control.tar.gz", b"ctrl", None),
        ar_member26("data.tar.gz", b"data", None),
    ]);
    assert!(
        warn26("x.deb", &data, &["trailing slash", "member name"]),
        "deb slash-less member names probed clean: {:?}",
        probe_archive("x.deb", &data).warnings
    );
    // Size field with a sign: parses here, is not the
    // decimal field ar readers split on.
    let data = deb26(&[
        ar_member26("debian-binary/", b"2.0\n", None),
        ar_member26("control.tar.gz/", b"ctrl", Some("+4")),
        ar_member26("data.tar.gz/", b"data", None),
    ]);
    assert!(
        warn26("x.deb", &data, &["size field", "member header field size"]),
        "deb signed size field probed clean: {:?}",
        probe_archive("x.deb", &data).warnings
    );
}

#[test]
fn proof26_rpm_main_header_index_padding_payload() {
    let mut base = vec![0u8; 96];
    base[0..4].copy_from_slice(&[0xed, 0xab, 0xee, 0xdb]);
    base[4] = 3;
    base[8..10].copy_from_slice(&1u16.to_be_bytes());
    base[10..14].copy_from_slice(b"pkg\0");
    base[78..80].copy_from_slice(&1u16.to_be_bytes());
    base[80..82].copy_from_slice(&5u16.to_be_bytes());
    let header = |nindex: u32, entries: &[(u32, u32, u32, u32)], store: &[u8]| {
        let mut out = vec![0x8e, 0xad, 0xe8, 0x01, 0, 0, 0, 0];
        out.extend_from_slice(&nindex.to_be_bytes());
        out.extend_from_slice(&(store.len() as u32).to_be_bytes());
        for (tag, ty, offset, count) in entries {
            out.extend_from_slice(&tag.to_be_bytes());
            out.extend_from_slice(&ty.to_be_bytes());
            out.extend_from_slice(&offset.to_be_bytes());
            out.extend_from_slice(&count.to_be_bytes());
        }
        out.extend_from_slice(store);
        out
    };
    let sig = header(0, &[], &[]);
    // Main header index entry with an unassigned type and
    // an offset past the store (signature index was
    // judged in round 25; the main header was not).
    let mut data = base.clone();
    data.extend_from_slice(&sig);
    data.extend_from_slice(&header(1, &[(1000, 99, 999, 1)], &[0; 8]));
    data.extend_from_slice(b"070701payload");
    assert!(
        warn26("x.rpm", &data, &["main header index", "main index entry"]),
        "rpm bad main header index probed clean: {:?}",
        probe_archive("x.rpm", &data).warnings
    );
    // Non-zero padding between the signature header and
    // the main header (hidden bytes in the alignment gap).
    let mut data = base.clone();
    data.extend_from_slice(&header(0, &[], &[0xaa]));
    data.extend_from_slice(&[0xaa; 7]);
    data.extend_from_slice(&header(0, &[], &[]));
    data.extend_from_slice(b"070701payload");
    assert!(
        warn26("x.rpm", &data, &["padding", "alignment gap"]),
        "rpm signature padding junk probed clean: {:?}",
        probe_archive("x.rpm", &data).warnings
    );
    // Valid headers ending at EOF: no payload follows.
    let mut data = base;
    data.extend_from_slice(&sig);
    data.extend_from_slice(&header(0, &[], &[]));
    assert!(
        warn26("x.rpm", &data, &["payload is missing", "no payload"]),
        "rpm missing payload probed clean: {:?}",
        probe_archive("x.rpm", &data).warnings
    );
}

fn iso26(sectors: usize, mutate: &dyn Fn(&mut Vec<u8>, usize)) -> Vec<u8> {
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
    let term = (sectors - 1) * 2048;
    data[term] = 255;
    data[term + 1..term + 6].copy_from_slice(b"CD001");
    data[term + 6] = 1;
    mutate(&mut data, at);
    data
}

#[test]
fn proof26_iso_descriptor_set_and_dates() {
    // Two supplementary volume descriptors.
    let data = iso26(21, &|data, _at| {
        for sector in [17usize, 18] {
            let desc = sector * 2048;
            data[desc] = 2;
            data[desc + 1..desc + 6].copy_from_slice(b"CD001");
            data[desc + 6] = 1;
        }
    });
    assert!(
        warn26("x.iso", &data, &["duplicate supplementary"]),
        "iso duplicate supplementary descriptor probed clean: {:?}",
        probe_archive("x.iso", &data).warnings
    );
    // Boot record descriptor without the El Torito
    // identifier.
    let data = iso26(20, &|data, _at| {
        let desc = 17 * 2048;
        data[desc] = 0;
        data[desc + 1..desc + 6].copy_from_slice(b"CD001");
        data[desc + 6] = 1;
        data[desc + 7..desc + 14].copy_from_slice(b"NOTBOOT");
    });
    assert!(
        warn26("x.iso", &data, &["boot record", "el torito"]),
        "iso forged boot record probed clean: {:?}",
        probe_archive("x.iso", &data).warnings
    );
    // PVD creation date February 31 with an impossible
    // GMT offset byte.
    let data = iso26(19, &|data, at| {
        data[at + 813..at + 829].copy_from_slice(b"2026023100000000");
        data[at + 829] = 100;
    });
    assert!(
        warn26("x.iso", &data, &["creation date is invalid", "date is invalid"]),
        "iso Feb-31 PVD date probed clean: {:?}",
        probe_archive("x.iso", &data).warnings
    );
    // Non-zero terminator descriptor tail.
    let data = iso26(19, &|data, _at| {
        data[18 * 2048 + 100] = 0xaa;
    });
    assert!(
        warn26("x.iso", &data, &["terminator", "reserved tail"]),
        "iso terminator tail junk probed clean: {:?}",
        probe_archive("x.iso", &data).warnings
    );
}

// ------------------------------------------------------------ RAR / streams

fn vint26(out: &mut Vec<u8>, mut value: u64) {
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
fn rar5_block26(header_type: u64, flags: u64, fields: &[u8], extra: &[u8], data: &[u8]) -> Vec<u8> {
    let mut content = Vec::new();
    vint26(&mut content, header_type);
    vint26(&mut content, flags);
    if flags & 0x0001 != 0 {
        vint26(&mut content, extra.len() as u64);
    }
    if flags & 0x0002 != 0 {
        vint26(&mut content, data.len() as u64);
    }
    content.extend_from_slice(fields);
    content.extend_from_slice(extra);
    let mut header = Vec::new();
    vint26(&mut header, content.len() as u64);
    header.extend_from_slice(&content);
    let crc = crate::strict::crc32(&header);
    let mut out = crc.to_le_bytes().to_vec();
    out.extend_from_slice(&header);
    out.extend_from_slice(data);
    out
}
fn rar5_26(blocks: Vec<Vec<u8>>) -> Vec<u8> {
    let mut out = b"Rar!\x1a\x07\x01\x00".to_vec();
    for b in blocks {
        out.extend_from_slice(&b);
    }
    out
}
fn rar5_file26(header_type: u64, name: &[u8], extra: &[u8], data: &[u8]) -> Vec<u8> {
    let mut fields = Vec::new();
    vint26(&mut fields, 0); // file flags
    vint26(&mut fields, data.len() as u64);
    vint26(&mut fields, 0); // attributes
    vint26(&mut fields, 0); // compression store
    vint26(&mut fields, 1); // host OS Unix
    vint26(&mut fields, name.len() as u64);
    fields.extend_from_slice(name);
    let mut flags = 0x0001; // extra area present
    if !data.is_empty() {
        flags |= 0x0002;
    }
    rar5_block26(header_type, flags, &fields, extra, data)
}

#[test]
fn proof26_rar5_extra_record_semantics() {
    let main = rar5_block26(1, 0, &[0], &[], &[]);
    let end = rar5_block26(5, 0, &[0], &[], &[]);
    // Hash record claiming BLAKE2sp (type 0) with no hash
    // bytes behind it.
    let data = rar5_26(vec![
        main.clone(),
        rar5_file26(2, b"a.txt", &[2, 0x02, 0x00], b"hi"),
        end.clone(),
    ]);
    assert!(
        warn26("x.rar", &data, &["hash record"]),
        "rar5 short hash record probed clean: {:?}",
        probe_archive("x.rar", &data).warnings
    );
    // Redirection record with an unassigned type and an
    // empty target.
    let data = rar5_26(vec![
        main.clone(),
        rar5_file26(2, b"link", &[4, 0x05, 99, 0, 0], b""),
        end.clone(),
    ]);
    assert!(
        warn26("x.rar", &data, &["redirection record"]),
        "rar5 forged redirection record probed clean: {:?}",
        probe_archive("x.rar", &data).warnings
    );
    // Unknown extra record type on a file header.
    let data = rar5_26(vec![
        main.clone(),
        rar5_file26(2, b"a.txt", &[2, 0x40, 0x00], b"hi"),
        end.clone(),
    ]);
    assert!(
        warn26("x.rar", &data, &["unknown extra record"]),
        "rar5 unknown extra record probed clean: {:?}",
        probe_archive("x.rar", &data).warnings
    );
    // Service header with an unknown service name.
    let data = rar5_26(vec![
        main,
        rar5_file26(3, b"EVIL", &[2, 0x07, 0x00], b"hi"),
        end,
    ]);
    assert!(
        warn26("x.rar", &data, &["service header", "unknown service"]),
        "rar5 unknown service header probed clean: {:?}",
        probe_archive("x.rar", &data).warnings
    );
}

#[test]
fn proof26_zstd_fcs_canonical_and_xxh_vectors() {
    // Known-answer vectors (not self-consistency): the
    // LZ4/zstd checksum helpers must be the real xxHash.
    assert_eq!(xxh32(b"", 0), 0x02cc_5d05);
    assert_eq!(xxh32(b"abc", 0), 0x32d1_53ff);
    assert_eq!(xxh64(b"", 0), 0xef46_db37_51d8_e999);
    // FCS field size 4 carrying a 5-byte content size:
    // the canonical field for 5 is 1-2 bytes; readers
    // split on non-canonical header encodings.
    let mut data = vec![0x28, 0xb5, 0x2f, 0xfd, 0xa0];
    data.extend_from_slice(&5u32.to_le_bytes());
    let value: u32 = 1 | (0 << 1) | (5 << 3); // last, raw, 5
    data.extend_from_slice(&value.to_le_bytes()[..3]);
    data.extend_from_slice(b"hello");
    assert!(
        warn26(
            "x.zst",
            &data,
            &["content size field", "non-canonical", "fcs"]
        ),
        "zstd non-canonical FCS field probed clean: {:?}",
        probe_archive("x.zst", &data).warnings
    );
    // FCS field size 8 carrying a small content size.
    let mut data = vec![0x28, 0xb5, 0x2f, 0xfd, 0xe0];
    data.extend_from_slice(&5u64.to_le_bytes());
    data.extend_from_slice(&value.to_le_bytes()[..3]);
    data.extend_from_slice(b"hello");
    assert!(
        warn26(
            "x.zst",
            &data,
            &["content size field", "non-canonical", "fcs"]
        ),
        "zstd 8-byte FCS field for 5 bytes probed clean: {:?}",
        probe_archive("x.zst", &data).warnings
    );
}

// ------------------------------------------------------------ names / folds

#[test]
fn proof26_compatibility_fold_new_spellings() {
    for (spelled, plain) in [
        ("\u{2071}.txt", "i.txt"),       // superscript i
        ("\u{2180}.txt", "m.txt"),       // roman numeral 1000
        ("\u{2150}.txt", "1/7.txt"),     // vulgar fraction 1/7
        ("\u{2189}.txt", "0/3.txt"),     // vulgar fraction 0/3
        ("\u{2114}.txt", "lb.txt"),      // lb bar
        ("\u{2116}.txt", "no.txt"),      // numero
        ("\u{211e}.txt", "rx.txt"),      // prescription
        ("\u{2121}.txt", "tel.txt"),     // telephone
        ("\u{2125}.txt", "oz.txt"),      // ounce
        ("\u{33d1}.txt", "ln.txt"),      // square ln
        ("\u{33d6}.txt", "mol.txt"),     // square mol
        ("\u{33d7}.txt", "ph.txt"),      // square pH
        ("\u{2780}.txt", "1.txt"),       // dingbat circled 1
        ("\u{278a}.txt", "1.txt"),       // dingbat negative circled 1
        ("\u{1f110}.txt", "(a).txt"),    // parenthesized capital A
        ("\u{2122}.txt", "tm.txt"),      // trade mark
        ("\u{2120}.txt", "sm.txt"),      // service mark
    ] {
        assert!(
            names_collide_windows(spelled, plain),
            "{spelled:?} / {plain:?} do not collide"
        );
    }
}

#[test]
fn proof26_windows_planting_new_names() {
    for name in [
        "$Windows.~BT/evil.txt",
        "$WinREAgent/evil.txt",
        "Recovery/evil.txt",
        "Boot/evil.txt",
        "EFI/evil.txt",
        "found.001/evil.txt",
        "ntuser.dat",
        "dir/UsrClass.dat",
        "dir/ntuser.dat.log",
    ] {
        assert_ne!(
            classify_entry_name(name),
            NameClass::Safe,
            "{name:?} classified safe"
        );
    }
}

#[test]
fn proof26_nested_archive_new_extensions() {
    for name in [
        "inner.apex",
        "inner.capex",
        "inner.msu",
        "inner.tcz",
        "inner.pet",
        "inner.xzm",
        "inner.pyz",
        "inner.pex",
        "inner.par",
        "inner.love",
        "inner.jpi",
        "inner.tib",
        "inner.gho",
        "inner.dsk",
        "inner.vfd",
        "inner.adf",
        "inner.d64",
        "inner.xbps",
    ] {
        assert!(looks_like_nested_archive(name), "{name} not nested-archive");
    }
}

#[test]
fn proof26_split_volume_new_bases_and_digits() {
    for (name, index) in [
        ("a.apex.001", Some(1)),
        ("a.msu.002", Some(2)),
        ("a.part1.apex", Some(1)),
        ("a.zip.\u{2080}\u{2080}\u{2081}", Some(1)),
    ] {
        let split = detect_split_volume(name);
        assert!(
            split.as_ref().is_some_and(|s| s.index == index),
            "{name:?} split detection: {split:?}"
        );
    }
}

#[test]
fn proof26_link_target_scheme_and_fullwidth() {
    for target in [
        "file:evil",
        "data:text/plain,evil",
        "javascript:evil",
        "\u{ff5e}root/evil",
        "\u{ff04}HOME/evil",
        "\u{ff05}USERPROFILE\u{ff05}/evil",
        "~+/evil",
        "~-/evil",
        "$(evil)",
    ] {
        assert_eq!(
            classify_link_target("link", Some("symlink"), target),
            LinkEscape::Absolute,
            "link target {target:?} not judged absolute"
        );
    }
}

// ------------------------------------------------------------ query / converted / prefs

#[test]
fn proof26_query_kind_special_forged() {
    // A special file carrying a forged symlink/hardlink
    // kind is not a link (type:link already judged so).
    let mut fifo = forged26(0, "fifo", 0);
    fifo.special = Some("fifo");
    fifo.link_kind = Some("symlink");
    assert!(
        !entry_matches_query(&fifo, "type:symlink"),
        "type:symlink matched a fifo with a forged kind"
    );
    fifo.link_kind = Some("hardlink");
    assert!(
        !entry_matches_query(&fifo, "type:hardlink"),
        "type:hardlink matched a fifo with a forged kind"
    );
    // A directory carrying a forged special kind is not
    // a special file.
    let mut dir = forged26(1, "folder/", 0);
    dir.is_dir = true;
    dir.special = Some("fifo");
    assert!(
        !entry_matches_query(&dir, "type:special"),
        "type:special matched a folder with a forged kind"
    );
}

#[test]
fn proof26_converted_stacked_and_leading() {
    // Stacked archive extensions past the short list:
    // the stem must not keep an archive spelling.
    for name in ["a.tar.jar", "a.zip.apk", "a.7z.epub", "a.zip.PART1"] {
        let converted = converted_name(name, CreateSpec::default());
        assert!(
            !converted.contains(".tar-converted")
                && !converted.contains(".zip-converted")
                && !converted.contains(".7z-converted"),
            "converted name keeps archive stem: {converted:?}"
        );
        assert_eq!(
            converted, "a-converted.zip",
            "converted name for {name:?}"
        );
    }
    for name in ["$evil.zip", "%evil.zip", "=evil.zip", "!evil.zip", "&evil.zip", ";evil.zip"] {
        let converted = converted_name(name, CreateSpec::default());
        assert!(
            !converted.starts_with(['$', '%', '=', '!', '&', ';']),
            "converted name is shell-shaped: {converted:?}"
        );
    }
}

#[test]
fn proof26_prefs_recent_noncanonical_path() {
    // A recent path that is not its normalized spelling
    // would be silently rewritten on save.
    for text in [
        "recent=//tmp/a.zip\n",
        "recent=/tmp/../tmp/a.zip\n",
        "recent=/tmp/./a.zip\n",
        "recent=/tmp/a.zip/\n",
        "recent=/tmp//a.zip\n",
    ] {
        assert!(
            parse_archive_prefs(text).load_failed,
            "prefs {text:?} accepted and would be rewritten on save"
        );
    }
    assert!(
        !parse_archive_prefs("recent=/tmp/a.zip\n").load_failed,
        "canonical recent refused"
    );
}

// ------------------------------------------------------------ agent

#[test]
fn proof26_agent_sensitive_new_names() {
    agent_refuses26(
        &[
            sens26(&[".password", "-store/github.gpg"]),
            sens26(&["login.key", "chain-db"]),
            sens26(&["client.ov", "pn"]),
            sens26(&["AuthKey_", "ABC123.p8"]),
            sens26(&["release.key", "store"]),
            sens26(&["debug.j", "ks"]),
        ],
        "agent-new-names-26",
    );
}

#[test]
fn proof26_agent_parent_pair_new() {
    agent_refuses26(
        &[
            sens26(&["doctl/config", ".yaml"]),
            sens26(&[".config/doctl/config", ".yaml"]),
            sens26(&["oci/config", ""]),
            sens26(&[".terraform.d/credentials", ".tfrc.json"]),
            sens26(&["netlify/config", ".json"]),
        ],
        "agent-pair-26",
    );
}
