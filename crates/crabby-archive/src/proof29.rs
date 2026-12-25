//! Proof/depth round 29: hostile/false-ready shapes rounds
//! 1-28 did not reach, including the round-28 candidates
//! (7z AES/PPMd coder properties and FilesInfo order, RAR5
//! time/owner/version/service-data extra records and the
//! encryption header, RAR4 comment/service shapes, ISO
//! type-M/optional path tables and multi-extent records,
//! xz SHA-256 checks and concatenated-stream index walks).
//! Tests were written first against the pre-fix behaviour;
//! the seeded-fail count is recorded in the round-29
//! commit/report.

use super::*;
use crate::analysis::looks_like_nested_archive;
use crate::probe::{detect_split_volume, probe_archive};
use crate::strict::{classify_entry_name, names_collide_windows, NameClass};

fn item29(name: &str, data: &[u8]) -> CreateItem {
    CreateItem {
        archive_name: name.into(),
        data: data.to_vec(),
        is_dir: false,
        modified_unix: None,
    }
}
fn forged29(index: usize, name: &str, size: u64) -> EntryView {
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
fn doc29(entries: Vec<EntryView>) -> ArchiveDoc {
    let bytes = create_archive(CreateSpec::default(), &[item29("a.txt", b"hi")]).unwrap();
    let mut doc = ArchiveDoc::open_bytes("x.zip".into(), bytes).unwrap();
    doc.entries = entries;
    doc
}
fn tempdir29(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "crabby-archive-proof29-{tag}-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}
fn warn29(file: &str, data: &[u8], needles: &[&str]) -> bool {
    probe_archive(file, data)
        .warnings
        .iter()
        .any(|w| needles.iter().any(|n| w.to_lowercase().contains(n)))
}
fn agent29(doc: ArchiveDoc, dir: &Path) -> crate::agent::AgentApi {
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
fn agent_refuses29(names: &[String], tag: &str) {
    let dir = tempdir29(tag);
    for name in names {
        let mut api = agent29(doc29(vec![forged29(0, name, 4)]), &dir);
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
fn sens29(parts: &[&str]) -> String {
    parts.concat()
}

// ------------------------------------------------------------ CAB

fn cab29(rows: &[(&str, u32, u32)], block: (u16, u16)) -> Vec<u8> {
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
fn proof29_cab_declared_extent_records_outside() {
    // cbCabinet ends right after the folder record: the
    // file records and data block lie outside the declared
    // cabinet, in bytes the header calls trailing. Only a
    // generic trailing-bytes note named that; the records
    // a reader follows out of the declared extent were not
    // named as such.
    for declared in [44u32, 66, 70] {
        let mut data = cab29(&[("a.txt", 5, 0)], (5, 5));
        data[8..12].copy_from_slice(&declared.to_le_bytes());
        assert!(
            warn29(
                "x.cab",
                &data,
                &[
                    "outside the declared cabinet",
                    "past the declared cabinet extent",
                    "records lie outside",
                ]
            ),
            "cab declared extent {declared} probed clean: {:?}",
            probe_archive("x.cab", &data).warnings
        );
    }
}

#[test]
fn proof29_cab_windows_planting_entry_names() {
    // Reserved device and planting names inside a cabinet:
    // the probe named unsafe/duplicate names, not the
    // Windows-hostile spellings extraction would plant.
    for name in ["CON.txt", "desktop.ini", "dir/AppData/evil.txt"] {
        let data = cab29(&[(name, 5, 0)], (5, 5));
        assert!(
            warn29(
                "x.cab",
                &data,
                &["windows-hostile", "planting", "reserved name"]
            ),
            "cab planting name {name:?} probed clean: {:?}",
            probe_archive("x.cab", &data).warnings
        );
    }
}

// ------------------------------------------------------------ 7z

fn sevenzip29(packed: &[u8], next: &[u8]) -> Vec<u8> {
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
fn streams29() -> Vec<u8> {
    vec![
        0x04, // MainStreamsInfo
        0x06, 0x00, 0x01, 0x09, 0x05, 0x00, // PackInfo
        0x07, 0x0b, 0x01, 0x00, 0x01, 0x01, 0x00, 0x05, 0x0c, 0x05, 0x00, // UnpackInfo
        0x00, // StreamsInfo end
    ]
}
fn folder29(main: u8, id: &[u8], props: Option<&[u8]>) -> Vec<u8> {
    let mut next = vec![0x01, 0x04];
    next.extend_from_slice(&[0x06, 0x00, 0x01, 0x09, 0x05, 0x00]);
    next.extend_from_slice(&[0x07, 0x0b, 0x01, 0x00, 0x01, main]);
    next.extend_from_slice(id);
    if let Some(props) = props {
        next.push(props.len() as u8);
        next.extend_from_slice(props);
    }
    next.extend_from_slice(&[0x05, 0x0c, 0x05, 0x00, 0x00]);
    next.extend_from_slice(&[0x05, 0x01, 0x00, 0x00]);
    sevenzip29(b"hello", &next)
}

#[test]
fn proof29_sevenzip_aes_ppmd_coder_properties() {
    // AES coder: salt claimed but no second property byte.
    let data = folder29(0x44, &[0x06, 0xf1, 0x07, 0x01], Some(&[0x80 | 19]));
    assert!(
        warn29("x.7z", &data, &["aes coder properties"]),
        "7z truncated AES properties probed clean: {:?}",
        probe_archive("x.7z", &data).warnings
    );
    // AES NumCyclesPower past the supported maximum.
    let data = folder29(0x44, &[0x06, 0xf1, 0x07, 0x01], Some(&[25]));
    assert!(
        warn29("x.7z", &data, &["aes coder properties"]),
        "7z AES cycles lie probed clean: {:?}",
        probe_archive("x.7z", &data).warnings
    );
    // AES salt/IV sizes claimed by the property bytes do
    // not fill the property area.
    let data = folder29(
        0x44,
        &[0x06, 0xf1, 0x07, 0x01],
        Some(&[0xc0 | 19, 0x88, 1, 2, 3]),
    );
    assert!(
        warn29("x.7z", &data, &["aes coder properties"]),
        "7z AES salt/IV size lie probed clean: {:?}",
        probe_archive("x.7z", &data).warnings
    );
    // PPMd coder: missing, short, and out-of-range-order
    // properties (order byte plus dictionary size).
    let data = folder29(0x03, &[0x03, 0x04, 0x01], None);
    assert!(
        warn29("x.7z", &data, &["ppmd", "coder properties are missing"]),
        "7z PPMd without properties probed clean: {:?}",
        probe_archive("x.7z", &data).warnings
    );
    for props in [&[7u8, 0, 0][..], &[1, 0, 0, 16, 0], &[33, 0, 0, 16, 0]] {
        let data = folder29(0x43, &[0x03, 0x04, 0x01], Some(props));
        assert!(
            warn29("x.7z", &data, &["ppmd"]),
            "7z PPMd properties {props:?} probed clean: {:?}",
            probe_archive("x.7z", &data).warnings
        );
    }
    // Branch-filter and Deflate64 coders carry no
    // properties either.
    for id in [&[0x03u8, 0x03, 0x05, 0x01][..], &[0x04, 0x01, 0x09]] {
        let data = folder29(0x40 | id.len() as u8, id, Some(&[0xff]));
        assert!(
            warn29("x.7z", &data, &["coder properties"]),
            "7z coder {id:02x?} properties probed clean: {:?}",
            probe_archive("x.7z", &data).warnings
        );
    }
}

#[test]
fn proof29_sevenzip_filesinfo_order_and_missing_name() {
    // Name property before EmptyStream: property order is
    // defined, and readers that apply properties in order
    // split on which file set the names describe.
    let mut next = vec![0x01, 0x05, 0x01];
    next.extend_from_slice(&[0x11, 0x05, 0x00, b'a', 0, 0, 0]); // kName
    next.extend_from_slice(&[0x0e, 0x01, 0x80]); // kEmptyStream
    next.extend_from_slice(&[0x00, 0x00]);
    let data = sevenzip29(b"hello", &next);
    assert!(
        warn29(
            "x.7z",
            &data,
            &[
                "filesinfo property order",
                "filesinfo properties out of order"
            ]
        ),
        "7z FilesInfo property order probed clean: {:?}",
        probe_archive("x.7z", &data).warnings
    );
    // MTime before Name.
    let mut next = vec![0x01, 0x05, 0x01];
    next.extend_from_slice(&[0x14, 0x02, 0x00, 0x00]); // kMTime, none defined
    next.extend_from_slice(&[0x11, 0x05, 0x00, b'a', 0, 0, 0]);
    next.extend_from_slice(&[0x00, 0x00]);
    let data = sevenzip29(b"hello", &next);
    assert!(
        warn29(
            "x.7z",
            &data,
            &[
                "filesinfo property order",
                "filesinfo properties out of order"
            ]
        ),
        "7z FilesInfo MTime-before-Name probed clean: {:?}",
        probe_archive("x.7z", &data).warnings
    );
    // One declared file, no name property at all.
    let data = sevenzip29(b"hello", &[0x01, 0x05, 0x01, 0x00, 0x00]);
    assert!(
        warn29("x.7z", &data, &["no name property", "missing name"]),
        "7z FilesInfo without names probed clean: {:?}",
        probe_archive("x.7z", &data).warnings
    );
}

#[test]
fn proof29_sevenzip_packinfo_order_complex_coder_counts() {
    // PackInfo CRC property before the size property.
    let mut next = vec![0x01, 0x04];
    next.extend_from_slice(&[0x06, 0x00, 0x01, 0x0a, 0x01, 1, 2, 3, 4, 0x09, 0x05, 0x00]);
    next.extend_from_slice(&[
        0x07, 0x0b, 0x01, 0x00, 0x01, 0x01, 0x00, 0x05, 0x0c, 0x05, 0x00,
    ]);
    next.extend_from_slice(&[0x00, 0x05, 0x01, 0x00, 0x00]);
    let data = sevenzip29(b"hello", &next);
    assert!(
        warn29("x.7z", &data, &["packinfo property order"]),
        "7z PackInfo property order probed clean: {:?}",
        probe_archive("x.7z", &data).warnings
    );
    // Complex Copy coder claiming two input/output streams.
    let mut next = vec![0x01, 0x04];
    next.extend_from_slice(&[0x06, 0x00, 0x01, 0x09, 0x05, 0x00]);
    next.extend_from_slice(&[
        0x07, 0x0b, 0x01, 0x00, // UnpackInfo, one folder
        0x01, 0x21, 0x00, 0x02, 0x02, // one complex Copy coder, 2 in / 2 out
        0x00, 0x00, // one bind pair
        0x05, // packed size of the unbound input
        0x0c, 0x05, 0x05, 0x00, 0x00,
    ]);
    next.extend_from_slice(&[0x05, 0x01, 0x00, 0x00]);
    let data = sevenzip29(b"hello", &next);
    assert!(
        warn29(
            "x.7z",
            &data,
            &["complex coder", "coder stream count", "stream counts"]
        ),
        "7z complex Copy stream counts probed clean: {:?}",
        probe_archive("x.7z", &data).warnings
    );
    // BCJ2 coder claiming one input stream (it has four).
    let mut next = vec![0x01, 0x04];
    next.extend_from_slice(&[0x06, 0x00, 0x01, 0x09, 0x05, 0x00]);
    next.extend_from_slice(&[
        0x07, 0x0b, 0x01, 0x00, 0x01, 0x24, 0x03, 0x03, 0x01, 0x1b, 0x01, 0x01, 0x05, 0x0c, 0x05,
        0x00, 0x00,
    ]);
    next.extend_from_slice(&[0x05, 0x01, 0x00, 0x00]);
    let data = sevenzip29(b"hello", &next);
    assert!(
        warn29(
            "x.7z",
            &data,
            &[
                "complex coder",
                "coder stream count",
                "stream counts",
                "bcj2"
            ]
        ),
        "7z BCJ2 stream counts probed clean: {:?}",
        probe_archive("x.7z", &data).warnings
    );
}

// ------------------------------------------------------------ RAR

fn rar4_block29(header_type: u8, flags: u16, fields: &[u8], data: &[u8]) -> Vec<u8> {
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
fn rar4_main29() -> Vec<u8> {
    rar4_block29(0x73, 0, &[0; 6], &[])
}
fn rar4_end29() -> Vec<u8> {
    rar4_block29(0x7b, 0, &[], &[])
}
fn rar4_file29(flags: u16, name: &[u8], pack: u32, unpacked: u32, method: u8) -> Vec<u8> {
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
    rar4_block29(0x74, flags | 0x8000, &fields, b"hello")
}
fn rar4_29(blocks: Vec<Vec<u8>>) -> Vec<u8> {
    let mut out = b"Rar!\x1a\x07\x00".to_vec();
    for b in blocks {
        out.extend_from_slice(&b);
    }
    out
}

fn vint29(out: &mut Vec<u8>, mut value: u64) {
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
fn rar5_block29(header_type: u64, fields: &[u8], extra: &[u8], data: &[u8]) -> Vec<u8> {
    let mut flags: u64 = 0;
    if !extra.is_empty() {
        flags |= 0x0001;
    }
    if !data.is_empty() {
        flags |= 0x0002;
    }
    let mut content = Vec::new();
    vint29(&mut content, header_type);
    vint29(&mut content, flags);
    if !extra.is_empty() {
        vint29(&mut content, extra.len() as u64);
    }
    if !data.is_empty() {
        vint29(&mut content, data.len() as u64);
    }
    content.extend_from_slice(fields);
    content.extend_from_slice(extra);
    let mut header = Vec::new();
    vint29(&mut header, content.len() as u64);
    header.extend_from_slice(&content);
    let crc = crate::strict::crc32(&header);
    let mut out = crc.to_le_bytes().to_vec();
    out.extend_from_slice(&header);
    out.extend_from_slice(data);
    out
}
fn rar5_29(blocks: Vec<Vec<u8>>) -> Vec<u8> {
    let mut out = b"Rar!\x1a\x07\x01\x00".to_vec();
    for b in blocks {
        out.extend_from_slice(&b);
    }
    out
}
fn rar5_extra29(record_type: u64, payload: &[u8]) -> Vec<u8> {
    let mut body = Vec::new();
    vint29(&mut body, record_type);
    body.extend_from_slice(payload);
    let mut out = Vec::new();
    vint29(&mut out, body.len() as u64);
    out.extend_from_slice(&body);
    out
}
fn rar5_file_fields29(name: &[u8]) -> Vec<u8> {
    let mut fields = Vec::new();
    vint29(&mut fields, 0); // file flags
    vint29(&mut fields, 0); // unpacked
    vint29(&mut fields, 0); // attributes
    vint29(&mut fields, 0); // compression
    vint29(&mut fields, 1); // host OS
    vint29(&mut fields, name.len() as u64);
    fields.extend_from_slice(name);
    fields
}

#[test]
fn proof29_rar5_time_owner_version_service_data_records() {
    let main = rar5_block29(1, &[0], &[], &[]);
    let end = rar5_block29(5, &[0], &[], &[]);
    let with_extra = |record: u64, payload: &[u8]| {
        rar5_29(vec![
            main.clone(),
            rar5_block29(
                2,
                &rar5_file_fields29(b"a.txt"),
                &rar5_extra29(record, payload),
                &[],
            ),
            end.clone(),
        ])
    };
    // Time record: reserved flag bit, truncated unix mtime,
    // and trailing junk after a Windows mtime.
    for payload in [
        &[0x12u8][..],
        &[0x03, 1, 2],
        &[0x02, 0, 0, 0, 0, 0, 0, 0, 0, 9],
    ] {
        let data = with_extra(3, payload);
        assert!(
            warn29("x.rar", &data, &["time record"]),
            "rar5 time record {payload:?} probed clean: {:?}",
            probe_archive("x.rar", &data).warnings
        );
    }
    // Owner record: reserved flags, a name length past the
    // record, and a claimed group name that is absent.
    for payload in [&[0x10u8][..], &[0x01, 3, b'a', b'b'], &[0x03, 1, b'a']] {
        let data = with_extra(6, payload);
        assert!(
            warn29("x.rar", &data, &["owner record"]),
            "rar5 owner record {payload:?} probed clean: {:?}",
            probe_archive("x.rar", &data).warnings
        );
    }
    // Version record: empty, reserved flag bit, and a
    // claimed version number that is absent.
    for payload in [&[][..], &[0x02, 1], &[0x01]] {
        let data = with_extra(4, payload);
        assert!(
            warn29("x.rar", &data, &["version record"]),
            "rar5 version record {payload:?} probed clean: {:?}",
            probe_archive("x.rar", &data).warnings
        );
    }
    // Service-data record on a plain file header.
    let data = with_extra(7, &[1, 2, 3]);
    assert!(
        warn29("x.rar", &data, &["service-data", "service data"]),
        "rar5 service-data on file header probed clean: {:?}",
        probe_archive("x.rar", &data).warnings
    );
}

#[test]
fn proof29_rar5_encryption_header_shape() {
    let main = rar5_block29(1, &[0], &[], &[]);
    let end = rar5_block29(5, &[0], &[], &[]);
    let salt = [7u8; 16];
    let enc = |fields: &[u8], data: &[u8]| rar5_block29(4, fields, &[], data);
    let mut valid = vec![0u8, 0, 15];
    valid.extend_from_slice(&salt);
    // Truncated salt.
    let data = rar5_29(vec![enc(&[0, 0, 15, 1, 2], &[]), main.clone(), end.clone()]);
    assert!(
        warn29(
            "x.rar",
            &data,
            &["encryption header is not", "encryption header shape"]
        ),
        "rar5 short encryption header probed clean: {:?}",
        probe_archive("x.rar", &data).warnings
    );
    // Unknown encryption version.
    let mut fields = vec![1u8, 0, 15];
    fields.extend_from_slice(&salt);
    let data = rar5_29(vec![enc(&fields, &[]), main.clone(), end.clone()]);
    assert!(
        warn29(
            "x.rar",
            &data,
            &[
                "encryption header is not",
                "encryption header shape",
                "encryption version"
            ]
        ),
        "rar5 encryption version lie probed clean: {:?}",
        probe_archive("x.rar", &data).warnings
    );
    // Reserved flag bit, and a claimed check value absent.
    for flags in [0x02u8, 0x01] {
        let mut fields = vec![0u8, flags, 15];
        fields.extend_from_slice(&salt);
        let data = rar5_29(vec![enc(&fields, &[]), main.clone(), end.clone()]);
        assert!(
            warn29(
                "x.rar",
                &data,
                &["encryption header is not", "encryption header shape"]
            ),
            "rar5 encryption flags {flags:#x} probed clean: {:?}",
            probe_archive("x.rar", &data).warnings
        );
    }
    // A data area on the encryption header.
    let data = rar5_29(vec![enc(&valid, b"junk"), main.clone(), end.clone()]);
    assert!(
        warn29("x.rar", &data, &["encryption header carries a data area"]),
        "rar5 encryption data area probed clean: {:?}",
        probe_archive("x.rar", &data).warnings
    );
    // Encryption header after the main header.
    let data = rar5_29(vec![main, enc(&valid, &[]), end]);
    assert!(
        warn29(
            "x.rar",
            &data,
            &["encryption header is not first", "encryption header after"]
        ),
        "rar5 late encryption header probed clean: {:?}",
        probe_archive("x.rar", &data).warnings
    );
}

#[test]
fn proof29_rar4_comment_and_service_shapes() {
    // Old comment header: ADD_SIZE, unpacked size, unpack
    // version, method, comment CRC. A stored comment whose
    // CRC does not match, an unknown method, and an
    // unpacked size past the stored bytes were silent.
    let comment = |unpacked: u16, version: u8, method: u8, crc: u16| {
        let mut fields = Vec::new();
        fields.extend_from_slice(&5u32.to_le_bytes()); // ADD_SIZE
        fields.extend_from_slice(&unpacked.to_le_bytes());
        fields.push(version);
        fields.push(method);
        fields.extend_from_slice(&crc.to_le_bytes());
        rar4_29(vec![
            rar4_main29(),
            rar4_block29(0x75, 0x8000, &fields, b"hello"),
            rar4_end29(),
        ])
    };
    let good_crc = (crate::strict::crc32(b"hello") & 0xffff) as u16;
    for data in [
        comment(5, 29, 0x30, good_crc ^ 0xffff),
        comment(5, 29, 0x36, good_crc),
        comment(5, 99, 0x30, good_crc),
        comment(99, 29, 0x30, good_crc),
    ] {
        assert!(
            warn29(
                "x.rar",
                &data,
                &["comment header", "comment crc", "comment method"]
            ),
            "rar4 comment shape probed clean: {:?}",
            probe_archive("x.rar", &data).warnings
        );
    }
    // Service header in file shape with an unknown method
    // and host OS: only its name was judged.
    let service = |host_os: u8, method: u8| {
        let mut fields = Vec::new();
        fields.extend_from_slice(&0u32.to_le_bytes());
        fields.extend_from_slice(&0u32.to_le_bytes());
        fields.push(host_os);
        fields.extend_from_slice(&0u32.to_le_bytes());
        fields.extend_from_slice(&0u32.to_le_bytes());
        fields.push(29);
        fields.push(method);
        fields.extend_from_slice(&3u16.to_le_bytes());
        fields.extend_from_slice(&0u32.to_le_bytes());
        fields.extend_from_slice(b"CMT");
        rar4_29(vec![
            rar4_main29(),
            rar4_block29(0x7a, 0x8000, &fields, &[]),
            rar4_end29(),
        ])
    };
    for data in [service(2, 0x36), service(9, 0x30)] {
        assert!(
            warn29(
                "x.rar",
                &data,
                &["service header method", "service header host"]
            ),
            "rar4 service shape probed clean: {:?}",
            probe_archive("x.rar", &data).warnings
        );
    }
}

#[test]
fn proof29_rar_duplicate_fold_names() {
    // Duplicate entry names on the destination fold, in
    // both RAR generations (CAB was judged in round 28).
    let main5 = rar5_block29(1, &[0], &[], &[]);
    let end5 = rar5_block29(5, &[0], &[], &[]);
    for (first, second) in [("\u{00c4}.txt", "\u{00e4}.txt"), ("a.txt", "a.txt.")] {
        let data = rar5_29(vec![
            main5.clone(),
            rar5_block29(2, &rar5_file_fields29(first.as_bytes()), &[], &[]),
            rar5_block29(2, &rar5_file_fields29(second.as_bytes()), &[], &[]),
            end5.clone(),
        ]);
        assert!(
            warn29(
                "x.rar",
                &data,
                &["duplicate entry name", "duplicate file name"]
            ),
            "rar5 fold-duplicate {first:?}/{second:?} probed clean: {:?}",
            probe_archive("x.rar", &data).warnings
        );
    }
    let data = rar4_29(vec![
        rar4_main29(),
        rar4_file29(0, "a.txt".as_bytes(), 5, 5, 0x30),
        rar4_file29(0, "A.TXT.".as_bytes(), 5, 5, 0x30),
        rar4_end29(),
    ]);
    assert!(
        warn29(
            "x.rar",
            &data,
            &["duplicate entry name", "duplicate file name"]
        ),
        "rar4 fold-duplicate probed clean: {:?}",
        probe_archive("x.rar", &data).warnings
    );
}

// ------------------------------------------------------------ ISO

fn iso29(sectors: usize, mutate: &dyn Fn(&mut Vec<u8>, usize)) -> Vec<u8> {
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
fn descriptor29(data: &mut [u8], sector: usize, kind: u8) -> usize {
    let desc = sector * 2048;
    data[desc] = kind;
    data[desc + 1..desc + 6].copy_from_slice(b"CD001");
    data[desc + 6] = 1;
    desc
}
fn type_m_table29(data: &mut [u8], sector: usize, parent: u16, pad: u8) {
    let pt = sector * 2048;
    data[pt] = 1;
    data[pt + 2..pt + 6].copy_from_slice(&18u32.to_be_bytes());
    data[pt + 6..pt + 8].copy_from_slice(&parent.to_be_bytes());
    data[pt + 8] = 0;
    data[pt + 9] = pad;
}

#[test]
fn proof29_iso_type_m_and_optional_path_tables() {
    // A real image carries a type-L table and a type-M
    // (big-endian) table at different sectors: the M
    // location field is not a big-endian copy of the L
    // location, and a valid M table is not a disagreement.
    let data = iso29(22, &|data, at| {
        data[at + 148..at + 152].copy_from_slice(&19u32.to_be_bytes());
        type_m_table29(data, 19, 1, 0);
    });
    assert!(
        !warn29("x.iso", &data, &["path table"]),
        "iso valid type-M path table flagged: {:?}",
        probe_archive("x.iso", &data).warnings
    );
    // Type-M record naming a parent that does not exist.
    let data = iso29(22, &|data, at| {
        data[at + 148..at + 152].copy_from_slice(&19u32.to_be_bytes());
        type_m_table29(data, 19, 9, 0);
    });
    assert!(
        warn29(
            "x.iso",
            &data,
            &["type-m path table", "big-endian path table"]
        ),
        "iso type-M parent lie probed clean: {:?}",
        probe_archive("x.iso", &data).warnings
    );
    // Type-M padding byte after the odd-length root name.
    let data = iso29(22, &|data, at| {
        data[at + 148..at + 152].copy_from_slice(&19u32.to_be_bytes());
        type_m_table29(data, 19, 1, 0xaa);
    });
    assert!(
        warn29(
            "x.iso",
            &data,
            &["type-m path table", "big-endian path table"]
        ),
        "iso type-M padding junk probed clean: {:?}",
        probe_archive("x.iso", &data).warnings
    );
    // Optional type-L table whose record extent is past
    // the volume: optional tables were located, never walked.
    let data = iso29(22, &|data, at| {
        data[at + 144..at + 148].copy_from_slice(&20u32.to_le_bytes());
        let pt = 20 * 2048;
        data[pt] = 1;
        data[pt + 2..pt + 6].copy_from_slice(&999u32.to_le_bytes());
        data[pt + 6..pt + 8].copy_from_slice(&1u16.to_le_bytes());
    });
    assert!(
        warn29("x.iso", &data, &["optional path table"]),
        "iso optional path table lie probed clean: {:?}",
        probe_archive("x.iso", &data).warnings
    );
    // Path table record with an extended-attribute length
    // and a root name that is not the root id.
    let data = iso29(20, &|data, _at| {
        data[17 * 2048 + 1] = 4;
    });
    assert!(
        warn29(
            "x.iso",
            &data,
            &["path table extended", "path table record"]
        ),
        "iso path table ext-attr probed clean: {:?}",
        probe_archive("x.iso", &data).warnings
    );
    let data = iso29(20, &|data, _at| {
        data[17 * 2048 + 8] = b'X';
    });
    assert!(
        warn29("x.iso", &data, &["path table root"]),
        "iso path table root name lie probed clean: {:?}",
        probe_archive("x.iso", &data).warnings
    );
}

#[test]
fn proof29_iso_directory_ext_attr_multi_extent() {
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
    // Extended-attribute length on a plain record.
    let data = iso29(20, &|data, _at| {
        let rec = file_rec(data);
        data[rec + 1] = 5;
    });
    assert!(
        warn29("x.iso", &data, &["extended attribute"]),
        "iso directory ext-attr probed clean: {:?}",
        probe_archive("x.iso", &data).warnings
    );
    // Extent inside the volume, data length past its end.
    let data = iso29(20, &|data, _at| {
        let rec = file_rec(data);
        data[rec + 10..rec + 14].copy_from_slice(&99999u32.to_le_bytes());
        data[rec + 14..rec + 18].copy_from_slice(&99999u32.to_be_bytes());
    });
    assert!(
        warn29(
            "x.iso",
            &data,
            &[
                "extent and length",
                "data length past",
                "length past the declared volume"
            ]
        ),
        "iso directory length past volume probed clean: {:?}",
        probe_archive("x.iso", &data).warnings
    );
    // Multi-extent flag with no continuation record.
    let data = iso29(20, &|data, _at| {
        let rec = file_rec(data);
        data[rec + 25] = 0x80;
    });
    assert!(
        warn29("x.iso", &data, &["multi-extent"]),
        "iso multi-extent without continuation probed clean: {:?}",
        probe_archive("x.iso", &data).warnings
    );
    // Directory record whose data length is not a whole
    // number of logical blocks.
    let data = iso29(20, &|data, _at| {
        let rec = file_rec(data);
        data[rec + 25] = 0x02;
    });
    assert!(
        warn29(
            "x.iso",
            &data,
            &[
                "directory data length",
                "not a whole number of logical blocks"
            ]
        ),
        "iso directory length shape probed clean: {:?}",
        probe_archive("x.iso", &data).warnings
    );
}

#[test]
fn proof29_iso_supplementary_descriptor_fields() {
    // Supplementary descriptor agreeing on escape sequence,
    // volume size, and root extent, but lying in the other
    // fields the primary descriptor is judged on.
    let supp = |data: &mut [u8]| -> usize {
        let desc = descriptor29(data, 19, 2);
        data[desc + 88..desc + 91].copy_from_slice(b"%/@");
        data[desc + 80..desc + 84].copy_from_slice(&21u32.to_le_bytes());
        data[desc + 84..desc + 88].copy_from_slice(&21u32.to_be_bytes());
        data[desc + 120..desc + 122].copy_from_slice(&1u16.to_le_bytes());
        data[desc + 122..desc + 124].copy_from_slice(&1u16.to_be_bytes());
        data[desc + 124..desc + 126].copy_from_slice(&1u16.to_le_bytes());
        data[desc + 126..desc + 128].copy_from_slice(&1u16.to_be_bytes());
        data[desc + 128..desc + 130].copy_from_slice(&2048u16.to_le_bytes());
        data[desc + 130..desc + 132].copy_from_slice(&2048u16.to_be_bytes());
        data[desc + 132..desc + 136].copy_from_slice(&10u32.to_le_bytes());
        data[desc + 136..desc + 140].copy_from_slice(&10u32.to_be_bytes());
        data[desc + 140..desc + 144].copy_from_slice(&17u32.to_le_bytes());
        data[desc + 148..desc + 152].copy_from_slice(&17u32.to_be_bytes());
        let root = desc + 156;
        data[root] = 34;
        data[root + 2..root + 6].copy_from_slice(&18u32.to_le_bytes());
        data[root + 6..root + 10].copy_from_slice(&18u32.to_be_bytes());
        data[root + 25] = 2;
        data[root + 32] = 1;
        data[desc + 881] = 1;
        desc
    };
    // Logical block size disagreement.
    let data = iso29(21, &|data, _at| {
        let desc = supp(data);
        data[desc + 128..desc + 130].copy_from_slice(&512u16.to_le_bytes());
        data[desc + 130..desc + 132].copy_from_slice(&512u16.to_be_bytes());
    });
    assert!(
        warn29(
            "x.iso",
            &data,
            &["supplementary logical block", "supplementary block size"]
        ),
        "iso supplementary block size lie probed clean: {:?}",
        probe_archive("x.iso", &data).warnings
    );
    // Path table location past the volume.
    let data = iso29(21, &|data, _at| {
        let desc = supp(data);
        data[desc + 140..desc + 144].copy_from_slice(&999u32.to_le_bytes());
    });
    assert!(
        warn29("x.iso", &data, &["supplementary path table"]),
        "iso supplementary path table lie probed clean: {:?}",
        probe_archive("x.iso", &data).warnings
    );
    // File structure version.
    let data = iso29(21, &|data, _at| {
        let desc = supp(data);
        data[desc + 881] = 9;
    });
    assert!(
        warn29("x.iso", &data, &["supplementary file structure"]),
        "iso supplementary file structure lie probed clean: {:?}",
        probe_archive("x.iso", &data).warnings
    );
    // Volume sequence past the set size.
    let data = iso29(21, &|data, _at| {
        let desc = supp(data);
        data[desc + 124..desc + 126].copy_from_slice(&7u16.to_le_bytes());
        data[desc + 126..desc + 128].copy_from_slice(&7u16.to_be_bytes());
    });
    assert!(
        warn29("x.iso", &data, &["supplementary volume sequence"]),
        "iso supplementary sequence lie probed clean: {:?}",
        probe_archive("x.iso", &data).warnings
    );
}

// ------------------------------------------------------------ xz

fn xz_vli29(out: &mut Vec<u8>, mut value: u64) {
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
fn xz_block29(payload: &[u8], declared: Option<(u64, u64)>, check: &[u8]) -> Vec<u8> {
    let mut header = vec![0u8, if declared.is_some() { 0xc0 } else { 0x00 }];
    if let Some((compressed, uncompressed)) = declared {
        xz_vli29(&mut header, compressed);
        xz_vli29(&mut header, uncompressed);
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
fn xz_stream29(check_type: u8, blocks: &[(Vec<u8>, u64, u64)]) -> Vec<u8> {
    // (padded block, unpadded size, uncompressed size)
    let mut out = vec![0xfd, 0x37, 0x7a, 0x58, 0x5a, 0x00, 0x00, check_type];
    let crc = crate::strict::crc32(&out[6..8]);
    out.extend_from_slice(&crc.to_le_bytes());
    let mut index = vec![0u8];
    xz_vli29(&mut index, blocks.len() as u64);
    for (block, unpadded, uncompressed) in blocks {
        out.extend_from_slice(block);
        xz_vli29(&mut index, *unpadded);
        xz_vli29(&mut index, *uncompressed);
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
fn proof29_xz_sha256_check_and_chunk_shapes() {
    // SHA-256 check type, stored payload, wrong check bytes.
    let block = xz_block29(b"hello", None, &[0xde; 32]);
    let unpadded = 53; // header 12 + data 9 + SHA-256 check 32
    let data = xz_stream29(0x0a, &[(block, unpadded, 5)]);
    assert!(
        warn29("x.xz", &data, &["block check"]),
        "xz wrong SHA-256 block check probed clean: {:?}",
        probe_archive("x.xz", &data).warnings
    );
    // Stored chunks producing fewer bytes than the index
    // record declares.
    let block = xz_block29(b"hello", None, &[]);
    let data = xz_stream29(0, &[(block, 21, 99)]);
    assert!(
        warn29("x.xz", &data, &["chunk", "produced", "uncompressed size"]),
        "xz chunk/index size lie probed clean: {:?}",
        probe_archive("x.xz", &data).warnings
    );
    // First LZMA2 chunk without a dictionary reset.
    let mut block = xz_block29(b"hello", None, &[]);
    block[12] = 0x02;
    let data = xz_stream29(0, &[(block, 21, 5)]);
    assert!(
        warn29("x.xz", &data, &["dictionary reset", "chunk"]),
        "xz first chunk without dict reset probed clean: {:?}",
        probe_archive("x.xz", &data).warnings
    );
    // Compressed chunk whose lc/lp/pb property byte encodes
    // lc+lp past the defined maximum.
    let mut block = xz_block29(b"hello", None, &[]);
    block.truncate(12);
    block.extend_from_slice(&[0xe0, 0, 4, 0, 0, 44, 0x00, 0x00]);
    while block.len() % 4 != 0 {
        block.push(0);
    }
    let unpadded = (block.len() - 3) as u64;
    let data = xz_stream29(0, &[(block, unpadded, 5)]);
    assert!(
        warn29("x.xz", &data, &["lc/lp", "chunk properties"]),
        "xz compressed chunk props lie probed clean: {:?}",
        probe_archive("x.xz", &data).warnings
    );
}

#[test]
fn proof29_xz_concatenated_first_stream_index_walk() {
    // First stream's block check is wrong; only the last
    // stream's index records were walked.
    let bad = xz_block29(b"hello", None, &[0xde, 0xad, 0xbe, 0xef]);
    let good_check = crate::strict::crc32(b"hello").to_le_bytes();
    let good = xz_block29(b"hello", None, &good_check);
    let mut data = xz_stream29(1, &[(bad, 25, 5)]);
    data.extend_from_slice(&xz_stream29(1, &[(good, 25, 5)]));
    assert!(
        warn29("x.xz", &data, &["block check"]),
        "xz first-stream block check probed clean: {:?}",
        probe_archive("x.xz", &data).warnings
    );
    // First stream's declared block sizes disagree with
    // its own index.
    let declared = xz_block29(b"hello", Some((99, 77)), &[]);
    let unpadded = (declared.len() - 3) as u64;
    let plain = xz_block29(b"hello", None, &[]);
    let mut data = xz_stream29(0, &[(declared, unpadded, 5)]);
    data.extend_from_slice(&xz_stream29(0, &[(plain, 21, 5)]));
    assert!(
        warn29(
            "x.xz",
            &data,
            &["declared compressed size", "declared uncompressed size"]
        ),
        "xz first-stream declared sizes probed clean: {:?}",
        probe_archive("x.xz", &data).warnings
    );
    // Concatenated streams with different check types are
    // each well-formed; the last footer repeats the last
    // stream's flags, not the first stream's.
    let first = xz_block29(b"hello", None, &good_check);
    let second = xz_block29(b"hello", None, &[]);
    let mut data = xz_stream29(1, &[(first, 25, 5)]);
    data.extend_from_slice(&xz_stream29(0, &[(second, 21, 5)]));
    assert!(
        !warn29("x.xz", &data, &["footer stream flags disagree"]),
        "xz concatenated check types flagged: {:?}",
        probe_archive("x.xz", &data).warnings
    );
}

// ------------------------------------------------------------ names / folds

#[test]
fn proof29_compatibility_fold_remaining_units() {
    for (spelled, plain) in [
        ("\u{3394}.txt", "thz.txt"),
        ("\u{3397}.txt", "dl.txt"),
        ("\u{3398}.txt", "kl.txt"),
        ("\u{3399}.txt", "fm.txt"),
        ("\u{339a}.txt", "nm.txt"),
        ("\u{33a3}.txt", "mm3.txt"),
        ("\u{33a4}.txt", "cm3.txt"),
        ("\u{33a6}.txt", "km3.txt"),
        ("\u{33ab}.txt", "mpa.txt"),
        ("\u{33ac}.txt", "gpa.txt"),
        ("\u{33ad}.txt", "rad.txt"),
        ("\u{33b0}.txt", "ps.txt"),
        ("\u{33b1}.txt", "ns.txt"),
        ("\u{33b4}.txt", "pv.txt"),
        ("\u{33b5}.txt", "nv.txt"),
        ("\u{33bd}.txt", "mw.txt"),
        ("\u{3388}.txt", "cal.txt"),
        ("\u{3389}.txt", "kcal.txt"),
        ("\u{338a}.txt", "pf.txt"),
        ("\u{338b}.txt", "nf.txt"),
        ("\u{3372}.txt", "da.txt"),
        ("\u{3373}.txt", "au.txt"),
        ("\u{3374}.txt", "bar.txt"),
        ("\u{3375}.txt", "ov.txt"),
        ("\u{3376}.txt", "pc.txt"),
        ("\u{3377}.txt", "dm.txt"),
        ("\u{3378}.txt", "dm2.txt"),
        ("\u{3379}.txt", "dm3.txt"),
        ("\u{337a}.txt", "iu.txt"),
        ("\u{3380}.txt", "pa.txt"),
        ("\u{3381}.txt", "na.txt"),
        ("\u{3383}.txt", "ma.txt"),
        ("\u{3384}.txt", "ka.txt"),
        ("\u{33ff}.txt", "gal.txt"),
        ("\u{32cc}.txt", "hg.txt"),
        ("\u{32cd}.txt", "erg.txt"),
        ("\u{32ce}.txt", "ev.txt"),
        ("\u{32cf}.txt", "ltd.txt"),
        ("\u{213b}.txt", "fax.txt"),
        ("\u{33d9}.txt", "ppm.txt"),
        ("\u{3251}.txt", "21.txt"),
        ("\u{32bf}.txt", "50.txt"),
        ("\u{33a7}.txt", "m/s.txt"),
        ("\u{33a8}.txt", "m/s2.txt"),
        ("\u{33ae}.txt", "rad/s.txt"),
        ("\u{33c6}.txt", "c/kg.txt"),
        ("\u{33de}.txt", "v/m.txt"),
        ("\u{33df}.txt", "a/m.txt"),
    ] {
        assert!(
            names_collide_windows(spelled, plain),
            "{spelled:?} / {plain:?} do not collide"
        );
    }
}

#[test]
fn proof29_windows_mac_planting_names_more() {
    for name in [
        "usrclass.dat.log",
        "ntuser.dat.log1",
        "ntuser.dat.log2",
        "thumbcache_96.db",
        "iconcache_32.db",
        ".metadata_never_index",
        ".hotfiles.btree",
        ".applehfs",
        "dir/.vol/evil.txt",
        "dir/Recent/evil.txt",
        "dir/SendTo/evil.txt",
        "dir/NetHood/evil.txt",
        "dir/PrintHood/evil.txt",
        "syswow64/evil.txt",
        "system32/evil.txt",
        "inetpub/evil.txt",
        ".disk_label",
        ".com.apple.timemachine.donotpresent",
    ] {
        assert_ne!(
            classify_entry_name(name),
            NameClass::Safe,
            "{name:?} classified safe"
        );
    }
}

#[test]
fn proof29_nested_archive_more_extensions() {
    for name in [
        "inner.azw",
        "inner.azw4",
        "inner.tipa",
        "inner.mpkg",
        "inner.msm",
        "inner.asar",
        "inner.rpa",
        "inner.xp3",
        "inner.nsp",
        "inner.xci",
        "inner.wbfs",
        "inner.rvz",
        "inner.chd",
        "inner.pbp",
        "inner.3ds",
        "inner.cci",
        "inner.unity3d",
        "inner.assetbundle",
        "inner.pvm",
        "inner.utm",
        "inner.taz",
        "inner.s7z",
        "inner.zoo",
        "inner.sit",
        "inner.pea",
        "inner.lrz",
    ] {
        assert!(looks_like_nested_archive(name), "{name} not nested-archive");
    }
}

#[test]
fn proof29_split_volume_circled_tens_new_bases() {
    for (name, index) in [
        ("a.azw.001", Some(1)),
        ("a.asar.002", Some(2)),
        ("a.part1.nsp", Some(1)),
        ("a.chd.003", Some(3)),
        ("a.zip.\u{2469}", Some(10)),
        ("a.part\u{2469}.rar", Some(10)),
        ("a.zip.\u{3251}", Some(21)),
        ("a.part1\u{fe0f}\u{20e3}.rar", Some(1)),
    ] {
        let split = detect_split_volume(name);
        assert!(
            split.as_ref().is_some_and(|s| s.index == index),
            "{name:?} split detection: {split:?}"
        );
    }
}

#[test]
fn proof29_link_target_more_handler_schemes() {
    for target in [
        "bitcoin:evil",
        "ethereum:evil",
        "ipfs:evil",
        "ipns:evil",
        "gemini:evil",
        "ircs:evil",
        "ftps:evil",
        "webcal:evil",
        "sip:evil",
        "sips:evil",
        "xmpp:evil",
        "matrix:evil",
        "callto:evil",
        "skype:evil",
        "steam:evil",
        "spotify:evil",
        "ms-settings:evil",
        "shell:evil",
        "ldaps:evil",
        "pop3:evil",
        "imap:evil",
        "finger:evil",
        "whois:evil",
        "nostr:evil",
        "lightning:evil",
        "monero:evil",
        "zcash:evil",
        "litecoin:evil",
        "dweb:evil",
        "dat:evil",
        "ssb:evil",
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
fn proof29_query_malformed_names_and_converted_planting() {
    // Empty, dot-only, and control-bearing names are not
    // files the file filters may present as ready.
    for name in ["", "   ", "..", "a\u{1}.txt"] {
        let mut shaped = forged29(0, name, 4);
        shaped.is_dir = false;
        assert!(
            !entry_matches_query(&shaped, "type:file"),
            "type:file matched malformed name {name:?}"
        );
        assert!(
            !entry_matches_query(&shaped, "size:>1"),
            "size: matched malformed name {name:?}"
        );
    }
    // A directory declaring payload bytes is refused
    // elsewhere; type:dir must not present it as a folder.
    let mut shaped = forged29(1, "folder/", 99);
    shaped.is_dir = true;
    assert!(
        !entry_matches_query(&shaped, "type:dir"),
        "type:dir matched a payload-carrying directory"
    );
    // Converted names strip the new stacked archive
    // extensions and never land as planting names.
    for name in ["a.tar.azw", "a.zip.asar", "a.7z.nsp", "a.zip.chd"] {
        let converted = converted_name(name, CreateSpec::default());
        assert_eq!(converted, "a-converted.zip", "converted name for {name:?}");
    }
    for name in ["^evil.zip", ",evil.zip"] {
        let converted = converted_name(name, CreateSpec::default());
        assert!(
            !converted.starts_with(['^', ',']),
            "converted name is shell-shaped: {converted:?}"
        );
    }
}

// ------------------------------------------------------------ agent

#[test]
fn proof29_agent_sensitive_stores_and_history_more() {
    agent_refuses29(
        &[
            sens29(&[".sh_", "history"]),
            sens29(&[".ksh_", "history"]),
            sens29(&[".pry_", "history"]),
            sens29(&[".rediscli_", "history"]),
            sens29(&[".R", "history"]),
            sens29(&["hs_ed25519_secret_", "key"]),
            sens29(&["swarm.", "key"]),
            sens29(&["krb5.", "keytab"]),
            sens29(&["tailscaled.", "state"]),
            sens29(&["authtoken.", "secret"]),
            sens29(&[".ldap", "rc"]),
            sens29(&["trustdb.", "gpg"]),
            sens29(&["private-keys-v1.", "d"]),
        ],
        "agent-stores-29",
    );
}

#[test]
fn proof29_agent_parent_pair_more() {
    agent_refuses29(
        &[
            sens29(&["ipfs/", "config"]),
            sens29(&["age/", "keys.txt"]),
            sens29(&["syncthing/", "config.xml"]),
            sens29(&["Bitwarden CLI/", "data.json"]),
            sens29(&["com.vercel.cli/", "auth.json"]),
            sens29(&["atuin/", "history.db"]),
            sens29(&["logs/", "repl_history.jl"]),
        ],
        "agent-pair-29",
    );
}
