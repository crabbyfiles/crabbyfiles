//! Proof/depth round 30: hostile/false-ready shapes rounds
//! 1-29 did not reach, including the round-29 candidates
//! (7z SubStreamsInfo counts against FilesInfo empty
//! streams and folder/file stream agreement, RAR5 locator
//! offsets landing on service headers, ISO boot catalog
//! entries, xz index records past the 1024-record cap).
//! Tests were written first against the pre-fix behaviour;
//! the seeded-fail count is recorded in the round-30
//! commit/report.

use super::*;
use crate::analysis::looks_like_nested_archive;
use crate::probe::{detect_split_volume, probe_archive};
use crate::strict::{classify_entry_name, names_collide_windows, NameClass};

fn item30(name: &str, data: &[u8]) -> CreateItem {
    CreateItem {
        archive_name: name.into(),
        data: data.to_vec(),
        is_dir: false,
        modified_unix: None,
    }
}
fn forged30(index: usize, name: &str, size: u64) -> EntryView {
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
fn doc30(entries: Vec<EntryView>) -> ArchiveDoc {
    let bytes = create_archive(CreateSpec::default(), &[item30("a.txt", b"hi")]).unwrap();
    let mut doc = ArchiveDoc::open_bytes("x.zip".into(), bytes).unwrap();
    doc.entries = entries;
    doc
}
fn tempdir30(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "crabby-archive-proof30-{tag}-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}
fn warn30(file: &str, data: &[u8], needles: &[&str]) -> bool {
    probe_archive(file, data)
        .warnings
        .iter()
        .any(|w| needles.iter().any(|n| w.to_lowercase().contains(n)))
}
fn agent30(doc: ArchiveDoc, dir: &Path) -> crate::agent::AgentApi {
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
fn agent_refuses30(names: &[String], tag: &str) {
    let dir = tempdir30(tag);
    for name in names {
        let mut api = agent30(doc30(vec![forged30(0, name, 4)]), &dir);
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
fn sens30(parts: &[&str]) -> String {
    parts.concat()
}

// ------------------------------------------------------------ 7z

fn sevenzip30(packed: &[u8], next: &[u8]) -> Vec<u8> {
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
/// MainStreamsInfo with one Copy folder (packed/unpack 5),
/// an optional SubStreamsInfo body, then FilesInfo.
fn streams_files30(substreams: Option<&[u8]>, files: &[u8]) -> Vec<u8> {
    let mut next = vec![0x01, 0x04];
    next.extend_from_slice(&[0x06, 0x00, 0x01, 0x09, 0x05, 0x00]); // PackInfo
    next.extend_from_slice(&[
        0x07, 0x0b, 0x01, 0x00, // UnpackInfo, one folder
        0x01, 0x01, 0x00, // one Copy coder
        0x05, // packed size
        0x0c, 0x05, // coders unpack size
        0x00,
    ]);
    if let Some(body) = substreams {
        next.push(0x08);
        next.extend_from_slice(body);
        next.push(0x00);
    }
    next.push(0x00); // end StreamsInfo
    next.extend_from_slice(files);
    next.push(0x00); // end header
    sevenzip30(b"hello", &next)
}
fn files30(names: &[&str], empty_stream: Option<u8>) -> Vec<u8> {
    let mut out = vec![0x05, names.len() as u8];
    if let Some(vector) = empty_stream {
        out.extend_from_slice(&[0x0e, 0x01, vector]);
    }
    let mut payload = vec![0u8];
    for name in names {
        for unit in name.encode_utf16() {
            payload.extend_from_slice(&unit.to_le_bytes());
        }
        payload.extend_from_slice(&[0, 0]);
    }
    out.push(0x11);
    out.push(payload.len() as u8);
    out.extend_from_slice(&payload);
    out.push(0x00);
    out
}

#[test]
fn proof30_sevenzip_folder_file_stream_agreement() {
    // One folder substream, but FilesInfo declares two
    // non-empty files: one file has no stream to read.
    let data = streams_files30(None, &files30(&["a.txt", "b.txt"], None));
    assert!(
        warn30(
            "x.7z",
            &data,
            &["non-empty file", "substream count", "stream agreement"]
        ),
        "7z two files one substream probed clean: {:?}",
        probe_archive("x.7z", &data).warnings
    );
    // One folder substream, but the only declared file is
    // an empty stream: the packed bytes belong to no file.
    let data = streams_files30(None, &files30(&["a.txt"], Some(0x80)));
    assert!(
        warn30(
            "x.7z",
            &data,
            &["non-empty file", "substream count", "stream agreement"]
        ),
        "7z empty-stream file with folder probed clean: {:?}",
        probe_archive("x.7z", &data).warnings
    );
    // SubStreamsInfo declares two substreams for one
    // non-empty file.
    let data = streams_files30(Some(&[0x0d, 0x02, 0x09, 0x02]), &files30(&["a.txt"], None));
    assert!(
        warn30(
            "x.7z",
            &data,
            &["non-empty file", "substream count", "stream agreement"]
        ),
        "7z two substreams one file probed clean: {:?}",
        probe_archive("x.7z", &data).warnings
    );
    // Agreement itself is not flagged: two substreams,
    // two files, one of three declared files empty.
    let data = streams_files30(
        Some(&[0x0d, 0x02, 0x09, 0x02]),
        &files30(&["a.txt", "b.txt", "c.txt"], Some(0x20)),
    );
    assert!(
        !warn30(
            "x.7z",
            &data,
            &["non-empty file", "substream count", "stream agreement"]
        ),
        "7z agreeing stream counts flagged: {:?}",
        probe_archive("x.7z", &data).warnings
    );
}

#[test]
fn proof30_sevenzip_substreamsinfo_without_folders_and_zero_sizes() {
    // SubStreamsInfo with no PackInfo/UnpackInfo at all.
    let data = sevenzip30(b"hello", &[0x01, 0x04, 0x08, 0x00, 0x00, 0x00]);
    assert!(
        warn30("x.7z", &data, &["substreamsinfo without", "no folders"]),
        "7z orphan SubStreamsInfo probed clean: {:?}",
        probe_archive("x.7z", &data).warnings
    );
    // Substream sizes tiling the whole folder leave the
    // last substream zero bytes; a zero first size is a
    // zero-byte file stream too.
    for size in [5u8, 0] {
        let data = streams_files30(
            Some(&[0x0d, 0x02, 0x09, size]),
            &files30(&["a.txt", "b.txt"], None),
        );
        assert!(
            warn30(
                "x.7z",
                &data,
                &["zero-size substream", "zero-byte substream"]
            ),
            "7z substream size {size} probed clean: {:?}",
            probe_archive("x.7z", &data).warnings
        );
    }
}

#[test]
fn proof30_sevenzip_substream_count_cap() {
    // NumUnpackStream near u64::MAX, then a CRC property:
    // the count must be capped by name, not silently
    // abandon the walk (or overflow the total).
    let mut body = vec![0x0d, 0xff];
    body.extend_from_slice(&u64::MAX.to_le_bytes());
    body.extend_from_slice(&[0x0a, 0x01]);
    let data = streams_files30(Some(&body), &files30(&["a.txt"], None));
    assert!(
        warn30("x.7z", &data, &["substream count", "substreams, past"]),
        "7z huge substream count probed clean: {:?}",
        probe_archive("x.7z", &data).warnings
    );
    // A merely large count past the entry cap.
    let data = streams_files30(
        Some(&[0x0d, 0xc0, 0x40, 0x42, 0x0f]),
        &files30(&["a.txt"], None),
    );
    assert!(
        warn30("x.7z", &data, &["substream count", "substreams, past"]),
        "7z over-cap substream count probed clean: {:?}",
        probe_archive("x.7z", &data).warnings
    );
}

#[test]
fn proof30_sevenzip_emptyfile_anti_overlap() {
    // One empty stream marked both EmptyFile and Anti:
    // readers split on whether extraction creates it or
    // deletes the destination file.
    let mut files = vec![0x05, 0x01];
    files.extend_from_slice(&[0x0e, 0x01, 0x80]); // EmptyStream
    files.extend_from_slice(&[0x0f, 0x01, 0x80]); // EmptyFile
    files.extend_from_slice(&[0x10, 0x01, 0x80]); // Anti
    files.extend_from_slice(&[0x11, 0x05, 0x00, b'a', 0, 0, 0]);
    files.push(0x00);
    let data = sevenzip30(
        b"hello",
        &[&[0x01][..], files.as_slice(), &[0x00][..]].concat(),
    );
    assert!(
        warn30(
            "x.7z",
            &data,
            &["both emptyfile and anti", "emptyfile/anti"]
        ),
        "7z EmptyFile+Anti overlap probed clean: {:?}",
        probe_archive("x.7z", &data).warnings
    );
}

// ------------------------------------------------------------ RAR

fn vint30(out: &mut Vec<u8>, mut value: u64) {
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
fn rar5_block30(header_type: u64, fields: &[u8], extra: &[u8], data: &[u8]) -> Vec<u8> {
    let mut flags: u64 = 0;
    if !extra.is_empty() {
        flags |= 0x0001;
    }
    if !data.is_empty() {
        flags |= 0x0002;
    }
    let mut content = Vec::new();
    vint30(&mut content, header_type);
    vint30(&mut content, flags);
    if !extra.is_empty() {
        vint30(&mut content, extra.len() as u64);
    }
    if !data.is_empty() {
        vint30(&mut content, data.len() as u64);
    }
    content.extend_from_slice(fields);
    content.extend_from_slice(extra);
    let mut header = Vec::new();
    vint30(&mut header, content.len() as u64);
    header.extend_from_slice(&content);
    let crc = crate::strict::crc32(&header);
    let mut out = crc.to_le_bytes().to_vec();
    out.extend_from_slice(&header);
    out.extend_from_slice(data);
    out
}
fn rar5_30(blocks: Vec<Vec<u8>>) -> Vec<u8> {
    let mut out = b"Rar!\x1a\x07\x01\x00".to_vec();
    for b in blocks {
        out.extend_from_slice(&b);
    }
    out
}
fn rar5_extra30(record_type: u64, payload: &[u8]) -> Vec<u8> {
    let mut body = Vec::new();
    vint30(&mut body, record_type);
    body.extend_from_slice(payload);
    let mut out = Vec::new();
    vint30(&mut out, body.len() as u64);
    out.extend_from_slice(&body);
    out
}
fn rar5_file_fields30(name: &[u8]) -> Vec<u8> {
    let mut fields = Vec::new();
    vint30(&mut fields, 0); // file flags
    vint30(&mut fields, 0); // unpacked
    vint30(&mut fields, 0); // attributes
    vint30(&mut fields, 0); // compression
    vint30(&mut fields, 1); // host OS
    vint30(&mut fields, name.len() as u64);
    fields.extend_from_slice(name);
    fields
}
fn rar5_main_locator30(flags: u64, offsets: &[u64]) -> Vec<u8> {
    let mut payload = Vec::new();
    vint30(&mut payload, flags);
    for offset in offsets {
        vint30(&mut payload, *offset);
    }
    rar5_block30(1, &[0], &rar5_extra30(1, &payload), &[])
}

#[test]
fn proof30_rar5_locator_offsets_land_on_service_headers() {
    let end = rar5_block30(5, &[0], &[], &[]);
    let file = rar5_block30(2, &rar5_file_fields30(b"a.txt"), &[], &[]);
    let qo = rar5_block30(3, &rar5_file_fields30(b"QO"), &[], &[]);
    let cmt = rar5_block30(3, &rar5_file_fields30(b"CMT"), &[], &[]);
    // Quick-open offset past the end of the archive.
    let data = rar5_30(vec![
        rar5_main_locator30(0x01, &[99999]),
        file.clone(),
        end.clone(),
    ]);
    assert!(
        warn30("x.rar", &data, &["locator offset", "locator quick-open"]),
        "rar5 locator past EOF probed clean: {:?}",
        probe_archive("x.rar", &data).warnings
    );
    // Quick-open offset landing on a file header.
    let main = rar5_main_locator30(0x01, &[0]);
    let file_at = 8 + main.len() as u64;
    let main = rar5_main_locator30(0x01, &[file_at]);
    assert_eq!(8 + main.len() as u64, file_at);
    let data = rar5_30(vec![main, file.clone(), qo.clone(), end.clone()]);
    assert!(
        warn30("x.rar", &data, &["locator offset", "locator quick-open"]),
        "rar5 locator on file header probed clean: {:?}",
        probe_archive("x.rar", &data).warnings
    );
    // Recovery offset landing on the quick-open header,
    // and quick-open offset landing on the comment header.
    let main = rar5_main_locator30(0x02, &[0]);
    let qo_at = 8 + main.len() as u64 + file.len() as u64;
    let main = rar5_main_locator30(0x02, &[qo_at]);
    let data = rar5_30(vec![main, file.clone(), qo.clone(), end.clone()]);
    assert!(
        warn30("x.rar", &data, &["locator offset", "locator recovery"]),
        "rar5 recovery locator on QO probed clean: {:?}",
        probe_archive("x.rar", &data).warnings
    );
    let main = rar5_main_locator30(0x01, &[0]);
    let cmt_at = 8 + main.len() as u64 + file.len() as u64;
    let main = rar5_main_locator30(0x01, &[cmt_at]);
    let data = rar5_30(vec![main, file, cmt, qo, end]);
    assert!(
        warn30("x.rar", &data, &["locator offset", "locator quick-open"]),
        "rar5 locator on CMT probed clean: {:?}",
        probe_archive("x.rar", &data).warnings
    );
    rar5_locator_agreeing_offset_not_flagged30();
}

fn rar5_locator_agreeing_offset_not_flagged30() {
    // A quick-open offset that does land on the QO service
    // header is the well-formed shape.
    let end = rar5_block30(5, &[0], &[], &[]);
    let file = rar5_block30(2, &rar5_file_fields30(b"a.txt"), &[], &[]);
    let qo = rar5_block30(3, &rar5_file_fields30(b"QO"), &[], &[]);
    let main = rar5_main_locator30(0x01, &[0]);
    let qo_at = 8 + main.len() as u64 + file.len() as u64;
    let main = rar5_main_locator30(0x01, &[qo_at]);
    let data = rar5_30(vec![main, file, qo, end]);
    assert!(
        !warn30("x.rar", &data, &["locator"]),
        "rar5 agreeing locator flagged: {:?}",
        probe_archive("x.rar", &data).warnings
    );
}

// ------------------------------------------------------------ ISO

fn iso30(sectors: usize, mutate: &dyn Fn(&mut Vec<u8>, usize)) -> Vec<u8> {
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
/// Boot record descriptor at sector 19 naming catalog
/// sector 20; catalog gets a validation entry plus an
/// initial/default entry loading from sector 21.
fn boot30(data: &mut [u8]) {
    let desc = 19 * 2048;
    data[desc] = 0;
    data[desc + 1..desc + 6].copy_from_slice(b"CD001");
    data[desc + 6] = 1;
    data[desc + 7..desc + 39].copy_from_slice(b"EL TORITO SPECIFICATION\0\0\0\0\0\0\0\0\0");
    data[desc + 71..desc + 75].copy_from_slice(&20u32.to_le_bytes());
    let cat = 20 * 2048;
    data[cat] = 1; // validation header id
    data[cat + 1] = 0; // platform x86
    data[cat + 28..cat + 32].copy_from_slice(&[0xaa, 0x55, 0x55, 0xaa]);
    // Checksum word makes the 16 words sum to zero.
    let sum: u32 = (0..16)
        .map(|i| u16::from_le_bytes([data[cat + i * 2], data[cat + i * 2 + 1]]) as u32)
        .sum();
    let fix = (0u32.wrapping_sub(sum) & 0xffff) as u16;
    data[cat + 28..cat + 30].copy_from_slice(&fix.to_le_bytes());
    let init = cat + 32;
    data[init] = 0x88; // bootable
    data[init + 1] = 0; // no emulation
    data[init + 6..init + 8].copy_from_slice(&4u16.to_le_bytes()); // sector count
    data[init + 8..init + 12].copy_from_slice(&21u32.to_le_bytes()); // load LBA
}

#[test]
fn proof30_iso_boot_catalog_validation_entry() {
    // Well-formed catalog is not flagged.
    let data = iso30(23, &|data, _at| boot30(data));
    assert!(
        !warn30("x.iso", &data, &["boot catalog"]),
        "iso valid boot catalog flagged: {:?}",
        probe_archive("x.iso", &data).warnings
    );
    // Validation entry header id, platform, checksum, and
    // key bytes were never walked.
    for mutate in [
        &(|data: &mut [u8]| data[20 * 2048] = 2) as &dyn Fn(&mut [u8]),
        &(|data: &mut [u8]| data[20 * 2048 + 1] = 0x42),
        &(|data: &mut [u8]| data[20 * 2048 + 4] = 9),
        &(|data: &mut [u8]| data[20 * 2048 + 30] = 0),
    ] {
        let data = iso30(23, &|data, _at| {
            boot30(data);
            mutate(data);
        });
        assert!(
            warn30("x.iso", &data, &["boot catalog"]),
            "iso boot catalog validation lie probed clean: {:?}",
            probe_archive("x.iso", &data).warnings
        );
    }
}

#[test]
fn proof30_iso_boot_catalog_initial_entry() {
    for mutate in [
        &(|data: &mut [u8]| data[20 * 2048 + 32] = 0x42) as &dyn Fn(&mut [u8]),
        &(|data: &mut [u8]| data[20 * 2048 + 33] = 9),
        &(|data: &mut [u8]| {
            data[20 * 2048 + 38..20 * 2048 + 40].copy_from_slice(&0u16.to_le_bytes())
        }),
        &(|data: &mut [u8]| {
            data[20 * 2048 + 40..20 * 2048 + 44].copy_from_slice(&999u32.to_le_bytes())
        }),
    ] {
        let data = iso30(23, &|data, _at| {
            boot30(data);
            mutate(data);
        });
        assert!(
            warn30("x.iso", &data, &["boot catalog", "boot entry"]),
            "iso boot catalog initial-entry lie probed clean: {:?}",
            probe_archive("x.iso", &data).warnings
        );
    }
}

// ------------------------------------------------------------ xz

fn xz_vli30(out: &mut Vec<u8>, mut value: u64) {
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
fn xz_block30(payload: &[u8], check: &[u8]) -> Vec<u8> {
    let mut header = vec![0u8, 0x00];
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
fn xz_stream30(check_type: u8, blocks: &[(Vec<u8>, u64, u64)]) -> Vec<u8> {
    let mut out = vec![0xfd, 0x37, 0x7a, 0x58, 0x5a, 0x00, 0x00, check_type];
    let crc = crate::strict::crc32(&out[6..8]);
    out.extend_from_slice(&crc.to_le_bytes());
    let mut index = vec![0u8];
    xz_vli30(&mut index, blocks.len() as u64);
    for (block, unpadded, uncompressed) in blocks {
        out.extend_from_slice(block);
        xz_vli30(&mut index, *unpadded);
        xz_vli30(&mut index, *uncompressed);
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
fn proof30_xz_index_records_past_1024_cap() {
    // 1025 stored blocks; the last block's CRC32 check is
    // wrong. Only the first 1024 index records were walked,
    // so the last block was never judged.
    let good = crate::strict::crc32(b"hello").to_le_bytes();
    let mut blocks: Vec<(Vec<u8>, u64, u64)> = (0..1024)
        .map(|_| (xz_block30(b"hello", &good), 25, 5))
        .collect();
    blocks.push((xz_block30(b"hello", &[0xde, 0xad, 0xbe, 0xef]), 25, 5));
    let data = xz_stream30(1, &blocks);
    assert!(
        warn30("x.xz", &data, &["block check"]),
        "xz block 1025 check probed clean: {:?}",
        probe_archive("x.xz", &data).warnings
    );
}

// ------------------------------------------------------------ names / folds

#[test]
fn proof30_compatibility_fold_ligatures_and_units() {
    for (spelled, plain) in [
        ("\u{0132}.txt", "ij.txt"),
        ("\u{0133}.txt", "ij.txt"),
        ("\u{01c7}.txt", "lj.txt"),
        ("\u{01c9}.txt", "lj.txt"),
        ("\u{01ca}.txt", "nj.txt"),
        ("\u{01cc}.txt", "nj.txt"),
        ("\u{01f1}.txt", "dz.txt"),
        ("\u{01f3}.txt", "dz.txt"),
        ("\u{20a8}.txt", "rs.txt"),
        ("\u{2128}.txt", "z.txt"),
        ("\u{2139}.txt", "i.txt"),
        ("\u{3250}.txt", "pte.txt"),
        ("\u{33b9}.txt", "mv.txt"),
        ("\u{33ba}.txt", "pw.txt"),
        ("\u{33bb}.txt", "nw.txt"),
        ("\u{33cd}.txt", "kk.txt"),
        ("\u{33ce}.txt", "km.txt"),
        ("\u{33d4}.txt", "mb.txt"),
        ("\u{33da}.txt", "pr.txt"),
        ("\u{a7f2}.txt", "c.txt"),
        ("\u{a7f3}.txt", "f.txt"),
        ("\u{a7f4}.txt", "q.txt"),
        ("\u{107a5}.txt", "q.txt"),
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
        ("\u{1fbf0}.txt", "0.txt"),
        ("\u{1fbf1}.txt", "1.txt"),
        ("\u{1fbf9}.txt", "9.txt"),
    ] {
        assert!(
            names_collide_windows(spelled, plain),
            "{spelled:?} / {plain:?} do not collide"
        );
    }
}

#[test]
fn proof30_windows_mac_planting_names_more() {
    for name in [
        "usrclass.dat.log1",
        "usrclass.dat.log2",
        ".localized",
        ".volumeicon.icns",
        ".hidden",
        ".directory",
        ".metadata_never_index_unless_rootfs",
        ".com.apple.timemachine.supported",
        "win.ini",
        "system.ini",
        "folder.htt",
        "dir/Startup/evil.txt",
        "dir/LocalLow/evil.txt",
        "dir/INetCache/evil.txt",
        "dir/Temporary Internet Files/evil.txt",
        "dir/WebCache/evil.txt",
        "boot.ini",
        "ntldr",
        "ntdetect.com",
        "autoexec.bat",
        "config.sys",
        "io.sys",
        "msdos.sys",
        "command.com",
        "mach_kernel",
        "Applications/evil.txt",
        "Library/evil.txt",
        "private/evil.txt",
        "Volumes/evil.txt",
        "cores/evil.txt",
    ] {
        assert_ne!(
            classify_entry_name(name),
            NameClass::Safe,
            "{name:?} classified safe"
        );
    }
}

#[test]
fn proof30_nested_archive_more_extensions() {
    for name in [
        "inner.ar",
        "inner.a",
        "inner.tar.lz",
        "inner.rz",
        "inner.uha",
        "inner.sqx",
        "inner.hqx",
        "inner.cpt",
        "inner.sea",
        "inner.smi",
        "inner.lzfse",
        "inner.dotx",
        "inner.potx",
        "inner.ppsx",
        "inner.xltx",
        "inner.xlsb",
        "inner.ott",
        "inner.ots",
        "inner.otp",
        "inner.otg",
        "inner.pages",
        "inner.numbers",
        "inner.key",
        "inner.sketch",
        "inner.xd",
        "inner.idml",
        "inner.ora",
        "inner.kra",
        "inner.xmind",
        "inner.asice",
        "inner.bdoc",
        "inner.nw",
        "inner.safariextz",
        "inner.wgt",
        "inner.hap",
        "inner.bar",
        "inner.sis",
        "inner.sisx",
        "inner.cdi",
        "inner.wia",
        "inner.gcz",
        "inner.ciso",
        "inner.nsz",
        "inner.xcz",
        "inner.nca",
        "inner.psarc",
        "inner.pup",
        "inner.rgss3a",
        "inner.ucas",
        "inner.utoc",
        "inner.ppkg",
        "inner.ota",
        "inner.kdz",
        "inner.ftf",
        "inner.avhd",
        "inner.avhdx",
        "inner.hds",
        "inner.bkf",
        "inner.mrimg",
        "inner.pbf",
        "inner.v2i",
    ] {
        assert!(looks_like_nested_archive(name), "{name} not nested-archive");
    }
}

#[test]
fn proof30_split_volume_new_bases_and_digit_forms() {
    for (name, index) in [
        ("a.xci.001", Some(1)),
        ("a.part1.flatpak", Some(1)),
        ("a.appimage.001", Some(1)),
        ("a.vdi.001", Some(1)),
        ("a.qcow2.001", Some(1)),
        ("a.sit.001", Some(1)),
        ("a.zoo.001", Some(1)),
        ("a.pea.001", Some(1)),
        ("a.mpkg.001", Some(1)),
        ("a.tipa.001", Some(1)),
        ("a.rpa.001", Some(1)),
        ("a.wbfs.001", Some(1)),
        ("a.rvz.001", Some(1)),
        ("a.3ds.001", Some(1)),
        ("a.unitypackage.001", Some(1)),
        ("a.sparseimage.001", Some(1)),
        ("a.swm.001", Some(1)),
        ("a.arc.001", Some(1)),
        ("a.cb7.001", Some(1)),
        ("a.lha.001", Some(1)),
        ("a.zip.\u{247d}", Some(10)),
        ("a.zip.\u{24fe}", Some(10)),
        ("a.zip.\u{278a}", Some(1)),
        ("a.zip.\u{1d7ce}\u{1d7ce}\u{1d7cf}", Some(1)),
        ("a.zip.\u{1fbf0}\u{1fbf0}\u{1fbf1}", Some(1)),
    ] {
        let split = detect_split_volume(name);
        assert!(
            split.as_ref().is_some_and(|s| s.index == index),
            "{name:?} split detection: {split:?}"
        );
    }
}

#[test]
fn proof30_link_target_more_handler_schemes() {
    for target in [
        "vnc:evil",
        "ed2k:evil",
        "coap:evil",
        "coaps:evil",
        "content:evil",
        "market:evil",
        "message:evil",
        "notes:evil",
        "hcp:evil",
        "ms-help:evil",
        "ms-officeapp:evil",
        "ms-visio:evil",
        "ms-access:evil",
        "ms-publisher:evil",
        "ms-infopath:evil",
        "microsoft-edge:evil",
        "ms-windows-store:evil",
        "facetime:evil",
        "facetime-audio:evil",
        "itms:evil",
        "itms-apps:evil",
        "macappstore:evil",
        "shortcuts:evil",
        "apt:evil",
        "aim:evil",
        "msnim:evil",
        "ymsgr:evil",
        "gg:evil",
        "jabber:evil",
        "im:evil",
        "pres:evil",
        "tn3270:evil",
        "pop:evil",
        "ipp:evil",
        "ipps:evil",
        "rsync:evil",
        "rtmp:evil",
        "rtsp:evil",
        "tftp:evil",
        "svn:evil",
        "cvs:evil",
        "fish:evil",
        "filesystem:evil",
        "resource:evil",
        "devtools:evil",
        "safari-extension:evil",
        "moz-icon:evil",
        "wyciwyg:evil",
        "chrome-search:evil",
        "onenote:evil",
        "obsidian:evil",
        "notion:evil",
        "discord:evil",
        "slack:evil",
        "tg:evil",
        "whatsapp:evil",
        "zoommtg:evil",
        "msteams:evil",
        "vscode-insiders:evil",
        "cursor:evil",
        "jetbrains:evil",
        "zotero:evil",
        "evernote:evil",
        "dogecoin:evil",
        "solana:evil",
        "hyper:evil",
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
fn proof30_converted_strips_new_archive_extensions() {
    for name in [
        "a.tar.dotx",
        "a.zip.pages",
        "a.7z.sketch",
        "a.zip.nsz",
        "a.tar.ar",
    ] {
        let converted = converted_name(name, CreateSpec::default());
        assert_eq!(converted, "a-converted.zip", "converted name for {name:?}");
    }
}

// ------------------------------------------------------------ agent

#[test]
fn proof30_agent_sensitive_stores_more() {
    agent_refuses30(
        &[
            sens30(&["authorized_", "keys"]),
            sens30(&[".git", "config"]),
            sens30(&[".hg", "rc"]),
            sens30(&[".cvs", "pass"]),
            sens30(&[".conda", "rc"]),
            sens30(&["bunfig.", "toml"]),
            sens30(&[".odbc.", "ini"]),
            sens30(&["access_tokens.", "db"]),
            sens30(&["terraform.tfvars.", "json"]),
            sens30(&["credentials.tfrc.", "json"]),
            sens30(&[".sentrycli", "rc"]),
            sens30(&[".databricks", "cfg"]),
            sens30(&["kaggle.", "json"]),
            sens30(&["stored_", "tokens"]),
            sens30(&[".credentials.", "json"]),
            sens30(&["oauth_creds.", "json"]),
            sens30(&["signons.", "sqlite"]),
            sens30(&["key3.", "db"]),
            sens30(&["sessionstore.", "jsonlz4"]),
            sens30(&["login.", "keychain"]),
            sens30(&["cert.", "pkcs12"]),
            sens30(&["store.", "jceks"]),
            sens30(&["export.", "1pux"]),
            sens30(&["cookies.", "binarycookies"]),
            sens30(&["default_", "wallet"]),
        ],
        "agent-stores-30",
    );
}

#[test]
fn proof30_agent_parent_pair_more() {
    agent_refuses30(
        &[
            sens30(&["cargo/", "config.toml"]),
            sens30(&["signal/", "config.json"]),
            sens30(&["dbt/", "profiles.yml"]),
            sens30(&["snowflake/", "config.toml"]),
            sens30(&["pypoetry/", "auth.toml"]),
            sens30(&["argocd/", "config"]),
            sens30(&["railway/", "config.json"]),
            sens30(&["render/", "cli.yaml"]),
            sens30(&["doppler/", ".doppler.yaml"]),
            sens30(&["circleci/", "cli.yml"]),
            sens30(&["travis/", "config.yml"]),
            sens30(&["tea/", "config.yml"]),
            sens30(&["github-copilot/", "hosts.json"]),
            sens30(&["huggingface/", "token"]),
            sens30(&["wandb/", "settings"]),
            sens30(&["op/", "config"]),
        ],
        "agent-pair-30",
    );
}
