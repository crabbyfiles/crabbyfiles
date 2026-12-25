//! Deterministic mutation fuzzing of every parser that touches untrusted
//! bytes: ZIP archive + inflate, the format-neutral archive dispatch
//! (7z/RAR/TAR/TAR.GZ/xz/bzip2/zstd, issue #10), preview metadata
//! (EXIF/ID3/FLAC/PDF/text), the WAV/RIFF header parser (issue #1039),
//! the foundation config parser, and the library/session sidecar parsers.
//!
//! No external fuzzer: a seeded xorshift PRNG mutates valid seed inputs
//! (bit flips, byte sets, truncations, insertions, chunk swaps) and asserts
//! the parsers return Ok/Err/None instead of panicking or hanging.
//! Iterations are bounded so `cargo test` stays fast; bump `ITERATIONS`
//! locally for a longer soak.

use crabby_core::archive::{
    crc32, deflate, detect_format, inflate, list_archive, list_zip, read_archive_entry,
    read_zip_entry, ZipWriter,
};
use crabby_core::library::{LibraryStore, Session};
use crabby_core::preview::{
    detect_encoding, metadata_from_bytes, parse_exif, parse_flac, parse_id3v2, parse_pdf,
    preview_hex, preview_text, wav_metadata,
};
use crabby_core::sevenzip::SevenZipWriter;
use crabby_core::tar::{gzip, TarWriter};

const ITERATIONS: usize = 4_000;

/// xorshift64* — tiny deterministic PRNG, same sequence on every run.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }
    fn below(&mut self, n: usize) -> usize {
        if n == 0 {
            0
        } else {
            (self.next() % n as u64) as usize
        }
    }
}

/// Apply 1-8 random mutations to a copy of `seed`.
fn mutate(rng: &mut Rng, seed: &[u8]) -> Vec<u8> {
    let mut data = seed.to_vec();
    let mutations = 1 + rng.below(8);
    for _ in 0..mutations {
        if data.is_empty() {
            data.push(rng.next() as u8);
            continue;
        }
        match rng.below(6) {
            0 => {
                // Bit flip.
                let i = rng.below(data.len());
                data[i] ^= 1 << rng.below(8);
            }
            1 => {
                // Byte set (biased to structurally interesting values).
                let i = rng.below(data.len());
                data[i] =
                    [0x00, 0xFF, 0x50, 0x4B, b'"', b'[', b']', b'=', b'\n', 0x7F][rng.below(10)];
            }
            2 => {
                // Truncate.
                let keep = rng.below(data.len());
                data.truncate(keep);
            }
            3 => {
                // Insert random bytes.
                let at = rng.below(data.len() + 1);
                let count = 1 + rng.below(16);
                for j in 0..count {
                    data.insert(at + j, rng.next() as u8);
                }
            }
            4 => {
                // Delete a chunk.
                let at = rng.below(data.len());
                let count = (1 + rng.below(32)).min(data.len() - at);
                data.drain(at..at + count);
            }
            _ => {
                // Duplicate a chunk elsewhere (length-field confusion).
                let at = rng.below(data.len());
                let count = (1 + rng.below(32)).min(data.len() - at);
                let chunk: Vec<u8> = data[at..at + count].to_vec();
                let dest = rng.below(data.len() + 1);
                for (j, byte) in chunk.into_iter().enumerate() {
                    data.insert(dest + j, byte);
                }
            }
        }
        // Keep inputs bounded so a mutation can't balloon memory/time.
        data.truncate(64 * 1024);
    }
    data
}

fn zip_seed() -> Vec<u8> {
    let mut writer = ZipWriter::new();
    writer.add_dir("docs");
    writer.add_file("docs/hello.txt", b"hello hello hello world", true);
    writer.add_file("data.bin", &[7u8; 512], false);
    writer.add_file("empty", b"", true);
    writer.finish()
}

fn jpeg_exif_seed() -> Vec<u8> {
    // Minimal JPEG SOI + APP1 Exif header with a tiny TIFF IFD.
    let mut v = vec![0xFF, 0xD8, 0xFF, 0xE1, 0x00, 0x22];
    v.extend_from_slice(b"Exif\0\0");
    v.extend_from_slice(b"II*\0\x08\0\0\0"); // little-endian TIFF, IFD at 8
    v.extend_from_slice(&[1, 0]); // one entry
    v.extend_from_slice(&[0x0F, 0x01, 2, 0, 6, 0, 0, 0, 26, 0, 0, 0]); // Make, ASCII
    v.extend_from_slice(&[0, 0, 0, 0]); // next IFD
    v.extend_from_slice(b"Canon\0");
    v.extend_from_slice(&[0xFF, 0xD9]);
    v
}

fn id3_seed() -> Vec<u8> {
    let mut v = b"ID3\x03\x00\x00\x00\x00\x00\x21".to_vec();
    v.extend_from_slice(b"TIT2\x00\x00\x00\x0D\x00\x00\x00Hello World\0");
    v.extend_from_slice(b"TPE1\x00\x00\x00\x08\x00\x00\x00Artist\0");
    v.extend_from_slice(&[0xFF, 0xFB, 0x90, 0x00]);
    v
}

fn flac_seed() -> Vec<u8> {
    let mut v = b"fLaC".to_vec();
    v.push(0x80); // last block, STREAMINFO
    v.extend_from_slice(&[0, 0, 34]);
    v.extend_from_slice(&[0x10, 0x00, 0x10, 0x00]); // block sizes
    v.extend_from_slice(&[0; 6]); // frame sizes
    v.extend_from_slice(&[0xAC, 0x44, 0xF0, 0x00, 0x00, 0x00, 0x00, 0x00]); // rate/ch/bps
    v.extend_from_slice(&[0; 16]); // MD5
    v
}

fn pdf_seed() -> Vec<u8> {
    b"%PDF-1.7\n1 0 obj\n<< /Title (Report) /Author (Roshan) /Pages 2 0 R >>\nendobj\n\
      2 0 obj\n<< /Type /Pages /Count 3 >>\nendobj\ntrailer\n<< /Root 1 0 R >>\n%%EOF"
        .to_vec()
}

fn config_seed() -> Vec<u8> {
    b"# settings\n[general]\ntheme = \"dark\"\nfont_size = 14\nshow_hidden = true\n\
      [paths]\nroots = [\"/home\", \"/mnt\"]\n[window]\nwidth = 1280\nheight = 800\n"
        .to_vec()
}

fn library_seed() -> Vec<u8> {
    let mut store = LibraryStore::new();
    store.set_tags(std::path::Path::new("/x/photo.jpg"), &["family", "2026"]);
    store.set_rating(std::path::Path::new("/x/photo.jpg"), 5);
    store.set_comment(std::path::Path::new("/x/photo.jpg"), "best \"one\"");
    store.serialize().into_bytes()
}

fn session_seed() -> Vec<u8> {
    let mut session = Session::default();
    session.tabs.push(crabby_core::library::TabState::new(
        std::path::PathBuf::from("/home"),
    ));
    session.theme = "dark".into();
    session.serialize().into_bytes()
}

#[test]
fn fuzz_archive_parsers_never_panic() {
    let seeds = [zip_seed(), deflate(b"hello hello hello hello world")];
    let mut rng = Rng(0xA11C_E5EED_0001);
    for i in 0..ITERATIONS {
        let data = mutate(&mut rng, &seeds[i % seeds.len()]);
        let _ = inflate(&data);
        if let Ok(entries) = list_zip(&data) {
            for entry in &entries {
                let _ = read_zip_entry(&data, entry);
            }
        }
    }
    // Pure random garbage too.
    for _ in 0..ITERATIONS / 4 {
        let len = rng.below(512);
        let data: Vec<u8> = (0..len).map(|_| rng.next() as u8).collect();
        let _ = inflate(&data);
        let _ = list_zip(&data);
    }
}

#[test]
fn fuzz_preview_parsers_never_panic() {
    let seeds = [jpeg_exif_seed(), id3_seed(), flac_seed(), pdf_seed()];
    let mut rng = Rng(0xB0B5_EED0_0002);
    for i in 0..ITERATIONS {
        let data = mutate(&mut rng, &seeds[i % seeds.len()]);
        let _ = parse_exif(&data);
        let _ = parse_id3v2(&data);
        let _ = parse_flac(&data);
        let _ = parse_pdf(&data);
        let _ = metadata_from_bytes(&data);
        let _ = detect_encoding(&data);
        let _ = preview_text(&data, 50);
        let _ = preview_hex(&data, 256);
    }
}

#[test]
fn fuzz_config_and_sidecar_parsers_never_panic() {
    let seeds = [config_seed(), library_seed(), session_seed()];
    let mut rng = Rng(0xC0FF_EE00_0003);
    for i in 0..ITERATIONS {
        let data = mutate(&mut rng, &seeds[i % seeds.len()]);
        // Parsers take &str; lossy conversion mirrors how a damaged file
        // would be read, and also fuzz the valid-UTF8 subset directly.
        let text = String::from_utf8_lossy(&data);
        let _ = foundation::Config::parse(&text);
        let store = LibraryStore::parse(&text);
        // Re-serializing a parsed store must itself re-parse identically.
        assert_eq!(LibraryStore::parse(&store.serialize()), store);
        let session = Session::parse(&text);
        assert_eq!(Session::parse(&session.serialize()), session);
    }
}

// ---- Archive dispatch truncation/mutation coverage (issue #10) ----
//
// The random-mutation tests above cover ZIP + inflate. The other archive
// formats reach the same untrusted-bytes surface through list_archive /
// read_archive_entry, so they get exhaustive truncation prefixes plus
// systematic single-byte mutations of valid seeds: every call must return
// Ok or an honest Err, never panic. Entry reads are capped so a mutated
// header claiming many entries cannot turn the test into a soak.

fn hex_fixture(hex: &str) -> Vec<u8> {
    let digits: Vec<u8> = hex.bytes().filter(|b| b.is_ascii_hexdigit()).collect();
    assert_eq!(digits.len() % 2, 0, "hex fixture has odd digit count");
    digits
        .chunks_exact(2)
        .map(|pair| {
            let text = std::str::from_utf8(pair).expect("hex digits are ASCII");
            u8::from_str_radix(text, 16).expect("hex fixture digit")
        })
        .collect()
}

fn sevenzip_seed(compress: bool) -> Vec<u8> {
    let mut writer = SevenZipWriter::new();
    writer.add_dir("docs");
    writer.add_file("docs/hello.txt", b"hello hello hello world");
    writer.add_file("data.bin", &[7u8; 512]);
    writer.add_file("empty", b"");
    writer.finish(compress)
}

fn tar_seed() -> Vec<u8> {
    let mut writer = TarWriter::new();
    writer.add_dir("docs", 0o755, 1_700_000_000);
    writer.add_file("docs/hello.txt", b"hello tar world", 0o644, 1_700_000_000);
    writer.add_symlink("docs/link", "hello.txt", 1_700_000_000);
    writer.finish()
}

/// Minimal spec-crafted RAR5 archive with one stored file, mirroring the
/// fixture builder in `rar.rs` tests (no rar writer exists in-tree).
fn rar5_seed() -> Vec<u8> {
    fn vint(out: &mut Vec<u8>, mut value: u64) {
        loop {
            let mut byte = (value & 0x7f) as u8;
            value >>= 7;
            if value != 0 {
                byte |= 0x80;
            }
            out.push(byte);
            if value == 0 {
                break;
            }
        }
    }
    fn block(header_type: u64, fields: &[u8], data: &[u8]) -> Vec<u8> {
        let mut body = Vec::new();
        vint(&mut body, header_type);
        vint(&mut body, if data.is_empty() { 0 } else { 0x0002 });
        if !data.is_empty() {
            vint(&mut body, data.len() as u64);
        }
        body.extend_from_slice(fields);
        let mut size_and_body = Vec::new();
        vint(&mut size_and_body, body.len() as u64);
        size_and_body.extend_from_slice(&body);
        let mut out = crc32(&size_and_body).to_le_bytes().to_vec();
        out.extend_from_slice(&size_and_body);
        out.extend_from_slice(data);
        out
    }
    let payload = b"hello rar world";
    let mut fields = Vec::new();
    vint(&mut fields, 0x0002 | 0x0004); // mtime + crc32 file flags
    vint(&mut fields, payload.len() as u64);
    vint(&mut fields, 0o100644);
    fields.extend_from_slice(&1_700_000_000u32.to_le_bytes());
    fields.extend_from_slice(&crc32(payload).to_le_bytes());
    vint(&mut fields, 0); // compression info: stored
    vint(&mut fields, 1); // host OS: unix
    vint(&mut fields, "hello.txt".len() as u64);
    fields.extend_from_slice(b"hello.txt");

    let mut out = b"Rar!\x1a\x07\x01\x00".to_vec();
    out.extend_from_slice(&block(1, &[0], &[])); // main header
    out.extend_from_slice(&block(2, &fields, payload)); // file header
    out.extend_from_slice(&block(5, &[0], &[])); // end header
    out
}

fn archive_seeds() -> Vec<(&'static str, Vec<u8>)> {
    let tar = tar_seed();
    vec![
        ("7z-copy", sevenzip_seed(false)),
        ("7z-deflate", sevenzip_seed(true)),
        (
            "7z-aes-header",
            hex_fixture(include_str!("../src/sevenzip_fixture_aes_header.hex")),
        ),
        (
            "7z-lzma2",
            hex_fixture(include_str!("../src/sevenzip_fixture_lzma2.hex")),
        ),
        ("rar5-stored", rar5_seed()),
        ("tar", tar.clone()),
        ("tar-gz", gzip(&tar, 1_700_000_000, Some("seed.tar"))),
        (
            "xz-tar",
            hex_fixture(include_str!("../src/xz_fixture_tar.hex")),
        ),
        (
            "bzip2-tar",
            hex_fixture(include_str!("../src/bzip2_fixture_tar.hex")),
        ),
        (
            "zstd-tar",
            hex_fixture(include_str!("../src/zstd_fixture_tar.hex")),
        ),
    ]
}

/// Exercise the format-neutral archive surface; Ok and Err are both
/// acceptable outcomes, panicking is not.
fn exercise_archive(data: &[u8]) {
    let _ = detect_format(data);
    if let Ok(entries) = list_archive(data) {
        for index in 0..entries.len().min(8) {
            let _ = read_archive_entry(data, index);
        }
    }
}

// ---- WAV (RIFF) header parser truncation/mutation coverage (issue #1039) ----
//
// fuzz_preview_parsers_never_panic mutates JPEG/ID3/FLAC/PDF seeds, so the
// RIFF/WAVE chunk walker in preview::wav_metadata (and its metadata_from_bytes
// dispatch) had no systematic coverage. These tests sweep every truncation
// prefix of a valid WAV fixture and flip every header byte to 0x00 / 0xFF.

/// Minimal valid WAV: RIFF/WAVE with a 16-byte fmt chunk (stereo, 44.1 kHz,
/// 16-bit PCM) and a data chunk carrying two stereo sample frames.
fn wav_seed() -> Vec<u8> {
    let mut v = Vec::new();
    v.extend_from_slice(b"RIFF");
    v.extend_from_slice(&0u32.to_le_bytes()); // RIFF size, patched below
    v.extend_from_slice(b"WAVE");
    v.extend_from_slice(b"fmt ");
    v.extend_from_slice(&16u32.to_le_bytes());
    v.extend_from_slice(&1u16.to_le_bytes()); // PCM
    v.extend_from_slice(&2u16.to_le_bytes()); // channels
    v.extend_from_slice(&44_100u32.to_le_bytes());
    v.extend_from_slice(&176_400u32.to_le_bytes()); // byte rate
    v.extend_from_slice(&4u16.to_le_bytes()); // block align
    v.extend_from_slice(&16u16.to_le_bytes()); // bits per sample
    v.extend_from_slice(b"data");
    v.extend_from_slice(&4u32.to_le_bytes()); // data size
    v.extend_from_slice(&[0x00, 0x40, 0x00, 0xC0]); // sample frames
    let riff_size = (v.len() - 8) as u32;
    v[4..8].copy_from_slice(&riff_size.to_le_bytes());
    v
}

/// Exercise the WAV header surface directly and through the metadata
/// dispatch the preview pane uses. Some and None are both acceptable
/// outcomes; panicking or hanging is not.
fn exercise_wav(data: &[u8]) {
    let _ = wav_metadata(data);
    let _ = metadata_from_bytes(data);
}

#[test]
fn wav_seed_is_valid() {
    // Guard against the fixture silently stopping being the format it
    // names, which would hollow out the sweep tests below.
    let meta = wav_metadata(&wav_seed()).expect("WAV seed");
    assert_eq!(meta.get("Sample rate"), Some("44100 Hz"));
    assert_eq!(meta.get("Channels"), Some("2"));
    assert!(metadata_from_bytes(&wav_seed()).is_some());
}

#[test]
fn wav_header_every_truncation_never_panics() {
    let seed = wav_seed();
    for cut in 0..seed.len() {
        exercise_wav(&seed[..cut]);
    }
    // Trailing garbage after a valid WAV must not disturb the walk either.
    let mut padded = seed.clone();
    padded.extend_from_slice(&[0xFF; 64]);
    exercise_wav(&padded);
}

#[test]
fn wav_header_single_byte_mutations_never_panics() {
    let seed = wav_seed();
    // The whole fixture is header-ish (48 bytes), so every byte gets the
    // 0x00/0xFF flip treatment; chunk-length and RIFF-size fields are the
    // interesting ones, but a payload byte flip must stay safe too.
    for pos in 0..seed.len() {
        for replacement in [0x00, 0xFF] {
            let mut mutated = seed.clone();
            mutated[pos] = replacement;
            exercise_wav(&mutated);
        }
    }
}

#[test]
fn archive_seeds_are_valid() {
    // Guard against a seed silently stopping being the format it names,
    // which would hollow out the truncation/mutation tests below. The
    // AES header-encrypted seed honestly refuses to list without a
    // password, so it is only checked for detection.
    for (name, seed) in archive_seeds() {
        assert!(detect_format(&seed).is_some(), "{name} seed not detected");
        if name != "7z-aes-header" {
            let entries =
                list_archive(&seed).unwrap_or_else(|e| panic!("{name} seed must list: {e:?}"));
            assert!(!entries.is_empty(), "{name} seed lists no entries");
        }
    }
}

#[test]
fn archive_dispatch_every_truncation_never_panics() {
    for (name, seed) in archive_seeds() {
        for cut in 0..seed.len() {
            exercise_archive(&seed[..cut]);
        }
        // The full seed is the valid case, covered above; also make sure
        // trailing garbage after a valid archive is handled.
        let mut padded = seed.clone();
        padded.extend_from_slice(&[0xFF; 64]);
        exercise_archive(&padded);
        let _ = name;
    }
}

#[test]
fn archive_dispatch_single_byte_mutations_never_panic() {
    for (name, seed) in archive_seeds() {
        // Every byte for small seeds; for the 10 KiB tar record, every
        // header byte plus a stride through the payload/padding so the
        // runtime stays bounded on a shared VM.
        let positions: Vec<usize> = if seed.len() <= 2048 {
            (0..seed.len()).collect()
        } else {
            let mut positions: Vec<usize> = (0..1024).collect();
            positions.extend((1024..seed.len()).step_by(37));
            positions
        };
        for pos in positions {
            for replacement in [seed[pos] ^ 0xFF, 0x00, 0xFF] {
                if replacement == seed[pos] {
                    continue;
                }
                let mut mutated = seed.clone();
                mutated[pos] = replacement;
                exercise_archive(&mutated);
            }
        }
        let _ = name;
    }
}
