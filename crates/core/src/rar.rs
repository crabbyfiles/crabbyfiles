//! RAR archive reader (RAR5 stored + compressed, RAR 1.5-4.x
//! stored, RAR4 unpack-version-29 compressed), std only.
//!
//! Implemented from the published header layouts. RAR5: 8-byte
//! signature, then a chain of blocks. Each block is a header (CRC-32,
//! vint header size/type/flags, optional extra-area and data-area sizes,
//! type-specific fields, optional extra records) followed by its data
//! area. File/service headers carry file flags, unpacked size,
//! attributes, optional mtime/data-CRC32, compression information
//! (algorithm version, solid flag, method, dictionary size), host OS
//! and a UTF-8 name; extra records can add encryption settings, a
//! BLAKE2sp hash, high-precision times, link redirection and more.
//!
//! RAR 1.5-4.x: 7-byte signature, then fixed-layout blocks (16-bit
//! header CRC, type, flags, header size, optional ADD_SIZE data-area
//! size). File headers carry packed/unpacked sizes (with optional
//! 64-bit high halves), host OS, data CRC-32, DOS mtime, unpack
//! version, method (0x30 stored .. 0x35 best), attributes and a name
//! (plain, UTF-8, or the compact encoded-Unicode form), optionally
//! followed by an encryption salt and extended times. Service,
//! comment, authenticity and recovery-record blocks are skipped.
//!
//! Multi-volume (split) sets: a file whose data crosses a volume
//! boundary repeats its header in each volume (split-after on all
//! but the last fragment, split-before on all but the first; the
//! header always carries the full unpacked size and full-data
//! CRC-32, while each volume's data area holds only that volume's
//! fragment). [`load_rar_volume_set`] sequences the volume files
//! beside the one opened (`.partN.rar` and legacy `.rar`/`.rNN`
//! naming, opening any volume finds the first), merges fragments
//! into logical entries, and reassembles stored and
//! compressed entries across volumes with CRC-32
//! verification (compressed and encrypted fragments are
//! reassembled first, then decoded/decrypted, so a volume
//! boundary may fall at any byte of the packed stream); a
//! volume that is not present
//! is [`ArchiveError::MissingVolume`] naming the expected file.
//! Fragment continuity also compares the encryption parameters
//! each fragment header repeats (the RAR5 encryption extra
//! record, the RAR4 salt), the reserved compression flags and
//! the unknown-size flag, so fragments from different entries
//! cannot silently merge. Entries a password cannot help with
//! (malformed/unknown encryption, pre-AES, ...) refuse
//! by exact combination — generation, split/unsplit, stored/
//! compressed — in [`RarEntry::unsupported_reason`], and
//! header-encrypted volumes name their generation and, when a
//! volume set was supplied or sequenced from disk, that the
//! encrypted headers belong to a split-volume set (still
//! password-required: with the password they decrypt).
//! [`list_rar_volumes`] / [`read_rar_entry_volumes`] /
//! [`extract_rar_volumes`] do the same over in-memory volumes.
//! Single-volume [`list_rar`] still lists a lone volume's
//! fragments, and reading a fragment through it is `Unsupported`.
//!
//! Compressed RAR5 entries (algorithm version 0, methods 1-5,
//! solid or not) decode through the LZSS + Huffman stream the format
//! carries: a chain of blocks (flags/checksum/size header; a block
//! may carry fresh Huffman tables or reuse the previous block's),
//! nibble-coded bit-length alphabet (20 symbols, 15 = escape) for
//! the table stream, then 430 code lengths (306 literal/length,
//! 64 distance-slot, 16 low-distance, 44 repeat-length) with
//! repeat/zero run codes, canonical Huffman codes read MSB-first,
//! literal / filter (256) / repeat-last (257) / repeat-distance
//! (258-261) / match (>=262) commands, a 4-entry distance cache,
//! and delta/E8/E8E9/ARM output filters (matches always read the
//! unfiltered bytes). This follows the behaviour of libarchive's
//! BSD-licensed RAR5 reader (Antoniak); the UnRAR source was not
//! used. Split compressed entries decode once their fragments are
//! merged from a complete volume set. Solid RAR5 entries decode
//! against the chain earlier entries left, exactly as solid
//! RAR4 does below: the dictionary window (stored entries feed
//! it too, trimmed to the header's dictionary size), the
//! Huffman tables (a solid file's first block may omit them and
//! reuse the previous file's), the 4-entry distance cache and
//! the repeat-last length all continue across the file
//! boundary; output filters stay per-file (their ranges address
//! the current file's bytes). Reading one solid entry rebuilds
//! that chain from the last non-solid entry, unless a read
//! session ([`RarVolumeSet`]) already decoded through an
//! earlier entry, in which case only the gap decodes; a
//! predecessor that cannot decode fails the solid read with
//! no partial output.
//! A non-solid entry resets the chain. A solid-flagged first
//! entry decodes against the empty chain. An archive-level
//! solid declaration marks every entry after the first data
//! entry solid, and decrypted entries feed the window too.
//!
//! RAR5 encryption (version 0, AES-256-CBC) is supported for
//! stored entries and for algorithm-version-0
//! compressed entries, solid included (decrypt-then-unpack
//! against the dictionary chain; the verified plaintext feeds
//! the window), through the
//! `*_with_password` APIs: the
//! file encryption extra record (KDF count, salt, IV, optional
//! password check value, tweaked-checksum flag) is parsed,
//! PBKDF2-HMAC-SHA256 derives the AES key (2^kdf_count rounds),
//! the hash key (+16 rounds, for tweaked CRC-32 verification via
//! HMAC-SHA256) and the password check value (+32 rounds, folded
//! to 8 bytes), and the reassembled ciphertext is decrypted,
//! unpacked when compressed (at most 15 bytes of CBC padding may
//! follow the compressed stream's last block), and CRC/BLAKE2sp-verified
//! over the unpacked bytes — split encrypted entries included.
//! Encrypted RAR5 headers (archive encryption header, then each
//! header as a clear IV plus AES-256-CBC header padded to 16
//! bytes) list/read/extract with a password; without one they
//! refuse as password-required, and a wrong password is caught
//! by the check value when present (otherwise by the header
//! CRC). The password is used as its raw (UTF-8) bytes and is
//! never retained.
//!
//! Compressed RAR4 entries with unpack version 29 (the RAR
//! 2.9-4.x algorithm, methods 1-5) decode through
//! their LZSS + Huffman stream: byte-aligned blocks, each block
//! either PPMd or LZ (a keep-table flag says whether the 404
//! code lengths -- 299 literal/length, 60 distance-slot, 17
//! low-distance, 28 repeat-length -- are delta-coded against
//! the previous block's lengths or against zero, sent through
//! the same 20-symbol nibble-coded pre-code as RAR5, with
//! repeat/zero run codes), then literal / end-of-block (256) /
//! VM-filter (257) / repeat-last-match (258) / repeat-distance
//! (259-262) / short-match (263-270, length 2) / long-match
//! (>=271) commands, a 4-entry distance cache, and the
//! low-distance repeat-16 mechanism. PPMd blocks decode through
//! the variant-H context model (suffix contexts, SEE escape
//! estimation, binary contexts, masking, rescale, and the unit
//! sub-allocator whose layout decides model restarts) driven
//! by RAR's carry-less range decoder, with the escape symbol
//! dispatching literal-escape, new-block (switching between
//! PPMd and LZ mid-file), end-of-file, match, run and
//! VM-filter codes (escape 3 carries the same descriptor
//! bytes as the LZ symbol, each a PPMd symbol).
//! LZ-stream VM filters (symbol 257) parse their descriptor
//! (program list persists across solid entries) and the
//! standard delta/E8/E8E9/RGB/audio/Itanium programs run
//! natively, applied in-stream once their block is written
//! so later matches copy filtered bytes; a custom program
//! runs through a bounded interpreter subset (masked
//! 256 KiB memory, flags, stack and control flow, in-place
//! block output or a dynamic new block selected through the
//! fixed global area, static user global area, and the
//! operand-less `print` opcode as a no-op debug instruction
//! with no host output; oversized blocks and the instruction
//! cap refuse by name). A filter block lying
//! wholly in a later solid entry (compressed or stored)
//! carries over and applies there; a block overlapping one
//! entry boundary buffers the earlier entry provisionally,
//! decodes ahead into the next solid entry to complete the
//! block, and only then CRC-verifies/returns/writes it. A
//! block spanning multiple boundaries, or never landing in
//! a later solid entry, refuses by name rather than
//! half-applying.
//! This follows the behaviour of libarchive's BSD-licensed RAR
//! reader and Shkarin's/Pavlov's public-domain PPMd variant H;
//! the UnRAR source was not used. PPMd fixtures are spec-built
//! (an independent encoder), so no WinRAR interop is claimed.
//! Split compressed entries decode once their fragments are
//! merged from a complete volume set. Solid RAR4 entries
//! decode against the chain earlier entries left: the
//! dictionary window (stored entries feed it too), the LZ
//! tables/caches (an end marker can carry the tables into
//! the next file with no block header), and the PPMd context
//! model (a non-reset PPMd block in a later file continues
//! the model; the range coder restarts from each file's
//! packed bytes, and the trailing escape pair at each PPMd
//! file's end is consumed so the model updates exactly as
//! the encoder's did). Reading one solid entry rebuilds that
//! chain from the last non-solid entry, unless a read session
//! already decoded through an earlier entry; a predecessor
//! that cannot decode fails the solid read with no partial
//! output. A non-solid entry resets the chain.
//!
//! Encrypted RAR4 entries (stored, and
//! unpack-version-29 compressed via decrypt-then-unpack, solid
//! included) and
//! encrypted RAR4 headers
//! (unpack version 29+, the AES-128 generation) decrypt with a
//! password through the `*_with_password` APIs: the RAR 3.x
//! SHA-1 key derivation (262144 rounds of
//! `password(UTF-16LE) || salt || counter(3-byte LE)`, IV bytes
//! snapshotted from intermediate digests, key words byte-swapped)
//! over the audited pure-Rust `sha1`/`aes` crates in
//! `foundation`, AES-128-CBC, CRC-32 verified. There is no
//! password-check value, so a wrong password reports
//! wrong-password-or-corrupt via header/data CRC failure.
//! Header-encrypted archives carry an 8-byte salt before each
//! encrypted header (header padded to 16 bytes, cipher
//! re-initialised per header); file data keeps its own per-file
//! salt. Pre-AES
//! unpack versions (15/20/26) stay `Unsupported` even with the
//! password. A wrong password on a compressed entry surfaces as
//! wrong-password-or-corrupt (the decrypted stream fails to
//! unpack or its CRC fails), except that a VM filter outside
//! the interpreter subset inside a correctly decrypted
//! stream still reports `Unsupported`.

//!
//! Header-detectable refusals (unknown/reserved
//! compression method or algorithm/unpack version, reserved
//! compression-information flags) are reported up front by
//! [`RarEntry::unsupported_reason`] before any decoding, in the
//! list, read, integrity-test and extract paths alike;
//! VM-filter commands are only detectable inside the packed
//! stream: standard programs and the custom interpreter
//! subset run, anything outside the subset refuses by name
//! when reached and no partial output is returned or
//! written. An archive-level solid flag
//! (RAR5 main header / RAR4 MHD_SOLID) also marks every entry
//! after the first data entry solid, even if a writer omitted
//! the per-file solid flag there.
//!
//! Honest limits: VM-filter programs outside the custom
//! interpreter subset, a filter block spanning multiple
//! entry boundaries, RAR4 compressed
//! entries with unpack versions 15/20/26 (the older RAR
//! 1.5/2.x algorithms) and RAR 7.0 algorithm-version-1 entries
//! still list with full metadata; reading one
//! returns
//! [`ArchiveError::Unsupported`] naming the exact feature (see
//! [`RarEntry::unsupported_reason`]; a decryptable encrypted
//! entry has no such reason — it needs its password, not a
//! refusal). An entry whose unpacked size
//! is unknown is capped at 1 GiB decoded. Decoded data
//! (stored, compressed, or decrypted) is CRC-32-verified when
//! the header carries a CRC and BLAKE2sp-verified when it
//! carries a file-hash record (both tweaked — HMAC-SHA256 under
//! the hash key — when the RAR5 encryption record says so; a
//! mismatch is [`ArchiveError::HashMismatch`] and the data is
//! never returned). Solid fixtures are spec-built synthetic
//! streams (no rar/unrar/7z tool on the build VM); interop with
//! a WinRAR-produced solid archive is still owed, and RAR5
//! filter ranges in a solid entry are read as addressing that
//! entry, not the dictionary window. For a split entry every non-final
//! fragment's hash record covers that fragment's packed bytes
//! and is verified as such; the final fragment's covers the
//! whole unpacked data. An unknown future hash-record type is
//! skipped unverified, like other unknown extra records.
//! Symlink/hardlink entries (RAR5 redirection extra record,
//! RAR4 Unix symlink mode) are listed but never created on
//! disk, mirroring the TAR reader. There is no RAR writer (the
//! format is proprietary). Stored mtimes (RAR5 header/extra-
//! record time, RAR4 DOS + extended time) restore to disk on
//! extraction, directories deepest-first after children;
//! entries with no stored time are left untouched and inexact
//! stamps are reported via [`crate::archive::ExtractionReport`].

use crate::archive::{
    crc32, create_contained_dir, dos_datetime_to_unix, prepare_dest, safe_join,
    write_contained_file, ArchiveError, ExtractionBudget, ExtractionLimits, ExtractionReport,
    MtimeRestorer, Result,
};
use std::fs;
use std::io::Read as _;
use std::path::{Path, PathBuf};

pub const RAR5_SIGNATURE: &[u8; 8] = b"Rar!\x1a\x07\x01\x00";
const RAR4_SIGNATURE: &[u8; 7] = b"Rar!\x1a\x07\x00";

const HEADER_MAIN: u64 = 1;
const HEADER_FILE: u64 = 2;
const HEADER_SERVICE: u64 = 3;
const HEADER_ENCRYPTION: u64 = 4;
const HEADER_END: u64 = 5;

const FLAG_EXTRA_AREA: u64 = 0x0001;
const FLAG_DATA_AREA: u64 = 0x0002;
const FLAG_SKIP_UNKNOWN: u64 = 0x0004;
const FLAG_SPLIT_BEFORE: u64 = 0x0008;
const FLAG_SPLIT_AFTER: u64 = 0x0010;

const FILE_FLAG_DIRECTORY: u64 = 0x0001;
const FILE_FLAG_MTIME: u64 = 0x0002;
const FILE_FLAG_CRC32: u64 = 0x0004;
const FILE_FLAG_UNKNOWN_SIZE: u64 = 0x0008;

/// Extra record types in a file header.
const EXTRA_ENCRYPTION: u64 = 1;
const EXTRA_HASH: u64 = 2;
const EXTRA_TIME: u64 = 3;
const EXTRA_REDIRECTION: u64 = 5;

/// Spec: the header-size vint is at most 3 bytes, so a header is at
/// most ~2 MiB. Allow some slack, reject absurd claims.
const MAX_HEADER_SIZE: u64 = 16 * 1024 * 1024;
/// Listing entry cap, matching the other archive listers: a
/// header-only archive must not retain unbounded entries.
const MAX_RAR_ENTRIES: usize = 100_000;
/// Self-extracting archives carry a stub before the signature; RAR
/// searches the first megabyte for it.
const SFX_SEARCH_LIMIT: usize = 1024 * 1024;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RarEntry {
    pub name: String,
    /// Unpacked size (packed size when the header says "unknown").
    pub size: u64,
    pub packed_size: u64,
    pub is_dir: bool,
    pub mtime_unix: Option<i64>,
    /// Unix mode (permission bits) when the host OS is Unix.
    pub mode: Option<u32>,
    /// Compression method: 0 = stored, 1..=5 = fastest..best
    /// (RAR4 method bytes 0x30..=0x35 are normalized to this).
    /// A RAR5 method above 5 is kept as-is; an unknown RAR4
    /// method byte is reported as 0xFF here and verbatim in
    /// [`RarEntry::method_byte`]. Both list and refuse by name.
    pub method: u8,
    /// Raw RAR4 method byte (0x30 stored .. 0x35 best when
    /// recognized); `None` for RAR5 entries.
    pub method_byte: Option<u8>,
    /// Algorithm version: RAR5 compression information
    /// (0 = RAR 5.0, 1 = RAR 7.0), or the RAR4 unpack version
    /// (15, 20, 26 or 29).
    pub algorithm_version: u8,
    pub solid: bool,
    /// Normalized host OS: 0 = Windows/other, 1 = Unix
    /// (RAR4 host byte 3 maps to 1).
    pub host_os: u64,
    /// An encryption extra record is present on this file.
    pub encrypted: bool,
    /// The entry's data continues from/to another volume (for a
    /// merged multi-volume entry: it was split, and all fragments
    /// are present).
    pub split: bool,
    /// This fragment continues an entry from the previous volume
    /// (always false on a merged logical entry).
    pub split_before: bool,
    /// This fragment continues into the next volume (always false
    /// on a merged logical entry).
    pub split_after: bool,
    /// Link target when a redirection extra record marks this entry
    /// as a symlink/hardlink/junction. Such entries are never
    /// created on disk by [`extract_rar`].
    pub link_target: Option<String>,
    /// Offset of the (first) data area within its volume's bytes.
    data_offset: usize,
    data_crc32: Option<u32>,
    /// BLAKE2sp of the whole unpacked data from the RAR5
    /// file-hash extra record, when present. For a split entry
    /// this is the final fragment's record; a lone non-final
    /// fragment's record covers its packed bytes instead and
    /// lives in `packed_fragment_blake2sp`, so this stays `None`
    /// until the entry is merged complete.
    blake2sp: Option<[u8; 32]>,
    /// Per-fragment BLAKE2sp of the packed bytes, parallel to
    /// `fragments`: `Some` only for non-final fragments of a
    /// split entry whose header carried a hash record.
    packed_fragment_blake2sp: Vec<Option<[u8; 32]>>,
    /// Parsed RAR5 file encryption record, when present and
    /// well-formed. `None` for unencrypted entries, RAR4
    /// encryption (detection-only), and malformed records
    /// (listed as encrypted, refused on read).
    encryption: Option<Rar5Encryption>,
    /// Data fragments in volume order. A single-volume listing has
    /// exactly one fragment in volume 0; a merged multi-volume
    /// entry has one fragment per volume it spans, and an entry
    /// wholly inside a later volume has one fragment there.
    fragments: Vec<RarFragment>,
    /// All fragments are present (not split, or merged from a
    /// complete volume set), so the entry can be read through the
    /// matching single- or multi-volume reader.
    split_complete: bool,
    /// Header said the unpacked size is unknown (RAR5); `size`
    /// then holds the packed total.
    unknown_size: bool,
    /// True for RAR5 entries, false for RAR4. The compressed
    /// stream layout differs by generation, so the read path
    /// needs it even though `algorithm_version` alone would
    /// usually imply it.
    is_rar5: bool,
    /// Dictionary size in bytes: RAR4 64 KiB..4 MiB from the
    /// header's dictionary bits (0 for the directory marker),
    /// RAR5 128 KiB..4 GiB from compression-information bits
    /// 10-13 (128 KiB << n, saturated at `u32::MAX` for n = 15).
    /// Match distances beyond it are corrupt.
    dict_size: u32,
    /// RAR4 per-file encryption salt (LHD_SALT), when present.
    salt: Option<[u8; 8]>,
    /// RAR5 compression-information bits above the dictionary
    /// size (bits 14+): an unknown compression feature this
    /// reader must not guess at. Always false for RAR4.
    reserved_compression_flags: bool,
}

/// RAR5 file encryption record (extra record type 1), also the
/// shape of the archive encryption header minus the IV: version
/// 0 is AES-256-CBC, keys from PBKDF2-HMAC-SHA256 over the
/// password bytes and `salt` with 2^`kdf_count` iterations.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Rar5Encryption {
    version: u64,
    /// Flag 0x0002: stored checksums are tweaked (HMAC-keyed)
    /// instead of plain, so contents cannot be guessed from them.
    tweaked_checksums: bool,
    kdf_count: u8,
    salt: [u8; 16],
    iv: [u8; 16],
    /// 8-byte password check value plus its 4-byte checksum,
    /// when flag 0x0001 is set.
    check_value: Option<[u8; 12]>,
}

/// Cap on the PBKDF2 log2 iteration count we will run. WinRAR's
/// default is 15; the format lets readers refuse counts past a
/// threshold, and an unbounded count is a CPU DoS in a header.
const MAX_KDF_COUNT: u8 = 24;

/// One volume's slice of an entry's packed data.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct RarFragment {
    volume: usize,
    offset: usize,
    len: u64,
}

impl RarEntry {
    /// Stored data CRC-32 from the header, when present (listing
    /// depth: shown in archive managers, verified on read).
    pub fn crc32(&self) -> Option<u32> {
        self.data_crc32
    }

    /// True for a RAR5 entry, false for RAR 1.5-4.x.
    pub fn is_rar5(&self) -> bool {
        self.is_rar5
    }

    /// Why this entry cannot be extracted even with the
    /// complete volume set and (for encrypted entries) the
    /// correct password, when that is knowable from its header
    /// alone: an unknown/reserved
    /// compression method (including an unknown RAR4 method
    /// byte), algorithm or unpack version, reserved
    /// compression-information flags, or an encrypted entry a
    /// password cannot help with (malformed or
    /// unknown-version encryption record, implausible KDF
    /// count, unknown unpacked size, pre-AES cipher, missing
    /// salt), named distinctly for stored vs compressed and
    /// split-volume vs unsplit entries in both generations.
    /// `None` does not promise the packed stream decodes: a
    /// RAR4 VM-filter command is only visible inside the
    /// stream (standard programs and the custom interpreter
    /// subset run; outside the subset refuses by name at read
    /// time), and
    /// a decryptable encrypted entry still needs its password
    /// (password-required is not unsupported). Stored entries
    /// at recognized old unpack versions have no reason
    /// (stored bytes need no dictionary); a stored entry at an
    /// unknown algorithm/unpack version does, because the
    /// header semantics themselves are unrecognized.
    pub fn unsupported_reason(&self) -> Option<&'static str> {
        if self.encrypted {
            // Decryptable in principle has no reason: it asks
            // for its password instead of refusing.
            return self.encrypted_unsupported_reason();
        }
        if self.is_rar5 {
            if self.algorithm_version == 1 {
                return Some(
                    "rar 7.0 compression algorithm version 1 (only RAR 5.0 entries can be extracted)",
                );
            }
            if self.algorithm_version > 1 {
                return Some(
                    "rar unknown compression algorithm version (only RAR 5.0 entries can be extracted)",
                );
            }
            if self.reserved_compression_flags {
                return Some(
                    "rar5 reserved compression-information flags (unknown compression feature)",
                );
            }
            if self.method > 5 {
                return Some(
                    "rar5 unknown compression method (only stored and methods 1-5 can be extracted)",
                );
            }
            // Solid RAR5 compressed entries decode against the
            // dictionary/table chain rebuilt from earlier
            // entries (see read_entry_in_context), so solid
            // alone is no refusal here.
            return None;
        }
        if let Some(byte) = self.method_byte {
            if !(0x30..=0x35).contains(&byte) {
                return Some(
                    "rar4 unknown compression method byte (only stored 0x30 and methods 0x31-0x35 can be extracted)",
                );
            }
        }
        if self.method != 0 {
            match self.algorithm_version {
                15 => {
                    return Some(
                        "rar4 unpack version 15 (RAR 1.5) compressed entry (only version-29 LZSS entries can be extracted)",
                    )
                }
                20 => {
                    return Some(
                        "rar4 unpack version 20 (RAR 2.0) compressed entry (only version-29 LZSS entries can be extracted)",
                    )
                }
                26 => {
                    return Some(
                        "rar4 unpack version 26 (RAR 2.6) compressed entry (only version-29 LZSS entries can be extracted)",
                    )
                }
                _ => {}
            }
        }
        if !matches!(self.algorithm_version, 15 | 20 | 26 | 29) {
            return Some(
                "rar4 unknown unpack version (only versions 15, 20, 26 and 29 are recognized)",
            );
        }
        // RAR4 solid compressed entries likewise decode
        // against the dictionary/model chain.
        None
    }

    /// Stored BLAKE2sp hash of the unpacked data from the RAR5
    /// file-hash record, when present (listing depth: shown in
    /// archive managers, verified on read). `None` for RAR4
    /// entries, entries without a hash record, and a lone
    /// non-final split fragment (whose record hashes its packed
    /// bytes, not the unpacked data). When the entry's checksums
    /// are tweaked ([`Self::checksum_tweaked`]) this is the
    /// HMAC-transformed digest, not the plain content hash.
    pub fn blake2sp(&self) -> Option<[u8; 32]> {
        self.blake2sp
    }

    /// The encrypted half of [`Self::unsupported_reason`]:
    /// `Some` only when no password can decrypt this entry.
    fn encrypted_unsupported_reason(&self) -> Option<&'static str> {
        // (split, stored) selects the exact-combination wording.
        let kind = (self.split, self.method == 0);
        if self.is_rar5 {
            if self.method > 5 {
                return Some(match kind {
                    (true, _) => "rar5 encrypted split-volume entry with unknown compression method (only stored and methods 1-5 can be extracted; password cannot help)",
                    (false, _) => "rar5 encrypted entry with unknown compression method (only stored and methods 1-5 can be extracted; password cannot help)",
                });
            }
            if self.reserved_compression_flags {
                return Some(match kind {
                    (true, true) => "rar5 encrypted split-volume stored entry with reserved compression-information flags (unknown compression feature; password cannot help)",
                    (true, false) => "rar5 encrypted split-volume compressed entry with reserved compression-information flags (unknown compression feature; password cannot help)",
                    (false, true) => "rar5 encrypted stored entry with reserved compression-information flags (unknown compression feature; password cannot help)",
                    (false, false) => "rar5 encrypted compressed entry with reserved compression-information flags (unknown compression feature; password cannot help)",
                });
            }
            if self.algorithm_version != 0 {
                return Some(match (self.algorithm_version == 1, kind) {
                    (true, (true, true)) => "rar5 encrypted split-volume stored entry at RAR 7.0 algorithm version 1 (only RAR 5.0 entries can be extracted; password cannot help)",
                    (true, (true, false)) => "rar5 encrypted split-volume compressed entry at RAR 7.0 algorithm version 1 (only RAR 5.0 entries can be extracted; password cannot help)",
                    (true, (false, true)) => "rar5 encrypted stored entry at RAR 7.0 algorithm version 1 (only RAR 5.0 entries can be extracted; password cannot help)",
                    (true, (false, false)) => "rar5 encrypted compressed entry at RAR 7.0 algorithm version 1 (only RAR 5.0 entries can be extracted; password cannot help)",
                    (false, (true, true)) => "rar5 encrypted split-volume stored entry at unknown compression algorithm version (only RAR 5.0 entries can be extracted; password cannot help)",
                    (false, (true, false)) => "rar5 encrypted split-volume compressed entry at unknown compression algorithm version (only RAR 5.0 entries can be extracted; password cannot help)",
                    (false, (false, true)) => "rar5 encrypted stored entry at unknown compression algorithm version (only RAR 5.0 entries can be extracted; password cannot help)",
                    (false, (false, false)) => "rar5 encrypted compressed entry at unknown compression algorithm version (only RAR 5.0 entries can be extracted; password cannot help)",
                });
            }
            // Encrypted solid RAR5 entries decrypt per file and
            // unpack against the solid chain, like plain ones.
            let Some(encryption) = &self.encryption else {
                // Malformed/truncated record: listed as encrypted
                // (main's listing resilience), refused precisely
                // here rather than as a generic format refusal.
                return Some(match kind {
                    (true, true) => "rar5 encrypted split-volume stored entry with malformed encryption record (record truncated or ill-formed; password cannot help)",
                    (true, false) => "rar5 encrypted split-volume compressed entry with malformed encryption record (record truncated or ill-formed; password cannot help)",
                    (false, true) => "rar5 encrypted stored entry with malformed encryption record (record truncated or ill-formed; password cannot help)",
                    (false, false) => "rar5 encrypted compressed entry with malformed encryption record (record truncated or ill-formed; password cannot help)",
                });
            };
            if encryption.version != 0 {
                return Some(match kind {
                    (true, true) => "rar5 encrypted split-volume stored entry with unknown file encryption version (only AES-256 version 0 is supported; password cannot help)",
                    (true, false) => "rar5 encrypted split-volume compressed entry with unknown file encryption version (only AES-256 version 0 is supported; password cannot help)",
                    (false, true) => "rar5 encrypted stored entry with unknown file encryption version (only AES-256 version 0 is supported; password cannot help)",
                    (false, false) => "rar5 encrypted compressed entry with unknown file encryption version (only AES-256 version 0 is supported; password cannot help)",
                });
            }
            if encryption.kdf_count > MAX_KDF_COUNT {
                return Some(match kind {
                    (true, true) => "rar5 encrypted split-volume stored entry with implausible KDF count (refused as a CPU denial-of-service guard; password cannot help)",
                    (true, false) => "rar5 encrypted split-volume compressed entry with implausible KDF count (refused as a CPU denial-of-service guard; password cannot help)",
                    (false, true) => "rar5 encrypted stored entry with implausible KDF count (refused as a CPU denial-of-service guard; password cannot help)",
                    (false, false) => "rar5 encrypted compressed entry with implausible KDF count (refused as a CPU denial-of-service guard; password cannot help)",
                });
            }
            if self.unknown_size {
                return Some(match kind {
                    (true, true) => "rar5 encrypted split-volume stored entry with unknown unpacked size (password cannot help)",
                    (true, false) => "rar5 encrypted split-volume compressed entry with unknown unpacked size (password cannot help)",
                    (false, true) => "rar5 encrypted stored entry with unknown unpacked size (password cannot help)",
                    (false, false) => "rar5 encrypted compressed entry with unknown unpacked size (password cannot help)",
                });
            }
            return None;
        }
        // RAR4 encrypted.
        if let Some(byte) = self.method_byte {
            if !(0x30..=0x35).contains(&byte) {
                return Some(match self.split {
                    true => "rar4 encrypted split-volume entry with unknown compression method byte (only stored 0x30 and methods 0x31-0x35 can be extracted; password cannot help)",
                    false => "rar4 encrypted entry with unknown compression method byte (only stored 0x30 and methods 0x31-0x35 can be extracted; password cannot help)",
                });
            }
        }
        if self.algorithm_version < 29 {
            return Some(match kind {
                (true, true) => "rar4 encrypted split-volume stored entry from the pre-AES cipher generation (unpack version below 29; password cannot help)",
                (true, false) => "rar4 encrypted split-volume compressed entry from the pre-AES cipher generation (unpack version below 29; password cannot help)",
                (false, true) => "rar4 encrypted stored entry from the pre-AES cipher generation (unpack version below 29; password cannot help)",
                (false, false) => "rar4 encrypted compressed entry from the pre-AES cipher generation (unpack version below 29; password cannot help)",
            });
        }
        if self.method != 0 && self.algorithm_version != 29 {
            return Some(match self.split {
                true => "rar4 encrypted split-volume compressed entry at unknown unpack version (only version-29 LZSS entries can be extracted; password cannot help)",
                false => "rar4 encrypted compressed entry at unknown unpack version (only version-29 LZSS entries can be extracted; password cannot help)",
            });
        }
        if self.method == 0 && self.algorithm_version > 29 {
            return Some(match self.split {
                true => "rar4 encrypted split-volume stored entry at unknown unpack version (only versions 15, 20, 26 and 29 are recognized; password cannot help)",
                false => "rar4 encrypted stored entry at unknown unpack version (only versions 15, 20, 26 and 29 are recognized; password cannot help)",
            });
        }
        if self.salt.is_none() {
            return Some(match kind {
                (true, true) => "rar4 encrypted split-volume stored entry without a salt (password cannot help)",
                (true, false) => "rar4 encrypted split-volume compressed entry without a salt (password cannot help)",
                (false, true) => "rar4 encrypted stored entry without a salt (password cannot help)",
                (false, false) => "rar4 encrypted compressed entry without a salt (password cannot help)",
            });
        }
        None
    }

    /// True when this entry is stored (method 0), unencrypted,
    /// not a link, and every fragment is present.
    pub fn is_stored(&self) -> bool {
        self.method == 0
            && self.unsupported_reason().is_none()
            && !self.encrypted
            && self.split_complete
            && self.link_target.is_none()
    }

    /// True when this entry's bytes can be read: stored, a
    /// RAR5 algorithm-version-0 compressed entry, or a
    /// RAR4 unpack-version-29 compressed entry, solid included
    /// (its read rebuilds the chain; a VM filter outside the
    /// custom interpreter subset inside such an entry still
    /// refuses at read time); unencrypted, not a link, and
    /// every
    /// fragment present (use [`read_rar_entry`] for a
    /// single-volume listing, [`read_rar_entry_volumes`] /
    /// [`RarVolumeSet::read_entry`] for a merged multi-volume
    /// entry).
    pub fn is_readable(&self) -> bool {
        !self.encrypted
            && self.split_complete
            && self.link_target.is_none()
            && self.unsupported_reason().is_none()
            && (self.method == 0
                || (self.is_rar5 && self.algorithm_version == 0)
                || (!self.is_rar5 && self.algorithm_version == 29))
    }

    /// True when this is an encrypted entry that a password can
    /// actually decrypt (and unpack, when compressed): RAR5
    /// AES-256 (encryption record version 0, sane KDF count;
    /// compressed entries must be algorithm version 0, solid
    /// included)
    /// or RAR4 AES-128 (per-file salt present, solid included;
    /// stored entries unpack version 29+ — the AES generation,
    /// older versions used other ciphers — compressed entries
    /// exactly unpack version 29, the only compressed
    /// algorithm the reader decodes). A VM filter outside
    /// the custom interpreter subset is only detectable after
    /// decryption and refuses then. The password-aware
    /// readers still verify the
    /// RAR5 password check value (when present) and the data
    /// CRC before returning bytes.
    pub fn is_decryptable(&self) -> bool {
        if !self.encrypted
            || !self.split_complete
            || self.link_target.is_some()
            || self.unsupported_reason().is_some()
        {
            return false;
        }
        if self.is_rar5 {
            !self.unknown_size
                && (self.method == 0 || self.algorithm_version == 0)
                && self
                    .encryption
                    .as_ref()
                    .is_some_and(|e| e.version == 0 && e.kdf_count <= MAX_KDF_COUNT)
        } else if self.method == 0 {
            self.algorithm_version >= 29 && self.salt.is_some()
        } else {
            self.algorithm_version == 29 && self.salt.is_some()
        }
    }

    /// True when this is an encrypted **stored** entry that a
    /// password can actually decrypt; see [`Self::is_decryptable`]
    /// for the compressed-entry-inclusive predicate.
    pub fn is_decryptable_stored(&self) -> bool {
        self.method == 0 && self.is_decryptable()
    }

    /// True when the stored CRC-32 is a tweaked (password-keyed)
    /// checksum rather than the plain data CRC-32, so listing
    /// surfaces do not present it as a plain content checksum.
    pub fn checksum_tweaked(&self) -> bool {
        self.encryption
            .as_ref()
            .is_some_and(|e| e.tweaked_checksums)
    }

    /// Number of volume fragments this entry's data spans in the
    /// listing it came from (1 for an unsplit entry).
    pub fn fragment_count(&self) -> usize {
        self.fragments.len()
    }
}

/// Strict magic check (signature at offset 0). The parser itself
/// also tolerates a self-extracting stub before the signature.
pub fn is_rar5(data: &[u8]) -> bool {
    data.starts_with(RAR5_SIGNATURE)
}

/// RAR 1.5-4.x signature (strict magic check at offset 0; the
/// parser itself also tolerates a self-extracting stub).
pub fn is_rar4(data: &[u8]) -> bool {
    data.starts_with(RAR4_SIGNATURE)
}

/// Locate a RAR signature, tolerating a self-extracting stub.
/// Returns (offset, is_rar5); the earliest signature in the search
/// window wins.
fn find_signature(data: &[u8]) -> Option<(usize, bool)> {
    if is_rar5(data) {
        return Some((0, true));
    }
    if is_rar4(data) {
        return Some((0, false));
    }
    let limit = data.len().min(SFX_SEARCH_LIMIT);
    let window = &data[..limit];
    let rar5 = window
        .windows(RAR5_SIGNATURE.len())
        .position(|w| w == RAR5_SIGNATURE);
    let rar4 = window
        .windows(RAR4_SIGNATURE.len())
        .position(|w| w == RAR4_SIGNATURE);
    match (rar4, rar5) {
        (Some(a), Some(b)) if a < b => Some((a, false)),
        (_, Some(b)) => Some((b, true)),
        (Some(a), None) => Some((a, false)),
        (None, None) => None,
    }
}

/// Cursor over a header slice with vint decoding.
struct Reader<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self { data, pos: 0 }
    }

    fn remaining(&self) -> usize {
        self.data.len() - self.pos
    }

    /// Variable-length unsigned integer: 7 data bits per byte,
    /// least-significant group first, high bit = continuation.
    /// Writers may pad with leading 0x80 bytes; values are capped
    /// at 64 bits (at most 10 bytes).
    fn vint(&mut self) -> Result<u64> {
        let mut value: u64 = 0;
        let mut shift = 0u32;
        for _ in 0..10 {
            let byte = *self
                .data
                .get(self.pos)
                .ok_or(ArchiveError::Invalid("rar header truncated"))?;
            self.pos += 1;
            let low = (byte & 0x7f) as u64;
            if shift == 63 && low > 1 {
                return Err(ArchiveError::Invalid("rar vint overflows 64 bits"));
            }
            value |= low << shift;
            if byte & 0x80 == 0 {
                return Ok(value);
            }
            shift += 7;
            if shift >= 70 {
                break;
            }
        }
        Err(ArchiveError::Invalid("rar vint too long"))
    }

    fn u32_le(&mut self) -> Result<u32> {
        let bytes = self.take(4)?;
        Ok(u32::from_le_bytes(bytes.try_into().unwrap()))
    }

    fn take(&mut self, n: usize) -> Result<&'a [u8]> {
        let end = self
            .pos
            .checked_add(n)
            .ok_or(ArchiveError::Invalid("rar header overflow"))?;
        let slice = self
            .data
            .get(self.pos..end)
            .ok_or(ArchiveError::Invalid("rar header truncated"))?;
        self.pos = end;
        Ok(slice)
    }
}

/// Keys derived from one RAR5 password/salt pair: the AES-256
/// key, the hash key for tweaked checksums, and the 8-byte
/// password check value.
struct Rar5Keys {
    key: [u8; 32],
    hash_key: [u8; 32],
    check_value: [u8; 8],
}

/// PBKDF2-HMAC-SHA256 with the RAR5 snapshot points: the AES key
/// is the derived block after 2^kdf_count iterations, the hash
/// key after 16 more, and the password check value is the block
/// after 32 more, folded from 32 bytes to 8 by XOR. One U-chain
/// with running XOR accumulation yields all three snapshots.
fn derive_rar5_keys(password: &[u8], salt: &[u8; 16], kdf_count: u8) -> Result<Rar5Keys> {
    if kdf_count > MAX_KDF_COUNT {
        return Err(ArchiveError::Unsupported(
            "rar5 kdf count exceeds the supported threshold",
        ));
    }
    let base = 1u32 << kdf_count;
    let mut salt_block = Vec::with_capacity(salt.len() + 4);
    salt_block.extend_from_slice(salt);
    salt_block.extend_from_slice(&1u32.to_be_bytes()); // PBKDF2 block index 1
    let mut u = foundation::crypto::hmac_sha256(password, &salt_block);
    let mut t = u;
    let mut key = [0u8; 32];
    let mut hash_key = [0u8; 32];
    let mut check_full = [0u8; 32];
    for iteration in 1..=base + 32 {
        if iteration == base {
            key = t;
        }
        if iteration == base + 16 {
            hash_key = t;
        }
        if iteration == base + 32 {
            check_full = t;
            break;
        }
        u = foundation::crypto::hmac_sha256(password, &u);
        for i in 0..32 {
            t[i] ^= u[i];
        }
    }
    let mut check_value = [0u8; 8];
    for i in 0..8 {
        check_value[i] =
            check_full[i] ^ check_full[i + 8] ^ check_full[i + 16] ^ check_full[i + 24];
    }
    Ok(Rar5Keys {
        key,
        hash_key,
        check_value,
    })
}

/// Verify a derived check value against the stored 12 bytes
/// (8-byte value + 4-byte SHA-256-prefix checksum of it). A
/// value mismatch with a valid checksum is a wrong password; a
/// mismatch with a broken checksum is corrupt data, so the two
/// are reported distinctly. A matching value is accepted even
/// if the checksum bytes differ (the header CRC already covers
/// the record; the value itself is the password proof).
fn verify_rar5_check_value(keys: &Rar5Keys, stored: Option<&[u8; 12]>, what: &str) -> Result<()> {
    let Some(stored) = stored else {
        return Ok(());
    };
    if keys.check_value == stored[..8] {
        return Ok(());
    }
    let digest = foundation::crypto::sha256(&stored[..8]);
    if digest[..4] == stored[8..12] {
        Err(ArchiveError::Invalid(match what {
            "headers" => "wrong password for rar encrypted headers",
            _ => "wrong password for rar encrypted entry",
        }))
    } else {
        Err(ArchiveError::Invalid(
            "rar password check value is corrupt (checksum mismatch)",
        ))
    }
}

/// AES-256-CBC decryption over the audited foundation block
/// cipher (the CBC construction is ours, like 7z's). Input must
/// be a whole number of blocks; callers truncate padding.
fn aes256_cbc_decrypt(key: &[u8; 32], iv: &[u8; 16], data: &[u8]) -> Result<Vec<u8>> {
    if data.len() % 16 != 0 {
        return Err(ArchiveError::Invalid(
            "rar encrypted data is not a whole number of AES blocks",
        ));
    }
    let cipher =
        foundation::aes::Aes::new(key).ok_or(ArchiveError::Invalid("rar AES key length"))?;
    let mut out = Vec::with_capacity(data.len());
    let mut previous = *iv;
    for chunk in data.chunks_exact(16) {
        let block: [u8; 16] = chunk.try_into().unwrap();
        let decrypted = cipher.decrypt_block(&block);
        out.extend(decrypted.iter().zip(previous.iter()).map(|(a, b)| a ^ b));
        previous = block;
    }
    Ok(out)
}

/// Tweaked BLAKE2sp: HMAC-SHA256 under the hash key over the
/// plain 32-byte digest, replacing it — the same transform the
/// tweaked CRC-32 below applies to its 4 checksum bytes (without
/// the XOR fold, the digest already being 32 bytes).
fn tweaked_blake2sp(digest: &[u8; 32], hash_key: &[u8; 32]) -> [u8; 32] {
    foundation::crypto::hmac_sha256(hash_key, digest)
}

/// Verify `data` against a stored BLAKE2sp digest, applying the
/// tweaked transform first when `hash_key` is present (an
/// encrypted entry whose record says checksums are tweaked).
fn verify_blake2sp(data: &[u8], expected: &[u8; 32], hash_key: Option<&[u8; 32]>) -> Result<()> {
    let plain = foundation::crypto::blake2sp(data);
    let actual = match hash_key {
        Some(key) => tweaked_blake2sp(&plain, key),
        None => plain,
    };
    if actual != *expected {
        return Err(ArchiveError::HashMismatch {
            expected: *expected,
            actual,
        });
    }
    Ok(())
}

/// Verify every non-final split fragment's packed bytes (the
/// reassembled `packed` sliced back by fragment lengths) against
/// its hash record, when it carried one.
fn verify_packed_fragments(
    entry: &RarEntry,
    packed: &[u8],
    hash_key: Option<&[u8; 32]>,
) -> Result<()> {
    let mut offset = 0usize;
    for (fragment, expected) in entry
        .fragments
        .iter()
        .zip(entry.packed_fragment_blake2sp.iter())
    {
        let len = fragment.len as usize;
        if let Some(expected) = expected {
            let slice = packed
                .get(offset..offset + len)
                .ok_or(ArchiveError::Invalid(
                    "rar entry fragment sizes do not add up",
                ))?;
            verify_blake2sp(slice, expected, hash_key)?;
        }
        offset += len;
    }
    Ok(())
}

/// Tweaked CRC-32: HMAC-SHA256 under the hash key over the plain
/// CRC's little-endian bytes, folded into 32 bits by XOR.
fn tweaked_crc32(crc: u32, hash_key: &[u8; 32]) -> u32 {
    let digest = foundation::crypto::hmac_sha256(hash_key, &crc.to_le_bytes());
    let mut out = 0u32;
    for (i, byte) in digest.iter().enumerate() {
        out ^= (*byte as u32) << ((i & 3) * 8);
    }
    out
}

/// Parse a file encryption extra record payload (version, flags,
/// KDF count byte, salt, IV, optional check value). `None` when
/// malformed: the entry still lists as encrypted and is refused
/// on read, rather than failing the whole listing.
fn parse_encryption_record(payload: &[u8]) -> Option<Rar5Encryption> {
    let mut reader = Reader::new(payload);
    let version = reader.vint().ok()?;
    let flags = reader.vint().ok()?;
    let kdf_count = *reader.take(1).ok()?.first()?;
    let salt: [u8; 16] = reader.take(16).ok()?.try_into().ok()?;
    let iv: [u8; 16] = reader.take(16).ok()?.try_into().ok()?;
    let check_value = if flags & 0x0001 != 0 {
        Some(reader.take(12).ok()?.try_into().ok()?)
    } else {
        None
    };
    Some(Rar5Encryption {
        version,
        tweaked_checksums: flags & 0x0002 != 0,
        kdf_count,
        salt,
        iv,
        check_value,
    })
}

/// One parsed RAR5 block: header fields/extra copied out (so an
/// encrypted header's plaintext and a plain header share one
/// shape), plus the data area's range in the archive bytes.
struct BlockView {
    header_type: u64,
    flags: u64,
    fields: Vec<u8>,
    extra: Vec<u8>,
    data: std::ops::Range<usize>,
    /// Offset just past this block (header + data area).
    next: usize,
}

struct ParsedHeader {
    header_type: u64,
    flags: u64,
    fields: Vec<u8>,
    extra: Vec<u8>,
    data_size: u64,
    /// Plaintext header length: CRC32 + size field + header body.
    header_len: usize,
}

/// Parse a plaintext header starting at its CRC32. `bytes` may
/// run past the header (archive bytes, or padded decrypted
/// header); only the header itself is consumed and CRC-checked.
fn parse_header_bytes(bytes: &[u8]) -> Result<ParsedHeader> {
    if bytes.len() < 5 {
        return Err(ArchiveError::Invalid("rar header truncated"));
    }
    let stored_crc = u32::from_le_bytes(bytes[..4].try_into().unwrap());
    // The header-size vint follows the CRC; the CRC covers the size
    // field through the end of the extra area (not the data area).
    let mut size_reader = Reader::new(&bytes[4..]);
    let header_size = size_reader.vint()?;
    if header_size > MAX_HEADER_SIZE {
        return Err(ArchiveError::Invalid("rar header size implausible"));
    }
    let header_start = 4 + size_reader.pos;
    let header_end = header_start
        .checked_add(header_size as usize)
        .ok_or(ArchiveError::Invalid("rar header overflow"))?;
    let header = bytes
        .get(header_start..header_end)
        .ok_or(ArchiveError::Invalid("rar header truncated"))?;
    if crc32(&bytes[4..header_end]) != stored_crc {
        return Err(ArchiveError::Invalid("rar header crc mismatch"));
    }
    let mut reader = Reader::new(header);
    let header_type = reader.vint()?;
    let flags = reader.vint()?;
    let extra_size = if flags & FLAG_EXTRA_AREA != 0 {
        reader.vint()? as usize
    } else {
        0
    };
    let data_size = if flags & FLAG_DATA_AREA != 0 {
        reader.vint()?
    } else {
        0
    };
    if extra_size > reader.remaining() {
        return Err(ArchiveError::Invalid("rar extra area larger than header"));
    }
    let fields_end = header.len() - extra_size;
    if reader.pos > fields_end {
        return Err(ArchiveError::Invalid(
            "rar header fields overrun extra area",
        ));
    }
    Ok(ParsedHeader {
        header_type,
        flags,
        fields: header[reader.pos..fields_end].to_vec(),
        extra: header[fields_end..].to_vec(),
        data_size,
        header_len: header_end,
    })
}

/// Parse one block at `offset`. With `header_key`, headers are
/// encrypted: a clear 16-byte IV, then the AES-256-CBC header
/// padded to a 16-byte boundary; the data area follows in the
/// clear (file data carries its own encryption record). Returns
/// `Ok(None)` at a clean end of input.
fn parse_block(
    data: &[u8],
    offset: usize,
    header_key: Option<&[u8; 32]>,
) -> Result<Option<BlockView>> {
    if offset >= data.len() {
        return Ok(None);
    }
    let (parsed, data_start) = match header_key {
        None => {
            if data.len() - offset < 5 {
                return Err(ArchiveError::Invalid(
                    "rar trailing bytes after last header",
                ));
            }
            let parsed = parse_header_bytes(&data[offset..])?;
            let data_start = offset + parsed.header_len;
            (parsed, data_start)
        }
        Some(key) => {
            // Decrypt the first block to learn the header size
            // (CRC32 + at most a 3-byte size vint fits inside it),
            // then decrypt the whole padded header.
            let iv: [u8; 16] = data
                .get(offset..offset + 16)
                .ok_or(ArchiveError::Invalid("rar encrypted header truncated"))?
                .try_into()
                .unwrap();
            let first_cipher = data
                .get(offset + 16..offset + 32)
                .ok_or(ArchiveError::Invalid("rar encrypted header truncated"))?;
            let first = aes256_cbc_decrypt(key, &iv, first_cipher)?;
            let mut size_reader = Reader::new(first.get(4..).unwrap_or(&[]));
            let header_size = size_reader.vint().map_err(|_| {
                ArchiveError::Invalid("wrong password or corrupt encrypted rar header")
            })?;
            if header_size > MAX_HEADER_SIZE {
                return Err(ArchiveError::Invalid(
                    "wrong password or corrupt encrypted rar header",
                ));
            }
            let plain_len = 4 + size_reader.pos + header_size as usize;
            let padded_len = plain_len.div_ceil(16) * 16;
            let cipher = data
                .get(offset + 16..offset + 16 + padded_len)
                .ok_or(ArchiveError::Invalid("rar encrypted header truncated"))?;
            let plain = aes256_cbc_decrypt(key, &iv, cipher)?;
            let parsed = parse_header_bytes(&plain).map_err(|e| match e {
                ArchiveError::Invalid("rar header crc mismatch") => {
                    ArchiveError::Invalid("wrong password or corrupt encrypted rar header")
                }
                other => other,
            })?;
            (parsed, offset + 16 + padded_len)
        }
    };
    let data_end = data_start
        .checked_add(parsed.data_size as usize)
        .ok_or(ArchiveError::Invalid("rar data area overflow"))?;
    if data_end > data.len() {
        return Err(ArchiveError::Invalid("rar data area truncated"));
    }
    Ok(Some(BlockView {
        header_type: parsed.header_type,
        flags: parsed.flags,
        fields: parsed.fields,
        extra: parsed.extra,
        data: data_start..data_end,
        next: data_end,
    }))
}

/// Extra records: sequence of (record size vint, record type vint,
/// payload). The size counts the type field plus payload.
fn parse_extra_records(extra: &[u8]) -> Result<Vec<(u64, &[u8])>> {
    let mut records = Vec::new();
    let mut reader = Reader::new(extra);
    while reader.remaining() > 0 {
        let size = reader.vint()? as usize;
        let start = reader.pos;
        let end = start
            .checked_add(size)
            .ok_or(ArchiveError::Invalid("rar extra record overflow"))?;
        if end > extra.len() || size == 0 {
            return Err(ArchiveError::Invalid("rar extra record truncated"));
        }
        let mut rec = Reader::new(&extra[start..end]);
        let record_type = rec.vint()?;
        records.push((record_type, &extra[start + rec.pos..end]));
        reader.pos = end;
    }
    Ok(records)
}

fn parse_file_header(block: &BlockView, service: bool) -> Result<Option<RarEntry>> {
    let mut reader = Reader::new(&block.fields);
    let file_flags = reader.vint()?;
    let unpacked_size = reader.vint()?;
    let attributes = reader.vint()?;
    let mtime = if file_flags & FILE_FLAG_MTIME != 0 {
        Some(reader.u32_le()? as i64)
    } else {
        None
    };
    let data_crc32 = if file_flags & FILE_FLAG_CRC32 != 0 {
        Some(reader.u32_le()?)
    } else {
        None
    };
    let compression = reader.vint()?;
    let host_os = reader.vint()?;
    let name_len = reader.vint()? as usize;
    let name_bytes = reader.take(name_len)?;
    let name = String::from_utf8_lossy(name_bytes).into_owned();

    if service {
        // Comments, recovery records, NTFS streams, quick-open
        // data: belongs to the archive or the preceding file, not
        // a listable entry.
        return Ok(None);
    }

    let packed_size = (block.data.end - block.data.start) as u64;
    let size = if file_flags & FILE_FLAG_UNKNOWN_SIZE != 0 {
        packed_size
    } else {
        unpacked_size
    };
    let mut is_dir = file_flags & FILE_FLAG_DIRECTORY != 0 || name.ends_with('/');
    let mode = if host_os == 1 {
        // Unix mode, possibly with file-type bits.
        if attributes & 0o170000 == 0o040000 {
            is_dir = true;
        }
        Some((attributes & 0o7777) as u32)
    } else {
        if attributes & 0x10 != 0 {
            is_dir = true; // FILE_ATTRIBUTE_DIRECTORY
        }
        None
    };

    let mut encrypted = false;
    let mut encryption = None;
    let mut hash_record = None;
    let mut link_target = None;
    let mut mtime = mtime;
    for (record_type, payload) in parse_extra_records(&block.extra)? {
        match record_type {
            EXTRA_ENCRYPTION => {
                encrypted = true;
                encryption = parse_encryption_record(payload);
            }
            EXTRA_HASH => {
                // Hash type vint (0 = BLAKE2sp, 32-byte digest)
                // plus the digest. An unknown future hash type is
                // skipped unverified, like unknown extra records;
                // a truncated BLAKE2sp record is a corrupt header
                // (the header CRC already passed, so this is not
                // a torn write) and fails the listing rather than
                // silently dropping the only strong checksum.
                let mut rec = Reader::new(payload);
                if let Ok(hash_type) = rec.vint() {
                    if hash_type == 0 {
                        let digest: [u8; 32] = rec
                            .take(32)
                            .map_err(|_| {
                                ArchiveError::Invalid("rar blake2sp hash record truncated")
                            })?
                            .try_into()
                            .expect("32-byte digest");
                        hash_record = Some(digest);
                    }
                }
            }
            EXTRA_TIME => {
                // Flags: 0x01 unix format, 0x02 mtime, 0x04 ctime,
                // 0x08 atime. Unix times are uint32 seconds; Windows
                // times are uint64 FILETIME. Only mtime is used.
                let mut rec = Reader::new(payload);
                if let Ok(time_flags) = rec.vint() {
                    if time_flags & 0x02 != 0 {
                        if time_flags & 0x01 != 0 {
                            if let Ok(secs) = rec.u32_le() {
                                mtime = Some(secs as i64);
                            }
                        } else if let Ok(bytes) = rec.take(8) {
                            let filetime = u64::from_le_bytes(bytes.try_into().unwrap());
                            // 100ns ticks since 1601-01-01.
                            let unix = filetime / 10_000_000;
                            if unix >= 11_644_473_600 {
                                mtime = Some((unix - 11_644_473_600) as i64);
                            }
                        }
                    }
                }
            }
            EXTRA_REDIRECTION => {
                // Type vint (1 unix symlink, 2 windows symlink,
                // 3 junction, 4 hard link, 5 file copy), flags
                // vint, target name length vint, target name.
                let mut rec = Reader::new(payload);
                let parsed = (|| -> Result<String> {
                    let _link_type = rec.vint()?;
                    let _link_flags = rec.vint()?;
                    let len = rec.vint()? as usize;
                    Ok(String::from_utf8_lossy(rec.take(len)?).into_owned())
                })();
                if let Ok(target) = parsed {
                    link_target = Some(target);
                }
            }
            _ => {} // Version, owner, service data, future records.
        }
    }

    Ok(Some(RarEntry {
        name: name.trim_end_matches('/').to_string(),
        size,
        packed_size,
        is_dir,
        mtime_unix: mtime,
        mode,
        method: ((compression >> 7) & 0x7) as u8,
        method_byte: None,
        algorithm_version: (compression & 0x3f) as u8,
        solid: compression & 0x40 != 0,
        host_os,
        encrypted,
        split: block.flags & (FLAG_SPLIT_BEFORE | FLAG_SPLIT_AFTER) != 0,
        split_before: block.flags & FLAG_SPLIT_BEFORE != 0,
        split_after: block.flags & FLAG_SPLIT_AFTER != 0,
        link_target,
        data_offset: block.data.start,
        data_crc32,
        // A non-final split fragment's hash record covers its
        // packed bytes; any other fragment's covers the whole
        // unpacked data.
        blake2sp: if block.flags & FLAG_SPLIT_AFTER != 0 {
            None
        } else {
            hash_record
        },
        packed_fragment_blake2sp: vec![if block.flags & FLAG_SPLIT_AFTER != 0 {
            hash_record
        } else {
            None
        }],
        encryption,
        fragments: vec![RarFragment {
            volume: 0,
            offset: block.data.start,
            len: packed_size,
        }],
        split_complete: block.flags & (FLAG_SPLIT_BEFORE | FLAG_SPLIT_AFTER) == 0,
        unknown_size: file_flags & FILE_FLAG_UNKNOWN_SIZE != 0,
        is_rar5: true,
        dict_size: (128u32 * 1024)
            .checked_shl(((compression >> 10) & 0xf) as u32)
            .unwrap_or(u32::MAX),
        salt: None,
        // Bits 0-5 version, 6 solid, 7-9 method, 10-13
        // dictionary size; anything above is reserved.
        reserved_compression_flags: compression >> 14 != 0,
    }))
}

// ---------- RAR 1.5-4.x ----------

const HEAD3_MAIN: u8 = 0x73;
const HEAD3_FILE: u8 = 0x74;
const HEAD3_SERVICE: u8 = 0x7a;
const HEAD3_ENDARC: u8 = 0x7b;

/// Common block flag: ADD_SIZE field (and a data area) present.
/// For file/service headers ADD_SIZE coincides with PACK_SIZE.
const HD_ADD_SIZE: u16 = 0x8000;
/// Common block flag: older versions may skip/remove this block.
const HD_SKIP_UNKNOWN: u16 = 0x4000;

const MHD_VOLUME: u16 = 0x0001;
const MHD_SOLID: u16 = 0x0008;
const MHD_PASSWORD: u16 = 0x0080;

/// End-of-archive header flags (RAR4).
const EARC_NEXT_VOLUME: u16 = 0x0001;

const LHD_SPLIT_BEFORE: u16 = 0x0001;
const LHD_SPLIT_AFTER: u16 = 0x0002;
const LHD_PASSWORD: u16 = 0x0004;
const LHD_SOLID: u16 = 0x0010;
/// Dictionary-size bits; all set marks a directory.
const LHD_DICT_MASK: u16 = 0x00e0;
const LHD_LARGE: u16 = 0x0100;
const LHD_UNICODE: u16 = 0x0200;
const LHD_SALT: u16 = 0x0400;
const LHD_EXTTIME: u16 = 0x1000;

fn u16_le(data: &[u8], at: usize) -> Result<u16> {
    data.get(at..at + 2)
        .map(|b| u16::from_le_bytes(b.try_into().unwrap()))
        .ok_or(ArchiveError::Invalid("rar4 header truncated"))
}

fn u32_le(data: &[u8], at: usize) -> Result<u32> {
    data.get(at..at + 4)
        .map(|b| u32::from_le_bytes(b.try_into().unwrap()))
        .ok_or(ArchiveError::Invalid("rar4 header truncated"))
}

/// Decode a RAR4 file name. Without LHD_UNICODE the bytes are in
/// the creating system's code page (OEM on Windows, usually UTF-8
/// on Unix); they are decoded lossily. With LHD_UNICODE and no
/// zero byte the name is UTF-8. Otherwise the field holds the
/// plain 8-bit name, a zero byte, and a compact encoding of the
/// UTF-16 name: a shared high byte, then 2-bit opcodes (packed
/// four per flag byte, most-significant first) meaning
/// 0 = literal low byte, 1 = low byte with the shared high byte,
/// 2 = literal UTF-16 unit (little-endian),
/// 3 = a run copied from the plain name (length byte, +2; when
/// its high bit is set a correction byte follows and each copied
/// byte is shifted by it and paired with the shared high byte).
fn decode_rar4_name(raw: &[u8], flags: u16) -> Result<String> {
    if flags & LHD_UNICODE == 0 {
        return Ok(String::from_utf8_lossy(raw).into_owned());
    }
    let Some(zero) = raw.iter().position(|&b| b == 0) else {
        return Ok(String::from_utf8_lossy(raw).into_owned());
    };
    let plain = &raw[..zero];
    let enc = &raw[zero + 1..];
    let Some((&high_byte, mut enc)) = enc.split_first() else {
        return Err(ArchiveError::Invalid("rar4 unicode name truncated"));
    };
    let mut units: Vec<u16> = Vec::new();
    let mut flag_byte = 0u8;
    let mut flag_bits = 0u32;
    // Bound the decoded length: every opcode consumes at least
    // one encoded byte or copies from the plain name, so a sane
    // cap is plain + encoded lengths with run slack. The plain
    // name has one byte per character in practice.
    let cap = plain.len() + enc.len() * 2 + 16;
    while !enc.is_empty() {
        if flag_bits == 0 {
            flag_byte = enc[0];
            enc = &enc[1..];
            flag_bits = 8;
            if enc.is_empty() {
                break;
            }
        }
        let opcode = flag_byte >> 6;
        flag_byte <<= 2;
        flag_bits -= 2;
        let take = |enc: &mut &[u8]| -> Result<u8> {
            let (byte, rest) = enc
                .split_first()
                .ok_or(ArchiveError::Invalid("rar4 unicode name truncated"))?;
            *enc = rest;
            Ok(*byte)
        };
        match opcode {
            0 => units.push(take(&mut enc)? as u16),
            1 => units.push(take(&mut enc)? as u16 | (high_byte as u16) << 8),
            2 => {
                let lo = take(&mut enc)? as u16;
                let hi = take(&mut enc)? as u16;
                units.push(lo | hi << 8);
            }
            _ => {
                let length = take(&mut enc)?;
                let correction = if length & 0x80 != 0 {
                    Some(take(&mut enc)?)
                } else {
                    None
                };
                let run = (length & 0x7f) as usize + 2;
                for _ in 0..run {
                    let plain_byte = *plain.get(units.len()).ok_or(ArchiveError::Invalid(
                        "rar4 unicode name run overruns plain name",
                    ))?;
                    units.push(match correction {
                        Some(c) => plain_byte.wrapping_add(c) as u16 | (high_byte as u16) << 8,
                        None => plain_byte as u16,
                    });
                }
            }
        }
        if units.len() > cap {
            return Err(ArchiveError::Invalid("rar4 unicode name implausible"));
        }
    }
    Ok(String::from_utf16_lossy(&units))
}

/// Extended-time field (after the name and optional salt): a u16
/// flag word with four 4-bit groups (mtime, ctime, atime,
/// archive time; mtime most significant). Each group: bit 3 =
/// present, bit 2 = add one second to the DOS time, bits 0-1 =
/// sub-second remainder byte count. Present groups follow in
/// order; mtime has no DOS field of its own (it refines FTIME),
/// the others carry a 4-byte DOS time before their remainder.
/// Returns the mtime adjustment in seconds (0 or 1).
fn rar4_exttime_mtime_adjust(header: &[u8], at: usize) -> Result<i64> {
    let flags = u16_le(header, at)?;
    let mut pos = at + 2;
    let mut adjust = 0i64;
    for group in 0..4 {
        let nibble = (flags >> (12 - group * 4)) & 0xf;
        if nibble & 0x8 == 0 {
            continue;
        }
        if group == 0 {
            if nibble & 0x4 != 0 {
                adjust = 1;
            }
        } else {
            pos += 4; // DOS time for ctime/atime/archive time
        }
        pos += (nibble & 0x3) as usize; // sub-second remainder
        if pos > header.len() {
            return Err(ArchiveError::Invalid("rar4 extended time truncated"));
        }
    }
    Ok(adjust)
}

/// Parse a RAR4 file/service header. Returns the entry (for
/// service headers the caller discards it) and the packed data
/// size in this volume.
fn parse_rar4_file_header(
    data: &[u8],
    data_offset: usize,
    header: &[u8],
    flags: u16,
) -> Result<(RarEntry, u64)> {
    // Fixed part: base 7 + pack/unp/host/crc/time/ver/method/
    // name-size/attr = 32 bytes, +8 with 64-bit size halves.
    if header.len() < 32 {
        return Err(ArchiveError::Invalid("rar4 file header truncated"));
    }
    let pack_low = u32_le(header, 7)? as u64;
    let unp_low = u32_le(header, 11)? as u64;
    let host_raw = header[15];
    let file_crc = u32_le(header, 16)?;
    let ftime = u32_le(header, 20)?;
    let unp_ver = header[24];
    let method_byte = header[25];
    let name_size = u16_le(header, 26)? as usize;
    let attributes = u32_le(header, 28)?;
    let mut pos = 32;
    let (packed_size, unpacked_size) = if flags & LHD_LARGE != 0 {
        let high_pack = u32_le(header, pos)? as u64;
        let high_unp = u32_le(header, pos + 4)? as u64;
        pos += 8;
        (pack_low | high_pack << 32, unp_low | high_unp << 32)
    } else {
        (pack_low, unp_low)
    };
    let name_raw = header
        .get(pos..pos + name_size)
        .ok_or(ArchiveError::Invalid("rar4 file name truncated"))?;
    pos += name_size;
    let mut salt = None;
    if flags & LHD_SALT != 0 {
        let bytes = header
            .get(pos..pos + 8)
            .ok_or(ArchiveError::Invalid("rar4 salt truncated"))?;
        salt = Some(bytes.try_into().expect("8-byte salt"));
        pos += 8;
    }
    let mut mtime = dos_datetime_to_unix(ftime as u16, (ftime >> 16) as u16);
    if flags & LHD_EXTTIME != 0 {
        let adjust = rar4_exttime_mtime_adjust(header, pos)?;
        if let Some(m) = mtime {
            mtime = Some(m + adjust);
        }
    }
    // An unknown method byte does not fail the whole listing:
    // the entry lists with the byte preserved and refuses by
    // name on read (see `unsupported_reason`).
    let unix_host = host_raw == 3;
    let mut name = decode_rar4_name(name_raw, flags)?;
    if !unix_host {
        // Windows-created archives separate path components
        // with backslashes; normalize like RAR5 names.
        name = name.replace('\\', "/");
    }
    let mut is_dir = flags & LHD_DICT_MASK == LHD_DICT_MASK
        || name.ends_with('/')
        || (!unix_host && attributes & 0x10 != 0);
    let mut mode = None;
    let mut link_target = None;
    if unix_host {
        let file_type = attributes & 0o170000;
        if file_type == 0o040000 {
            is_dir = true;
        }
        mode = Some((attributes & 0o7777) as u32);
        if !is_dir && file_type != 0 && file_type != 0o100000 {
            // Symlink/fifo/device/socket: listed, never created.
            // A stored symlink's data area holds its target.
            let data_start = data_offset;
            let target = if method_byte == 0x30 {
                data.get(data_start..data_start + packed_size as usize)
                    .map(|b| String::from_utf8_lossy(b).into_owned())
                    .unwrap_or_default()
            } else {
                String::new()
            };
            link_target = Some(target);
        }
    }
    let entry = RarEntry {
        name: name.trim_end_matches('/').to_string(),
        size: unpacked_size,
        packed_size,
        is_dir,
        mtime_unix: mtime,
        mode,
        method: if (0x30..=0x35).contains(&method_byte) {
            method_byte - 0x30
        } else {
            0xff
        },
        method_byte: Some(method_byte),
        algorithm_version: unp_ver,
        solid: flags & LHD_SOLID != 0,
        host_os: u64::from(unix_host),
        encrypted: flags & (LHD_PASSWORD | LHD_SALT) != 0,
        split: flags & (LHD_SPLIT_BEFORE | LHD_SPLIT_AFTER) != 0,
        split_before: flags & LHD_SPLIT_BEFORE != 0,
        split_after: flags & LHD_SPLIT_AFTER != 0,
        link_target,
        data_offset,
        data_crc32: Some(file_crc),
        blake2sp: None, // RAR4 has no file-hash record.
        packed_fragment_blake2sp: vec![None],
        encryption: None,
        fragments: vec![RarFragment {
            volume: 0,
            offset: data_offset,
            len: packed_size,
        }],
        split_complete: flags & (LHD_SPLIT_BEFORE | LHD_SPLIT_AFTER) == 0,
        unknown_size: false,
        is_rar5: false,
        dict_size: {
            let dict_index = (flags & LHD_DICT_MASK) >> 5;
            if dict_index < 7 {
                0x1_0000u32 << dict_index
            } else {
                0 // directory marker
            }
        },
        salt,
        reserved_compression_flags: false,
    };
    Ok((entry, packed_size))
}

/// One parsed volume: its file entries (fragments, when split)
/// plus the volume-set facts its main/end headers declare.
struct VolumeParse {
    entries: Vec<RarEntry>,
    is_rar5: bool,
    /// Main header says this archive is part of a volume set.
    is_volume: bool,
    /// 0-based volume number when the format records one (RAR5
    /// main header, when the writer included it).
    volume_number: Option<u64>,
    /// End header says more volumes follow this one.
    more_volumes: bool,
    /// Main header declares a solid archive (RAR5 archive flag
    /// 0x0004, RAR4 MHD_SOLID): the dictionary continues across
    /// files even where a per-file solid flag was omitted.
    archive_solid: bool,
}

/// RAR 3.x key derivation: 262144 SHA-1 rounds over
/// `password(UTF-16LE) || salt || counter(3-byte LE)`. The IV
/// byte at each 16384-round boundary (rounds 0, 16384, ...,
/// 245760, snapshot after that round's packet) is the last byte
/// of the intermediate digest; the AES-128 key is the first 16
/// bytes of the final digest with each 4-byte word byte-swapped.
/// Cross-checked against the published hashcat mode-12500
/// (RAR3-hp) example: password `hashcat`, salt
/// `45109af8ab5f297a`, ciphertext `adbf6c53...` decrypts to an
/// end-of-archive header.
fn rar4_derive_key_iv(password: &[u8], salt: &[u8; 8]) -> Result<([u8; 16], [u8; 16])> {
    let password = std::str::from_utf8(password)
        .map_err(|_| ArchiveError::Invalid("rar4 password is not valid UTF-8"))?;
    let mut packet = Vec::with_capacity(password.len() * 2 + 11);
    for unit in password.encode_utf16() {
        packet.extend_from_slice(&unit.to_le_bytes());
    }
    packet.extend_from_slice(salt);
    packet.extend_from_slice(&[0, 0, 0]);
    let counter_at = packet.len() - 3;
    let mut hasher = foundation::crypto::Sha1::new();
    let mut iv = [0u8; 16];
    for round in 0..262_144u32 {
        packet[counter_at] = round as u8;
        packet[counter_at + 1] = (round >> 8) as u8;
        packet[counter_at + 2] = (round >> 16) as u8;
        hasher.update(&packet);
        if round % 16_384 == 0 {
            iv[(round / 16_384) as usize] = hasher.clone().finalize()[19];
        }
    }
    let digest = hasher.finalize();
    let mut key = [0u8; 16];
    for word in 0..4 {
        key[word * 4..word * 4 + 4].copy_from_slice(&digest[word * 4..word * 4 + 4]);
        key[word * 4..word * 4 + 4].reverse();
    }
    Ok((key, iv))
}

/// AES-128-CBC decrypt `data` (a whole number of blocks) under
/// the RAR 3.x key/IV derived from `password` and `salt`.
fn rar4_decrypt(password: &[u8], salt: &[u8; 8], data: &[u8]) -> Result<Vec<u8>> {
    let (mut key, iv) = rar4_derive_key_iv(password, salt)?;
    let out = rar4_decrypt_with_key_iv(&key, &iv, data);
    key.fill(0);
    out
}

/// [`rar4_decrypt`] with an already-derived key/IV, so a
/// caller decrypting the same salt's data in two stages (the
/// encrypted-header walk peeks at the first block to learn the
/// header size, then decrypts the whole padded header) pays
/// the fixed 262144-round derivation once, not per stage.
fn rar4_decrypt_with_key_iv(key: &[u8; 16], iv: &[u8; 16], data: &[u8]) -> Result<Vec<u8>> {
    if data.len() % 16 != 0 {
        return Err(ArchiveError::Invalid(
            "rar4 encrypted data is not a whole number of AES blocks",
        ));
    }
    let aes = foundation::aes::Aes::new(key).ok_or(ArchiveError::Invalid("rar4 AES key length"))?;
    let mut out = Vec::with_capacity(data.len());
    let mut previous = *iv;
    for block in data.chunks_exact(16) {
        let cipher: [u8; 16] = block.try_into().expect("16-byte block");
        let plain = aes.decrypt_block(&cipher);
        out.extend(plain.iter().zip(&previous).map(|(a, b)| a ^ b));
        previous = cipher;
    }
    Ok(out)
}

/// Walk RAR4 blocks starting just past the signature.
fn parse_volume_rar4(
    data: &[u8],
    mut offset: usize,
    password: Option<&[u8]>,
) -> Result<VolumeParse> {
    let mut entries = Vec::new();
    let mut saw_main = false;
    let mut is_volume = false;
    let mut more_volumes = false;
    let mut headers_encrypted = false;
    let mut archive_solid = false;
    loop {
        if offset >= data.len() {
            break;
        }
        if data.len() - offset < 7 {
            return Err(ArchiveError::Invalid(
                "rar4 trailing bytes after last header",
            ));
        }
        // Encrypted headers: an 8-byte salt, then the header
        // padded to a multiple of 16 bytes and AES-128-CBC
        // encrypted, cipher re-initialised per header. The data
        // area after it is not part of the header cipher (file
        // data is keyed by its own salt).
        let (header_owned, data_offset) = if headers_encrypted {
            let password = password.ok_or(ArchiveError::Unsupported(
                "rar4 encrypted headers (password required)",
            ))?;
            let salt: [u8; 8] = data
                .get(offset..offset + 8)
                .ok_or(ArchiveError::Invalid(
                    "rar4 encrypted header salt truncated",
                ))?
                .try_into()
                .expect("8-byte salt");
            let first = data
                .get(offset + 8..offset + 24)
                .ok_or(ArchiveError::Invalid("rar4 encrypted header truncated"))?;
            // One derivation for both stages (first-block peek
            // and the full padded header): the KDF is a fixed
            // 262144 SHA-1 rounds, so deriving per stage would
            // double the cost of every encrypted header.
            let (mut key, iv) = rar4_derive_key_iv(password, &salt)?;
            let first_plain = rar4_decrypt_with_key_iv(&key, &iv, first)?;
            let head_size = u16_le(&first_plain, 5)? as usize;
            if head_size < 7 {
                key.fill(0);
                return Err(ArchiveError::Invalid(
                    "wrong password or corrupt encrypted rar4 header",
                ));
            }
            let padded = head_size.div_ceil(16) * 16;
            let Some(cipher) = data.get(offset + 8..offset + 8 + padded) else {
                key.fill(0);
                return Err(ArchiveError::Invalid(
                    "wrong password or corrupt encrypted rar4 header",
                ));
            };
            let plain = rar4_decrypt_with_key_iv(&key, &iv, cipher);
            key.fill(0);
            let plain = plain?;
            (plain[..head_size].to_vec(), offset + 8 + padded)
        } else {
            let head_size = u16_le(data, offset + 5)? as usize;
            if head_size < 7 {
                return Err(ArchiveError::Invalid("rar4 header size implausible"));
            }
            let header = data
                .get(offset..offset + head_size)
                .ok_or(ArchiveError::Invalid("rar4 header truncated"))?;
            (header.to_vec(), offset + head_size)
        };
        let header = &header_owned[..];
        let stored_crc = u16_le(header, 0)?;
        let header_type = header[2];
        let flags = u16_le(header, 3)?;
        if crc32(&header[2..]) as u16 != stored_crc {
            return Err(ArchiveError::Invalid(if headers_encrypted {
                "wrong password or corrupt encrypted rar4 header"
            } else {
                "rar4 header crc mismatch"
            }));
        }
        // Data area size: file/service headers carry the full
        // (possibly 64-bit) packed size; other blocks use the
        // ADD_SIZE field when flagged.
        let mut entry = None;
        let data_size = match header_type {
            HEAD3_FILE | HEAD3_SERVICE => {
                let (parsed, packed) = parse_rar4_file_header(data, data_offset, header, flags)?;
                if header_type == HEAD3_FILE {
                    entry = Some(parsed);
                }
                packed
            }
            _ if flags & HD_ADD_SIZE != 0 => u32_le(header, 7)? as u64,
            _ => 0,
        };
        let next = data_offset
            .checked_add(data_size as usize)
            .ok_or(ArchiveError::Invalid("rar4 data area overflow"))?;
        if next > data.len() {
            return Err(ArchiveError::Invalid("rar4 data area truncated"));
        }
        offset = next;
        match header_type {
            HEAD3_MAIN => {
                if flags & MHD_PASSWORD != 0 {
                    if password.is_none() {
                        return Err(ArchiveError::Unsupported(
                            "rar4 encrypted headers (password required)",
                        ));
                    }
                    headers_encrypted = true;
                }
                is_volume = flags & MHD_VOLUME != 0;
                archive_solid = flags & MHD_SOLID != 0;
                saw_main = true;
            }
            HEAD3_FILE => {
                if entries.len() >= MAX_RAR_ENTRIES {
                    return Err(ArchiveError::LimitExceeded(format!(
                        "rar entry count exceeds {MAX_RAR_ENTRIES}"
                    )));
                }
                entries.push(entry.expect("file entry parsed above"))
            }
            HEAD3_SERVICE => {} // comment/recovery/etc: skipped
            HEAD3_ENDARC => {
                more_volumes = flags & EARC_NEXT_VOLUME != 0;
                break;
            }
            // Old comment/authenticity/sub/protect/sign blocks and
            // any block older versions may skip: data area already
            // stepped over above.
            0x75..=0x79 => {}
            _ if flags & HD_SKIP_UNKNOWN != 0 => {}
            _ => {
                return Err(ArchiveError::Unsupported(
                    "rar4 unknown header type (archive cannot be read safely)",
                ));
            }
        }
    }
    if !saw_main {
        return Err(ArchiveError::Invalid("rar4 main header missing"));
    }
    Ok(VolumeParse {
        entries,
        is_rar5: false,
        is_volume,
        // RAR4 records a volume number only in the end header
        // (and writers omit it freely); sequencing there rests on
        // the file names plus split-flag continuity instead.
        volume_number: None,
        more_volumes,
        archive_solid,
    })
}

/// Parse the archive encryption header's fields (version,
/// flags, KDF count byte, salt, optional check value) and derive
/// the header key, verifying the password check value when the
/// header carries one.
fn header_encryption_key(fields: &[u8], password: Option<&[u8]>) -> Result<[u8; 32]> {
    let password = password.ok_or(ArchiveError::Unsupported(
        "rar5 encrypted headers (password required)",
    ))?;
    let mut reader = Reader::new(fields);
    let version = reader.vint()?;
    if version != 0 {
        return Err(ArchiveError::Unsupported(
            "rar5 header encryption version (only AES-256 version 0 is supported)",
        ));
    }
    let flags = reader.vint()?;
    let kdf_count = *reader
        .take(1)
        .map_err(|_| ArchiveError::Invalid("rar encryption header truncated"))?
        .first()
        .unwrap();
    let salt: [u8; 16] = reader
        .take(16)
        .map_err(|_| ArchiveError::Invalid("rar encryption header truncated"))?
        .try_into()
        .unwrap();
    let check_value = if flags & 0x0001 != 0 {
        Some(
            reader
                .take(12)
                .map_err(|_| ArchiveError::Invalid("rar encryption header truncated"))?
                .try_into()
                .unwrap(),
        )
    } else {
        None
    };
    let keys = derive_rar5_keys(password, &salt, kdf_count)?;
    verify_rar5_check_value(&keys, check_value.as_ref(), "headers")?;
    Ok(keys.key)
}

/// Walk all blocks of one volume, returning its entries and
/// volume-set facts. `password` decrypts RAR5/RAR4 encrypted
/// headers when present (otherwise unused at listing time).
fn parse_volume(data: &[u8], password: Option<&[u8]>) -> Result<VolumeParse> {
    let (signature_at, is_rar5) =
        find_signature(data).ok_or(ArchiveError::Invalid("rar signature not found"))?;
    if !is_rar5 {
        return parse_volume_rar4(data, signature_at + RAR4_SIGNATURE.len(), password);
    }
    let mut offset = signature_at + RAR5_SIGNATURE.len();
    let mut entries = Vec::new();
    let mut saw_main = false;
    let mut is_volume = false;
    let mut volume_number = None;
    let mut more_volumes = false;
    let mut archive_solid = false;
    let mut header_key: Option<[u8; 32]> = None;
    while let Some(block) = parse_block(data, offset, header_key.as_ref())? {
        offset = block.next;
        match block.header_type {
            HEADER_ENCRYPTION => {
                // Only valid straight after the signature, before
                // the main header; every following header is
                // encrypted under the derived key.
                if saw_main || header_key.is_some() || !entries.is_empty() {
                    return Err(ArchiveError::Invalid("rar encryption header out of place"));
                }
                header_key = Some(header_encryption_key(&block.fields, password)?);
            }
            HEADER_MAIN => {
                // Archive flags vint: 0x0001 volume set, 0x0002
                // volume-number field present (0-based), 0x0004
                // solid, 0x0008 recovery record, 0x0010 locked.
                let mut reader = Reader::new(&block.fields);
                let archive_flags = reader.vint()?;
                is_volume = archive_flags & 0x0001 != 0;
                archive_solid = archive_flags & 0x0004 != 0;
                if archive_flags & 0x0002 != 0 {
                    volume_number = Some(reader.vint()?);
                }
                saw_main = true;
            }
            HEADER_FILE => {
                if let Some(entry) = parse_file_header(&block, false)? {
                    if entries.len() >= MAX_RAR_ENTRIES {
                        return Err(ArchiveError::LimitExceeded(format!(
                            "rar entry count exceeds {MAX_RAR_ENTRIES}"
                        )));
                    }
                    entries.push(entry);
                }
            }
            HEADER_SERVICE => {
                // Parsed for structural validation, not listed.
                let _ = parse_file_header(&block, true)?;
            }
            HEADER_END => {
                // End flags vint: 0x0001 more volumes follow,
                // 0x0002 volume-number field present.
                let mut reader = Reader::new(&block.fields);
                let end_flags = reader.vint()?;
                more_volumes = end_flags & 0x0001 != 0;
                break;
            }
            _ if block.flags & FLAG_SKIP_UNKNOWN != 0 => {}
            _ => {
                return Err(ArchiveError::Unsupported(
                    "rar unknown header type (archive cannot be read safely)",
                ));
            }
        }
    }
    if !saw_main {
        return Err(ArchiveError::Invalid("rar main header missing"));
    }
    Ok(VolumeParse {
        entries,
        is_rar5: true,
        is_volume,
        volume_number,
        more_volumes,
        archive_solid,
    })
}

/// Propagate an archive-level solid declaration onto the
/// entries: every entry after the first data entry (directories
/// and links contribute nothing to the dictionary, so they do
/// not count as the first) is solid, whatever its per-file flag
/// says. `mark_first` is for a lone continuation volume, whose
/// first entry already continues an earlier dictionary.
fn mark_archive_solid(entries: &mut [RarEntry], mark_first: bool) {
    let mut seen_data = mark_first;
    for entry in entries {
        if seen_data {
            entry.solid = true;
        }
        if !entry.is_dir && entry.link_target.is_none() {
            seen_data = true;
        }
    }
}

fn parse_entries(data: &[u8], password: Option<&[u8]>) -> Result<Vec<RarEntry>> {
    let mut volume = parse_volume(data, password)?;
    if volume.archive_solid {
        let continuation = volume.volume_number.is_some_and(|n| n > 0)
            || volume.entries.first().is_some_and(|e| e.split_before);
        mark_archive_solid(&mut volume.entries, continuation);
    }
    Ok(volume.entries)
}

/// List a RAR5 or RAR4 archive's file entries. Every entry lists
/// with full metadata, readable or not. A lone
/// volume of a split set lists its fragments as-is (split flags
/// set); use [`list_rar_volumes`] / [`load_rar_volume_set`] for
/// the merged logical entries.
pub fn list_rar(data: &[u8]) -> Result<Vec<RarEntry>> {
    list_rar_with_password(data, None)
}

/// [`list_rar`] with an optional password (UTF-8 bytes),
/// required only when the RAR5/RAR4 headers themselves are
/// encrypted (entry-encrypted archives list without one). The
/// password is used to decrypt the headers and then dropped,
/// never retained; reading encrypted entries takes it again.
pub fn list_rar_with_password(data: &[u8], password: Option<&[u8]>) -> Result<Vec<RarEntry>> {
    parse_entries(data, password)
}

// ---------- RAR5 compressed-stream decoder ----------
//
// Behaviour follows libarchive's BSD-licensed RAR5 reader
// (archive_read_support_format_rar5.c, Grzegorz Antoniak): block
// headers, Huffman table stream, command codes, distance cache
// and filters. Written from that behaviour, not from UnRAR.

const HUFF_BC: usize = 20;
const HUFF_NC: usize = 306;
const HUFF_DC: usize = 64;
const HUFF_LDC: usize = 16;
const HUFF_RC: usize = 44;
const HUFF_TABLE_SIZE: usize = HUFF_NC + HUFF_DC + HUFF_RC + HUFF_LDC;
/// Decoded-size cap for an entry whose header says the unpacked
/// size is unknown (known sizes are enforced exactly).
const MAX_UNKNOWN_UNPACKED: u64 = 1 << 30;

/// MSB-first bit reader over one compressed block's data. Reads
/// past the end yield zero bits (the format's peek-ahead does the
/// same); callers bound consumption by the block's valid-bit count.
struct BitReader<'a> {
    data: &'a [u8],
    /// Absolute bit position.
    pos: usize,
}

impl BitReader<'_> {
    fn bit(&mut self) -> u32 {
        let byte = self.data.get(self.pos / 8).copied().unwrap_or(0);
        let bit = (byte >> (7 - (self.pos % 8))) & 1;
        self.pos += 1;
        bit as u32
    }

    fn bits(&mut self, n: u32) -> u32 {
        let mut value = 0u32;
        for _ in 0..n {
            value = (value << 1) | self.bit();
        }
        value
    }
}

/// Canonical Huffman table built from code lengths (0 = unused).
/// Codes are assigned in (length, symbol) order, as in the format.
#[derive(Clone)]
struct Huffman {
    /// Symbols sorted by (length, symbol).
    symbols: Vec<u16>,
    /// Number of codes of each length (index 1..=15).
    counts: [u16; 16],
    max_len: u8,
}

impl Huffman {
    fn new(lengths: &[u8]) -> Result<Self> {
        // Kraft check: an over-subscribed length set cannot be a
        // prefix code. Incomplete sets are tolerated (the
        // reference decoder tolerates them too); decoding a bit
        // pattern with no symbol is then an error, never a guess.
        let mut kraft: u32 = 0;
        let mut counts = [0u16; 16];
        for &len in lengths {
            if len > 15 {
                return Err(ArchiveError::Invalid("rar huffman code length over 15"));
            }
            if len > 0 {
                kraft += 1u32 << (15 - len);
                if kraft > (1 << 15) {
                    return Err(ArchiveError::Invalid(
                        "rar huffman code lengths over-subscribed",
                    ));
                }
                counts[len as usize] += 1;
            }
        }
        let max_len = lengths.iter().copied().max().unwrap_or(0);
        let mut symbols = Vec::new();
        for len in 1..=max_len {
            for (symbol, &symbol_len) in lengths.iter().enumerate() {
                if symbol_len == len {
                    symbols.push(symbol as u16);
                }
            }
        }
        Ok(Self {
            symbols,
            counts,
            max_len,
        })
    }

    fn decode(&self, reader: &mut BitReader) -> Result<u16> {
        if self.symbols.is_empty() {
            return Err(ArchiveError::Invalid(
                "rar huffman table is empty but a symbol was required",
            ));
        }
        // Standard canonical walk: track the first code of each
        // length and where its symbols start.
        let mut code: i32 = 0;
        let mut first: i32 = 0;
        let mut index: i32 = 0;
        for len in 1..=self.max_len {
            code |= reader.bit() as i32;
            let count = self.counts[len as usize] as i32;
            if code - first < count {
                return Ok(self.symbols[(index + (code - first)) as usize]);
            }
            index += count;
            first = (first + count) << 1;
            code <<= 1;
        }
        Err(ArchiveError::Invalid(
            "rar huffman bit pattern has no symbol",
        ))
    }
}

#[derive(Clone)]
struct Rar5Tables {
    literal: Huffman,
    distance: Huffman,
    low_distance: Huffman,
    repeat: Huffman,
}

/// Parse the Huffman tables at the start of a block's data,
/// leaving `reader` positioned at the first command bit.
fn parse_rar5_tables(reader: &mut BitReader) -> Result<Rar5Tables> {
    // Bit-length alphabet: HUFF_BC nibble-coded lengths. Nibble 15
    // escapes: followed by 0 it is a literal length 15, followed
    // by n > 0 it is a run of n + 2 zero lengths.
    let mut bit_lengths = [0u8; HUFF_BC];
    let mut w = 0;
    while w < HUFF_BC {
        if reader.pos / 8 >= reader.data.len() {
            return Err(ArchiveError::Invalid(
                "rar5 truncated data in huffman tables",
            ));
        }
        let value = reader.bits(4) as u8;
        if value == 15 {
            let next = reader.bits(4) as u8;
            if next == 0 {
                bit_lengths[w] = 15;
                w += 1;
            } else {
                for _ in 0..(next as usize + 2) {
                    if w < HUFF_BC {
                        bit_lengths[w] = 0;
                        w += 1;
                    }
                }
            }
        } else {
            bit_lengths[w] = value;
            w += 1;
        }
    }
    let bit_length_table = Huffman::new(&bit_lengths)?;

    // The 430 code lengths, Huffman-coded with run symbols:
    // 0-15 literal length, 16 = repeat previous 3 + 3 bits,
    // 17 = repeat previous 11 + 7 bits, 18 = zero 3 + 3 bits,
    // 19 = zero 11 + 7 bits. Runs may overrun the table end and
    // are truncated there, as in the reference decoder.
    let mut table = [0u8; HUFF_TABLE_SIZE];
    let mut i = 0;
    while i < HUFF_TABLE_SIZE {
        let num = bit_length_table.decode(reader)?;
        match num {
            0..=15 => {
                table[i] = num as u8;
                i += 1;
            }
            16..=19 => {
                let count = if num % 2 == 0 {
                    3 + reader.bits(3) as usize
                } else {
                    11 + reader.bits(7) as usize
                };
                if num < 18 {
                    if i == 0 {
                        return Err(ArchiveError::Invalid(
                            "rar5 huffman table repeat with no previous length",
                        ));
                    }
                    let prev = table[i - 1];
                    for _ in 0..count {
                        if i < HUFF_TABLE_SIZE {
                            table[i] = prev;
                            i += 1;
                        }
                    }
                } else {
                    i = (i + count).min(HUFF_TABLE_SIZE);
                }
            }
            _ => {
                return Err(ArchiveError::Invalid(
                    "rar5 huffman table symbol out of range",
                ))
            }
        }
    }
    let mut at = 0;
    let mut take = |n: usize| -> Result<Huffman> {
        let table = Huffman::new(&table[at..at + n])?;
        at += n;
        Ok(table)
    };
    Ok(Rar5Tables {
        literal: take(HUFF_NC)?,
        distance: take(HUFF_DC)?,
        low_distance: take(HUFF_LDC)?,
        repeat: take(HUFF_RC)?,
    })
}

/// Length slot to match length: slots 0-7 are lengths 2-9, higher
/// slots add extra bits. (The caller adds the distance-based
/// increments for fresh matches.)
fn decode_code_length(reader: &mut BitReader, code: u16) -> usize {
    let mut length = 2usize;
    let lbits = if code < 8 {
        length += code as usize;
        0
    } else {
        let lbits = (code / 4 - 1) as u32;
        length += ((4 | (code & 3)) as usize) << lbits;
        lbits
    };
    if lbits > 0 {
        length += reader.bits(lbits) as usize;
    }
    length
}

/// One declared output filter. `start`/`len` address the decoded
/// (unfiltered) stream; filters never overlap and are applied to
/// a copy of the output at the end, so matches keep reading the
/// unfiltered bytes exactly as the format intends.
struct Rar5Filter {
    kind: u32,
    start: usize,
    len: usize,
    channels: usize,
}

fn parse_filter_data(reader: &mut BitReader) -> u32 {
    let bytes = reader.bits(2) + 1;
    let mut data = 0u32;
    for i in 0..bytes {
        data += reader.bits(8) << (i * 8);
    }
    data
}

fn parse_rar5_filter(
    reader: &mut BitReader,
    write_pos: usize,
    previous: Option<(usize, usize)>,
) -> Result<Rar5Filter> {
    let block_start = parse_filter_data(reader) as usize;
    let block_length = parse_filter_data(reader) as usize;
    let kind = reader.bits(3);
    if kind > 3 {
        return Err(ArchiveError::Unsupported(
            "rar5 unknown output filter type (only delta, E8, E8E9 and ARM filters can be extracted)",
        ));
    }
    if !(4..=0x40_0000).contains(&block_length) {
        return Err(ArchiveError::Invalid("rar5 invalid filter encountered"));
    }
    let start = write_pos
        .checked_add(block_start)
        .ok_or(ArchiveError::Invalid("rar5 filter offset overflow"))?;
    // A new filter must start at or after the previous filter's
    // end (the first filter is unconstrained).
    if let Some((prev_start, prev_len)) = previous {
        if start < prev_start + prev_len {
            return Err(ArchiveError::Invalid(
                "rar5 filter overlaps the previous filter",
            ));
        }
    }
    let channels = if kind == 0 {
        reader.bits(5) as usize + 1
    } else {
        0
    };
    Ok(Rar5Filter {
        kind,
        start,
        len: block_length,
        channels,
    })
}

fn apply_rar5_filter(out: &mut [u8], raw: &[u8], filter: &Rar5Filter) {
    let (start, len) = (filter.start, filter.len);
    match filter.kind {
        // Delta: source is grouped by channel; each channel is a
        // running difference (prev -= byte) interleaved back.
        0 => {
            let mut src = start;
            for channel in 0..filter.channels {
                let mut prev = 0u8;
                let mut dest = start + channel;
                while dest < start + len {
                    prev = prev.wrapping_sub(raw[src]);
                    out[dest] = prev;
                    src += 1;
                    dest += filter.channels;
                }
            }
        }
        // E8 / E8E9: x86 call/jump relative addresses were stored
        // absolute-ish; convert back relative to the position.
        1 | 2 => {
            out[start..start + len].copy_from_slice(&raw[start..start + len]);
            const FILE_SIZE: u32 = 0x100_0000;
            let mut i = 0;
            while i + 4 < len {
                let b = raw[start + i];
                i += 1;
                if b == 0xE8 || (filter.kind == 2 && b == 0xE9) {
                    let addr =
                        u32::from_le_bytes(raw[start + i..start + i + 4].try_into().unwrap());
                    let offset = ((i + start) as u32) % FILE_SIZE;
                    let fixed = if addr & 0x8000_0000 != 0 {
                        if (addr.wrapping_add(offset)) & 0x8000_0000 == 0 {
                            Some(addr.wrapping_add(FILE_SIZE))
                        } else {
                            None
                        }
                    } else if addr.wrapping_sub(FILE_SIZE) & 0x8000_0000 != 0 {
                        Some(addr.wrapping_sub(offset))
                    } else {
                        None
                    };
                    if let Some(fixed) = fixed {
                        out[start + i..start + i + 4].copy_from_slice(&fixed.to_le_bytes());
                    }
                    i += 4;
                }
            }
        }
        // ARM: BL instructions (0xEB in the top byte) had their
        // branch offset stored absolute; make it relative again.
        _ => {
            out[start..start + len].copy_from_slice(&raw[start..start + len]);
            let mut i = 0;
            while i + 3 < len {
                if raw[start + i + 3] == 0xEB {
                    let word =
                        u32::from_le_bytes(raw[start + i..start + i + 4].try_into().unwrap());
                    let offset = (word & 0x00ff_ffff).wrapping_sub(((i + start) / 4) as u32);
                    let fixed = (offset & 0x00ff_ffff) | 0xeb00_0000;
                    out[start + i..start + i + 4].copy_from_slice(&fixed.to_le_bytes());
                }
                i += 4;
            }
        }
    }
}

/// Decoder state a solid RAR5 entry inherits from earlier
/// files: the Huffman tables (a solid file's first block may
/// omit them), the 4-entry distance cache and the repeat-last
/// match length. Fresh (all-empty) for a non-solid entry;
/// output filters are per-file and never carried.
#[derive(Default)]
struct Rar5State {
    tables: Option<Rar5Tables>,
    dist_cache: [usize; 4],
    last_len: usize,
}

/// Decode a RAR5 compressed stream. `expected` is the unpacked
/// size when the header records one. `max_trailing` bounds
/// bytes allowed after the last block: 0 for a plain entry (the
/// packed size is the stream size), 15 for an encrypted entry
/// (the CBC padding that rounds the ciphertext up to a 16-byte
/// multiple). `window` is the solid dictionary (earlier files'
/// unpacked bytes, empty for a non-solid entry): matches may
/// reach back into it, and only this file's bytes are returned.
/// `state` carries the tables/cache across solid entries and is
/// updated for the next one. Match distances beyond
/// `dict_size` (the header's dictionary size, 0 = unstated)
/// are corrupt.
fn decompress_rar5(
    packed: &[u8],
    expected: Option<u64>,
    max_trailing: usize,
    dict_size: u32,
    window: &[u8],
    state: &mut Rar5State,
    unknown_cap: u64,
) -> Result<Vec<u8>> {
    let cap = expected.unwrap_or_else(|| unknown_cap.min(MAX_UNKNOWN_UNPACKED));
    let base = window.len();
    let mut out: Vec<u8> = window.to_vec();
    let mut filters: Vec<Rar5Filter> = Vec::new();
    let mut at = 0usize;
    let mut saw_last_block = false;

    let check_room = |out: &Vec<u8>, add: usize| -> Result<()> {
        if (out.len() - base) as u64 + add as u64 > cap {
            return Err(if expected.is_some() {
                ArchiveError::Invalid("rar5 decoded data exceeds the unpacked size")
            } else {
                ArchiveError::LimitExceeded(format!(
                    "rar5 entry with unknown unpacked size exceeds {cap} decoded bytes (extraction budget)"
                ))
            });
        }
        Ok(())
    };

    while at < packed.len() {
        if saw_last_block {
            if packed.len() - at <= max_trailing {
                break;
            }
            return Err(ArchiveError::Invalid(
                "rar5 packed data continues past the last block",
            ));
        }
        // Block header: flags byte, checksum byte, then the block
        // size in 1-3 little-endian bytes.
        let header = packed.get(at..at + 2).ok_or(ArchiveError::Invalid(
            "rar5 compressed block header truncated",
        ))?;
        let (flags, checksum) = (header[0], header[1]);
        let byte_count = ((flags >> 3) & 7) as usize;
        if byte_count > 2 {
            return Err(ArchiveError::Unsupported(
                "rar5 reserved compressed block header size (unknown compression feature)",
            ));
        }
        let size_bytes = packed
            .get(at + 2..at + 3 + byte_count)
            .ok_or(ArchiveError::Invalid(
                "rar5 compressed block header truncated",
            ))?;
        let mut block_size = 0usize;
        for (i, &byte) in size_bytes.iter().enumerate() {
            block_size |= (byte as usize) << (i * 8);
        }
        let expected_checksum = 0x5Au8
            ^ flags
            ^ (block_size as u8)
            ^ ((block_size >> 8) as u8)
            ^ ((block_size >> 16) as u8);
        if checksum != expected_checksum {
            return Err(ArchiveError::Invalid(
                "rar5 compressed block checksum error",
            ));
        }
        let table_present = flags & 0x80 != 0;
        let last_block = flags & 0x40 != 0;
        // Valid bits in the block's last byte (1-8).
        let last_byte_bits = (flags & 7) as usize + 1;
        at += 3 + byte_count;
        let block = packed
            .get(at..at + block_size)
            .ok_or(ArchiveError::Invalid("rar5 compressed block truncated"))?;
        at += block_size;
        saw_last_block = last_block;
        if block_size == 0 {
            if table_present {
                return Err(ArchiveError::Invalid(
                    "rar5 empty compressed block claims Huffman tables",
                ));
            }
            continue;
        }
        let valid_bits = (block_size - 1) * 8 + last_byte_bits;
        let mut reader = BitReader {
            data: block,
            pos: 0,
        };
        if table_present {
            state.tables = Some(parse_rar5_tables(&mut reader)?);
            if reader.pos > valid_bits {
                return Err(ArchiveError::Invalid(
                    "rar5 huffman tables overrun the compressed block",
                ));
            }
        }
        let tables = state.tables.as_ref().ok_or(ArchiveError::Invalid(
            "rar5 compressed block has no Huffman tables (and no solid predecessor sent any)",
        ))?;
        while reader.pos < valid_bits {
            let num = tables.literal.decode(&mut reader)?;
            match num {
                0..=255 => {
                    check_room(&out, 1)?;
                    out.push(num as u8);
                }
                256 => {
                    let previous = filters.last().map(|f| (f.start, f.len));
                    filters.push(parse_rar5_filter(&mut reader, out.len() - base, previous)?);
                }
                257 => {
                    if state.last_len != 0 {
                        copy_match(
                            &mut out,
                            state.last_len,
                            state.dist_cache[0],
                            dict_size,
                            &check_room,
                        )?;
                    }
                }
                258..=261 => {
                    let idx = (num - 258) as usize;
                    let dist = state.dist_cache[idx];
                    for i in (1..=idx).rev() {
                        state.dist_cache[i] = state.dist_cache[i - 1];
                    }
                    state.dist_cache[0] = dist;
                    let len_slot = tables.repeat.decode(&mut reader)?;
                    let len = decode_code_length(&mut reader, len_slot);
                    state.last_len = len;
                    copy_match(&mut out, len, dist, dict_size, &check_room)?;
                }
                _ => {
                    let mut len = decode_code_length(&mut reader, num - 262);
                    let dist_slot = tables.distance.decode(&mut reader)? as usize;
                    let (dbits, mut dist) = if dist_slot < 4 {
                        (0u32, 1 + dist_slot)
                    } else {
                        let dbits = (dist_slot / 2 - 1) as u32;
                        (dbits, 1 + ((2 | (dist_slot & 1)) << dbits))
                    };
                    if dbits >= 4 {
                        if dbits > 4 {
                            dist += (reader.bits(dbits - 4) as usize) << 4;
                        }
                        dist += tables.low_distance.decode(&mut reader)? as usize;
                    } else if dbits > 0 {
                        dist += reader.bits(dbits) as usize;
                    }
                    if dist > 0x100 {
                        len += 1;
                        if dist > 0x2000 {
                            len += 1;
                            if dist > 0x4_0000 {
                                len += 1;
                            }
                        }
                    }
                    state.dist_cache = [
                        dist,
                        state.dist_cache[0],
                        state.dist_cache[1],
                        state.dist_cache[2],
                    ];
                    state.last_len = len;
                    copy_match(&mut out, len, dist, dict_size, &check_room)?;
                }
            }
            if reader.pos > valid_bits {
                return Err(ArchiveError::Invalid(
                    "rar5 compressed block overruns its valid bits",
                ));
            }
        }
    }
    if !saw_last_block {
        return Err(ArchiveError::Invalid(
            "rar5 compressed stream has no last block",
        ));
    }
    if let Some(expected) = expected {
        if (out.len() - base) as u64 != expected {
            return Err(ArchiveError::Invalid(
                "rar5 decoded size does not match the unpacked size",
            ));
        }
    }
    // Only this file's bytes are returned; the window prefix
    // was dictionary context. Filters address this file's
    // bytes and apply to them alone.
    let file = out.split_off(base);
    if filters.is_empty() {
        return Ok(file);
    }
    for filter in &filters {
        if filter.start + filter.len > file.len() {
            return Err(ArchiveError::Invalid(
                "rar5 filter range exceeds the decoded data",
            ));
        }
    }
    let mut filtered = file.clone();
    for filter in &filters {
        apply_rar5_filter(&mut filtered, &file, filter);
    }
    Ok(filtered)
}

fn copy_match(
    out: &mut Vec<u8>,
    len: usize,
    dist: usize,
    dict_size: u32,
    check_room: &dyn Fn(&Vec<u8>, usize) -> Result<()>,
) -> Result<()> {
    if dict_size != 0 && dist > dict_size as usize {
        return Err(ArchiveError::Invalid(
            "rar match distance exceeds the dictionary size",
        ));
    }
    if dist == 0 || dist > out.len() {
        return Err(ArchiveError::Invalid(
            "rar match distance reaches before the decoded data",
        ));
    }
    check_room(out, len)?;
    for _ in 0..len {
        let byte = out[out.len() - dist];
        out.push(byte);
    }
    Ok(())
}

// ---------- RAR4 (unpack version 29) compressed-stream decoder ----------
//
// Behaviour follows libarchive's BSD-licensed RAR reader
// (archive_read_support_format_rar.c): byte-aligned blocks with
// a PPMd/LZ flag, delta-coded Huffman table lengths, command
// codes, distance cache and low-distance repeats. Written from
// that behaviour, not from UnRAR. Standard VM-filter programs
// (delta/E8/E8E9/RGB/audio, identified by code fingerprint)
// run natively, as they do there; the Itanium standard
// program also runs natively (IA-64 bundle branch-offset
// translation, hand-fixture verified, no WinRAR interop
// claimed) and a custom program runs through a bounded
// interpreter subset (published RarVM architecture; outside
// the subset refuses by name). PPMd blocks (below) decode
// through the variant-H context model, VM filters included
// (escape 3).

// ---------- PPMd variant H, stage 1: block header + coder ----------
//
// A PPMd block starts byte-aligned: a 1 bit, then 7 flag bits.
// Flag 0x20 resets the model: a memory byte follows (the model
// gets (byte + 1) MiB, 1-256 MiB) and the low 5 flag bits give
// the model order as value + 1, stretched above 16 by
// 16 + (order - 16) * 3 (so orders 2..=64; order 1 is not a
// model and is corrupt). Flag 0x40 says an escape byte follows
// the memory byte; without it the escape symbol is 2. The
// escape symbol, when the model emits it, introduces a control
// code (new block / end of file / filter / short match) in the
// symbol stream. Without the reset flag the block continues a
// model an earlier block (or, solid, an earlier file) built.
//
// The coder is Subbotin's carry-less range decoder as RAR
// drives it, not 7-Zip's: low/code/range are 32-bit, the code
// register loads 4 bytes up front, and renormalisation shifts a
// byte in while the top byte of [low, low + range) is settled,
// or, when range falls below 0x8000 with the top byte unsettled,
// first clamps range to the distance from low to the next
// 0x8000 boundary (that clamp is what makes it carry-less).
// Escape estimation is PPMd's: SEE contexts (25 x 16 in the
// full model) for multi-symbol contexts and adaptive binary
// probabilities (scale 2^14) for single-symbol ones, with the
// expected-escape table seeding a fresh context's escape
// frequency from the binary probability that just escaped.
// Constants and update rules are Dmitry Shkarin's public-domain
// PPMd variant H (2001), as Igor Pavlov's public-domain Ppmd7
// restates them; the code here is written from those rules.

/// Parsed PPMd block header. `order`/`memory_bytes` are present
/// only on a model-reset block.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct PpmdBlockHeader {
    reset: bool,
    order: Option<u8>,
    memory_bytes: Option<u32>,
    escape: u8,
}

/// Parse the 7 flag bits and any parameter bytes after a PPMd
/// block's leading 1 bit (already consumed). Leaves `reader`
/// byte-aligned at the range-coded symbol stream.
fn parse_ppmd_block_header(reader: &mut BitReader) -> Result<PpmdBlockHeader> {
    let total_bits = reader.data.len() * 8;
    let truncated = ArchiveError::Invalid("rar4 truncated data in PPMd block header");
    if reader.pos + 7 > total_bits {
        return Err(truncated);
    }
    let flags = reader.bits(7);
    let reset = flags & 0x20 != 0;
    let mut order = None;
    let mut memory_bytes = None;
    if reset {
        if reader.pos + 8 > total_bits {
            return Err(truncated);
        }
        let memory = reader.bits(8);
        memory_bytes = Some((memory + 1) << 20);
        let mut max_order = (flags & 0x1f) + 1;
        if max_order > 16 {
            max_order = 16 + (max_order - 16) * 3;
        }
        if max_order < 2 {
            return Err(ArchiveError::Invalid("rar4 PPMd block with model order 1"));
        }
        order = Some(max_order as u8);
    }
    let escape = if flags & 0x40 != 0 {
        if reader.pos + 8 > total_bits {
            return Err(truncated);
        }
        reader.bits(8) as u8
    } else {
        2
    };
    Ok(PpmdBlockHeader {
        reset,
        order,
        memory_bytes,
        escape,
    })
}

/// Carry-less range decoder over a packed slice. `pos` is the
/// next byte to shift into `code`; the model stage reads symbols
/// through `threshold`/`decode`/`decode_bit` exactly as the
/// encoder wrote them.
struct PpmdRangeDecoder<'a> {
    data: &'a [u8],
    pos: usize,
    low: u32,
    code: u32,
    range: u32,
}

impl<'a> PpmdRangeDecoder<'a> {
    /// Start at byte `pos`, loading the 4-byte code register.
    fn new(data: &'a [u8], pos: usize) -> Result<Self> {
        if pos + 4 > data.len() {
            return Err(ArchiveError::Invalid(
                "rar4 truncated data in PPMd range decoder",
            ));
        }
        let code = u32::from_be_bytes([data[pos], data[pos + 1], data[pos + 2], data[pos + 3]]);
        Ok(Self {
            data,
            pos: pos + 4,
            low: 0,
            code,
            range: 0xffff_ffff,
        })
    }

    fn normalize(&mut self) -> Result<()> {
        loop {
            if self.range == 0 {
                return Err(ArchiveError::Invalid("rar4 PPMd range coder underflow"));
            }
            if self.low ^ self.low.wrapping_add(self.range) < 1 << 24 {
                // Top byte of the interval is settled: shift it out.
            } else if self.range < 0x8000 {
                // Unsettled but narrow: clamp to the next 0x8000
                // boundary so no carry can reach emitted bytes.
                self.range = self.low.wrapping_neg() & 0x7fff;
                if self.range == 0 {
                    return Err(ArchiveError::Invalid("rar4 PPMd range coder underflow"));
                }
            } else {
                return Ok(());
            }
            let byte = *self.data.get(self.pos).ok_or(ArchiveError::Invalid(
                "rar4 truncated data in PPMd range decoder",
            ))?;
            self.pos += 1;
            self.code = (self.code << 8) | u32::from(byte);
            self.range <<= 8;
            self.low <<= 8;
        }
    }

    /// Scale `range` to a model total and return where the code
    /// falls in it; the caller picks the symbol whose
    /// [start, start + size) contains the threshold, then calls
    /// `decode(start, size)`.
    fn threshold(&mut self, total: u32) -> u32 {
        self.range /= total;
        self.code.wrapping_sub(self.low) / self.range
    }

    fn decode(&mut self, start: u32, size: u32) -> Result<()> {
        self.low = self.low.wrapping_add(start.wrapping_mul(self.range));
        self.range = self.range.wrapping_mul(size);
        self.normalize()
    }

    /// Decode one binary decision whose outcome-0 probability is
    /// `prob0` on the 2^14 scale. Returns true for outcome 1
    /// (in PPMd terms: the single-symbol context escaped).
    fn decode_bit(&mut self, prob0: u32) -> Result<bool> {
        let bound = (self.range >> 14) * prob0;
        let bit = self.code.wrapping_sub(self.low) >= bound;
        if bit {
            self.low = self.low.wrapping_add(bound);
            self.range -= bound;
        } else {
            self.range = bound;
        }
        self.normalize()?;
        Ok(bit)
    }
}

/// One secondary-escape-estimation context. The full model holds
/// a 25 x 16 table of these, indexed by the non-excluded symbol
/// count and context shape; stage 1 lands the cell arithmetic.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct PpmdSee {
    summ: u16,
    shift: u8,
    count: u8,
}

impl PpmdSee {
    /// Initial cell for table row `index` (0..25).
    fn new(index: u32) -> Self {
        Self {
            summ: ((5 * index + 10) << 3) as u16,
            shift: 3,
            count: 4,
        }
    }

    /// Escape frequency estimate; consumes it from the sum, as
    /// the encoder's identical computation does. The `r == 0`
    /// bump keeps a drained cell's escape at 1, never 0.
    fn escape_freq(&mut self) -> u32 {
        let r = u32::from(self.summ >> self.shift);
        self.summ -= r as u16;
        r + u32::from(r == 0)
    }

    /// Age the cell after a symbol is found through it: the sum
    /// doubles (and the shift grows) on a lengthening period,
    /// up to shift 7.
    fn update(&mut self) {
        if self.shift < 7 {
            self.count -= 1;
            if self.count == 0 {
                self.summ <<= 1;
                self.count = 3 << self.shift;
                self.shift += 1;
            }
        }
    }
}

/// Expected escape frequency by the top 4 bits of the binary
/// probability that just escaped (prob >> 10 on the 2^14 scale).
const PPMD_EXP_ESCAPE: [u8; 16] = [25, 14, 9, 7, 5, 5, 4, 4, 4, 3, 3, 3, 2, 2, 2, 2];

/// Adapt a binary-context probability (2^14 scale) after its
/// outcome: toward the outcome by the PPMd mean step. `escaped`
/// is outcome 1 (the context's one symbol was not the byte).
fn ppmd_bin_prob_update(prob: u16, escaped: bool) -> u16 {
    let mean = (u32::from(prob) + 32) >> 7;
    if escaped {
        (u32::from(prob) - mean) as u16
    } else {
        (u32::from(prob) + 128 - mean) as u16
    }
}

// ---------- PPMd variant H, stage 2: context model ----------
//
// The model is Shkarin's variant H as Pavlov's public-domain
// Ppmd7 restates it, written here from those rules (no UnRAR
// source). Layout is part of the format: the encoder's model
// lives in one block of the declared size, text growing up from
// the start, state blocks allocated upward and contexts downward
// from the end, through a unit sub-allocator (12-byte units,
// free lists by size class, adjacent free blocks glued when the
// gap runs out). When text meets the units or allocation fails,
// the model restarts empty -- at exactly the symbol the
// encoder's did, which is why offsets, not just statistics,
// must match. The backing store here is sparse (16 KiB pages
// made on first write) so a header declaring 256 MiB does not
// allocate 256 MiB for a short file; every offset and restart
// point is the declared layout's.
//
// A context is 12 bytes in that block: symbol count, frequency
// sum (including the escape share), state-list offset, suffix
// context offset (the context without its oldest byte). A
// one-symbol context keeps its state inline where the sum and
// list offset would be. A state is 6 bytes: symbol, frequency
// (1..=124, 128 in a binary context), successor -- either the
// longer context this symbol leads to, or a text offset while
// that context is still to be created.

const PPMD_UNIT: u32 = 12;
const PPMD_MAX_FREQ: u32 = 124;
const PPMD_NUM_INDEXES: usize = 38;
const PPMD_INIT_BIN_ESC: [u32; 8] = [
    0x3cdd, 0x1f3f, 0x59bf, 0x48f3, 0x64a1, 0x5abc, 0x6632, 0x6051,
];

struct PpmdModel {
    size: u32,
    align: u32,
    pages: Vec<Option<Box<[u8; 1 << 14]>>>,
    text: u32,
    units_start: u32,
    lo_unit: u32,
    hi_unit: u32,
    top: u32,
    glue_count: u32,
    free_list: [u32; PPMD_NUM_INDEXES],
    indx2units: [u8; PPMD_NUM_INDEXES],
    units2indx: [u8; 128],
    ns2indx: [u8; 256],
    ns2bsindx: [u8; 256],
    hb2flag: [u8; 256],
    see: [[PpmdSee; 16]; 25],
    dummy_see: PpmdSee,
    bin_summ: [[u16; 64]; 128],
    min_context: u32,
    max_context: u32,
    found_state: u32,
    order_fall: u32,
    init_esc: u32,
    prev_success: u32,
    max_order: u32,
    hi_bits_flag: u32,
    run_length: i32,
    init_rl: i32,
}

impl PpmdModel {
    fn new(size: u32, order: u32) -> Self {
        let align = 4 - (size & 3);
        let total = (align + size + PPMD_UNIT) as usize;
        let mut model = Self {
            size,
            align,
            pages: (0..total.div_ceil(1 << 14)).map(|_| None).collect(),
            text: 0,
            units_start: 0,
            lo_unit: 0,
            hi_unit: 0,
            top: 0,
            glue_count: 0,
            free_list: [0; PPMD_NUM_INDEXES],
            indx2units: [0; PPMD_NUM_INDEXES],
            units2indx: [0; 128],
            ns2indx: [0; 256],
            ns2bsindx: [0; 256],
            hb2flag: [0; 256],
            see: [[PpmdSee {
                summ: 0,
                shift: 3,
                count: 4,
            }; 16]; 25],
            dummy_see: PpmdSee {
                summ: 0,
                shift: 7,
                count: 64,
            },
            bin_summ: [[0; 64]; 128],
            min_context: 0,
            max_context: 0,
            found_state: 0,
            order_fall: 0,
            init_esc: 0,
            prev_success: 0,
            max_order: order,
            hi_bits_flag: 0,
            run_length: 0,
            init_rl: 0,
        };
        // Size classes: 1,2,3,4 units four times over in steps
        // of 1..4, then 4-unit steps to 128.
        let mut k = 0usize;
        for index in 0..PPMD_NUM_INDEXES {
            let step = if index < 12 { index / 4 + 1 } else { 4 };
            for _ in 0..step {
                model.units2indx[k] = index as u8;
                k += 1;
            }
            model.indx2units[index] = k as u8;
        }
        model.ns2bsindx[1] = 2;
        for slot in &mut model.ns2bsindx[2..11] {
            *slot = 4;
        }
        for slot in &mut model.ns2bsindx[11..] {
            *slot = 6;
        }
        for i in 0..3 {
            model.ns2indx[i] = i as u8;
        }
        let (mut m, mut left) = (3u8, 1i32);
        for slot in &mut model.ns2indx[3..] {
            *slot = m;
            left -= 1;
            if left == 0 {
                m += 1;
                left = i32::from(m) - 2;
            }
        }
        for slot in &mut model.hb2flag[0x40..] {
            *slot = 8;
        }
        model.restart();
        model
    }

    // Sparse backing store. Out-of-range reads return 0 and
    // writes are dropped: offsets come only from the allocator
    // and from fields this code wrote, so reaching either means
    // a corrupt stream has already diverged, and the decode
    // bounds checks name it Invalid rather than panicking.
    fn byte(&self, at: u32) -> u8 {
        match self.pages.get((at >> 14) as usize) {
            Some(Some(page)) => page[(at & 0x3fff) as usize],
            _ => 0,
        }
    }
    fn set_byte(&mut self, at: u32, value: u8) {
        if let Some(slot) = self.pages.get_mut((at >> 14) as usize) {
            let page = slot.get_or_insert_with(|| Box::new([0; 1 << 14]));
            page[(at & 0x3fff) as usize] = value;
        }
    }
    fn u16_at(&self, at: u32) -> u32 {
        u32::from(self.byte(at)) | (u32::from(self.byte(at + 1)) << 8)
    }
    fn put16(&mut self, at: u32, value: u32) {
        self.set_byte(at, value as u8);
        self.set_byte(at + 1, (value >> 8) as u8);
    }
    fn u32_at(&self, at: u32) -> u32 {
        self.u16_at(at) | (self.u16_at(at + 2) << 16)
    }
    fn put32(&mut self, at: u32, value: u32) {
        self.put16(at, value);
        self.put16(at + 2, value >> 16);
    }
    fn num_stats(&self, ctx: u32) -> u32 {
        self.u16_at(ctx)
    }
    fn set_num_stats(&mut self, ctx: u32, value: u32) {
        self.put16(ctx, value);
    }
    fn summ_freq(&self, ctx: u32) -> u32 {
        self.u16_at(ctx + 2)
    }
    fn set_summ_freq(&mut self, ctx: u32, value: u32) {
        self.put16(ctx + 2, value);
    }
    fn stats(&self, ctx: u32) -> u32 {
        self.u32_at(ctx + 4)
    }
    fn set_stats(&mut self, ctx: u32, value: u32) {
        self.put32(ctx + 4, value);
    }
    fn suffix(&self, ctx: u32) -> u32 {
        self.u32_at(ctx + 8)
    }
    fn set_suffix(&mut self, ctx: u32, value: u32) {
        self.put32(ctx + 8, value);
    }
    fn symbol(&self, state: u32) -> u8 {
        self.byte(state)
    }
    fn freq(&self, state: u32) -> u32 {
        u32::from(self.byte(state + 1))
    }
    fn set_freq(&mut self, state: u32, value: u32) {
        self.set_byte(state + 1, value as u8);
    }
    fn successor(&self, state: u32) -> u32 {
        self.u32_at(state + 2)
    }
    fn set_successor(&mut self, state: u32, value: u32) {
        self.put32(state + 2, value);
    }
    fn copy_state(&mut self, to: u32, from: u32) {
        for i in 0..6 {
            let value = self.byte(from + i);
            self.set_byte(to + i, value);
        }
    }
    fn swap_states(&mut self, a: u32, b: u32) {
        for i in 0..6 {
            let (x, y) = (self.byte(a + i), self.byte(b + i));
            self.set_byte(a + i, y);
            self.set_byte(b + i, x);
        }
    }
    fn index_of(&self, units: u32) -> usize {
        self.units2indx[(units - 1) as usize] as usize
    }
    fn units_of(&self, index: usize) -> u32 {
        u32::from(self.indx2units[index])
    }

    // ---- sub-allocator ----
    fn insert_node(&mut self, node: u32, index: usize) {
        let head = self.free_list[index];
        self.put32(node, head);
        self.free_list[index] = node;
    }
    fn remove_node(&mut self, index: usize) -> u32 {
        let node = self.free_list[index];
        self.free_list[index] = self.u32_at(node);
        node
    }
    fn split_block(&mut self, mut block: u32, old_index: usize, new_index: usize) {
        let count = self.units_of(old_index) - self.units_of(new_index);
        block += self.units_of(new_index) * PPMD_UNIT;
        let mut index = self.index_of(count);
        if self.units_of(index) != count {
            index -= 1;
            let k = self.units_of(index);
            self.insert_node(block + k * PPMD_UNIT, (count - k - 1) as usize);
        }
        self.insert_node(block, index);
    }
    /// Join adjacent free blocks. Free blocks are threaded
    /// through a sentinel unit above the model block; a stamp
    /// of 0 in the first word marks a free block (a live
    /// context's symbol count is never 0).
    fn glue_free_blocks(&mut self) {
        let head = self.top;
        let mut n = head;
        self.glue_count = 255;
        for index in 0..PPMD_NUM_INDEXES {
            let nu = self.units_of(index);
            let mut next = self.free_list[index];
            self.free_list[index] = 0;
            while next != 0 {
                let node = next;
                self.put32(node + 4, n);
                self.put32(n + 8, next);
                n = next;
                next = self.u32_at(node);
                self.put16(node, 0);
                self.put16(node + 2, nu);
            }
        }
        self.put16(head, 1);
        self.put32(head + 4, n);
        self.put32(n + 8, head);
        if self.lo_unit != self.hi_unit {
            self.put16(self.lo_unit, 1);
        }
        while n != head {
            let node = n;
            let mut nu = self.u16_at(node + 2);
            loop {
                let node2 = node + nu * PPMD_UNIT;
                nu += self.u16_at(node2 + 2);
                if self.u16_at(node2) != 0 || nu >= 0x1_0000 {
                    break;
                }
                let (prev, next) = (self.u32_at(node2 + 8), self.u32_at(node2 + 4));
                self.put32(prev + 4, next);
                self.put32(next + 8, prev);
                self.put16(node + 2, nu);
            }
            n = self.u32_at(node + 4);
        }
        n = self.u32_at(head + 4);
        while n != head {
            let mut node = n;
            let next = self.u32_at(node + 4);
            let mut nu = self.u16_at(node + 2);
            while nu > 128 {
                self.insert_node(node, PPMD_NUM_INDEXES - 1);
                nu -= 128;
                node += 128 * PPMD_UNIT;
            }
            let mut index = self.index_of(nu);
            if self.units_of(index) != nu {
                index -= 1;
                let k = self.units_of(index);
                self.insert_node(node + k * PPMD_UNIT, (nu - k - 1) as usize);
            }
            self.insert_node(node, index);
            n = next;
        }
    }
    /// Allocate when the free list and the unit gap are empty;
    /// 0 when the model memory is out (the caller restarts).
    fn alloc_units_rare(&mut self, index: usize) -> u32 {
        if self.glue_count == 0 {
            self.glue_free_blocks();
            if self.free_list[index] != 0 {
                return self.remove_node(index);
            }
        }
        let mut at = index;
        loop {
            at += 1;
            if at == PPMD_NUM_INDEXES {
                let bytes = self.units_of(index) * PPMD_UNIT;
                self.glue_count -= 1;
                if self.units_start - self.text > bytes {
                    self.units_start -= bytes;
                    return self.units_start;
                }
                return 0;
            }
            if self.free_list[at] != 0 {
                break;
            }
        }
        let block = self.remove_node(at);
        self.split_block(block, at, index);
        block
    }
    fn alloc_units(&mut self, index: usize) -> u32 {
        if self.free_list[index] != 0 {
            return self.remove_node(index);
        }
        let bytes = self.units_of(index) * PPMD_UNIT;
        if bytes <= self.hi_unit - self.lo_unit {
            let block = self.lo_unit;
            self.lo_unit += bytes;
            return block;
        }
        self.alloc_units_rare(index)
    }
    fn shrink_units(&mut self, old: u32, old_nu: u32, new_nu: u32) -> u32 {
        let (i0, i1) = (self.index_of(old_nu), self.index_of(new_nu));
        if i0 == i1 {
            return old;
        }
        if self.free_list[i1] != 0 {
            let block = self.remove_node(i1);
            for i in 0..new_nu * PPMD_UNIT {
                let value = self.byte(old + i);
                self.set_byte(block + i, value);
            }
            self.insert_node(old, i0);
            return block;
        }
        self.split_block(old, i0, i1);
        old
    }

    /// Empty the model: a root context holding all 256 symbols
    /// at frequency 1. Units take seven eighths of the declared
    /// memory from its end down; text takes the rest. The
    /// expected-escape seed and high-bits flag carry over a
    /// restart, as in the reference model.
    fn restart(&mut self) {
        self.free_list = [0; PPMD_NUM_INDEXES];
        self.text = self.align;
        let units = self.size / 8 / PPMD_UNIT * 7 * PPMD_UNIT;
        self.lo_unit = self.align + self.size - units;
        self.hi_unit = self.align + self.size;
        self.top = self.hi_unit;
        self.units_start = self.lo_unit;
        self.glue_count = 0;
        self.order_fall = self.max_order;
        self.init_rl = -(self.max_order.min(12) as i32) - 1;
        self.run_length = self.init_rl;
        self.prev_success = 0;
        self.hi_unit -= PPMD_UNIT;
        self.min_context = self.hi_unit;
        self.max_context = self.hi_unit;
        self.set_suffix(self.min_context, 0);
        self.set_num_stats(self.min_context, 256);
        self.set_summ_freq(self.min_context, 257);
        self.found_state = self.lo_unit;
        self.set_stats(self.min_context, self.lo_unit);
        for i in 0..256u32 {
            let state = self.lo_unit + i * 6;
            self.set_byte(state, i as u8);
            self.set_byte(state + 1, 1);
            self.set_successor(state, 0);
        }
        self.lo_unit += 128 * PPMD_UNIT;
        for index in 0..128usize {
            for k in 0..8usize {
                let value = ((1 << 14) - PPMD_INIT_BIN_ESC[k] / (index as u32 + 2)) as u16;
                for m in (0..64).step_by(8) {
                    self.bin_summ[index][k + m] = value;
                }
            }
        }
        for (index, row) in self.see.iter_mut().enumerate() {
            for cell in row.iter_mut() {
                *cell = PpmdSee::new(index as u32);
            }
        }
    }

    /// Find a symbol's state in a context. The reference model
    /// searches without a bound: when a successor already
    /// points at a context, the byte read as the following
    /// symbol is that context's symbol-count low byte, which
    /// need not be in the list, and the search runs into the
    /// adjacent model memory -- deterministic because the
    /// layout and contents match the encoder's exactly; the
    /// scan stops at the top of the model block.
    fn find_state(&self, context: u32, symbol: u8) -> Option<u32> {
        // Page-wise scan: a valid search can run from the state
        // blocks through the (zero) gap to the contexts at the
        // top of the model, and must find the same state the
        // encoder's scan found.
        let start = self.stats(context);
        let mut state = start;
        while state < self.top {
            let page_index = (state >> 14) as usize;
            let page_end = ((page_index as u32 + 1) << 14).min(self.top);
            match self.pages.get(page_index) {
                Some(Some(page)) => {
                    let mut at = state;
                    while at < page_end {
                        if page[(at & 0x3fff) as usize] == symbol {
                            return Some(at);
                        }
                        at += 6;
                    }
                    state = at;
                }
                _ => {
                    if symbol == 0 {
                        return Some(state);
                    }
                    // Skip the zero page, keeping the 6-byte stride.
                    let skip = page_end - state;
                    state += skip.div_ceil(6) * 6;
                }
            }
        }
        None
    }

    /// Create the successor contexts the found state leads to,
    /// walking suffixes until a state whose successor is not
    /// the shared text branch. 0 when memory is out.
    fn create_successors(&mut self, skip: bool) -> u32 {
        let mut context = self.min_context;
        let up_branch = self.successor(self.found_state);
        if up_branch == 0 {
            return 0;
        }
        let mut states: Vec<u32> = Vec::new();
        if !skip {
            states.push(self.found_state);
        }
        let symbol = self.symbol(self.found_state);
        while self.suffix(context) != 0 {
            context = self.suffix(context);
            let state = if self.num_stats(context) != 1 {
                match self.find_state(context, symbol) {
                    Some(state) => state,
                    None => return 0,
                }
            } else {
                context + 2
            };
            if self.successor(state) != up_branch {
                context = self.successor(state);
                if states.is_empty() {
                    return context;
                }
                break;
            }
            states.push(state);
            if states.len() > 64 {
                return 0;
            }
        }
        let up_symbol = self.byte(up_branch);
        let up_freq = if self.num_stats(context) == 1 {
            self.freq(context + 2)
        } else {
            let state = match self.find_state(context, up_symbol) {
                Some(state) => state,
                None => return 0,
            };
            let cf = self.freq(state).saturating_sub(1);
            let s0 = self
                .summ_freq(context)
                .saturating_sub(self.num_stats(context) + cf);
            if s0 == 0 {
                // Only reachable on a diverged corrupt stream
                // (the searched state lies past the list); the
                // reference model divides by zero here.
                1
            } else if 2 * cf <= s0 {
                if 5 * cf > s0 {
                    2
                } else {
                    1
                }
            } else {
                1 + (2 * cf + 3 * s0 - 1) / (2 * s0)
            }
        };
        while let Some(state) = states.pop() {
            let child = if self.hi_unit != self.lo_unit {
                self.hi_unit -= PPMD_UNIT;
                self.hi_unit
            } else if self.free_list[0] != 0 {
                self.remove_node(0)
            } else {
                let child = self.alloc_units_rare(0);
                if child == 0 {
                    return 0;
                }
                child
            };
            self.set_num_stats(child, 1);
            let one = child + 2;
            self.set_byte(one, up_symbol);
            self.set_byte(one + 1, up_freq as u8);
            self.set_successor(one, up_branch + 1);
            self.set_suffix(child, context);
            self.set_successor(state, child);
            context = child;
        }
        context
    }

    /// Learn the found symbol in every context above the one it
    /// was found in (they escaped, so they lack it), then move
    /// to the successor context. Memory exhaustion restarts.
    fn update_model(&mut self) {
        let found = self.found_state;
        let symbol = self.symbol(found);
        let found_freq = self.freq(found);
        let mut f_successor = self.successor(found);
        if found_freq < PPMD_MAX_FREQ / 4 && self.suffix(self.min_context) != 0 {
            let context = self.suffix(self.min_context);
            if self.num_stats(context) == 1 {
                let state = context + 2;
                if self.freq(state) < 32 {
                    self.set_freq(state, self.freq(state) + 1);
                }
            } else {
                let mut state = self.stats(context);
                if self.symbol(state) != symbol {
                    if let Some(found_state) = self.find_state(context, symbol) {
                        state = found_state;
                        if self.freq(state) >= self.freq(state - 6) {
                            self.swap_states(state, state - 6);
                            state -= 6;
                        }
                    }
                }
                if self.freq(state) < PPMD_MAX_FREQ - 9 {
                    self.set_freq(state, self.freq(state) + 2);
                    let summ = self.summ_freq(context) + 2;
                    self.set_summ_freq(context, summ);
                }
            }
        }
        if self.order_fall == 0 {
            self.min_context = self.create_successors(true);
            self.max_context = self.min_context;
            if self.min_context == 0 {
                self.restart();
                return;
            }
            let min_context = self.min_context;
            self.set_successor(self.found_state, min_context);
            return;
        }
        self.set_byte(self.text, symbol);
        self.text += 1;
        let mut successor = self.text;
        if self.text >= self.units_start {
            self.restart();
            return;
        }
        if f_successor != 0 {
            if f_successor <= successor {
                let created = self.create_successors(false);
                if created == 0 {
                    self.restart();
                    return;
                }
                f_successor = created;
            }
            self.order_fall -= 1;
            if self.order_fall == 0 {
                successor = f_successor;
                if self.max_context != self.min_context {
                    self.text -= 1;
                }
            }
        } else {
            self.set_successor(self.found_state, successor);
            f_successor = self.min_context;
        }
        let ns = self.num_stats(self.min_context);
        let s0 = self
            .summ_freq(self.min_context)
            .saturating_sub(ns + found_freq.saturating_sub(1));
        let mut context = self.max_context;
        let mut steps = 0;
        while context != self.min_context {
            steps += 1;
            if steps > 256 || context == 0 {
                self.restart();
                return;
            }
            let ns1 = self.num_stats(context);
            if ns1 != 1 {
                if ns1 % 2 == 0 {
                    let old_nu = ns1 / 2;
                    let index = self.index_of(old_nu);
                    if index != self.index_of(old_nu + 1) {
                        let block = self.alloc_units(index + 1);
                        if block == 0 {
                            self.restart();
                            return;
                        }
                        let old = self.stats(context);
                        for i in 0..old_nu * PPMD_UNIT {
                            let value = self.byte(old + i);
                            self.set_byte(block + i, value);
                        }
                        self.insert_node(old, index);
                        self.set_stats(context, block);
                    }
                }
                let mut summ = self.summ_freq(context);
                if 2 * ns1 < ns {
                    summ += 1;
                }
                if 4 * ns1 <= ns && self.summ_freq(context) <= 8 * ns1 {
                    summ += 2;
                }
                self.set_summ_freq(context, summ);
            } else {
                let state = self.alloc_units(0);
                if state == 0 {
                    self.restart();
                    return;
                }
                self.copy_state(state, context + 2);
                self.set_stats(context, state);
                let freq = self.freq(state);
                let freq = if freq < PPMD_MAX_FREQ / 4 - 1 {
                    freq << 1
                } else {
                    PPMD_MAX_FREQ - 4
                };
                self.set_freq(state, freq);
                let summ = freq + self.init_esc + u32::from(ns > 3);
                self.set_summ_freq(context, summ);
            }
            let cf_raw = 2 * found_freq * (self.summ_freq(context) + 6);
            let sf = s0 + self.summ_freq(context);
            let cf = if cf_raw < 6 * sf {
                let value = 1 + u32::from(cf_raw > sf) + u32::from(cf_raw >= 4 * sf);
                let summ = self.summ_freq(context) + 3;
                self.set_summ_freq(context, summ);
                value
            } else {
                let value = 4 + [9, 12, 15]
                    .iter()
                    .filter(|&&times| cf_raw >= times * sf)
                    .count() as u32;
                let summ = self.summ_freq(context) + value;
                self.set_summ_freq(context, summ);
                value
            };
            let state = self.stats(context) + ns1 * 6;
            self.set_successor(state, successor);
            self.set_byte(state, symbol);
            self.set_byte(state + 1, cf as u8);
            self.set_num_stats(context, ns1 + 1);
            context = self.suffix(context);
        }
        self.min_context = f_successor;
        self.max_context = f_successor;
    }

    /// Halve the found context's frequencies (the found state
    /// first, re-sorted), dropping states that reach 0 below
    /// the highest order; a context left with one symbol goes
    /// back to inline binary form.
    fn rescale(&mut self) {
        let context = self.min_context;
        let stats = self.stats(context);
        let mut state = self.found_state;
        let held: [u8; 6] = std::array::from_fn(|i| self.byte(state + i as u32));
        while state != stats {
            self.copy_state(state, state - 6);
            state -= 6;
        }
        for (i, value) in held.iter().enumerate() {
            self.set_byte(state + i as u32, *value);
        }
        let mut esc_freq = self.summ_freq(context) - self.freq(state);
        let adder = u32::from(self.order_fall != 0);
        self.set_freq(state, (self.freq(state) + 4 + adder) >> 1);
        let mut sum_freq = self.freq(state);
        let mut count = self.num_stats(context) - 1;
        while count > 0 {
            count -= 1;
            state += 6;
            esc_freq -= self.freq(state);
            self.set_freq(state, (self.freq(state) + adder) >> 1);
            sum_freq += self.freq(state);
            if self.freq(state) > self.freq(state - 6) {
                let held: [u8; 6] = std::array::from_fn(|i| self.byte(state + i as u32));
                let mut moved = state;
                loop {
                    self.copy_state(moved, moved - 6);
                    moved -= 6;
                    if moved == stats || u32::from(held[1]) <= self.freq(moved - 6) {
                        break;
                    }
                }
                for (i, value) in held.iter().enumerate() {
                    self.set_byte(moved + i as u32, *value);
                }
            }
        }
        if self.freq(state) == 0 {
            let num_stats = self.num_stats(context);
            let mut zeros = 0;
            loop {
                zeros += 1;
                state -= 6;
                if self.freq(state) != 0 {
                    break;
                }
            }
            esc_freq += zeros;
            self.set_num_stats(context, num_stats - zeros);
            if self.num_stats(context) == 1 {
                let mut held: [u8; 6] = std::array::from_fn(|i| self.byte(stats + i as u32));
                loop {
                    held[1] -= held[1] >> 1;
                    esc_freq >>= 1;
                    if esc_freq <= 1 {
                        break;
                    }
                }
                self.insert_node(stats, self.index_of((num_stats + 1) >> 1));
                self.found_state = context + 2;
                for (i, value) in held.iter().enumerate() {
                    self.set_byte(self.found_state + i as u32, *value);
                }
                return;
            }
            let (n0, n1) = ((num_stats + 1) >> 1, (self.num_stats(context) + 1) >> 1);
            if n0 != n1 {
                let shrunk = self.shrink_units(stats, n0, n1);
                self.set_stats(context, shrunk);
            }
        }
        self.set_summ_freq(context, sum_freq + esc_freq - (esc_freq >> 1));
        self.found_state = self.stats(context);
    }

    /// Escape frequency for the current context after
    /// `num_masked` symbols were excluded above it, with the
    /// SEE cell it came from (`None` = the dummy cell used at
    /// the 256-symbol root, escape frequency 1).
    fn make_esc_freq(&mut self, num_masked: u32) -> (Option<(usize, usize)>, u32) {
        let context = self.min_context;
        let num_stats = self.num_stats(context);
        if num_stats == 256 {
            return (None, 1);
        }
        let non_masked = num_stats - num_masked;
        let suffix = self.suffix(context);
        let suffix_stats = if suffix == 0 {
            256
        } else {
            self.num_stats(suffix)
        };
        let mut index = 0usize;
        if non_masked + num_stats < suffix_stats {
            index += 1;
        }
        if self.summ_freq(context) < 11 * num_stats {
            index += 2;
        }
        if num_masked > non_masked {
            index += 4;
        }
        index += self.hi_bits_flag as usize;
        let row = self.ns2indx[(non_masked - 1) as usize] as usize;
        let freq = self.see[row][index].escape_freq();
        (Some((row, index)), freq)
    }

    fn update1_0(&mut self) {
        let freq = self.freq(self.found_state) + 4;
        self.set_freq(self.found_state, freq);
        let summ = self.summ_freq(self.min_context) + 4;
        self.set_summ_freq(self.min_context, summ);
        if freq > PPMD_MAX_FREQ {
            self.rescale();
        }
        self.prev_success = 1;
        self.run_length += 1;
        self.update_model();
    }
    fn update1(&mut self) {
        let state = self.found_state;
        let freq = self.freq(state) + 4;
        self.set_freq(state, freq);
        let summ = self.summ_freq(self.min_context) + 4;
        self.set_summ_freq(self.min_context, summ);
        if freq > PPMD_MAX_FREQ {
            self.rescale();
        } else if freq > self.freq(state - 6) {
            self.swap_states(state, state - 6);
            self.found_state = state - 6;
        }
        self.run_length = self.init_rl;
        self.update_model();
    }
    fn update_bin(&mut self) {
        if self.freq(self.found_state) < 128 {
            let freq = self.freq(self.found_state) + 1;
            self.set_freq(self.found_state, freq);
        }
        self.prev_success = 1;
        self.run_length += 1;
        self.update_model();
    }
    fn update2(&mut self) {
        let freq = self.freq(self.found_state) + 4;
        self.set_freq(self.found_state, freq);
        let summ = self.summ_freq(self.min_context) + 4;
        self.set_summ_freq(self.min_context, summ);
        if freq > PPMD_MAX_FREQ {
            self.rescale();
        }
        self.run_length = self.init_rl;
        self.update_model();
    }

    /// Decode one symbol. `Ok(None)` is an escape from the
    /// root context, which no RAR stream may contain.
    fn decode_symbol(&mut self, rc: &mut PpmdRangeDecoder) -> Result<Option<u8>> {
        let invalid = ArchiveError::Invalid("rar4 PPMd symbol out of range");
        let mut masked = [false; 256];
        let mut num_masked;
        if self.num_stats(self.min_context) != 1 {
            let context = self.min_context;
            let num_stats = self.num_stats(context);
            let summ = self.summ_freq(context);
            if !(2..=256).contains(&num_stats) || summ == 0 {
                return Err(invalid);
            }
            let stats = self.stats(context);
            let count = rc.threshold(summ);
            if count >= summ {
                return Err(invalid);
            }
            let mut start = 0;
            let mut found = None;
            for i in 0..num_stats {
                let state = stats + i * 6;
                let freq = self.freq(state);
                if count < start + freq {
                    found = Some((state, start, freq, i));
                    break;
                }
                start += freq;
            }
            match found {
                Some((state, start, freq, 0)) => {
                    rc.decode(start, freq)?;
                    self.found_state = state;
                    let symbol = self.symbol(state);
                    self.update1_0();
                    return Ok(Some(symbol));
                }
                Some((state, start, freq, _)) => {
                    rc.decode(start, freq)?;
                    self.prev_success = 0;
                    self.found_state = state;
                    let symbol = self.symbol(state);
                    self.update1();
                    return Ok(Some(symbol));
                }
                None => {
                    // The escape share is the remainder of the
                    // frequency sum.
                    rc.decode(start, summ - start)?;
                    self.prev_success = 0;
                    for i in 0..num_stats {
                        masked[self.symbol(stats + i * 6) as usize] = true;
                    }
                    num_masked = num_stats;
                }
            }
        } else {
            let context = self.min_context;
            let one = context + 2;
            let freq = self.freq(one);
            if freq == 0 || freq > 128 {
                return Err(invalid);
            }
            self.hi_bits_flag = u32::from(self.hb2flag[self.symbol(self.found_state) as usize]);
            let suffix = self.suffix(context);
            let suffix_stats = if suffix == 0 {
                256
            } else {
                self.num_stats(suffix)
            };
            if suffix_stats == 0 {
                return Err(invalid);
            }
            let column = self.prev_success as usize
                + self.ns2bsindx[(suffix_stats - 1) as usize] as usize
                + self.hi_bits_flag as usize
                + 2 * self.hb2flag[self.symbol(one) as usize] as usize
                + ((self.run_length >> 26) & 0x20) as usize;
            let prob = self.bin_summ[(freq - 1) as usize][column];
            if !rc.decode_bit(u32::from(prob))? {
                self.bin_summ[(freq - 1) as usize][column] = ppmd_bin_prob_update(prob, false);
                self.found_state = one;
                let symbol = self.symbol(one);
                self.update_bin();
                return Ok(Some(symbol));
            }
            let prob = ppmd_bin_prob_update(prob, true);
            self.bin_summ[(freq - 1) as usize][column] = prob;
            self.init_esc = u32::from(PPMD_EXP_ESCAPE[(prob >> 10) as usize]);
            masked[self.symbol(one) as usize] = true;
            self.prev_success = 0;
            num_masked = 1;
        }
        // Escape: fall to shorter contexts, excluding every
        // symbol a longer context already ruled out, until one
        // yields the symbol or the root itself escapes.
        loop {
            loop {
                self.order_fall += 1;
                if self.suffix(self.min_context) == 0 {
                    return Ok(None);
                }
                self.min_context = self.suffix(self.min_context);
                if self.num_stats(self.min_context) != num_masked {
                    break;
                }
            }
            let context = self.min_context;
            let num_stats = self.num_stats(context);
            if !(2..=256).contains(&num_stats) || num_stats <= num_masked {
                return Err(invalid);
            }
            let (see, esc_freq) = self.make_esc_freq(num_masked);
            let stats = self.stats(context);
            let mut sum = 0;
            for i in 0..num_stats {
                let state = stats + i * 6;
                if !masked[self.symbol(state) as usize] {
                    sum += self.freq(state);
                }
            }
            let count = rc.threshold(sum + esc_freq);
            if count >= sum + esc_freq {
                return Err(invalid);
            }
            if count < sum {
                let mut start = 0;
                let mut found = None;
                for i in 0..num_stats {
                    let state = stats + i * 6;
                    if masked[self.symbol(state) as usize] {
                        continue;
                    }
                    let freq = self.freq(state);
                    if count < start + freq {
                        found = Some((state, start, freq));
                        break;
                    }
                    start += freq;
                }
                let (state, start, freq) = found.ok_or(invalid)?;
                rc.decode(start, freq)?;
                match see {
                    Some((row, index)) => self.see[row][index].update(),
                    None => self.dummy_see.update(),
                }
                self.found_state = state;
                let symbol = self.symbol(state);
                self.update2();
                return Ok(Some(symbol));
            }
            rc.decode(sum, esc_freq)?;
            match see {
                Some((row, index)) => {
                    self.see[row][index].summ = self.see[row][index]
                        .summ
                        .wrapping_add((sum + esc_freq) as u16);
                }
                None => {
                    self.dummy_see.summ = self.dummy_see.summ.wrapping_add((sum + esc_freq) as u16);
                }
            }
            for i in 0..num_stats {
                masked[self.symbol(stats + i * 6) as usize] = true;
            }
            num_masked = num_stats;
        }
    }
}

const RAR4_MAIN: usize = 299;
const RAR4_OFFSET: usize = 60;
const RAR4_LOW_OFFSET: usize = 17;
const RAR4_LENGTH: usize = 28;
const RAR4_TABLE_SIZE: usize = RAR4_MAIN + RAR4_OFFSET + RAR4_LOW_OFFSET + RAR4_LENGTH;

/// Length-slot bases/extra bits, shared by long matches
/// (length = base + 3 + extra) and repeat-distance matches
/// (length = base + 2 + extra, via the length table).
const RAR4_LENGTH_BASES: [usize; RAR4_LENGTH] = [
    0, 1, 2, 3, 4, 5, 6, 7, 8, 10, 12, 14, 16, 20, 24, 28, 32, 40, 48, 56, 64, 80, 96, 112, 128,
    160, 192, 224,
];
const RAR4_LENGTH_BITS: [u32; RAR4_LENGTH] = [
    0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5,
];
/// Distance-slot bases (distance = base + 1 + extra).
const RAR4_OFFSET_BASES: [usize; RAR4_OFFSET] = [
    0, 1, 2, 3, 4, 6, 8, 12, 16, 24, 32, 48, 64, 96, 128, 192, 256, 384, 512, 768, 1024, 1536,
    2048, 3072, 4096, 6144, 8192, 12288, 16384, 24576, 32768, 49152, 65536, 98304, 131072, 196608,
    262144, 327680, 393216, 458752, 524288, 589824, 655360, 720896, 786432, 851968, 917504, 983040,
    1048576, 1310720, 1572864, 1835008, 2097152, 2359296, 2621440, 2883584, 3145728, 3407872,
    3670016, 3932160,
];
const RAR4_OFFSET_BITS: [u32; RAR4_OFFSET] = [
    0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13,
    13, 14, 14, 15, 15, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 18, 18, 18, 18, 18,
    18, 18, 18, 18, 18, 18, 18,
];
/// Short matches (symbols 263-270): length 2, distance =
/// base + 1 + extra.
const RAR4_SHORT_BASES: [usize; 8] = [0, 4, 8, 16, 32, 64, 128, 192];
const RAR4_SHORT_BITS: [u32; 8] = [2, 2, 3, 4, 5, 6, 6, 6];

#[derive(Clone)]
struct Rar4Tables {
    main: Huffman,
    offset: Huffman,
    low_offset: Huffman,
    length: Huffman,
}

enum Rar4Block {
    Lz(Rar4Tables),
    Ppmd(PpmdBlockHeader),
}

/// Parse one block header at a byte boundary: either PPMd
/// (model order/memory/escape) or LZ Huffman tables, updating
/// `length_table` in place for the latter (it is the delta base
/// when the block's keep-table flag is set, and is zeroed first
/// when it is not). Leaves `reader` at the first command bit
/// (LZ) or at the range-coded symbol stream (PPMd).
fn parse_rar4_block(
    reader: &mut BitReader,
    length_table: &mut [u8; RAR4_TABLE_SIZE],
) -> Result<Rar4Block> {
    let total_bits = reader.data.len() * 8;
    // Blocks start byte-aligned; the previous block's last byte
    // is padded.
    reader.pos = reader.pos.div_ceil(8) * 8;
    if reader.pos >= total_bits {
        return Err(ArchiveError::Invalid(
            "rar4 truncated data in huffman tables",
        ));
    }
    if reader.bits(1) != 0 {
        return Ok(Rar4Block::Ppmd(parse_ppmd_block_header(reader)?));
    }
    if reader.bits(1) == 0 {
        length_table.fill(0);
    }
    // Bit-length alphabet: 20 nibble-coded lengths, 15 escapes
    // to a literal 15 (followed by 0) or a zero run (followed
    // by n > 0, meaning n + 2 zeroes), as in RAR5.
    let mut bit_lengths = [0u8; HUFF_BC];
    let mut w = 0;
    while w < HUFF_BC {
        if reader.pos + 4 > total_bits {
            return Err(ArchiveError::Invalid(
                "rar4 truncated data in huffman tables",
            ));
        }
        let value = reader.bits(4) as u8;
        if value == 15 {
            if reader.pos + 4 > total_bits {
                return Err(ArchiveError::Invalid(
                    "rar4 truncated data in huffman tables",
                ));
            }
            let next = reader.bits(4) as u8;
            if next == 0 {
                bit_lengths[w] = 15;
                w += 1;
            } else {
                for _ in 0..(next as usize + 2) {
                    if w < HUFF_BC {
                        bit_lengths[w] = 0;
                        w += 1;
                    }
                }
            }
        } else {
            bit_lengths[w] = value;
            w += 1;
        }
    }
    let bit_length_table = Huffman::new(&bit_lengths)?;

    // The 404 code lengths, Huffman-coded with run symbols:
    // 0-15 = delta against the kept length (mod 16), 16 = repeat
    // previous length 3 + 3 bits, 17 = repeat previous 11 + 7
    // bits, 18 = zero 3 + 3 bits, 19 = zero 11 + 7 bits. Runs
    // may overrun the table end and are truncated there.
    let mut i = 0;
    while i < RAR4_TABLE_SIZE {
        if reader.pos >= total_bits {
            return Err(ArchiveError::Invalid(
                "rar4 truncated data in huffman tables",
            ));
        }
        let num = bit_length_table.decode(reader)?;
        if reader.pos > total_bits {
            return Err(ArchiveError::Invalid(
                "rar4 truncated data in huffman tables",
            ));
        }
        match num {
            0..=15 => {
                length_table[i] = length_table[i].wrapping_add(num as u8) & 0x0f;
                i += 1;
            }
            16..=19 => {
                let count = if num % 2 == 0 {
                    3 + reader.bits(3) as usize
                } else {
                    11 + reader.bits(7) as usize
                };
                if reader.pos > total_bits {
                    return Err(ArchiveError::Invalid(
                        "rar4 truncated data in huffman tables",
                    ));
                }
                if num < 18 {
                    if i == 0 {
                        return Err(ArchiveError::Invalid(
                            "rar4 huffman table repeat with no previous length",
                        ));
                    }
                    let prev = length_table[i - 1];
                    for _ in 0..count {
                        if i < RAR4_TABLE_SIZE {
                            length_table[i] = prev;
                            i += 1;
                        }
                    }
                } else {
                    for _ in 0..count {
                        if i < RAR4_TABLE_SIZE {
                            length_table[i] = 0;
                            i += 1;
                        }
                    }
                }
            }
            _ => {
                return Err(ArchiveError::Invalid(
                    "rar4 huffman table symbol out of range",
                ))
            }
        }
    }
    let mut at = 0;
    let mut take = |n: usize| -> Result<Huffman> {
        let table = Huffman::new(&length_table[at..at + n])?;
        at += n;
        Ok(table)
    };
    Ok(Rar4Block::Lz(Rar4Tables {
        main: take(RAR4_MAIN)?,
        offset: take(RAR4_OFFSET)?,
        low_offset: take(RAR4_LOW_OFFSET)?,
        length: take(RAR4_LENGTH)?,
    }))
}

/// Decoder state a solid RAR4 entry inherits from the entries
/// before it: Huffman tables and their delta base (the next
/// file may carry no tables at all when the previous file's
/// end marker says so, or delta-coded tables against these),
/// the distance cache, the last match and the low-offset
/// repeat state. The dictionary window itself travels
/// separately in [`SolidChain`].
struct Rar4State {
    tables: Option<Rar4Tables>,
    length_table: [u8; RAR4_TABLE_SIZE],
    dist_cache: [usize; 4],
    last_len: usize,
    last_dist: usize,
    last_low_offset: usize,
    low_offset_repeats: usize,
    /// PPMd context model and escape symbol, continued by a
    /// non-reset PPMd block in a later solid file (only the
    /// range coder restarts, from that file's packed bytes).
    ppmd_model: Option<Box<PpmdModel>>,
    ppmd_escape: u8,
    /// VM programs declared so far in this solid chain (a
    /// later filter command may reuse one by number), and the
    /// most recently used program index.
    vm_programs: Vec<VmProgram>,
    vm_last_program: usize,
    /// VM filters declared in an earlier solid entry whose
    /// block lies wholly in a later entry, with `start`
    /// relative to the next entry's first byte.
    vm_pending: Vec<VmFilter>,
    /// A VM filter whose block starts in the previous solid
    /// entry and ends in the next one. The previous entry is
    /// buffered provisionally until the next entry supplies
    /// the rest of the block; only then is it CRC-verified
    /// and returned/written.
    vm_overlap: Option<VmOverlap>,
    /// Previous entries finalized by an overlap resolution
    /// during the current entry, awaiting collection by the
    /// read-context/session layer that buffered them.
    vm_resolved: Vec<VmResolved>,
    /// The next entry's stream starts with a block header
    /// (true initially, after a PPMd file, and whenever the
    /// previous LZ file's end marker promised new tables;
    /// false when it said the tables carry over, so LZ
    /// commands start immediately).
    need_tables: bool,
}

impl Default for Rar4State {
    fn default() -> Self {
        Self {
            tables: None,
            length_table: [0; RAR4_TABLE_SIZE],
            dist_cache: [0; 4],
            last_len: 0,
            last_dist: 0,
            last_low_offset: 0,
            low_offset_repeats: 0,
            ppmd_model: None,
            ppmd_escape: 2,
            vm_programs: Vec::new(),
            vm_last_program: 0,
            vm_pending: Vec::new(),
            vm_overlap: None,
            vm_resolved: Vec::new(),
            need_tables: true,
        }
    }
}

/// One RAR4 VM program declared in the stream, identified by
/// the standard-filter fingerprint (code length in the high
/// word, CRC-32 of the code bytes in the low word) exactly as
/// libarchive's BSD RAR reader identifies them. The standard
/// programs run natively; a custom program's bytecode (after
/// its XOR checksum byte) and user global area are retained
/// so the bounded interpreter subset can run it and a reused
/// program keeps its static state.
#[derive(Clone)]
struct VmProgram {
    fingerprint: u64,
    old_block_length: u32,
    usage_count: u32,
    code: Vec<u8>,
    global: Vec<u8>,
}

/// A declared VM filter over this entry's output: `start`/`len`
/// address the entry's unfiltered bytes (matches keep reading
/// those; the transform is applied to a copy at the end, in
/// declaration order, so chained filters see earlier output).
/// `code`/`global` snapshot the program for the custom
/// interpreter; `program` indexes the chain's program list so
/// its static global area can be written back after a run.
#[derive(Clone)]
struct VmFilter {
    fingerprint: u64,
    start: usize,
    len: usize,
    registers: [u32; 8],
    code: Vec<u8>,
    global: Vec<u8>,
    program: usize,
}

/// A boundary-overlapping VM filter plus the provisional
/// previous entry it will finalize. `prefix_len` is how many
/// bytes of that entry lie inside the filter block; the rest
/// of the block is the next entry's first bytes. Verification
/// metadata is filled in by the entry decoder, which defers
/// the previous entry's CRC/hash check until resolution.
struct VmOverlap {
    filter: VmFilter,
    entry_bytes: Vec<u8>,
    prefix_len: usize,
    data_crc32: Option<u32>,
    blake2sp: Option<[u8; 32]>,
    encrypted: bool,
}

/// A previous entry finalized by resolving a [`VmOverlap`]
/// during the next entry.
struct VmResolved {
    bytes: Vec<u8>,
    filter_start: usize,
    prefix_len: usize,
    data_crc32: Option<u32>,
    blake2sp: Option<[u8; 32]>,
    encrypted: bool,
}

const VM_FP_DELTA: u64 = 0x1D_0E06_077D;
const VM_FP_E8: u64 = 0x35_AD57_6887;
const VM_FP_E8E9: u64 = 0x39_3CD7_E57E;
const VM_FP_RGB: u64 = 0x95_1C2C_5DC8;
const VM_FP_AUDIO: u64 = 0xD8_BC85_E701;
const VM_FP_ITANIUM: u64 = 0x78_3769_893F;

/// The RAR VM variable-length number: a 2-bit tag selects a
/// 4/8/16/32-bit value (the 8-bit form escapes to a
/// sign-extended 12-bit value below 16).
fn vm_number(reader: &mut BitReader) -> u32 {
    match reader.bits(2) {
        0 => reader.bits(4),
        1 => {
            let val = reader.bits(8);
            if val >= 16 {
                val
            } else {
                0xFFFF_FF00 | (val << 4) | reader.bits(4)
            }
        }
        2 => reader.bits(16),
        _ => reader.bits(32),
    }
}

/// Descriptor length from a VM-filter flags byte's low 3
/// bits, reading the extended forms through `next_byte`.
fn vm_descriptor_length(flags: u8, next_byte: &mut dyn FnMut() -> Result<u8>) -> Result<usize> {
    let length = (flags & 0x07) as usize + 1;
    Ok(if length == 7 {
        next_byte()? as usize + 7
    } else if length == 8 {
        ((next_byte()? as usize) << 8) | next_byte()? as usize
    } else {
        length
    })
}

/// Parse one VM-filter descriptor from the LZ stream (symbol
/// 257: a flags byte whose low 3 bits encode the descriptor
/// length, then that many descriptor bytes, all raw bits).
fn parse_vm_filter(
    reader: &mut BitReader,
    write_pos: usize,
    dict_size: u32,
    state: &mut Rar4State,
) -> Result<VmFilter> {
    let flags = reader.bits(8) as u8;
    let length = vm_descriptor_length(flags, &mut || Ok(reader.bits(8) as u8))?;
    if reader.pos + length * 8 > reader.data.len() * 8 {
        return Err(ArchiveError::Invalid("rar4 VM filter descriptor truncated"));
    }
    let bytes: Vec<u8> = (0..length).map(|_| reader.bits(8) as u8).collect();
    parse_vm_descriptor(flags, &bytes, write_pos, dict_size, state)
}

/// Parse a VM-filter descriptor body (shared by the LZ symbol
/// and the PPMd escape, which carry the same flags byte and
/// descriptor bytes, the latter as PPMd symbols). `write_pos`
/// is this entry's decoded length so far; the filter block
/// starts at `write_pos` plus the descriptor's delta (plus
/// 258 when flag 0x40 is set).
fn parse_vm_descriptor(
    flags: u8,
    bytes: &[u8],
    write_pos: usize,
    dict_size: u32,
    state: &mut Rar4State,
) -> Result<VmFilter> {
    let mut br = BitReader {
        data: bytes,
        pos: 0,
    };
    let total_bits = bytes.len() * 8;
    let mut num = state.vm_last_program;
    if flags & 0x80 != 0 {
        let n = vm_number(&mut br);
        if n == 0 {
            // Program list reset; the new program follows.
            state.vm_programs.clear();
            num = 0;
        } else {
            num = (n - 1) as usize;
        }
        if num > state.vm_programs.len() {
            return Err(ArchiveError::Invalid(
                "rar4 VM filter program number out of range",
            ));
        }
        state.vm_last_program = num;
    }
    if num > state.vm_programs.len() {
        return Err(ArchiveError::Invalid(
            "rar4 VM filter program number out of range",
        ));
    }
    let existing = state.vm_programs.get(num).cloned();
    if let Some(prog) = state.vm_programs.get_mut(num) {
        prog.usage_count += 1;
    }
    let start_delta = vm_number(&mut br) as usize + if flags & 0x40 != 0 { 258 } else { 0 };
    let start = write_pos
        .checked_add(start_delta)
        .ok_or(ArchiveError::Invalid("rar4 VM filter offset overflow"))?;
    let block_length = if flags & 0x20 != 0 {
        vm_number(&mut br)
    } else {
        existing.as_ref().map(|p| p.old_block_length).unwrap_or(0)
    };
    if dict_size != 0 && block_length > dict_size {
        return Err(ArchiveError::Invalid(
            "rar4 VM filter block exceeds the dictionary size",
        ));
    }
    let mut registers = [0u32; 8];
    registers[3] = 0x3C000; // system global address
    registers[4] = block_length;
    registers[5] = existing.as_ref().map(|p| p.usage_count + 1).unwrap_or(0);
    registers[7] = 0x40000; // VM memory size
    if flags & 0x10 != 0 {
        let mask = br.bits(7);
        for (i, reg) in registers.iter_mut().take(7).enumerate() {
            if mask & (1 << i) != 0 {
                *reg = vm_number(&mut br);
            }
        }
    }
    let (fingerprint, code) = match &existing {
        Some(prog) => (prog.fingerprint, prog.code.clone()),
        None => {
            let code_len = vm_number(&mut br) as usize;
            if code_len == 0 || code_len > 0x10000 {
                return Err(ArchiveError::Invalid("rar4 VM filter code size"));
            }
            let mut code = Vec::with_capacity(code_len);
            for _ in 0..code_len {
                code.push(br.bits(8) as u8);
            }
            // First code byte is the XOR checksum of the rest.
            if code[1..].iter().fold(0u8, |a, b| a ^ b) != code[0] {
                return Err(ArchiveError::Invalid(
                    "rar4 VM filter code checksum mismatch",
                ));
            }
            let fingerprint = ((code_len as u64) << 32) | u64::from(crc32(&code));
            state.vm_programs.push(VmProgram {
                fingerprint,
                old_block_length: block_length,
                usage_count: 0,
                code: code[1..].to_vec(),
                global: Vec::new(),
            });
            (fingerprint, code[1..].to_vec())
        }
    };
    if let Some(prog) = state.vm_programs.get_mut(num) {
        prog.old_block_length = block_length;
    }
    let mut global = existing
        .as_ref()
        .map(|p| p.global.clone())
        .unwrap_or_default();
    if flags & 0x08 != 0 {
        // User global data: bounded, carried for the program;
        // the native standard filters do not read it, the
        // custom interpreter places it after the fixed global
        // area and keeps it as the program's static state.
        let global_len = vm_number(&mut br) as usize;
        if global_len > 0x2000 - 0x40 {
            return Err(ArchiveError::Invalid(
                "rar4 VM filter global data too large",
            ));
        }
        global = (0..global_len).map(|_| br.bits(8) as u8).collect();
        if let Some(prog) = state.vm_programs.get_mut(num) {
            prog.global = global.clone();
        }
    }
    if br.pos > total_bits {
        return Err(ArchiveError::Invalid("rar4 VM filter descriptor truncated"));
    }
    Ok(VmFilter {
        fingerprint,
        start,
        len: block_length as usize,
        registers,
        code,
        global,
        program: num,
    })
}

/// One decoded custom VM instruction. Operand encoding follows
/// the published RarVM architecture (rarvmtools documentation):
/// a register operand is `1` + 3-bit register, an immediate is
/// `00` + a [`vm_number`], and a memory operand is `01` then
/// `0` + 3-bit base register (`[reg]`), `11` + number (direct
/// `[#addr]`), or `10` + 3-bit base register + number
/// (`[reg+#disp]`). Jump/call targets are prepared-instruction
/// indices; a target outside the program ends execution, as
/// does falling off the end or a top-level `ret`.
#[derive(Clone, Copy)]
enum VmOperand {
    Reg(u8),
    Imm(u32),
    Mem { base: Option<u8>, disp: u32 },
}

#[derive(Clone, Copy)]
struct VmInstr {
    op: u8,
    byte: bool,
    a: Option<VmOperand>,
    b: Option<VmOperand>,
}

fn vm_operand(reader: &mut BitReader) -> VmOperand {
    if reader.bits(1) == 1 {
        VmOperand::Reg(reader.bits(3) as u8)
    } else if reader.bits(1) == 0 {
        VmOperand::Imm(vm_number(reader))
    } else if reader.bits(1) == 0 {
        VmOperand::Mem {
            base: Some(reader.bits(3) as u8),
            disp: 0,
        }
    } else if reader.bits(1) == 1 {
        VmOperand::Mem {
            base: None,
            disp: vm_number(reader),
        }
    } else {
        let base = reader.bits(3) as u8;
        VmOperand::Mem {
            base: Some(base),
            disp: vm_number(reader),
        }
    }
}

/// Decode a custom program's bytecode (after its XOR checksum
/// byte) into prepared instructions. A trailing partial
/// instruction (byte padding) is dropped; executing into it
/// simply ends the program.
fn vm_decode(code: &[u8]) -> Vec<VmInstr> {
    // Opcode order: mov cmp add sub jz jnz inc dec jmp xor and
    // or test js jns jb jbe ja jae push pop call ret not shl
    // shr sar neg pusha popa pushf popf movzx movsx xchg mul
    // div adc sbb print.
    const BYTE_MODE: [bool; 40] = [
        true, true, true, true, false, false, true, true, false, true, true, true, true, false,
        false, false, false, false, false, false, false, false, false, true, true, true, true,
        true, false, false, false, false, false, false, true, true, true, true, true, false,
    ];
    const TWO_OP: [bool; 40] = [
        true, true, true, true, false, false, false, false, false, true, true, true, true, false,
        false, false, false, false, false, false, false, false, false, false, true, true, true,
        false, false, false, false, false, true, true, true, true, true, true, true, false,
    ];
    const ONE_OP: [bool; 40] = [
        false, false, false, false, true, true, true, true, true, false, false, false, false, true,
        true, true, true, true, true, true, true, true, false, true, false, false, false, true,
        false, false, false, false, false, false, false, false, false, false, false, false,
    ];
    let mut reader = BitReader { data: code, pos: 0 };
    let total_bits = code.len() * 8;
    let mut instrs = Vec::new();
    while reader.pos + 4 <= total_bits {
        let start = reader.pos;
        // Opcodes 0-7: a 0 bit + 3-bit opcode. Opcodes
        // 8-39: a 1 bit + 5-bit (opcode - 8).
        let op = if reader.bits(1) == 0 {
            reader.bits(3) as u8
        } else {
            reader.bits(5) as u8 + 8
        };
        let byte = BYTE_MODE[op as usize] && reader.bits(1) == 1;
        let (a, b) = if TWO_OP[op as usize] {
            let a = vm_operand(&mut reader);
            let b = vm_operand(&mut reader);
            (Some(a), Some(b))
        } else if ONE_OP[op as usize] {
            (Some(vm_operand(&mut reader)), None)
        } else {
            (None, None)
        };
        if reader.pos > total_bits {
            // Padding decoded as a partial instruction.
            let _ = start;
            break;
        }
        instrs.push(VmInstr { op, byte, a, b });
    }
    instrs
}

/// Run a custom VM program over the filter block, in place at
/// VM address 0 of the masked 0x40000-byte address space, with
/// the user global data at 0x3C040 (after the 0x40-byte fixed
/// global area) and the stack growing down from r7. The fixed
/// global area starts with the dynamic-output convention's
/// new-block position (offset 0, initially 0) and size
/// (offset 4, initially the declared block length); a program
/// may relocate and/or resize its output anywhere in VM
/// memory, and the selected block replaces the declared block
/// in the output stream. This is a bounded subset,
/// hand-fixture verified with no WinRAR interop claimed: the
/// `print` opcode, a block over 0x3C000 bytes, and execution
/// past 25,000,000 instructions refuse by name with no partial
/// output. Returns the user global area after execution, so a
/// reused program keeps its static state.
fn run_custom_vm(out: &mut Vec<u8>, raw: &[u8], filter: &VmFilter) -> Result<Vec<u8>> {
    const MEM_SIZE: usize = 0x40000;
    const GLOBAL: usize = 0x3C000;
    const USER_GLOBAL: usize = GLOBAL + 0x40;
    const USER_GLOBAL_LEN: usize = 0x2000 - 0x40;
    let (start, len) = (filter.start, filter.len);
    if len > GLOBAL {
        return Err(ArchiveError::Unsupported(
            "rar4 VM custom program block over 0x3c000 bytes (interpreter subset limit)",
        ));
    }
    if filter.code.is_empty() {
        return Err(ArchiveError::Unsupported(
            "rar4 VM custom program without retained code",
        ));
    }
    let instrs = vm_decode(&filter.code);
    let mut mem = vec![0u8; MEM_SIZE];
    mem[..len].copy_from_slice(&raw[start..start + len]);
    mem[GLOBAL + 4..GLOBAL + 8].copy_from_slice(&(len as u32).to_le_bytes());
    let global_len = filter.global.len().min(USER_GLOBAL_LEN);
    mem[USER_GLOBAL..USER_GLOBAL + global_len].copy_from_slice(&filter.global[..global_len]);
    let mut regs = filter.registers;
    let (mut zf, mut cf, mut sf) = (false, false, false);
    let mut ip = 0usize;
    let mut call_depth = 0usize;
    let mut executed = 0u32;

    fn addr(regs: &[u32; 8], op: VmOperand) -> usize {
        match op {
            VmOperand::Mem { base, disp } => {
                let base = base.map(|r| regs[r as usize]).unwrap_or(0);
                (base.wrapping_add(disp) & 0x3_FFFF) as usize
            }
            _ => 0,
        }
    }
    fn read(mem: &[u8], regs: &[u32; 8], op: VmOperand, byte: bool) -> u32 {
        let value = match op {
            VmOperand::Reg(r) => regs[r as usize],
            VmOperand::Imm(v) => v,
            VmOperand::Mem { .. } => {
                let at = addr(regs, op);
                if byte {
                    u32::from(mem[at])
                } else {
                    u32::from_le_bytes([
                        mem[at],
                        mem[(at + 1) & 0x3_FFFF],
                        mem[(at + 2) & 0x3_FFFF],
                        mem[(at + 3) & 0x3_FFFF],
                    ])
                }
            }
        };
        if byte {
            value & 0xFF
        } else {
            value
        }
    }
    fn write(
        mem: &mut [u8],
        regs: &mut [u32; 8],
        op: VmOperand,
        byte: bool,
        value: u32,
    ) -> Result<()> {
        match op {
            VmOperand::Reg(r) => {
                if byte {
                    regs[r as usize] = (regs[r as usize] & !0xFF) | (value & 0xFF);
                } else {
                    regs[r as usize] = value;
                }
                Ok(())
            }
            VmOperand::Imm(_) => Err(ArchiveError::Invalid(
                "rar4 VM custom program writes an immediate operand",
            )),
            VmOperand::Mem { .. } => {
                let at = addr(regs, op);
                let count = if byte { 1 } else { 4 };
                for i in 0..count {
                    let pos = (at + i) & 0x3_FFFF;
                    mem[pos] = (value >> (8 * i)) as u8;
                }
                Ok(())
            }
        }
    }

    while ip < instrs.len() {
        executed += 1;
        if executed > 25_000_000 {
            return Err(ArchiveError::Unsupported(
                "rar4 VM custom program instruction limit (interpreter subset cap)",
            ));
        }
        let instr = instrs[ip];
        let byte = instr.byte;
        let mask: u32 = if byte { 0xFF } else { 0xFFFF_FFFF };
        let sign: u32 = if byte { 0x80 } else { 0x8000_0000 };
        let set_zs = |value: u32, zf: &mut bool, sf: &mut bool| {
            *zf = value & mask == 0;
            *sf = value & sign != 0;
        };
        let mut next = ip + 1;
        match instr.op {
            // mov
            0 => {
                let value = read(&mem, &regs, instr.b.unwrap(), byte);
                write(&mut mem, &mut regs, instr.a.unwrap(), byte, value)?;
            }
            // cmp / test
            1 | 12 => {
                let a = read(&mem, &regs, instr.a.unwrap(), byte);
                let b = read(&mem, &regs, instr.b.unwrap(), byte);
                if instr.op == 1 {
                    cf = a < b;
                    let value = a.wrapping_sub(b) & mask;
                    set_zs(value, &mut zf, &mut sf);
                } else {
                    cf = false;
                    set_zs(a & b, &mut zf, &mut sf);
                }
            }
            // add / adc / sub / sbb / xor / and / or
            2 | 37 | 3 | 38 | 9 | 10 | 11 => {
                let a = read(&mem, &regs, instr.a.unwrap(), byte);
                let b = read(&mem, &regs, instr.b.unwrap(), byte);
                let value = match instr.op {
                    2 | 37 => {
                        let carry = u32::from(instr.op == 37 && cf);
                        let sum = u64::from(a) + u64::from(b) + u64::from(carry);
                        cf = sum > u64::from(mask);
                        sum as u32 & mask
                    }
                    3 | 38 => {
                        let borrow = u32::from(instr.op == 38 && cf);
                        cf = u64::from(a) < u64::from(b) + u64::from(borrow);
                        a.wrapping_sub(b).wrapping_sub(borrow) & mask
                    }
                    9 => {
                        cf = false;
                        a ^ b
                    }
                    10 => {
                        cf = false;
                        a & b
                    }
                    _ => {
                        cf = false;
                        a | b
                    }
                };
                set_zs(value, &mut zf, &mut sf);
                write(&mut mem, &mut regs, instr.a.unwrap(), byte, value)?;
            }
            // jz jnz jmp js jns jb jbe ja jae
            4 | 5 | 8 | 13 | 14 | 15 | 16 | 17 | 18 => {
                let take = match instr.op {
                    4 => zf,
                    5 => !zf,
                    8 => true,
                    13 => sf,
                    14 => !sf,
                    15 => cf,
                    16 => cf || zf,
                    17 => !cf && !zf,
                    _ => !cf,
                };
                if take {
                    next = read(&mem, &regs, instr.a.unwrap(), false) as usize;
                }
            }
            // inc / dec (carry preserved)
            6 | 7 => {
                let a = read(&mem, &regs, instr.a.unwrap(), byte);
                let value = if instr.op == 6 {
                    a.wrapping_add(1) & mask
                } else {
                    a.wrapping_sub(1) & mask
                };
                set_zs(value, &mut zf, &mut sf);
                write(&mut mem, &mut regs, instr.a.unwrap(), byte, value)?;
            }
            // push
            19 => {
                let value = read(&mem, &regs, instr.a.unwrap(), false);
                regs[7] = regs[7].wrapping_sub(4);
                let at = VmOperand::Mem {
                    base: Some(7),
                    disp: 0,
                };
                write(&mut mem, &mut regs, at, false, value)?;
            }
            // pop
            20 => {
                let at = VmOperand::Mem {
                    base: Some(7),
                    disp: 0,
                };
                let value = read(&mem, &regs, at, false);
                regs[7] = regs[7].wrapping_add(4);
                write(&mut mem, &mut regs, instr.a.unwrap(), false, value)?;
            }
            // call
            21 => {
                let target = read(&mem, &regs, instr.a.unwrap(), false) as usize;
                regs[7] = regs[7].wrapping_sub(4);
                let at = VmOperand::Mem {
                    base: Some(7),
                    disp: 0,
                };
                write(&mut mem, &mut regs, at, false, (ip + 1) as u32)?;
                call_depth += 1;
                next = target;
            }
            // ret
            22 => {
                if call_depth == 0 {
                    break;
                }
                call_depth -= 1;
                let at = VmOperand::Mem {
                    base: Some(7),
                    disp: 0,
                };
                next = read(&mem, &regs, at, false) as usize;
                regs[7] = regs[7].wrapping_add(4);
            }
            // not / neg
            23 | 27 => {
                let a = read(&mem, &regs, instr.a.unwrap(), byte);
                let value = if instr.op == 23 {
                    !a & mask
                } else {
                    cf = a != 0;
                    a.wrapping_neg() & mask
                };
                if instr.op == 27 {
                    set_zs(value, &mut zf, &mut sf);
                }
                write(&mut mem, &mut regs, instr.a.unwrap(), byte, value)?;
            }
            // shl / shr / sar
            24 | 25 | 26 => {
                let a = read(&mem, &regs, instr.a.unwrap(), byte);
                let count = read(&mem, &regs, instr.b.unwrap(), false) & 31;
                if count != 0 {
                    let value = match instr.op {
                        24 => {
                            cf = if byte {
                                count <= 8 && (a >> (8 - count)) & 1 != 0
                            } else {
                                (a >> (32 - count)) & 1 != 0
                            };
                            (a << count) & mask
                        }
                        25 => {
                            cf = (a >> (count - 1)) & 1 != 0;
                            (a >> count) & mask
                        }
                        _ => {
                            cf = (a >> (count - 1)) & 1 != 0;
                            if byte {
                                ((a as u8 as i8) >> count) as u8 as u32
                            } else {
                                ((a as i32) >> count) as u32
                            }
                        }
                    };
                    set_zs(value, &mut zf, &mut sf);
                    write(&mut mem, &mut regs, instr.a.unwrap(), byte, value)?;
                }
            }
            // pusha / popa
            28 => {
                let saved = regs;
                for value in saved {
                    regs[7] = regs[7].wrapping_sub(4);
                    let at = VmOperand::Mem {
                        base: Some(7),
                        disp: 0,
                    };
                    write(&mut mem, &mut regs, at, false, value)?;
                }
            }
            29 => {
                let mut restored = [0u32; 8];
                for slot in restored.iter_mut().rev() {
                    let at = VmOperand::Mem {
                        base: Some(7),
                        disp: 0,
                    };
                    *slot = read(&mem, &regs, at, false);
                    regs[7] = regs[7].wrapping_add(4);
                }
                regs = restored;
            }
            // pushf / popf (x86 flag bit positions)
            30 => {
                let value = u32::from(cf) | (u32::from(zf) << 6) | (u32::from(sf) << 7);
                regs[7] = regs[7].wrapping_sub(4);
                let at = VmOperand::Mem {
                    base: Some(7),
                    disp: 0,
                };
                write(&mut mem, &mut regs, at, false, value)?;
            }
            31 => {
                let at = VmOperand::Mem {
                    base: Some(7),
                    disp: 0,
                };
                let value = read(&mem, &regs, at, false);
                regs[7] = regs[7].wrapping_add(4);
                cf = value & 1 != 0;
                zf = value & 0x40 != 0;
                sf = value & 0x80 != 0;
            }
            // movzx / movsx (byte source, dword destination)
            32 | 33 => {
                let value = read(&mem, &regs, instr.b.unwrap(), true);
                let value = if instr.op == 33 {
                    i32::from(value as u8 as i8) as u32
                } else {
                    value
                };
                write(&mut mem, &mut regs, instr.a.unwrap(), false, value)?;
            }
            // xchg
            34 => {
                let a = read(&mem, &regs, instr.a.unwrap(), byte);
                let b = read(&mem, &regs, instr.b.unwrap(), byte);
                write(&mut mem, &mut regs, instr.a.unwrap(), byte, b)?;
                write(&mut mem, &mut regs, instr.b.unwrap(), byte, a)?;
            }
            // mul / div
            35 | 36 => {
                let a = read(&mem, &regs, instr.a.unwrap(), byte);
                let b = read(&mem, &regs, instr.b.unwrap(), byte);
                let value = if instr.op == 35 {
                    let product = u64::from(a) * u64::from(b);
                    cf = product > u64::from(mask);
                    product as u32 & mask
                } else {
                    if b == 0 {
                        return Err(ArchiveError::Invalid(
                            "rar4 VM custom program divides by zero",
                        ));
                    }
                    cf = false;
                    a / b
                };
                set_zs(value, &mut zf, &mut sf);
                write(&mut mem, &mut regs, instr.a.unwrap(), byte, value)?;
            }
            // print: operand-less debug instruction. The
            // published architecture gives it no effect on
            // registers, flags, memory or filter output, and
            // archive-controlled host output would be unsafe;
            // execute it as a no-op (still instruction-capped).
            39 => {}
            _ => {
                return Err(ArchiveError::Invalid(
                    "rar4 VM custom program opcode out of range",
                ));
            }
        }
        ip = next;
    }
    let new_pos =
        (u32::from_le_bytes(mem[GLOBAL..GLOBAL + 4].try_into().unwrap()) & 0x3_FFFF) as usize;
    let new_size = u32::from_le_bytes(mem[GLOBAL + 4..GLOBAL + 8].try_into().unwrap()) as usize;
    if new_size > MEM_SIZE || new_pos > MEM_SIZE - new_size {
        return Err(ArchiveError::Invalid(
            "rar4 VM custom program dynamic output block out of range",
        ));
    }
    let replacement = mem[new_pos..new_pos + new_size].to_vec();
    out.splice(start..start + len, replacement);
    Ok(mem[USER_GLOBAL..USER_GLOBAL + USER_GLOBAL_LEN].to_vec())
}

/// Apply one VM filter to `out[start..start+len]`,
/// reading the unfiltered `raw` bytes (the same range, before
/// this filter; chained filters pass the previous output as
/// both). Delta/E8/E8E9/RGB/audio/Itanium run natively; a
/// custom program runs through the bounded interpreter
/// subset, whose user global area is returned for write-back
/// to the program list (standard filters return `None`).
fn apply_vm_filter(out: &mut Vec<u8>, raw: &[u8], filter: &VmFilter) -> Result<Option<Vec<u8>>> {
    let (start, len) = (filter.start, filter.len);
    match filter.fingerprint {
        VM_FP_DELTA => {
            let channels = filter.registers[0] as usize;
            if channels == 0 || channels > 32 || len > 0x3C000 / 2 {
                return Err(ArchiveError::Invalid("rar4 VM delta filter parameters"));
            }
            let mut src = start;
            for channel in 0..channels {
                let mut prev = 0u8;
                let mut dest = start + channel;
                while dest < start + len {
                    prev = prev.wrapping_sub(raw[src]);
                    out[dest] = prev;
                    src += 1;
                    dest += channels;
                }
            }
            Ok(None)
        }
        VM_FP_E8 | VM_FP_E8E9 => {
            if len > 0x3C000 || len <= 4 {
                return Err(ArchiveError::Invalid("rar4 VM E8 filter parameters"));
            }
            out[start..start + len].copy_from_slice(&raw[start..start + len]);
            const FILE_SIZE: u32 = 0x100_0000;
            let mut i = 0;
            while i + 4 < len {
                let b = raw[start + i];
                i += 1;
                if b == 0xE8 || (filter.fingerprint == VM_FP_E8E9 && b == 0xE9) {
                    let addr =
                        u32::from_le_bytes(raw[start + i..start + i + 4].try_into().unwrap());
                    let currpos = (start + i) as u32;
                    let fixed = if addr & 0x8000_0000 != 0 {
                        (currpos >= addr.wrapping_neg()).then(|| addr.wrapping_add(FILE_SIZE))
                    } else {
                        (addr < FILE_SIZE).then(|| addr.wrapping_sub(currpos))
                    };
                    if let Some(fixed) = fixed {
                        out[start + i..start + i + 4].copy_from_slice(&fixed.to_le_bytes());
                    }
                    i += 4;
                }
            }
            Ok(None)
        }
        VM_FP_RGB => {
            let stride = filter.registers[0] as usize;
            let byte_offset = filter.registers[1] as usize;
            if len > 0x3C000 / 2 || stride > len || len < 3 || byte_offset > 2 {
                return Err(ArchiveError::Invalid("rar4 VM RGB filter parameters"));
            }
            // Source is grouped by colour channel; prediction
            // from the left and above neighbours (libarchive's
            // execute_filter_rgb, following the format).
            let raw = &raw[start..start + len];
            let mut src = 0usize;
            for channel in 0..3 {
                let mut byte = 0u8;
                let mut j = channel;
                while j < len {
                    if j >= stride {
                        let prev = j - stride;
                        let above = out[start + prev];
                        let above_next = if stride > 3 && prev + 3 < len {
                            out[start + prev + 3]
                        } else {
                            above
                        };
                        let delta1 = (i32::from(above_next) - i32::from(above)).abs();
                        let delta2 = (i32::from(byte) - i32::from(above)).abs();
                        let delta3 = (i32::from(above_next) - i32::from(above) + i32::from(byte)
                            - i32::from(above))
                        .abs();
                        if delta1 > delta2 || delta1 > delta3 {
                            byte = if delta2 <= delta3 { above_next } else { above };
                        }
                    }
                    byte = byte.wrapping_sub(raw[src]);
                    src += 1;
                    out[start + j] = byte;
                    j += 3;
                }
            }
            // Green channel is added back into red and blue.
            let mut i = byte_offset;
            while i + 2 < len {
                let green = out[start + i + 1];
                out[start + i] = out[start + i].wrapping_add(green);
                out[start + i + 2] = out[start + i + 2].wrapping_add(green);
                i += 3;
            }
            Ok(None)
        }
        VM_FP_AUDIO => {
            let channels = filter.registers[0] as usize;
            if channels == 0 || channels > 32 || len > 0x3C000 / 2 {
                return Err(ArchiveError::Invalid("rar4 VM audio filter parameters"));
            }
            // Per-channel adaptive predictor (the standard
            // audio program's published algorithm): source is
            // grouped by channel, destination interleaved.
            let raw = &raw[start..start + len];
            let mut src = 0usize;
            for channel in 0..channels {
                let (mut last_byte, mut last_delta) = (0i32, 0i32);
                let (mut delta, mut weight, mut error) = ([0i32; 3], [0i32; 3], [0i32; 7]);
                let mut count = 0u32;
                let mut dest = channel;
                while dest < len {
                    let d = i32::from(raw[src] as i8);
                    src += 1;
                    delta[2] = delta[1];
                    delta[1] = last_delta - delta[0];
                    delta[0] = last_delta;
                    let pred = ((8 * last_byte
                        + weight[0] * delta[0]
                        + weight[1] * delta[1]
                        + weight[2] * delta[2])
                        >> 3)
                        & 0xFF;
                    let byte = (pred - d) & 0xFF;
                    let pred_error = d << 3;
                    error[0] += pred_error.abs();
                    error[1] += (pred_error - delta[0]).abs();
                    error[2] += (pred_error + delta[0]).abs();
                    error[3] += (pred_error - delta[1]).abs();
                    error[4] += (pred_error + delta[1]).abs();
                    error[5] += (pred_error - delta[2]).abs();
                    error[6] += (pred_error + delta[2]).abs();
                    last_delta = i32::from((byte - last_byte) as i8);
                    last_byte = byte;
                    out[start + dest] = byte as u8;
                    if count & 0x1F == 0 {
                        let mut idx = 0usize;
                        for k in 1..7 {
                            if error[k] < error[idx] {
                                idx = k;
                            }
                        }
                        error = [0; 7];
                        match idx {
                            1 if weight[0] >= -16 => weight[0] -= 1,
                            2 if weight[0] < 16 => weight[0] += 1,
                            3 if weight[1] >= -16 => weight[1] -= 1,
                            4 if weight[1] < 16 => weight[1] += 1,
                            5 if weight[2] >= -16 => weight[2] -= 1,
                            6 if weight[2] < 16 => weight[2] += 1,
                            _ => {}
                        }
                    }
                    count += 1;
                    dest += channels;
                }
            }
            Ok(None)
        }
        VM_FP_ITANIUM => {
            // IA-64 bundle branch translation: each 16-byte
            // bundle carries a 5-bit template and three 41-bit
            // instruction slots. Templates 0x10..=0x1F select
            // which slots may hold a branch (mask table); a
            // branch slot (type field 5) has a 20-bit target
            // offset stored absolute in bundle units, converted
            // back by subtracting the bundle's file position
            // (register 6, in bytes, shifted to bundles, plus
            // the bundle index). The standard program stops
            // 21 bytes before the block end, so a trailing
            // partial bundle (and the last full bundle of a
            // short block) passes through untranslated, and it
            // rejects blocks under 21 bytes or over the VM
            // memory size. Hand-fixture verified; no WinRAR
            // interop is claimed.
            if len < 21 || len > 0x40000 {
                return Err(ArchiveError::Invalid("rar4 VM Itanium filter parameters"));
            }
            out[start..start + len].copy_from_slice(&raw[start..start + len]);
            const SLOT_MASK: [u8; 16] = [4, 4, 6, 6, 0, 0, 7, 7, 4, 4, 0, 0, 4, 4, 0, 0];
            let file_offset = filter.registers[6] >> 4;
            let mut bundle_index = 0u32;
            let mut pos = 0usize;
            while pos + 21 < len {
                let at = start + pos;
                let mut bundle = u128::from_le_bytes(out[at..at + 16].try_into().unwrap());
                let template = (bundle & 0x1F) as i32 - 0x10;
                if template >= 0 {
                    let mask = SLOT_MASK[template as usize];
                    for slot in 0..3usize {
                        if mask & (1 << slot) == 0 {
                            continue;
                        }
                        let slot_start = slot * 41 + 5;
                        let op_type = (bundle >> (slot_start + 37)) & 0xF;
                        if op_type == 5 {
                            let offset = ((bundle >> (slot_start + 13)) & 0xF_FFFF) as u32;
                            let fixed = offset.wrapping_sub(file_offset.wrapping_add(bundle_index))
                                & 0xF_FFFF;
                            bundle &= !(0xF_FFFFu128 << (slot_start + 13));
                            bundle |= u128::from(fixed) << (slot_start + 13);
                        }
                    }
                    out[at..at + 16].copy_from_slice(&bundle.to_le_bytes());
                }
                pos += 16;
                bundle_index += 1;
            }
            Ok(None)
        }
        _ => run_custom_vm(out, raw, filter).map(Some),
    }
}

/// After a dynamic-output filter changed the stream length,
/// later filters declared after its input block address the
/// shifted output; filters overlapping the block keep their
/// declared coordinates.
fn shift_vm_filters(filters: &mut [VmFilter], applied: &VmFilter, delta: isize) {
    if delta == 0 {
        return;
    }
    for filter in filters {
        if filter.start >= applied.start + applied.len {
            filter.start = (filter.start as isize + delta).max(0) as usize;
        }
    }
}

/// Apply pending cross-file VM filters to a stored entry's
/// bytes: filters whose block is wholly inside run in
/// declaration order, filters starting at or after the end
/// carry to the next solid entry, and a block overlapping
/// this entry's end buffers this entry provisionally until
/// the next solid entry completes it.
fn apply_pending_vm_filters(state: &mut Rar4State, plain: &mut Vec<u8>) -> Result<()> {
    if let Some(overlap) = state.vm_overlap.take() {
        let mut combined = overlap.entry_bytes[overlap.filter.start..].to_vec();
        combined.extend_from_slice(plain);
        if overlap.filter.len > combined.len() {
            return Err(ArchiveError::Unsupported(
                "rar4 VM filter block overlaps multiple entry boundaries",
            ));
        }
        let before = combined.len();
        let raw = combined.clone();
        let filter = VmFilter {
            start: 0,
            ..overlap.filter.clone()
        };
        if let Some(global) = apply_vm_filter(&mut combined, &raw, &filter)? {
            if let Some(prog) = state.vm_programs.get_mut(filter.program) {
                prog.global = global;
            }
        }
        if combined.len() < overlap.prefix_len {
            return Err(ArchiveError::Invalid(
                "rar4 VM filter dynamic output does not fill the previous entry",
            ));
        }
        let delta = combined.len() as isize - before as isize;
        let suffix_len = overlap.filter.len - overlap.prefix_len;
        for pending in &mut state.vm_pending {
            if pending.start >= suffix_len {
                pending.start = (pending.start as isize + delta).max(0) as usize;
            }
        }
        let mut resolved = overlap.entry_bytes[..overlap.filter.start].to_vec();
        resolved.extend_from_slice(&combined[..overlap.prefix_len]);
        *plain = combined.split_off(overlap.prefix_len);
        state.vm_resolved.push(VmResolved {
            bytes: resolved,
            filter_start: overlap.filter.start,
            prefix_len: overlap.prefix_len,
            data_crc32: overlap.data_crc32,
            blake2sp: overlap.blake2sp,
            encrypted: overlap.encrypted,
        });
    }
    let mut pending = std::mem::take(&mut state.vm_pending);
    let mut carry = Vec::new();
    while !pending.is_empty() {
        let mut filter = pending.remove(0);
        if filter.start + filter.len <= plain.len() {
            let before = plain.len();
            let raw = plain.to_vec();
            if let Some(global) = apply_vm_filter(plain, &raw, &filter)? {
                if let Some(prog) = state.vm_programs.get_mut(filter.program) {
                    prog.global = global;
                }
            }
            shift_vm_filters(
                &mut pending,
                &filter,
                plain.len() as isize - before as isize,
            );
        } else if filter.start >= plain.len() {
            filter.start -= plain.len();
            carry.push(filter);
        } else {
            if state.vm_overlap.is_some() || !pending.is_empty() {
                return Err(ArchiveError::Unsupported(
                    "rar4 multiple VM filters at an entry boundary",
                ));
            }
            state.vm_overlap = Some(VmOverlap {
                prefix_len: plain.len() - filter.start,
                entry_bytes: plain.clone(),
                filter,
                data_crc32: None,
                blake2sp: None,
                encrypted: false,
            });
        }
    }
    state.vm_pending = carry;
    Ok(())
}

/// Decode a RAR4 unpack-version-29 compressed entry's packed
/// bytes to exactly `expected` bytes for this entry.
/// `dict_size` is the header's dictionary size (0 = no stated
/// limit beyond the format's 4 MiB maximum distance).
/// `window` is the solid dictionary (earlier files' unpacked
/// bytes, empty for a non-solid entry): matches may reach back
/// into it. `state` carries tables/caches and the PPMd model
/// across solid entries and is updated for the next one, even
/// on failure paths the caller must not reuse it (a failed
/// entry fails the whole chain read). Returns only this
/// entry's bytes.
fn decompress_rar4(
    packed: &[u8],
    expected: u64,
    dict_size: u32,
    window: &[u8],
    state: &mut Rar4State,
) -> Result<Vec<u8>> {
    if expected == 0 && state.vm_overlap.is_some() {
        return Err(ArchiveError::Unsupported(
            "rar4 VM filter block overlaps multiple entry boundaries",
        ));
    }
    if expected == 0 && !(state.need_tables && packed.first().is_some_and(|byte| byte & 0x80 != 0))
    {
        // An LZ end marker or padding for an empty file is
        // accepted as empty; a PPMd empty file still has to
        // carry its escape end-of-file marker, checked below.
        // (With carried tables the first byte is command
        // bits, not a block flag.) Chain state is untouched.
        return Ok(Vec::new());
    }
    let total_bits = packed.len() * 8;
    let base = std::cell::Cell::new(window.len());
    let mut out: Vec<u8> = window.to_vec();
    let mut reader = BitReader {
        data: packed,
        pos: 0,
    };
    let mut length_table = state.length_table;
    // Current block: LZ tables, or PPMd (tables None) with the
    // model and range decoder below. The model outlives a
    // block switch and, solid, the file boundary, so a later
    // non-reset PPMd block continues it; a reset block
    // replaces it.
    let mut tables: Option<Rar4Tables>;
    let mut ppmd_model: Option<Box<PpmdModel>> = state.ppmd_model.take();
    let mut ppmd_rc: Option<PpmdRangeDecoder> = None;
    let mut ppmd_escape = state.ppmd_escape;
    macro_rules! set_block {
        ($block:expr) => {
            match $block {
                Rar4Block::Lz(new_tables) => {
                    tables = Some(new_tables);
                    ppmd_rc = None;
                }
                Rar4Block::Ppmd(header) => {
                    if header.reset {
                        ppmd_model = Some(Box::new(PpmdModel::new(
                            header.memory_bytes.unwrap_or(1 << 20),
                            u32::from(header.order.unwrap_or(2)),
                        )));
                    } else if ppmd_model.is_none() {
                        return Err(ArchiveError::Invalid(
                            "rar4 PPMd block continues a model that was never reset",
                        ));
                    }
                    ppmd_escape = header.escape;
                    ppmd_rc = Some(PpmdRangeDecoder::new(packed, reader.pos / 8)?);
                    tables = None;
                }
            }
        };
    }
    if state.need_tables {
        set_block!(parse_rar4_block(&mut reader, &mut length_table)?);
    } else {
        // The previous solid file's end marker said its LZ
        // tables carry over: commands start immediately.
        tables = state.tables.take();
        if tables.is_none() {
            return Err(ArchiveError::Invalid(
                "rar4 solid entry continues tables that were never sent",
            ));
        }
    }
    let mut vm_filters: Vec<VmFilter> = std::mem::take(&mut state.vm_pending);
    let mut overlap = state.vm_overlap.take();
    let mut overlap_applied = false;
    if let Some(overlap) = &overlap {
        if overlap.prefix_len > window.len() {
            return Err(ArchiveError::Unsupported(
                "rar4 VM filter block overlaps an entry boundary outside the dictionary window",
            ));
        }
    }
    let mut dist_cache = state.dist_cache;
    let mut last_len = state.last_len;
    let mut last_dist = state.last_dist;
    let mut last_low_offset = state.last_low_offset;
    let mut low_offset_repeats = state.low_offset_repeats;

    // A declared filter may shrink its input block, so the
    // decoded stream may temporarily exceed the final size by
    // the lengths of filters starting inside this entry.
    let vm_allowance = std::cell::Cell::new(
        vm_filters
            .iter()
            .filter(|f| (f.start as u64) < expected)
            .map(|f| f.len as u64)
            .sum::<u64>()
            + overlap.as_ref().map(|o| o.filter.len as u64).unwrap_or(0),
    );
    let check_room = |out: &Vec<u8>, add: usize| -> Result<()> {
        if (out.len() - base.get()) as u64 + add as u64 > expected + vm_allowance.get() {
            return Err(ArchiveError::Invalid(
                "rar4 decoded data exceeds the unpacked size",
            ));
        }
        Ok(())
    };
    // Emit one match, validating the distance against the bytes
    // decoded so far and the header's dictionary size.
    macro_rules! emit_match {
        ($len:expr, $dist:expr) => {{
            let (len, dist) = ($len, $dist);
            if dict_size != 0 && dist > dict_size as usize {
                return Err(ArchiveError::Invalid(
                    "rar4 match distance exceeds the dictionary size",
                ));
            }
            copy_match(&mut out, len, dist, 0, &check_room)?;
            last_len = len;
            last_dist = dist;
        }};
    }

    if expected == 0 {
        // PPMd empty file: the first symbols must be the escape
        // end-of-file marker.
        let model = ppmd_model.as_mut().expect("PPMd block has a model");
        let rc = ppmd_rc.as_mut().expect("PPMd block has a range decoder");
        let symbol = model.decode_symbol(rc)?;
        let code = if symbol == Some(ppmd_escape) {
            model.decode_symbol(rc)?
        } else {
            None
        };
        if code != Some(2) {
            return Err(ArchiveError::Invalid(
                "rar4 PPMd empty entry without an end-of-file marker",
            ));
        }
        state.ppmd_model = ppmd_model;
        state.ppmd_escape = ppmd_escape;
        state.length_table = length_table;
        state.need_tables = true;
        return Ok(Vec::new());
    }
    loop {
        // Apply each declared VM filter as soon as its block
        // is fully written, so later matches copy filtered
        // bytes exactly as the encoder's dictionary held them.
        // A dynamic-output filter may expand the stream to (or
        // shrink it below) the final size; only then decide
        // whether another symbol is needed.
        if !overlap_applied {
            if let Some(pending) = &overlap {
                let decoded = out.len() - base.get();
                if pending.prefix_len + decoded >= pending.filter.len {
                    let before = out.len();
                    let segment_start = base.get() - pending.prefix_len;
                    let raw = out.clone();
                    let shifted = VmFilter {
                        start: segment_start,
                        ..pending.filter.clone()
                    };
                    if let Some(global) = apply_vm_filter(&mut out, &raw, &shifted)? {
                        if let Some(prog) = state.vm_programs.get_mut(pending.filter.program) {
                            prog.global = global;
                        }
                    }
                    let delta = out.len() as isize - before as isize;
                    // The previous entry's final length is
                    // fixed: its last `prefix_len` bytes are
                    // the first bytes after the filter segment,
                    // however dynamic output resized the block.
                    base.set(segment_start + pending.prefix_len);
                    let suffix_len = pending.filter.len - pending.prefix_len;
                    for filter in &mut vm_filters {
                        if filter.start >= suffix_len {
                            filter.start = (filter.start as isize + delta).max(0) as usize;
                        }
                    }
                    overlap_applied = true;
                    vm_allowance.set(
                        vm_filters
                            .iter()
                            .filter(|f| (f.start as u64) < expected)
                            .map(|f| f.len as u64)
                            .sum(),
                    );
                }
            }
        }
        while vm_filters
            .first()
            .is_some_and(|f| f.start + f.len <= out.len() - base.get())
        {
            let filter = vm_filters.remove(0);
            let before = out.len();
            let raw = out.clone();
            let shifted = VmFilter {
                start: base.get() + filter.start,
                ..filter.clone()
            };
            if let Some(global) = apply_vm_filter(&mut out, &raw, &shifted)? {
                if let Some(prog) = state.vm_programs.get_mut(filter.program) {
                    prog.global = global;
                }
            }
            shift_vm_filters(
                &mut vm_filters,
                &filter,
                out.len() as isize - before as isize,
            );
            vm_allowance.set(
                vm_filters
                    .iter()
                    .filter(|f| (f.start as u64) < expected)
                    .map(|f| f.len as u64)
                    .sum(),
            );
        }
        if ((out.len() - base.get()) as u64) >= expected {
            break;
        }
        if tables.is_none() {
            // PPMd block: symbols are bytes, except the escape
            // symbol, which introduces a control code.
            let model = ppmd_model.as_mut().expect("PPMd block has a model");
            let rc = ppmd_rc.as_mut().expect("PPMd block has a range decoder");
            let symbol = model.decode_symbol(rc)?.ok_or(ArchiveError::Invalid(
                "rar4 PPMd escape from the root context",
            ))?;
            if symbol != ppmd_escape {
                check_room(&out, 1)?;
                out.push(symbol);
                continue;
            }
            let code = model.decode_symbol(rc)?.ok_or(ArchiveError::Invalid(
                "rar4 PPMd escape from the root context",
            ))?;
            match code {
                // New block follows (LZ or PPMd) at the byte the
                // range decoder has reached: its read-ahead is
                // exactly the encoder's flush, so no bytes are
                // pushed back.
                0 => {
                    reader.pos = rc.pos * 8;
                    set_block!(parse_rar4_block(&mut reader, &mut length_table)?);
                }
                // End of file, valid only once every byte is out
                // (the loop condition excludes that here).
                2 => {
                    return Err(ArchiveError::Invalid(
                        "rar4 compressed stream ends before the unpacked size",
                    ));
                }
                // VM filter program carried in the symbol
                // stream: the same flags byte and descriptor
                // bytes as the LZ symbol, each a PPMd symbol
                // (the model updates on every one).
                3 => {
                    let next_symbol =
                        |model: &mut PpmdModel, rc: &mut PpmdRangeDecoder| -> Result<u8> {
                            model.decode_symbol(rc)?.ok_or(ArchiveError::Invalid(
                                "rar4 PPMd VM filter descriptor truncated",
                            ))
                        };
                    let flags = next_symbol(model, rc)?;
                    let length = vm_descriptor_length(flags, &mut || next_symbol(model, rc))?;
                    let mut bytes = Vec::with_capacity(length);
                    for _ in 0..length {
                        bytes.push(next_symbol(model, rc)?);
                    }
                    let write_pos = out.len() - base.get();
                    vm_filters.push(parse_vm_descriptor(
                        flags, &bytes, write_pos, dict_size, state,
                    )?);
                    vm_allowance.set(
                        vm_filters
                            .iter()
                            .filter(|f| (f.start as u64) < expected)
                            .map(|f| f.len as u64)
                            .sum(),
                    );
                }
                // Match: 3 offset bytes big-endian, then a
                // length byte; distance offset+2, length+32.
                4 => {
                    let mut offset = 0usize;
                    for _ in 0..3 {
                        let byte = model.decode_symbol(rc)?.ok_or(ArchiveError::Invalid(
                            "rar4 PPMd escape from the root context",
                        ))?;
                        offset = (offset << 8) | usize::from(byte);
                    }
                    let length = model.decode_symbol(rc)?.ok_or(ArchiveError::Invalid(
                        "rar4 PPMd escape from the root context",
                    ))?;
                    emit_match!(usize::from(length) + 32, offset + 2);
                }
                // Run: distance 1, length byte + 4.
                5 => {
                    let length = model.decode_symbol(rc)?.ok_or(ArchiveError::Invalid(
                        "rar4 PPMd escape from the root context",
                    ))?;
                    emit_match!(usize::from(length) + 4, 1);
                }
                // 1 (and anything above 5) is a literal escape byte.
                _ => {
                    check_room(&out, 1)?;
                    out.push(ppmd_escape);
                }
            }
            continue;
        }
        if reader.pos >= total_bits {
            return Err(ArchiveError::Invalid("rar4 compressed stream truncated"));
        }
        let symbol = tables
            .as_ref()
            .expect("LZ block")
            .main
            .decode(&mut reader)?;
        match symbol {
            0..=255 => {
                check_room(&out, 1)?;
                out.push(symbol as u8);
            }
            256 => {
                // End of block: a 1 bit means a new block (fresh
                // tables, possibly PPMd) follows in this file; a
                // 0 bit ends the file, which is only valid once
                // every unpacked byte has been produced (the
                // loop condition already excludes that here).
                if reader.pos >= total_bits {
                    return Err(ArchiveError::Invalid("rar4 compressed stream truncated"));
                }
                if reader.bits(1) == 0 {
                    return Err(ArchiveError::Invalid(
                        "rar4 compressed stream ends before the unpacked size",
                    ));
                }
                set_block!(parse_rar4_block(&mut reader, &mut length_table)?);
            }
            257 => {
                let write_pos = out.len() - base.get();
                vm_filters.push(parse_vm_filter(&mut reader, write_pos, dict_size, state)?);
                vm_allowance.set(
                    vm_filters
                        .iter()
                        .filter(|f| (f.start as u64) < expected)
                        .map(|f| f.len as u64)
                        .sum(),
                );
            }
            258 => {
                // Repeat the last match; with no last match the
                // symbol is a no-op (as in the reference reader).
                if last_len != 0 {
                    emit_match!(last_len, last_dist);
                }
            }
            259..=262 => {
                let idx = (symbol - 259) as usize;
                let dist = dist_cache[idx];
                let len_slot = tables
                    .as_ref()
                    .expect("LZ block")
                    .length
                    .decode(&mut reader)? as usize;
                let len = RAR4_LENGTH_BASES[len_slot]
                    + 2
                    + reader.bits(RAR4_LENGTH_BITS[len_slot]) as usize;
                for i in (1..=idx).rev() {
                    dist_cache[i] = dist_cache[i - 1];
                }
                dist_cache[0] = dist;
                emit_match!(len, dist);
            }
            263..=270 => {
                let slot = (symbol - 263) as usize;
                let dist = RAR4_SHORT_BASES[slot] + 1 + reader.bits(RAR4_SHORT_BITS[slot]) as usize;
                dist_cache = [dist, dist_cache[0], dist_cache[1], dist_cache[2]];
                emit_match!(2, dist);
            }
            _ => {
                let len_slot = (symbol - 271) as usize;
                let mut len = RAR4_LENGTH_BASES[len_slot]
                    + 3
                    + reader.bits(RAR4_LENGTH_BITS[len_slot]) as usize;
                let dist_slot = tables
                    .as_ref()
                    .expect("LZ block")
                    .offset
                    .decode(&mut reader)? as usize;
                let dist_bits = RAR4_OFFSET_BITS[dist_slot];
                let mut dist = RAR4_OFFSET_BASES[dist_slot] + 1;
                if dist_bits > 0 {
                    if dist_slot > 9 {
                        // High extra bits are raw; the low 4 bits
                        // come through the low-distance table,
                        // whose symbol 16 repeats the previous
                        // low offset for this and the next 15
                        // such matches.
                        if dist_bits > 4 {
                            dist += (reader.bits(dist_bits - 4) as usize) << 4;
                        }
                        if low_offset_repeats > 0 {
                            low_offset_repeats -= 1;
                            dist += last_low_offset;
                        } else {
                            let low = tables
                                .as_ref()
                                .expect("LZ block")
                                .low_offset
                                .decode(&mut reader)?
                                as usize;
                            if low == 16 {
                                low_offset_repeats = 15;
                                dist += last_low_offset;
                            } else {
                                dist += low;
                                last_low_offset = low;
                            }
                        }
                    } else {
                        dist += reader.bits(dist_bits) as usize;
                    }
                }
                if dist >= 0x4_0000 {
                    len += 1;
                }
                if dist >= 0x2000 {
                    len += 1;
                }
                dist_cache = [dist, dist_cache[0], dist_cache[1], dist_cache[2]];
                emit_match!(len, dist);
            }
        }
        if reader.pos > total_bits {
            return Err(ArchiveError::Invalid(
                "rar4 compressed stream overruns the packed data",
            ));
        }
    }
    // The file's end marker, when present, says whether the
    // next solid file carries new tables: symbol 256, a 0 bit
    // (file ends), then a bit that is 1 when new tables follow
    // for the next file and 0 when these tables carry over.
    // A stream that ends without the marker (padding only)
    // leaves the next file to start with its own tables.
    state.need_tables = true;
    if tables.is_none() {
        // PPMd block: consume the encoder's trailing escape
        // pair (end-of-file, or new-block when the next solid
        // file's first block continues the model) so the model
        // updates exactly as the encoder's did.
        let model = ppmd_model.as_mut().expect("PPMd block has a model");
        let rc = ppmd_rc.as_mut().expect("PPMd block has a range decoder");
        let symbol = model.decode_symbol(rc)?;
        let code = if symbol == Some(ppmd_escape) {
            model.decode_symbol(rc)?
        } else {
            None
        };
        if !matches!(code, Some(0) | Some(2)) {
            return Err(ArchiveError::Invalid(
                "rar4 PPMd stream does not end with an escape marker",
            ));
        }
    } else if reader.pos < total_bits {
        if let Ok(256) = tables.as_ref().expect("LZ block").main.decode(&mut reader) {
            if reader.pos < total_bits && reader.bits(1) == 0 && reader.pos < total_bits {
                state.need_tables = reader.bits(1) == 1;
            }
        }
    }
    state.tables = tables;
    state.ppmd_model = ppmd_model;
    state.ppmd_escape = ppmd_escape;
    state.length_table = length_table;
    state.dist_cache = dist_cache;
    state.last_len = last_len;
    state.last_dist = last_dist;
    state.last_low_offset = last_low_offset;
    state.low_offset_repeats = low_offset_repeats;
    if overlap.is_some() && !overlap_applied {
        return Err(ArchiveError::Unsupported(
            "rar4 VM filter block overlaps multiple entry boundaries",
        ));
    }
    let mut file = out.split_off(base.get());
    if let Some(pending) = overlap.take() {
        let segment_start = base.get() - pending.prefix_len;
        if out.len() < segment_start + pending.prefix_len {
            return Err(ArchiveError::Invalid(
                "rar4 VM filter dynamic output does not fill the previous entry",
            ));
        }
        let mut resolved = pending.entry_bytes[..pending.filter.start].to_vec();
        resolved.extend_from_slice(&out[segment_start..segment_start + pending.prefix_len]);
        state.vm_resolved.push(VmResolved {
            bytes: resolved,
            filter_start: pending.filter.start,
            prefix_len: pending.prefix_len,
            data_crc32: pending.data_crc32,
            blake2sp: pending.blake2sp,
            encrypted: pending.encrypted,
        });
    }
    // Filters whose block completed during decode already ran
    // in-stream; any left transform ranges of this entry's
    // output in declaration order. A block lying wholly in a
    // later solid entry carries over as pending (its start
    // rebased to that entry); a block overlapping this
    // entry's end refuses rather than half-applying, since
    // this entry's bytes are CRC-verified and returned before
    // the later bytes exist.
    let mut carry = Vec::new();
    while !vm_filters.is_empty() {
        let mut filter = vm_filters.remove(0);
        if filter.start + filter.len <= file.len() {
            let before = file.len();
            let raw = file.clone();
            if let Some(global) = apply_vm_filter(&mut file, &raw, &filter)? {
                if let Some(prog) = state.vm_programs.get_mut(filter.program) {
                    prog.global = global;
                }
            }
            shift_vm_filters(
                &mut vm_filters,
                &filter,
                file.len() as isize - before as isize,
            );
        } else if filter.start >= file.len() {
            filter.start -= file.len();
            carry.push(filter);
        } else {
            if state.vm_overlap.is_some() || !vm_filters.is_empty() {
                return Err(ArchiveError::Unsupported(
                    "rar4 multiple VM filters at an entry boundary",
                ));
            }
            state.vm_overlap = Some(VmOverlap {
                prefix_len: file.len() - filter.start,
                entry_bytes: file.clone(),
                filter,
                data_crc32: None,
                blake2sp: None,
                encrypted: false,
            });
        }
    }
    state.vm_pending = carry;
    if file.len() as u64 != expected {
        return Err(ArchiveError::Invalid(
            "rar4 decoded data size does not match the unpacked size",
        ));
    }
    Ok(file)
}

/// Standalone decode with an empty window and fresh state
/// (the non-solid shape), for tests.
#[cfg(test)]
fn decompress_rar4_fresh(packed: &[u8], expected: u64, dict_size: u32) -> Result<Vec<u8>> {
    decompress_rar4(packed, expected, dict_size, &[], &mut Rar4State::default())
}

/// Solid-archive decoder chain: the dictionary window
/// (earlier files' unpacked bytes, trimmed to the largest
/// distance a later match may use) plus the per-generation
/// table/cache/model state (RAR5 tables/dist-cache, RAR4
/// tables/caches/PPMd model). A non-solid entry resets the
/// chain; solid entries decode against everything decoded
/// since the last reset, in archive order. Stored entries feed
/// the window too (their bytes are part of the dictionary a
/// later solid match may reach into); directories and links
/// contribute nothing.
#[derive(Default)]
struct SolidChain {
    window: Vec<u8>,
    rar5: Rar5State,
    rar4: Rar4State,
}

impl SolidChain {
    /// Record a successfully decoded (and CRC-verified) entry
    /// in the dictionary window, trimmed to the largest
    /// distance a later match may use.
    fn absorb(&mut self, entry: &RarEntry, plain: &[u8]) {
        let max_window = if entry.is_rar5 {
            // Trim to the header's dictionary size, capped at
            // 64 MiB of retained window (a match reaching
            // further back than that into earlier files is
            // refused as reaching before the decoded data).
            (entry.dict_size as usize).min(64 * 1024 * 1024)
        } else if entry.dict_size != 0 {
            entry.dict_size as usize
        } else {
            4 * 1024 * 1024
        };
        self.window.extend_from_slice(plain);
        if self.window.len() > max_window {
            let excess = self.window.len() - max_window;
            self.window.drain(..excess);
        }
    }
}

/// Fill in verification metadata for a newly buffered
/// boundary-overlapping entry, deferring its CRC/hash check
/// until the next entry resolves it. Returns whether this
/// entry is provisional.
fn defer_vm_overlap(chain: &mut SolidChain, entry: &RarEntry) -> bool {
    if let Some(overlap) = &mut chain.rar4.vm_overlap {
        overlap.data_crc32 = entry.data_crc32;
        overlap.blake2sp = entry.blake2sp;
        overlap.encrypted = entry.encrypted;
        true
    } else {
        false
    }
}

/// Verify entries finalized by an overlap resolution during
/// the current entry and patch the dictionary window's
/// provisional tail with their final bytes. The resolved
/// bytes stay queued for the context/session layer.
fn verify_vm_resolved(chain: &mut SolidChain) -> Result<()> {
    for resolved in &chain.rar4.vm_resolved {
        if let Some(expected) = resolved.data_crc32 {
            let actual = crc32(&resolved.bytes);
            if actual != expected {
                if resolved.encrypted {
                    return Err(ArchiveError::Invalid(
                        "wrong password or corrupt encrypted rar4 entry",
                    ));
                }
                return Err(ArchiveError::CrcMismatch { expected, actual });
            }
        }
        if let Some(expected) = &resolved.blake2sp {
            verify_blake2sp(&resolved.bytes, expected, None).map_err(|e| {
                if resolved.encrypted {
                    ArchiveError::Invalid("wrong password or corrupt encrypted rar4 entry")
                } else {
                    e
                }
            })?;
        }
        if chain.window.len() >= resolved.prefix_len {
            let start = chain.window.len() - resolved.prefix_len;
            chain.window[start..].copy_from_slice(&resolved.bytes[resolved.filter_start..]);
        }
    }
    Ok(())
}

/// Shared read path over an entry's fragments, decoding
/// against (and updating) the solid `chain`; callers reading
/// a solid entry first decode the entries before it in
/// archive order through the same chain (see
/// [`read_entry_in_context`]), while a non-solid entry resets
/// the chain and reads standalone. `volumes` is the byte
/// slice of each volume in set order (a single-element slice
/// for a plain archive). The entry is absorbed into the
/// chain window only after its CRC/hash verifies.
fn decode_entry_with_chain(
    volumes: &[&[u8]],
    entry: &RarEntry,
    password: Option<&[u8]>,
    chain: &mut SolidChain,
    budget_remaining: Option<u64>,
) -> Result<Vec<u8>> {
    // Unknown-size decode cap: during extraction the
    // remaining total/ratio budget binds while decoding,
    // not after up to 1 GiB has materialized.
    let unknown_cap = match budget_remaining {
        Some(remaining) => {
            let limits = ExtractionLimits::default();
            remaining
                .min(
                    limits
                        .ratio_allowance_bytes
                        .max(entry.packed_size.saturating_mul(limits.max_ratio)),
                )
                .min(MAX_UNKNOWN_UNPACKED)
        }
        None => MAX_UNKNOWN_UNPACKED,
    };
    if entry.is_dir {
        return Ok(Vec::new());
    }
    if entry.link_target.is_some() {
        return Err(ArchiveError::Unsupported("rar link entry has no file data"));
    }
    if !entry.solid {
        if !chain.rar4.vm_pending.is_empty() || chain.rar4.vm_overlap.is_some() {
            return Err(ArchiveError::Unsupported(
                "rar4 VM filter block never lands in a later solid entry",
            ));
        }
        *chain = SolidChain::default();
    }
    if entry.is_rar5 && chain.rar4.vm_overlap.is_some() {
        return Err(ArchiveError::Unsupported(
            "rar4 VM filter block overlaps an entry boundary before a RAR5 entry",
        ));
    }
    // Header-detectable refusals a password cannot help with
    // (unknown method/version, malformed/pre-AES/saltless
    // encryption) come before the split check: such a fragment
    // would still refuse in a complete volume set, so name that
    // feature rather than telling the user to open the set. A
    // decryptable encrypted fragment has no such reason and
    // correctly names the split instead.
    if let Some(reason) = entry.unsupported_reason() {
        return Err(ArchiveError::Unsupported(reason));
    }
    if !entry.split_complete {
        return Err(ArchiveError::Unsupported(
            "rar multi-volume entry (split across volumes; open the volume set)",
        ));
    }
    if entry.method != 0 {
        if entry.is_rar5 && entry.algorithm_version != 0 {
            return Err(ArchiveError::Unsupported(
                "rar compression algorithm version (only RAR 5.0 entries can be extracted)",
            ));
        }
        if !entry.is_rar5 && entry.algorithm_version != 29 {
            return Err(ArchiveError::Unsupported(
                "rar4 compression unpack version (only unpack version 29 entries can be extracted)",
            ));
        }
    }
    // Reassemble the packed fragments in volume order (ciphertext
    // for an encrypted entry: CBC chains across the whole entry,
    // however the volumes sliced it). The total allocation is
    // bounded by the supplied volume bytes: every fragment must
    // lie inside its volume.
    let mut bytes = Vec::new();
    for fragment in &entry.fragments {
        let volume = volumes.get(fragment.volume).ok_or_else(|| {
            ArchiveError::MissingVolume(format!(
                "volume {} of the set (not supplied)",
                fragment.volume + 1
            ))
        })?;
        let end = fragment
            .offset
            .checked_add(fragment.len as usize)
            .ok_or(ArchiveError::Invalid("rar data area overflow"))?;
        let slice = volume
            .get(fragment.offset..end)
            .ok_or(ArchiveError::Invalid("rar data area truncated"))?;
        bytes.extend_from_slice(slice);
    }
    if bytes.len() as u64 != entry.packed_size {
        return Err(ArchiveError::Invalid(
            "rar entry fragment sizes do not add up",
        ));
    }
    if entry.encrypted {
        if !entry.is_rar5 {
            // RAR4 AES-128 entry: stored (unpack version 29+) or
            // compressed unpack version 29 (checked above),
            // decrypt-then-unpack for the latter.
            if entry.algorithm_version < 29 {
                return Err(ArchiveError::Unsupported(
                    "rar4 encrypted entry (pre-AES cipher generation)",
                ));
            }
            let Some(salt) = entry.salt else {
                return Err(ArchiveError::Unsupported(
                    "rar4 encrypted entry without a salt",
                ));
            };
            let password = password.ok_or(ArchiveError::Unsupported(
                "rar4 encrypted entry (password required)",
            ))?;
            if entry.method == 0
                && ((bytes.len() as u64) < entry.size || bytes.len() as u64 >= entry.size + 16)
            {
                return Err(ArchiveError::Invalid(
                    "rar4 encrypted stored entry packed/unpacked size mismatch",
                ));
            }
            let decrypted = rar4_decrypt(password, &salt, &bytes)?;
            let mut plain = if entry.method == 0 {
                let mut plain = decrypted;
                plain.truncate(entry.size as usize);
                plain
            } else {
                // The decrypted bytes are the compressed stream
                // plus up to 15 bytes of CBC padding, which the
                // unpacker never reads (it stops at the unpacked
                // size). No password-check value exists, so an
                // unpack failure is wrong-password-or-corrupt;
                // A VM-filter refusal stays Unsupported.
                decompress_rar4(
                    &decrypted,
                    entry.size,
                    entry.dict_size,
                    &chain.window,
                    &mut chain.rar4,
                )
                .map_err(|e| match e {
                    ArchiveError::Invalid(_) => {
                        ArchiveError::Invalid("wrong password or corrupt encrypted rar4 entry")
                    }
                    other => other,
                })?
            };
            if entry.method == 0 {
                apply_pending_vm_filters(&mut chain.rar4, &mut plain)?;
                if plain.len() as u64 != entry.size {
                    return Err(ArchiveError::Invalid(
                        "rar4 stored entry size does not match the unpacked size after VM filters",
                    ));
                }
            }
            verify_vm_resolved(chain)?;
            let deferred = defer_vm_overlap(chain, entry);
            if !deferred {
                if let Some(expected) = entry.data_crc32 {
                    if crc32(&plain) != expected {
                        // No password-check value in RAR4: a CRC
                        // failure after decryption is a wrong
                        // password or corruption, never data.
                        return Err(ArchiveError::Invalid(
                            "wrong password or corrupt encrypted rar4 entry",
                        ));
                    }
                }
            }
            chain.absorb(entry, &plain);
            return Ok(plain);
        }
        // Encrypted RAR5 entry (stored, or
        // algorithm-version-0 compressed, solid included):
        // AES-256 only; a malformed
        // record has no parsed encryption record to decrypt with.
        let Some(encryption) = &entry.encryption else {
            return Err(ArchiveError::Unsupported(
                "rar encrypted file (decryption not supported for this format)",
            ));
        };
        if encryption.version != 0 {
            return Err(ArchiveError::Unsupported(
                "rar5 file encryption version (only AES-256 version 0 is supported)",
            ));
        }
        if entry.unknown_size {
            return Err(ArchiveError::Unsupported(
                "rar encrypted entry with unknown unpacked size",
            ));
        }
        let password = password.ok_or(ArchiveError::Unsupported(
            "rar5 encrypted entry (password required)",
        ))?;
        if entry.method == 0
            && (entry.packed_size < entry.size || entry.packed_size >= entry.size + 16)
        {
            return Err(ArchiveError::Invalid(
                "rar encrypted entry packed size is not the padded unpacked size",
            ));
        }
        let keys = derive_rar5_keys(password, &encryption.salt, encryption.kdf_count)?;
        verify_rar5_check_value(&keys, encryption.check_value.as_ref(), "entry")?;
        // Non-final split fragments hash their packed (ciphertext)
        // bytes; verify before decrypting so a corrupt volume is
        // named as such. A tweaked mismatch with no password
        // check value may just be a wrong password.
        verify_packed_fragments(
            entry,
            &bytes,
            encryption.tweaked_checksums.then_some(&keys.hash_key),
        )
        .map_err(|e| match e {
            ArchiveError::HashMismatch { .. }
                if encryption.tweaked_checksums && encryption.check_value.is_none() =>
            {
                ArchiveError::Invalid("wrong password or corrupt rar encrypted entry")
            }
            other => other,
        })?;
        let decrypted = aes256_cbc_decrypt(&keys.key, &encryption.iv, &bytes)?;
        let plain = if entry.method == 0 {
            let mut plain = decrypted;
            plain.truncate(entry.size as usize);
            plain
        } else {
            // Decrypt-then-unpack: the plaintext is the
            // compressed stream plus at most 15 bytes of CBC
            // padding after its last block. With no password
            // check value, an unpack failure is how a wrong
            // password surfaces; with one, the password is proven
            // and the stream itself is corrupt, so keep the
            // specific error.
            decompress_rar5(
                &decrypted,
                Some(entry.size),
                15,
                entry.dict_size,
                &chain.window,
                &mut chain.rar5,
                unknown_cap,
            )
            .map_err(|e| match e {
                ArchiveError::Invalid(_) if encryption.check_value.is_none() => {
                    ArchiveError::Invalid("wrong password or corrupt rar encrypted entry")
                }
                other => other,
            })?
        };
        if let Some(expected) = entry.data_crc32 {
            let plain_crc = crc32(&plain);
            let actual = if encryption.tweaked_checksums {
                tweaked_crc32(plain_crc, &keys.hash_key)
            } else {
                plain_crc
            };
            if actual != expected {
                // With no password check value, a CRC failure is how
                // a wrong password surfaces; say so instead of
                // returning garbage or a bare CRC mismatch.
                if encryption.check_value.is_none() {
                    return Err(ArchiveError::Invalid(
                        "wrong password or corrupt rar encrypted entry",
                    ));
                }
                return Err(ArchiveError::CrcMismatch { expected, actual });
            }
        }
        if let Some(expected) = &entry.blake2sp {
            verify_blake2sp(
                &plain,
                expected,
                encryption.tweaked_checksums.then_some(&keys.hash_key),
            )
            .map_err(|e| match e {
                ArchiveError::HashMismatch { .. } if encryption.check_value.is_none() => {
                    ArchiveError::Invalid("wrong password or corrupt rar encrypted entry")
                }
                other => other,
            })?;
        }
        chain.absorb(entry, &plain);
        return Ok(plain);
    }
    // Non-final split fragments hash their packed bytes; verify
    // before decoding so a corrupt volume is named as such.
    verify_packed_fragments(entry, &bytes, None)?;
    let mut bytes = if entry.method == 0 {
        if !entry.unknown_size && bytes.len() as u64 != entry.size {
            return Err(ArchiveError::Invalid(
                "rar stored entry packed/unpacked size mismatch",
            ));
        }
        bytes
    } else if entry.is_rar5 {
        decompress_rar5(
            &bytes,
            if entry.unknown_size {
                None
            } else {
                Some(entry.size)
            },
            0,
            entry.dict_size,
            &chain.window,
            &mut chain.rar5,
            unknown_cap,
        )?
    } else {
        decompress_rar4(
            &bytes,
            entry.size,
            entry.dict_size,
            &chain.window,
            &mut chain.rar4,
        )?
    };
    if entry.method == 0 && !entry.is_rar5 {
        apply_pending_vm_filters(&mut chain.rar4, &mut bytes)?;
        if !entry.unknown_size && bytes.len() as u64 != entry.size {
            return Err(ArchiveError::Invalid(
                "rar4 stored entry size does not match the unpacked size after VM filters",
            ));
        }
    }
    verify_vm_resolved(chain)?;
    let deferred = defer_vm_overlap(chain, entry);
    if !deferred {
        if let Some(expected) = entry.data_crc32 {
            let actual = crc32(&bytes);
            if actual != expected {
                return Err(ArchiveError::CrcMismatch { expected, actual });
            }
        }
        if let Some(expected) = &entry.blake2sp {
            verify_blake2sp(&bytes, expected, None)?;
        }
    }
    chain.absorb(entry, &bytes);
    Ok(bytes)
}

/// Index of the last entry carrying file data (directories
/// and links contribute nothing to a solid chain).
fn last_data_entry(entries: &[RarEntry]) -> usize {
    entries
        .iter()
        .rposition(|entry| !entry.is_dir && entry.link_target.is_none())
        .unwrap_or(0)
}

/// Read `entries[index]` with its solid context: decode from
/// the last non-solid data entry at or before it (or the first
/// entry, when every entry is solid-flagged) through the target
/// in archive order, so the dictionary window and table state
/// are exactly what the writer left. Earlier entries are
/// CRC-verified as they decode; one that cannot decode (PPMd,
/// pre-AES, wrong password, ...) fails the solid read with that
/// entry's own error, and no partial output is returned.
fn read_entry_in_context(
    volumes: &[&[u8]],
    entries: &[RarEntry],
    index: usize,
    password: Option<&[u8]>,
) -> Result<Vec<u8>> {
    let target = entries
        .get(index)
        .ok_or(ArchiveError::Invalid("archive entry index"))?;
    if target.is_dir {
        return Ok(Vec::new());
    }
    if target.link_target.is_some() {
        return Err(ArchiveError::Unsupported("rar link entry has no file data"));
    }
    // The target's own header-detectable refusal (or missing
    // split fragments) names itself before any predecessor is
    // decoded for the solid chain.
    if let Some(reason) = target.unsupported_reason() {
        return Err(ArchiveError::Unsupported(reason));
    }
    if !target.split_complete {
        return Err(ArchiveError::Unsupported(
            "rar multi-volume entry (split across volumes; open the volume set)",
        ));
    }
    let start = if target.solid {
        (0..=index)
            .rev()
            .find(|&i| !entries[i].solid && !entries[i].is_dir && entries[i].link_target.is_none())
            .unwrap_or(0)
    } else {
        index
    };
    let mut chain = SolidChain::default();
    let mut results: Vec<(usize, Vec<u8>)> = Vec::new();
    let mut previous_data = None;
    let mut i = start;
    // Decode through the target, and one entry further when
    // a VM filter block overlaps the target's end: the target
    // is buffered provisionally until that entry completes
    // the block and its CRC verifies.
    while i < entries.len() && (i <= index || chain.rar4.vm_overlap.is_some()) {
        let entry = &entries[i];
        if i != index && (entry.is_dir || entry.link_target.is_some()) {
            i += 1;
            continue;
        }
        let bytes = decode_entry_with_chain(volumes, entry, password, &mut chain, None)?;
        for resolved in chain.rar4.vm_resolved.drain(..) {
            if let Some(previous) = previous_data {
                if let Some(slot) = results.iter_mut().find(|(at, _)| *at == previous) {
                    slot.1 = resolved.bytes;
                } else {
                    results.push((previous, resolved.bytes));
                }
            }
        }
        results.push((i, bytes));
        previous_data = Some(i);
        i += 1;
    }
    if chain.rar4.vm_overlap.is_some() {
        return Err(ArchiveError::Unsupported(
            "rar4 VM filter block overlaps an entry boundary with no later solid entry",
        ));
    }
    if index == last_data_entry(entries) && !chain.rar4.vm_pending.is_empty() {
        return Err(ArchiveError::Unsupported(
            "rar4 VM filter block never lands in a later solid entry",
        ));
    }
    Ok(results
        .into_iter()
        .find(|(at, _)| *at == index)
        .map(|(_, bytes)| bytes)
        .unwrap_or_default())
}

/// Read session over one entry list: the solid chain state
/// after decoding through some entry, plus that entry's
/// bytes. Forward reads decode only the entries not yet
/// decoded, so reading a whole solid archive in order (or
/// extracting it) is linear instead of rebuilding the chain
/// from the last non-solid entry for every solid read. A
/// backward read rebuilds from the chain start. The password
/// is never retained: only its SHA-256 fingerprint, so a
/// password change resets the session. Any decode failure
/// invalidates the session (the chain may be half-advanced).
#[derive(Default)]
struct RarReadSession {
    chain: SolidChain,
    decoded_through: Option<usize>,
    last_data: Option<usize>,
    /// Finalized bytes for the most recent reads, including
    /// an entry decoded ahead to resolve a boundary-overlap
    /// filter in its predecessor.
    cache: Vec<(usize, Vec<u8>)>,
    password_fingerprint: Option<[u8; 32]>,
}

impl RarReadSession {
    fn reset(&mut self) {
        *self = Self::default();
    }

    fn forget(&mut self, index: usize) {
        self.cache.retain(|(at, _)| *at != index);
    }

    fn read(
        &mut self,
        volumes: &[&[u8]],
        entries: &[RarEntry],
        index: usize,
        password: Option<&[u8]>,
    ) -> Result<Vec<u8>> {
        self.read_capped(volumes, entries, index, password, None)
    }

    /// [`Self::read`] with the extraction budget's remaining
    /// total threaded into unknown-size decoding, so the
    /// cap binds during decode. `forget` drops the cached
    /// clone of an entry the caller now owns.
    fn read_capped(
        &mut self,
        volumes: &[&[u8]],
        entries: &[RarEntry],
        index: usize,
        password: Option<&[u8]>,
        budget_remaining: Option<u64>,
    ) -> Result<Vec<u8>> {
        let fingerprint = password.map(foundation::crypto::sha256);
        if fingerprint != self.password_fingerprint {
            self.reset();
            self.password_fingerprint = fingerprint;
        }
        if let Some((_, bytes)) = self.cache.iter().find(|(at, _)| *at == index) {
            return Ok(bytes.clone());
        }
        self.cache.retain(|(at, _)| *at >= index);
        let target = &entries[index];
        let start = if !target.solid {
            // Non-solid reads reset the chain in
            // decode_entry_with_chain; nothing before the
            // target needs decoding.
            index
        } else if let Some(through) = self.decoded_through.filter(|&t| t < index) {
            // Chain already reflects every entry through
            // `through`; decode only the gap.
            through + 1
        } else {
            self.chain = SolidChain::default();
            self.cache.clear();
            self.last_data = None;
            (0..=index)
                .rev()
                .find(|&i| {
                    !entries[i].solid && !entries[i].is_dir && entries[i].link_target.is_none()
                })
                .unwrap_or(0)
        };
        let mut i = start;
        while i < entries.len() && (i <= index || self.chain.rar4.vm_overlap.is_some()) {
            let entry = &entries[i];
            if i != index && (entry.is_dir || entry.link_target.is_some()) {
                i += 1;
                continue;
            }
            let bytes = match decode_entry_with_chain(
                volumes,
                entry,
                password,
                &mut self.chain,
                budget_remaining,
            ) {
                Ok(bytes) => bytes,
                Err(err) => {
                    self.reset();
                    return Err(err);
                }
            };
            for resolved in self.chain.rar4.vm_resolved.drain(..) {
                if let Some(previous) = self.last_data {
                    if let Some(slot) = self.cache.iter_mut().find(|(at, _)| *at == previous) {
                        slot.1 = resolved.bytes;
                    } else {
                        self.cache.push((previous, resolved.bytes));
                    }
                }
            }
            self.cache.push((i, bytes));
            self.last_data = Some(i);
            self.decoded_through = Some(i);
            i += 1;
        }
        if self.chain.rar4.vm_overlap.is_some() {
            self.reset();
            return Err(ArchiveError::Unsupported(
                "rar4 VM filter block overlaps an entry boundary with no later solid entry",
            ));
        }
        if index == last_data_entry(entries) && !self.chain.rar4.vm_pending.is_empty() {
            self.reset();
            return Err(ArchiveError::Unsupported(
                "rar4 VM filter block never lands in a later solid entry",
            ));
        }
        Ok(self
            .cache
            .iter()
            .find(|(at, _)| *at == index)
            .map(|(_, bytes)| bytes.clone())
            .unwrap_or_default())
    }
}

/// Locate `entry` in a fresh listing of the same archive
/// (field-for-field, fragments included) so a solid read can
/// rebuild its chain.
fn find_entry_index(entries: &[RarEntry], entry: &RarEntry) -> Option<usize> {
    entries.iter().position(|candidate| candidate == entry)
}

/// Read one entry's bytes from a single-volume archive. Stored
/// entries (incl. RAR5 AES-256 / RAR4 AES-128 encrypted
/// entries via
/// [`read_rar_entry_with_password`]), RAR5
/// algorithm-version-0 compressed entries and RAR4
/// unpack-version-29 compressed entries can be read, solid
/// entries included (the dictionary chain is rebuilt from the
/// entries before them; non-split,
/// non-link); the data CRC32 and BLAKE2sp hash are verified
/// when the header carries them. An entry from a merged volume set whose data lies in (or
/// spans) later volumes is refused here — use
/// [`read_rar_entry_volumes`].
pub fn read_rar_entry(data: &[u8], entry: &RarEntry) -> Result<Vec<u8>> {
    read_rar_entry_with_password(data, entry, None)
}

/// [`read_rar_entry`] with an optional password (UTF-8 bytes):
/// RAR5 AES-256 and RAR4 AES-128 encrypted entries (stored, or
/// compressed via decrypt-then-unpack, solid included)
/// decrypt and CRC-verify; unencrypted entries ignore it. A
/// wrong RAR5 password fails on the password check value (or
/// unpack/CRC failure without one); RAR4 has no check value, so
/// its wrong password surfaces as wrong-password-or-corrupt.
pub fn read_rar_entry_with_password(
    data: &[u8],
    entry: &RarEntry,
    password: Option<&[u8]>,
) -> Result<Vec<u8>> {
    if entry.fragments.iter().any(|f| f.volume != 0) {
        return Err(ArchiveError::Unsupported(
            "rar multi-volume entry (split across volumes; open the volume set)",
        ));
    }
    if entry.solid && !entry.is_dir && entry.link_target.is_none() {
        // Solid: rebuild the dictionary chain from the entries
        // before this one in the same archive.
        let entries = parse_entries(data, password)?;
        let index = find_entry_index(&entries, entry).ok_or(ArchiveError::Unsupported(
            "rar solid entry (not found in this archive; dictionary context unavailable)",
        ))?;
        return read_entry_in_context(&[data], &entries, index, password);
    }
    let mut chain = SolidChain::default();
    let result = decode_entry_with_chain(&[data], entry, password, &mut chain, None)?;
    if chain.rar4.vm_overlap.is_some() {
        // The entry is provisional until the next solid entry
        // completes the overlapping filter block.
        let entries = parse_entries(data, password)?;
        let index = find_entry_index(&entries, entry).ok_or(ArchiveError::Unsupported(
            "rar4 VM filter block overlaps an entry boundary with no later solid entry",
        ))?;
        return read_entry_in_context(&[data], &entries, index, password);
    }
    if !chain.rar4.vm_pending.is_empty() {
        // A cross-file filter block is pending: fine only
        // when a later solid entry in this archive can land
        // it.
        let lands = parse_entries(data, password)
            .ok()
            .and_then(|entries| {
                find_entry_index(&entries, entry).map(|index| index < last_data_entry(&entries))
            })
            .unwrap_or(false);
        if !lands {
            return Err(ArchiveError::Unsupported(
                "rar4 VM filter block never lands in a later solid entry",
            ));
        }
    }
    Ok(result)
}

/// List and read the entry at `index` in one call, with an
/// optional password — the shape header-encrypted RAR5/RAR4
/// archives need, since even listing them requires the password.
pub fn read_rar_entry_index_with_password(
    data: &[u8],
    index: usize,
    password: Option<&[u8]>,
) -> Result<Vec<u8>> {
    let entries = list_rar_with_password(data, password)?;
    if entries.get(index).is_none() {
        return Err(ArchiveError::Invalid("archive entry index"));
    }
    read_entry_in_context(&[data], &entries, index, password)
}

/// Read one merged entry's bytes from a complete volume set
/// (volumes in set order, as passed to [`list_rar_volumes`]).
/// Stored, RAR5-compressed, RAR4 unpack-version-29 compressed
/// and RAR5 AES-256 / RAR4 AES-128 encrypted entries
/// are reassembled
/// across volumes, decoded/decrypted and CRC-32/BLAKE2sp verified;
/// solid entries of both generations decode against the chain
/// rebuilt across the set, while RAR 7.0 and
/// older-unpack-version entries stay `Unsupported`.
pub fn read_rar_entry_volumes(volumes: &[&[u8]], entry: &RarEntry) -> Result<Vec<u8>> {
    read_rar_entry_volumes_with_password(volumes, entry, None)
}

/// [`read_rar_entry_volumes`] with an optional password for
/// RAR5 AES-256 / RAR4 AES-128 encrypted entries, split
/// or not: ciphertext fragments reassemble first, then decrypt
/// as one CBC stream (and unpack, when compressed).
pub fn read_rar_entry_volumes_with_password(
    volumes: &[&[u8]],
    entry: &RarEntry,
    password: Option<&[u8]>,
) -> Result<Vec<u8>> {
    if entry.solid && !entry.is_dir && entry.link_target.is_none() {
        let entries = list_rar_volumes_with_password(volumes, password)?;
        let index = find_entry_index(&entries, entry).ok_or(ArchiveError::Unsupported(
            "rar solid entry (not found in this volume set; dictionary context unavailable)",
        ))?;
        return read_entry_in_context(volumes, &entries, index, password);
    }
    let mut chain = SolidChain::default();
    let result = decode_entry_with_chain(volumes, entry, password, &mut chain, None)?;
    if chain.rar4.vm_overlap.is_some() {
        let entries = list_rar_volumes_with_password(volumes, password)?;
        let index = find_entry_index(&entries, entry).ok_or(ArchiveError::Unsupported(
            "rar4 VM filter block overlaps an entry boundary with no later solid entry",
        ))?;
        return read_entry_in_context(volumes, &entries, index, password);
    }
    if !chain.rar4.vm_pending.is_empty() {
        let lands = list_rar_volumes_with_password(volumes, password)
            .ok()
            .and_then(|entries| {
                find_entry_index(&entries, entry).map(|index| index < last_data_entry(&entries))
            })
            .unwrap_or(false);
        if !lands {
            return Err(ArchiveError::Unsupported(
                "rar4 VM filter block never lands in a later solid entry",
            ));
        }
    }
    Ok(result)
}

/// Merge per-volume fragment listings into logical entries,
/// validating split continuity: a split-after fragment must be
/// its volume's last file entry, the next volume must open with
/// the matching split-before fragment (same name, unpacked size,
/// method and encryption record), and the set must end complete —
/// a dangling split or a "more volumes" end header on the last
/// supplied volume is [`ArchiveError::MissingVolume`].
fn merge_volumes(parsed: Vec<VolumeParse>) -> Result<Vec<RarEntry>> {
    if parsed.is_empty() {
        return Err(ArchiveError::Invalid("rar volume set is empty"));
    }
    let is_rar5 = parsed[0].is_rar5;
    let archive_solid = parsed.iter().any(|volume| volume.archive_solid);
    let volume_count = parsed.len();
    let mut merged: Vec<RarEntry> = Vec::new();
    let mut pending: Option<RarEntry> = None;
    for (volume_index, volume) in parsed.into_iter().enumerate() {
        if volume.is_rar5 != is_rar5 {
            return Err(ArchiveError::Invalid(
                "rar volume set mixes RAR4 and RAR5 volumes",
            ));
        }
        if let Some(number) = volume.volume_number {
            if number > volume_index as u64 {
                // The set as supplied starts (or jumps) past a
                // volume that was not supplied.
                return Err(ArchiveError::MissingVolume(format!(
                    "volume {} of the set (not supplied)",
                    volume_index + 1
                )));
            }
            if number != volume_index as u64 {
                return Err(ArchiveError::Invalid(
                    "rar volume number does not match its position in the set",
                ));
            }
        }
        let last = volume_index + 1 == volume_count;
        let entry_count = volume.entries.len();
        for (entry_index, mut entry) in volume.entries.into_iter().enumerate() {
            for fragment in &mut entry.fragments {
                fragment.volume = volume_index;
            }
            if entry.split_after && entry_index + 1 != entry_count {
                return Err(ArchiveError::Invalid(
                    "rar split entry is not the last entry of its volume",
                ));
            }
            if entry.split_before && entry_index != 0 {
                return Err(ArchiveError::Invalid(
                    "rar split continuation is not the first entry of its volume",
                ));
            }
            if entry.split_before {
                let Some(mut whole) = pending.take() else {
                    return Err(ArchiveError::MissingVolume(
                        "the previous volume of the set (entry continues from it)".to_string(),
                    ));
                };
                if entry.name != whole.name
                    || entry.method != whole.method
                    || entry.method_byte != whole.method_byte
                    || entry.algorithm_version != whole.algorithm_version
                    || entry.solid != whole.solid
                    || entry.encrypted != whole.encrypted
                    || entry.encryption != whole.encryption
                    // Same salt repeated in every fragment header
                    // when both carry one (a continuation may omit
                    // it; a different one is another entry's).
                    || (entry.salt.is_some() && whole.salt.is_some() && entry.salt != whole.salt)
                    || entry.reserved_compression_flags != whole.reserved_compression_flags
                    || entry.dict_size != whole.dict_size
                    || entry.unknown_size != whole.unknown_size
                    || entry.is_dir != whole.is_dir
                    || (!entry.unknown_size && !whole.unknown_size && entry.size != whole.size)
                {
                    return Err(ArchiveError::Invalid(
                        "rar split continuation does not match the entry it continues",
                    ));
                }
                whole.packed_size = whole
                    .packed_size
                    .checked_add(entry.packed_size)
                    .ok_or(ArchiveError::Invalid("rar packed size overflow"))?;
                // Fragment CRCs need not agree: non-final RAR5
                // fragments may carry their packed fragment's CRC
                // instead of the full-data CRC, which the final
                // fragment carries. The latest fragment wins.
                if entry.data_crc32.is_some() {
                    whole.data_crc32 = entry.data_crc32;
                }
                // Same split for BLAKE2sp: non-final fragments'
                // records hash their packed bytes (kept per
                // fragment, verified on read), the final
                // fragment's hashes the whole unpacked data.
                whole
                    .packed_fragment_blake2sp
                    .extend(entry.packed_fragment_blake2sp);
                if entry.blake2sp.is_some() {
                    whole.blake2sp = entry.blake2sp;
                }
                whole.fragments.extend(entry.fragments);
                if entry.split_after {
                    pending = Some(whole);
                } else {
                    whole.split_before = false;
                    whole.split_after = false;
                    whole.split_complete = true;
                    if whole.unknown_size {
                        whole.size = whole.packed_size;
                    }
                    if merged.len() >= MAX_RAR_ENTRIES {
                        return Err(ArchiveError::LimitExceeded(format!(
                            "rar entry count exceeds {MAX_RAR_ENTRIES}"
                        )));
                    }
                    merged.push(whole);
                }
            } else {
                if pending.is_some() {
                    return Err(ArchiveError::Invalid(
                        "rar split entry is not continued in the next volume",
                    ));
                }
                if entry.is_dir && entry.split_after {
                    return Err(ArchiveError::Invalid(
                        "rar directory entry split across volumes",
                    ));
                }
                if entry.split_after {
                    pending = Some(entry);
                } else {
                    entry.split_complete = true;
                    if merged.len() >= MAX_RAR_ENTRIES {
                        return Err(ArchiveError::LimitExceeded(format!(
                            "rar entry count exceeds {MAX_RAR_ENTRIES}"
                        )));
                    }
                    merged.push(entry);
                }
            }
        }
        if !last && !volume.more_volumes && pending.is_none() {
            return Err(ArchiveError::Invalid(
                "rar volumes supplied after the final volume of the set",
            ));
        }
        if last && (volume.more_volumes || pending.is_some()) {
            return Err(ArchiveError::MissingVolume(
                "the next volume of the set (not supplied)".to_string(),
            ));
        }
    }
    debug_assert!(pending.is_none());
    if archive_solid {
        // Mark after merging so fragment continuity above still
        // compares the per-file flags the writer repeated.
        mark_archive_solid(&mut merged, false);
    }
    Ok(merged)
}

/// List a complete RAR volume set (volume bytes in set order) as
/// merged logical entries: a file split across volumes appears
/// once, with its full unpacked size, total packed size, and
/// `split` set. Compressed/encrypted split entries list merged
/// too; RAR5-compressed ones then read through the merged
/// fragments and encrypted ones decrypt (and unpack) with a password.
/// An incomplete set is
/// [`ArchiveError::MissingVolume`].
pub fn list_rar_volumes(volumes: &[&[u8]]) -> Result<Vec<RarEntry>> {
    list_rar_volumes_with_password(volumes, None)
}

/// [`list_rar_volumes`] with an optional password for
/// header-encrypted RAR5/RAR4 volumes (each volume carries its
/// own encryption header/salt).
pub fn list_rar_volumes_with_password(
    volumes: &[&[u8]],
    password: Option<&[u8]>,
) -> Result<Vec<RarEntry>> {
    let mut parsed = Vec::with_capacity(volumes.len());
    for data in volumes {
        parsed.push(
            parse_volume(data, password)
                .map_err(|e| split_volume_header_error(e, volumes.len() > 1))?,
        );
    }
    merge_volumes(parsed)
}

/// Rename a header-encryption password-required refusal when
/// the archive is known to be a split-volume set (more than
/// one volume supplied, or a set being sequenced from disk),
/// so the failure is not mistaken for a missing volume.
/// Other errors pass through unchanged; the renamed message
/// still says password-required, because with the password
/// the headers decrypt.
fn split_volume_header_error(error: ArchiveError, in_volume_set: bool) -> ArchiveError {
    if !in_volume_set {
        return error;
    }
    match error {
        ArchiveError::Unsupported("rar5 encrypted headers (password required)") => {
            ArchiveError::Unsupported(
                "rar5 encrypted headers in a split-volume set (password required)",
            )
        }
        ArchiveError::Unsupported("rar4 encrypted headers (password required)") => {
            ArchiveError::Unsupported(
                "rar4 encrypted headers in a split-volume set (password required)",
            )
        }
        other => other,
    }
}

/// Decode every non-directory, non-link entry once, in
/// archive order through `session` (forward solid reads), for
/// [`extract_entries`]. Directories and links yield `None`.
fn decode_all_in_session(
    session: &mut RarReadSession,
    volumes: &[&[u8]],
    entries: &[RarEntry],
    password: Option<&[u8]>,
    progress: crate::archive::ExtractProgress<'_>,
) -> Result<Vec<Option<Vec<u8>>>> {
    // Decode is the first of two passes (decode, then write);
    // it contributes the first half of the reported bytes.
    let total: u64 = entries
        .iter()
        .filter(|e| !e.is_dir && e.link_target.is_none())
        .fold(0u64, |acc, e| acc.saturating_add(e.size));
    let mut decoded = Vec::with_capacity(entries.len());
    let mut done: u64 = 0;
    // Unknown-size entries declare packed size as their size, so
    // the declared-size budget cannot see their decoded bytes.
    // Charge actual decoded bytes against the same total/ratio
    // budget as they materialize, before retaining them.
    let mut actual_budget = ExtractionBudget::default();
    for (index, entry) in entries.iter().enumerate() {
        if entry.is_dir || entry.link_target.is_some() {
            decoded.push(None);
        } else {
            if !progress(done / 2, total) {
                return Err(ArchiveError::Cancelled { written: 0 });
            }
            let bytes = session.read_capped(
                volumes,
                entries,
                index,
                password,
                Some(actual_budget.remaining_total()),
            )?;
            session.forget(index);
            actual_budget.check_entry(bytes.len() as u64, Some(entry.packed_size))?;
            done = done.saturating_add(bytes.len() as u64);
            decoded.push(Some(bytes));
        }
    }
    Ok(decoded)
}

/// Shared extraction: pre-check every entry (zip-slip names,
/// bomb budget over declared sizes, full CRC-verified decode)
/// before writing anything, so a failure never leaves a
/// half-extracted tree. Link entries are skipped, never created.
fn extract_entries(
    entries: &[RarEntry],
    dest: &Path,
    decode_all: &mut dyn FnMut(crate::archive::ExtractProgress<'_>) -> Result<Vec<Option<Vec<u8>>>>,
    progress: crate::archive::ExtractProgress<'_>,
) -> Result<ExtractionReport> {
    let mut budget = ExtractionBudget::default();
    for entry in entries {
        if entry.link_target.is_some() {
            continue;
        }
        safe_join(dest, &entry.name)?;
        budget.check_entry(
            if entry.is_dir { 0 } else { entry.size },
            Some(entry.packed_size),
        )?;
    }
    // Decode every file exactly once, in archive order through
    // one solid-chain session, before writing anything: the
    // preflight contract (nothing written unless every entry
    // decodes) without the old decode-twice, rebuild-the-chain
    // -per-entry quadratic behaviour. Decoded bytes are held
    // for the write pass; the budget above bounds their total
    // by the declared sizes.
    let decoded = decode_all(progress)?;
    let total: u64 = entries
        .iter()
        .filter(|e| !e.is_dir && e.link_target.is_none())
        .fold(0u64, |acc, e| acc.saturating_add(e.size));
    let dest = prepare_dest(dest)?;
    let mut written = Vec::new();
    let mut mtimes = MtimeRestorer::new();
    let mut done: u64 = 0;
    for (entry, bytes) in entries.iter().zip(&decoded) {
        if entry.link_target.is_some() {
            continue;
        }
        if entry.is_dir {
            let path = create_contained_dir(&dest, &entry.name)?;
            mtimes.dir(&path, entry.mtime_unix);
            continue;
        }
        // Write pass: second half of the reported bytes.
        if !progress(total.saturating_add(done) / 2, total) {
            return Err(ArchiveError::Cancelled {
                written: written.len(),
            });
        }
        let bytes = bytes.as_deref().unwrap_or(&[]);
        let path = write_contained_file(&dest, &entry.name, bytes)?;
        // Stamp before applying the stored mode (read-only modes
        // must not block it); chmod does not change mtime.
        mtimes.file(&path, entry.mtime_unix);
        #[cfg(unix)]
        if let Some(mode) = entry.mode {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&path, fs::Permissions::from_mode(mode & 0o777));
        }
        written.push(path);
        done = done.saturating_add(entry.size);
    }
    let _ = progress(total, total);
    let (mtimes_restored, mtime_warnings) = mtimes.finish();
    Ok(ExtractionReport {
        written,
        mtimes_restored,
        mtime_warnings,
    })
}

/// Extract a single-volume RAR5 or RAR4 archive under `dest`
/// (zip-slip safe via [`safe_join`]). Fails before writing
/// anything if any entry cannot be extracted
/// (encrypted/split/VM-filter); link entries are
/// skipped, never created. Returns paths of files written.
pub fn extract_rar(data: &[u8], dest: &Path) -> Result<Vec<PathBuf>> {
    extract_rar_with_password(data, dest, None)
}

/// [`extract_rar`] keeping the modification-time report.
pub fn extract_rar_with_report(data: &[u8], dest: &Path) -> Result<ExtractionReport> {
    extract_rar_with_password_and_report(data, dest, None)
}

/// [`extract_rar`] with an optional password for header- and
/// entry-encrypted RAR5/RAR4 archives. The pre-check decodes
/// (and CRC-verifies) every entry before writing, so a wrong
/// password leaves `dest` unwritten.
pub fn extract_rar_with_password(
    data: &[u8],
    dest: &Path,
    password: Option<&[u8]>,
) -> Result<Vec<PathBuf>> {
    Ok(extract_rar_with_password_and_report(data, dest, password)?.written)
}

/// [`extract_rar_with_password`] keeping the modification-time
/// report.
pub fn extract_rar_with_password_and_report(
    data: &[u8],
    dest: &Path,
    password: Option<&[u8]>,
) -> Result<ExtractionReport> {
    extract_rar_with_password_progress_and_report(data, dest, password, &mut |_, _| true)
}

/// [`extract_rar_with_password_and_report`] with progress and
/// cooperative cancellation between entries (see
/// [`crate::archive::ExtractProgress`]). The decode pass and
/// the write pass each contribute half of the reported bytes;
/// cancelling during decode leaves `dest` untouched, during
/// the write pass the files already written remain and are
/// counted in [`ArchiveError::Cancelled`].
pub fn extract_rar_with_password_progress_and_report(
    data: &[u8],
    dest: &Path,
    password: Option<&[u8]>,
    progress: crate::archive::ExtractProgress<'_>,
) -> Result<ExtractionReport> {
    let entries = parse_entries(data, password)?;
    extract_entries(
        &entries,
        dest,
        &mut |progress| {
            decode_all_in_session(
                &mut RarReadSession::default(),
                &[data],
                &entries,
                password,
                progress,
            )
        },
        progress,
    )
}

/// Extract a complete RAR volume set (volume bytes in set order)
/// under `dest`: split stored and RAR5-compressed entries are
/// reassembled across volumes, decoded and CRC-verified, with
/// the same zip-slip and
/// bomb-budget pre-checks as [`extract_rar`] — nothing is
/// written unless every entry checks out.
pub fn extract_rar_volumes(volumes: &[&[u8]], dest: &Path) -> Result<Vec<PathBuf>> {
    extract_rar_volumes_with_password(volumes, dest, None)
}

/// [`extract_rar_volumes`] keeping the modification-time report.
pub fn extract_rar_volumes_with_report(volumes: &[&[u8]], dest: &Path) -> Result<ExtractionReport> {
    extract_rar_volumes_with_password_and_report(volumes, dest, None)
}

/// [`extract_rar_volumes`] with an optional password for
/// header- and entry-encrypted RAR5/RAR4 volume sets.
pub fn extract_rar_volumes_with_password(
    volumes: &[&[u8]],
    dest: &Path,
    password: Option<&[u8]>,
) -> Result<Vec<PathBuf>> {
    Ok(extract_rar_volumes_with_password_and_report(volumes, dest, password)?.written)
}

/// [`extract_rar_volumes_with_password`] keeping the
/// modification-time report.
pub fn extract_rar_volumes_with_password_and_report(
    volumes: &[&[u8]],
    dest: &Path,
    password: Option<&[u8]>,
) -> Result<ExtractionReport> {
    extract_rar_volumes_with_password_progress_and_report(volumes, dest, password, &mut |_, _| true)
}

/// [`extract_rar_volumes_with_password_and_report`] with
/// progress and cancellation (see
/// [`extract_rar_with_password_progress_and_report`]).
pub fn extract_rar_volumes_with_password_progress_and_report(
    volumes: &[&[u8]],
    dest: &Path,
    password: Option<&[u8]>,
    progress: crate::archive::ExtractProgress<'_>,
) -> Result<ExtractionReport> {
    let entries = list_rar_volumes_with_password(volumes, password)?;
    extract_entries(
        &entries,
        dest,
        &mut |progress| {
            decode_all_in_session(
                &mut RarReadSession::default(),
                volumes,
                &entries,
                password,
                progress,
            )
        },
        progress,
    )
}

// ---------- volume naming & loading from disk ----------

/// How a volume file name encodes its position in the set.
#[derive(Clone, Debug, PartialEq, Eq)]
enum VolumeNaming {
    /// `name.partN.rar` (RAR5, and RAR4 new numbering). `prefix`
    /// includes the original-case `.part`, `suffix` the
    /// original-case `.rar`; `width` is the zero-padded digit
    /// count (numbers wider than it simply grow).
    Part {
        prefix: String,
        suffix: String,
        width: usize,
    },
    /// Legacy: `name.rar` is volume 1, `name.r00` volume 2,
    /// `name.r01` volume 3, ... `rar_ext`/`r_ext` keep the
    /// original case (`.rar`/`.r` or `.RAR`/`.R`).
    Legacy {
        stem: String,
        rar_ext: String,
        r_ext: String,
        width: usize,
    },
}

impl VolumeNaming {
    /// File name of the 1-based `index`-th volume.
    fn name_for(&self, index: u32) -> String {
        match self {
            VolumeNaming::Part {
                prefix,
                suffix,
                width,
            } => format!("{prefix}{index:0width$}{suffix}"),
            VolumeNaming::Legacy {
                stem,
                rar_ext,
                r_ext,
                width,
            } => {
                if index <= 1 {
                    format!("{stem}{rar_ext}")
                } else {
                    let n = index - 2;
                    format!("{stem}{r_ext}{n:0width$}")
                }
            }
        }
    }
}

/// Recognize volume naming in a file name. Returns the naming
/// scheme and the 1-based index the name itself carries. A plain
/// `name.rar` is legacy volume 1; anything else is `None`.
fn parse_volume_naming(file_name: &str) -> Option<(VolumeNaming, u32)> {
    let lower = file_name.to_ascii_lowercase();
    // name.partN.rar
    if let Some(stem) = lower.strip_suffix(".rar") {
        if let Some(pos) = stem.rfind(".part") {
            let digits = &stem[pos + 5..];
            if pos > 0 && !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit()) {
                let index: u32 = digits.parse().ok()?;
                if index == 0 {
                    // .part0.rar is not a volume name; do not
                    // fall through to plain-.rar legacy naming.
                    return None;
                }
                if index >= 1 {
                    return Some((
                        VolumeNaming::Part {
                            prefix: file_name[..pos + 5].to_string(),
                            suffix: file_name[file_name.len() - 4..].to_string(),
                            width: digits.len(),
                        },
                        index,
                    ));
                }
            }
        }
        // Plain name.rar: legacy volume 1.
        if !stem.is_empty() {
            let rar_ext = &file_name[file_name.len() - 4..];
            let r_ext = if rar_ext.starts_with(".R") {
                ".R"
            } else {
                ".r"
            };
            return Some((
                VolumeNaming::Legacy {
                    stem: file_name[..file_name.len() - 4].to_string(),
                    rar_ext: rar_ext.to_string(),
                    r_ext: r_ext.to_string(),
                    width: 2,
                },
                1,
            ));
        }
        return None;
    }
    // name.rNN (legacy continuation volumes)
    if lower.len() > 4 {
        if let Some(dot) = lower.rfind(".r") {
            let digits = &lower[dot + 2..];
            if dot > 0 && digits.len() >= 2 && digits.bytes().all(|b| b.is_ascii_digit()) {
                let n: u32 = digits.parse().ok()?;
                let upper = file_name[dot..].starts_with(".R");
                return Some((
                    VolumeNaming::Legacy {
                        stem: file_name[..dot].to_string(),
                        rar_ext: if upper { ".RAR" } else { ".rar" }.to_string(),
                        r_ext: if upper { ".R" } else { ".r" }.to_string(),
                        width: digits.len(),
                    },
                    n + 2,
                ));
            }
        }
    }
    None
}

/// File name of volume `index` (1-based) in the set `file_name`
/// belongs to, when its naming is recognized
/// (`.partN.rar` / legacy `.rar` + `.rNN`).
pub fn rar_volume_name_for(file_name: &str, index: u32) -> Option<String> {
    if index == 0 {
        return None;
    }
    parse_volume_naming(file_name).map(|(naming, _)| naming.name_for(index))
}

/// File name of the first volume of the set `file_name` belongs
/// to, when its naming is recognized.
pub fn rar_first_volume_name(file_name: &str) -> Option<String> {
    rar_volume_name_for(file_name, 1)
}

/// File name of the volume after `file_name`, when its naming is
/// recognized.
pub fn next_rar_volume_name(file_name: &str) -> Option<String> {
    let (naming, index) = parse_volume_naming(file_name)?;
    Some(naming.name_for(index + 1))
}

/// Cap on volumes in one set (a set claiming more is refused
/// rather than walking the directory forever).
pub const MAX_RAR_VOLUMES: u32 = 4096;
/// Default cap on the total bytes [`load_rar_volume_set`] holds
/// in memory across all volumes.
pub const MAX_RAR_VOLUME_SET_BYTES: u64 = 512 * 1024 * 1024;

/// A complete RAR volume set loaded from disk: every volume's
/// bytes plus the merged logical entries. Reads go through an
/// interior read session, so forward solid reads decode each
/// predecessor once instead of rebuilding the chain per read;
/// cloning a set starts a fresh session.
pub struct RarVolumeSet {
    names: Vec<String>,
    volumes: Vec<Vec<u8>>,
    entries: Vec<RarEntry>,
    is_rar5: bool,
    session: std::cell::RefCell<RarReadSession>,
}

impl Clone for RarVolumeSet {
    fn clone(&self) -> Self {
        Self {
            names: self.names.clone(),
            volumes: self.volumes.clone(),
            entries: self.entries.clone(),
            is_rar5: self.is_rar5,
            session: std::cell::RefCell::new(RarReadSession::default()),
        }
    }
}

impl std::fmt::Debug for RarVolumeSet {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RarVolumeSet")
            .field("names", &self.names)
            .field("entries", &self.entries.len())
            .field("is_rar5", &self.is_rar5)
            .finish_non_exhaustive()
    }
}

impl RarVolumeSet {
    /// A set holding one in-memory archive (no disk volumes),
    /// so single-volume reads get the same session caching.
    /// Listing uses `password` for header-encrypted archives;
    /// it is not retained.
    pub fn from_single_volume(
        name: String,
        data: Vec<u8>,
        password: Option<&[u8]>,
    ) -> Result<Self> {
        let volume = parse_volume(&data, password)?;
        let is_rar5 = volume.is_rar5;
        let entries = merge_volumes(vec![volume])?;
        Ok(Self {
            names: vec![name],
            volumes: vec![data],
            entries,
            is_rar5,
            session: std::cell::RefCell::new(RarReadSession::default()),
        })
    }

    /// Merged logical entries (split files appear once).
    pub fn entries(&self) -> &[RarEntry] {
        &self.entries
    }

    /// Volume file names in set order.
    pub fn volume_names(&self) -> &[String] {
        &self.names
    }

    pub fn volume_count(&self) -> usize {
        self.volumes.len()
    }

    pub fn is_multivolume(&self) -> bool {
        self.volumes.len() > 1
    }

    pub fn is_rar5(&self) -> bool {
        self.is_rar5
    }

    /// Total bytes across all volumes.
    pub fn total_bytes(&self) -> u64 {
        self.volumes.iter().map(|v| v.len() as u64).sum()
    }

    /// Bytes of the first volume.
    pub fn first_volume_bytes(&self) -> &[u8] {
        &self.volumes[0]
    }

    /// Consume the set, returning the first volume's bytes (for
    /// callers that only needed the set check on a single-volume
    /// archive).
    pub fn into_first_volume(self) -> Vec<u8> {
        self.volumes.into_iter().next().unwrap_or_default()
    }

    /// Read the entry at `index` (as in [`RarVolumeSet::entries`]),
    /// reassembling split data across volumes with CRC-32
    /// verification. Solid entries decode in context through
    /// the set's read session (forward reads decode each
    /// predecessor once; a backward read rebuilds the chain);
    /// encrypted entries need
    /// [`RarVolumeSet::read_entry_with_password`].
    pub fn read_entry(&self, index: usize) -> Result<Vec<u8>> {
        self.read_entry_with_password(index, None)
    }

    /// [`RarVolumeSet::read_entry`] with an optional password
    /// for RAR5 AES-256 / RAR4 AES-128 encrypted entries.
    pub fn read_entry_with_password(
        &self,
        index: usize,
        password: Option<&[u8]>,
    ) -> Result<Vec<u8>> {
        if index >= self.entries.len() {
            return Err(ArchiveError::Invalid("archive entry index"));
        }
        let volumes: Vec<&[u8]> = self.volumes.iter().map(|v| v.as_slice()).collect();
        self.session
            .borrow_mut()
            .read(&volumes, &self.entries, index, password)
    }

    /// Extract the whole set under `dest` with the same zip-slip
    /// and bomb-budget pre-checks as [`extract_rar`].
    pub fn extract(&self, dest: &Path) -> Result<Vec<PathBuf>> {
        self.extract_with_password(dest, None)
    }

    /// [`RarVolumeSet::extract`] keeping the modification-time
    /// report.
    pub fn extract_with_report(&self, dest: &Path) -> Result<ExtractionReport> {
        self.extract_with_password_and_report(dest, None)
    }

    /// [`RarVolumeSet::extract`] with an optional password for
    /// RAR5 AES-256 / RAR4 AES-128 encrypted stored entries.
    pub fn extract_with_password(
        &self,
        dest: &Path,
        password: Option<&[u8]>,
    ) -> Result<Vec<PathBuf>> {
        Ok(self
            .extract_with_password_and_report(dest, password)?
            .written)
    }

    /// [`RarVolumeSet::extract_with_password`] keeping the
    /// modification-time report.
    pub fn extract_with_password_and_report(
        &self,
        dest: &Path,
        password: Option<&[u8]>,
    ) -> Result<ExtractionReport> {
        self.extract_with_password_progress_and_report(dest, password, &mut |_, _| true)
    }

    /// [`Self::extract_with_password_and_report`] with progress
    /// and cancellation between entries (see
    /// [`extract_rar_with_password_progress_and_report`]).
    pub fn extract_with_password_progress_and_report(
        &self,
        dest: &Path,
        password: Option<&[u8]>,
        progress: crate::archive::ExtractProgress<'_>,
    ) -> Result<ExtractionReport> {
        let volumes: Vec<&[u8]> = self.volumes.iter().map(|v| v.as_slice()).collect();
        extract_entries(
            &self.entries,
            dest,
            &mut |progress| {
                decode_all_in_session(
                    &mut self.session.borrow_mut(),
                    &volumes,
                    &self.entries,
                    password,
                    progress,
                )
            },
            progress,
        )
    }
}

/// Read one volume file, refusing to grow past `remaining_cap`
/// bytes (metadata first, then a bounded read, so a growing file
/// or device node cannot exhaust memory).
fn read_volume_file(path: &Path, remaining_cap: u64) -> Result<Vec<u8>> {
    let meta = fs::metadata(path)?;
    if meta.is_file() && meta.len() > remaining_cap {
        return Err(ArchiveError::LimitExceeded(format!(
            "rar volume set exceeds the {remaining_cap} byte in-memory limit"
        )));
    }
    let file = foundation::fs::open_regular_nonblocking(path, true)?;
    let mut data = Vec::new();
    file.take(remaining_cap + 1).read_to_end(&mut data)?;
    if data.len() as u64 > remaining_cap {
        return Err(ArchiveError::LimitExceeded(format!(
            "rar volume set exceeds the {remaining_cap} byte in-memory limit"
        )));
    }
    Ok(data)
}

/// Load the complete volume set `path` belongs to, sequencing
/// sibling volume files by name (`.partN.rar` or legacy
/// `.rar`/`.rNN`). Opening any volume loads the set from the
/// first; a plain single-volume archive loads as a one-volume
/// set. A needed volume that is not present beside the opened
/// file is [`ArchiveError::MissingVolume`] naming the expected
/// file; total bytes are capped at
/// [`MAX_RAR_VOLUME_SET_BYTES`].
pub fn load_rar_volume_set(path: &Path) -> Result<RarVolumeSet> {
    load_rar_volume_set_with_limit(path, MAX_RAR_VOLUME_SET_BYTES)
}

/// [`load_rar_volume_set`] with an optional password for
/// header-encrypted RAR5/RAR4 sets (used to list, then dropped).
pub fn load_rar_volume_set_with_password(
    path: &Path,
    password: Option<&[u8]>,
) -> Result<RarVolumeSet> {
    load_rar_volume_set_with_limit_and_password(path, MAX_RAR_VOLUME_SET_BYTES, password)
}

/// [`load_rar_volume_set`] with an explicit total-bytes cap.
pub fn load_rar_volume_set_with_limit(path: &Path, max_total_bytes: u64) -> Result<RarVolumeSet> {
    load_rar_volume_set_with_limit_and_password(path, max_total_bytes, None)
}

/// [`load_rar_volume_set_with_limit`] with an optional password
/// for header-encrypted RAR5/RAR4 volumes. The password is used
/// to list the set and then dropped, never stored in it.
pub fn load_rar_volume_set_with_limit_and_password(
    path: &Path,
    max_total_bytes: u64,
    password: Option<&[u8]>,
) -> Result<RarVolumeSet> {
    let file_name = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    let dir = path.parent().unwrap_or_else(|| Path::new(""));
    let mut naming = parse_volume_naming(&file_name);
    // Part naming and opening a later volume both prove a
    // volume set even before any volume parses, which is how a
    // header-encrypted first volume is reported.
    let opened_as_set = matches!(naming, Some((VolumeNaming::Part { .. }, _)))
        || matches!(naming, Some((_, index)) if index > 1);
    // Start from the first volume: opening part3 / .r01 finds
    // part1 / .rar beside it, or names it as missing.
    if let Some((scheme, index)) = &naming {
        if *index > 1 {
            let first_name = scheme.name_for(1);
            if !dir.join(&first_name).is_file() {
                return Err(ArchiveError::MissingVolume(first_name));
            }
        }
    }
    let mut names: Vec<String> = Vec::new();
    let mut volumes: Vec<Vec<u8>> = Vec::new();
    let mut parsed: Vec<VolumeParse> = Vec::new();
    let mut total: u64 = 0;
    let mut index: u32 = 1;
    loop {
        if index > MAX_RAR_VOLUMES {
            return Err(ArchiveError::LimitExceeded(format!(
                "rar volume set has more than {MAX_RAR_VOLUMES} volumes"
            )));
        }
        let (name, volume_path) = match &naming {
            Some((scheme, _)) => {
                let name = scheme.name_for(index);
                let volume_path = dir.join(&name);
                (name, volume_path)
            }
            None => (file_name.clone(), path.to_path_buf()),
        };
        if index > 1 && !volume_path.is_file() {
            return Err(ArchiveError::MissingVolume(name));
        }
        let data = read_volume_file(&volume_path, max_total_bytes.saturating_sub(total))?;
        total += data.len() as u64;
        let volume = parse_volume(&data, password)
            .map_err(|e| split_volume_header_error(e, opened_as_set || index > 1))?;
        if index > 1 && !volume.is_volume {
            return Err(ArchiveError::Invalid(
                "rar continuation volume does not declare itself part of a volume set",
            ));
        }
        let split_pending = volume.entries.last().is_some_and(|e| e.split_after);
        let needs_next = volume.more_volumes || split_pending;
        names.push(name);
        volumes.push(data);
        let is_rar5 = volume.is_rar5;
        parsed.push(volume);
        if !needs_next {
            let entries = merge_volumes(parsed)?;
            return Ok(RarVolumeSet {
                names,
                volumes,
                entries,
                is_rar5,
                session: std::cell::RefCell::new(RarReadSession::default()),
            });
        }
        // A plain name.rar first volume may belong to either
        // naming scheme (legacy .r00 next, or a renamed
        // .part1.rar whose next is .part2.rar): prefer legacy,
        // fall back to part naming when that file is present.
        if index == 1 {
            if let Some((VolumeNaming::Legacy { stem, .. }, _)) = &naming {
                let legacy_next = naming.as_ref().unwrap().0.name_for(2);
                if !dir.join(&legacy_next).is_file() {
                    for width in [1usize, 2, 3] {
                        let part_next = format!("{stem}.part{:0width$}.rar", 2);
                        if dir.join(&part_next).is_file() {
                            naming = Some((
                                VolumeNaming::Part {
                                    prefix: format!("{stem}.part"),
                                    suffix: ".rar".to_string(),
                                    width,
                                },
                                1,
                            ));
                            break;
                        }
                    }
                }
            }
        }
        if naming.is_none() {
            return Err(ArchiveError::MissingVolume(format!(
                "the next volume after {file_name} (unrecognized volume naming)"
            )));
        }
        index += 1;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // Spec-crafted fixture builder (no rar/unrar tool exists in the
    // VM): assembles headers exactly per the published layout, with
    // real header CRCs, so the parser is tested against the spec
    // rather than against itself.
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

    fn block(header_type: u64, flags: u64, fields: &[u8], extra: &[u8], data: &[u8]) -> Vec<u8> {
        let mut flags = flags;
        if !extra.is_empty() {
            flags |= FLAG_EXTRA_AREA;
        }
        if !data.is_empty() {
            flags |= FLAG_DATA_AREA;
        }
        let mut body = Vec::new();
        vint(&mut body, header_type);
        vint(&mut body, flags);
        if flags & FLAG_EXTRA_AREA != 0 {
            vint(&mut body, extra.len() as u64);
        }
        if flags & FLAG_DATA_AREA != 0 {
            vint(&mut body, data.len() as u64);
        }
        body.extend_from_slice(fields);
        body.extend_from_slice(extra);
        let mut out = Vec::new();
        let mut size_and_body = Vec::new();
        vint(&mut size_and_body, body.len() as u64);
        size_and_body.extend_from_slice(&body);
        out.extend_from_slice(&crc32(&size_and_body).to_le_bytes());
        out.extend_from_slice(&size_and_body);
        out.extend_from_slice(data);
        out
    }

    fn main_header() -> Vec<u8> {
        block(HEADER_MAIN, 0, &[0], &[], &[]) // archive flags: none
    }

    fn end_header() -> Vec<u8> {
        block(HEADER_END, 0, &[0], &[], &[])
    }

    struct FileSpec<'a> {
        name: &'a str,
        data: &'a [u8],
        method: u64,
        directory: bool,
        extra: Vec<u8>,
        header_flags: u64,
        /// Full unpacked size when `data` is only one fragment.
        unpacked_size: Option<u64>,
        /// Full-data CRC when `data` is only one fragment.
        crc_override: Option<u32>,
        /// Extra compression-information bits (solid, version).
        compression_extra: u64,
        /// Header says the unpacked size is unknown.
        unknown_size: bool,
        /// No CRC32 field (BLAKE2sp-only header, WinRAR -htb).
        omit_crc: bool,
    }

    fn file_block(spec: &FileSpec) -> Vec<u8> {
        let mut fields = Vec::new();
        let mut file_flags = FILE_FLAG_MTIME;
        if !spec.omit_crc {
            file_flags |= FILE_FLAG_CRC32;
        }
        if spec.directory {
            file_flags |= FILE_FLAG_DIRECTORY;
        }
        if spec.unknown_size {
            file_flags |= FILE_FLAG_UNKNOWN_SIZE;
        }
        vint(&mut fields, file_flags);
        vint(
            &mut fields,
            spec.unpacked_size.unwrap_or(spec.data.len() as u64),
        );
        vint(&mut fields, 0o100644); // unix attributes
        fields.extend_from_slice(&1_700_000_000u32.to_le_bytes()); // mtime
        if !spec.omit_crc {
            fields.extend_from_slice(
                &spec
                    .crc_override
                    .unwrap_or_else(|| crc32(spec.data))
                    .to_le_bytes(),
            );
        }
        vint(&mut fields, (spec.method << 7) | spec.compression_extra);
        vint(&mut fields, 1); // host OS: unix
        vint(&mut fields, spec.name.len() as u64);
        fields.extend_from_slice(spec.name.as_bytes());
        block(
            HEADER_FILE,
            spec.header_flags,
            &fields,
            &spec.extra,
            spec.data,
        )
    }

    fn stored<'a>(name: &'a str, data: &'a [u8]) -> FileSpec<'a> {
        FileSpec {
            name,
            data,
            method: 0,
            directory: false,
            extra: Vec::new(),
            header_flags: 0,
            unpacked_size: None,
            crc_override: None,
            compression_extra: 0,
            unknown_size: false,
            omit_crc: false,
        }
    }

    fn archive(blocks: &[Vec<u8>]) -> Vec<u8> {
        let mut out = RAR5_SIGNATURE.to_vec();
        out.extend_from_slice(&main_header());
        for b in blocks {
            out.extend_from_slice(b);
        }
        out.extend_from_slice(&end_header());
        out
    }

    fn extra_record(record_type: u64, payload: &[u8]) -> Vec<u8> {
        let mut body = Vec::new();
        vint(&mut body, record_type);
        body.extend_from_slice(payload);
        let mut out = Vec::new();
        vint(&mut out, body.len() as u64);
        out.extend_from_slice(&body);
        out
    }

    #[test]
    fn stored_entries_list_read_extract() {
        let dir = FileSpec {
            directory: true,
            ..stored("docs", b"")
        };
        let data = archive(&[
            file_block(&dir),
            file_block(&stored("docs/readme.txt", b"hello rar")),
            file_block(&stored("ünïcode.bin", &[0u8, 1, 2, 255])),
        ]);
        assert!(is_rar5(&data));
        let entries = list_rar(&data).unwrap();
        assert_eq!(entries.len(), 3);
        assert!(entries[0].is_dir);
        assert_eq!(entries[1].name, "docs/readme.txt");
        assert_eq!(entries[1].size, 9);
        assert_eq!(entries[1].mtime_unix, Some(1_700_000_000));
        assert_eq!(entries[1].mode, Some(0o644));
        assert!(entries[1].is_stored());
        assert_eq!(read_rar_entry(&data, &entries[1]).unwrap(), b"hello rar");
        assert_eq!(
            read_rar_entry(&data, &entries[2]).unwrap(),
            vec![0, 1, 2, 255]
        );

        let dest = std::env::temp_dir().join(format!("crabby-rar-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dest);
        let written = extract_rar(&data, &dest).unwrap();
        assert_eq!(written.len(), 2);
        assert_eq!(
            fs::read(dest.join("docs/readme.txt")).unwrap(),
            b"hello rar"
        );
        let _ = fs::remove_dir_all(&dest);
    }

    /// BLAKE2sp file-hash extra record (type 2, hash type 0).
    fn hash_extra(digest: &[u8; 32]) -> Vec<u8> {
        let mut payload = vec![0u8]; // hash type: BLAKE2sp
        payload.extend_from_slice(digest);
        extra_record(EXTRA_HASH, &payload)
    }

    #[test]
    fn blake2sp_hash_record_verified_stored_and_hash_only() {
        // Digest computed independently (Python hashlib tree
        // mode), not by the code under test.
        let digest: [u8; 32] =
            hex_bytes("281b5a3004eba37a2b7e1e18730fbeb4aa3a94395d67e9f0bf47116100312364")
                .try_into()
                .unwrap();
        // CRC + hash, and hash-only (WinRAR -htb: no CRC field).
        for omit_crc in [false, true] {
            let mut spec = stored("hello.txt", b"hello rar");
            spec.extra = hash_extra(&digest);
            spec.omit_crc = omit_crc;
            let data = archive(&[file_block(&spec)]);
            let entries = list_rar(&data).unwrap();
            assert_eq!(entries[0].blake2sp(), Some(digest));
            assert_eq!(entries[0].crc32().is_some(), !omit_crc);
            assert_eq!(read_rar_entry(&data, &entries[0]).unwrap(), b"hello rar");
        }
        // Corrupt one data byte (header CRC recomputed by the
        // builder, data CRC overridden to the original so only
        // the hash can catch it): HashMismatch, nothing extracted.
        let mut spec = stored("hello.txt", b"hello raR");
        spec.extra = hash_extra(&digest);
        // CRC of the corrupted data, so the CRC passes and the
        // hash is the failing check.
        spec.crc_override = Some(crc32(b"hello raR"));
        let data = archive(&[file_block(&spec)]);
        let entries = list_rar(&data).unwrap();
        assert!(matches!(
            read_rar_entry(&data, &entries[0]),
            Err(ArchiveError::HashMismatch { expected, .. }) if expected == digest
        ));
        let dest = std::env::temp_dir().join(format!("crabby-rar-hash-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dest);
        assert!(matches!(
            extract_rar(&data, &dest),
            Err(ArchiveError::HashMismatch { .. })
        ));
        assert!(!dest.join("hello.txt").exists());
        let _ = fs::remove_dir_all(&dest);
    }

    #[test]
    fn blake2sp_unknown_hash_type_skipped_truncated_refused() {
        // Unknown future hash type: skipped unverified.
        let mut spec = stored("future.txt", b"hello rar");
        let mut payload = vec![7u8];
        payload.extend_from_slice(&[0u8; 32]);
        spec.extra = extra_record(EXTRA_HASH, &payload);
        let data = archive(&[file_block(&spec)]);
        let entries = list_rar(&data).unwrap();
        assert_eq!(entries[0].blake2sp(), None);
        assert_eq!(read_rar_entry(&data, &entries[0]).unwrap(), b"hello rar");
        // BLAKE2sp record with a short digest: corrupt header.
        let mut spec = stored("short.txt", b"hello rar");
        spec.extra = extra_record(EXTRA_HASH, &[0u8, 1, 2, 3]);
        let data = archive(&[file_block(&spec)]);
        assert!(matches!(list_rar(&data), Err(ArchiveError::Invalid(_))));
    }

    #[test]
    fn compressed_garbage_is_refused_not_misdecoded() {
        let mut spec = stored("packed.txt", b"not really compressed bytes");
        spec.method = 3;
        let data = archive(&[file_block(&spec)]);
        let entries = list_rar(&data).unwrap();
        assert_eq!(entries[0].method, 3);
        assert!(!entries[0].is_stored());
        assert!(entries[0].is_readable());
        // The garbage first byte claims a reserved block-size
        // field width, so this refuses as a named Unsupported
        // rather than a generic corrupt-stream error.
        assert!(matches!(
            read_rar_entry(&data, &entries[0]),
            Err(ArchiveError::Unsupported(_))
        ));
        // Extract pre-checks: nothing is written.
        let dest = std::env::temp_dir().join(format!("crabby-rar-test-c-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dest);
        assert!(extract_rar(&data, &dest).is_err());
        assert!(!dest.join("packed.txt").exists());
        let _ = fs::remove_dir_all(&dest);
    }

    #[test]
    fn encrypted_and_split_are_unsupported() {
        // Archive encryption header right after the signature.
        let mut data = RAR5_SIGNATURE.to_vec();
        data.extend_from_slice(&block(HEADER_ENCRYPTION, 0, &[0, 0, 15], &[0u8; 16], &[]));
        assert!(matches!(list_rar(&data), Err(ArchiveError::Unsupported(_))));

        // Per-file encryption extra record.
        let mut spec = stored("secret.txt", b"ciphertext");
        spec.extra = extra_record(EXTRA_ENCRYPTION, &[0u8; 24]);
        let data = archive(&[file_block(&spec)]);
        let entries = list_rar(&data).unwrap();
        assert!(entries[0].encrypted);
        assert!(matches!(
            read_rar_entry(&data, &entries[0]),
            Err(ArchiveError::Unsupported(_))
        ));

        // Split across volumes.
        let mut spec = stored("part.bin", b"half");
        spec.header_flags = FLAG_SPLIT_AFTER;
        let data = archive(&[file_block(&spec)]);
        let entries = list_rar(&data).unwrap();
        assert!(entries[0].split);
        assert!(matches!(
            read_rar_entry(&data, &entries[0]),
            Err(ArchiveError::Unsupported(_))
        ));

        // RAR4 signature with garbage blocks: detected as RAR4
        // and rejected, never mis-parsed as RAR5.
        let mut data = RAR4_SIGNATURE.to_vec();
        data.extend_from_slice(&[0u8; 32]);
        assert!(is_rar4(&data));
        assert!(list_rar(&data).is_err());
    }

    fn hex_bytes(hex: &str) -> Vec<u8> {
        hex.trim()
            .as_bytes()
            .chunks(2)
            .map(|c| u8::from_str_radix(std::str::from_utf8(c).unwrap(), 16).unwrap())
            .collect()
    }

    // Fixtures generated independently of this crate (Python
    // hashlib.pbkdf2_hmac + hmac for the tweaked CRC, openssl
    // AES-256-CBC), password "p\u{e4}ssw\u{f6}rd-rar5" as UTF-8
    // bytes, KDF count 12. Entry fixture: stored secret.txt
    // (114 bytes, tweaked CRC), a plain public.txt neighbour,
    // and a compressed+encrypted packed-secret.bin whose
    // decrypted payload is stored filler, not a real compressed
    // stream (it was crafted when compressed+encrypted entries
    // were list-only; real decrypt-then-unpack coverage is in
    // rar5_encrypted_compressed_decrypts_and_unpacks).
    const RAR5_ENTRY_CRYPT_HEX: &str = include_str!("rar5_fixture_entry_crypt.hex");
    // Header-encrypted fixture: archive encryption header, then
    // IV + AES-256-CBC main/file/end headers; hidden/name.txt
    // (43 bytes) data encrypted under its own record, plain CRC.
    const RAR5_HEADER_CRYPT_HEX: &str = include_str!("rar5_fixture_header_crypt.hex");
    const RAR5_PASSWORD: &[u8] = "p\u{e4}ssw\u{f6}rd-rar5".as_bytes();

    #[test]
    fn rar5_kdf_matches_hashcat_example() {
        // hashcat mode 13000 example: password "hashcat", KDF
        // count 15; the check value is the published one.
        let salt: [u8; 16] = hex_bytes("74575567518807622265582327032280")
            .try_into()
            .unwrap();
        let keys = derive_rar5_keys(b"hashcat", &salt, 15).unwrap();
        assert_eq!(keys.check_value, hex_bytes("9843834ed0f7c754").as_slice());
        assert!(derive_rar5_keys(b"x", &salt, MAX_KDF_COUNT + 1).is_err());
    }

    #[test]
    fn rar5_encrypted_stored_entry_decrypts() {
        let data = hex_bytes(RAR5_ENTRY_CRYPT_HEX);
        // Lists without a password, encryption flagged honestly.
        let entries = list_rar(&data).unwrap();
        assert_eq!(entries.len(), 3);
        assert!(entries[0].encrypted && entries[0].is_decryptable_stored());
        assert!(entries[0].checksum_tweaked());
        assert!(!entries[0].is_stored());
        assert!(!entries[1].encrypted);
        assert!(entries[2].encrypted && entries[2].is_decryptable());
        assert!(!entries[2].is_decryptable_stored());
        // No password: password-required, never garbage.
        let err = read_rar_entry(&data, &entries[0]).unwrap_err();
        assert!(err.to_string().contains("password required"), "{err}");
        // Wrong password: caught by the check value.
        let err = read_rar_entry_with_password(&data, &entries[0], Some(b"wrong")).unwrap_err();
        assert!(err.to_string().contains("wrong password"), "{err}");
        // Correct password: exact plaintext, tweaked CRC verified.
        let plain = read_rar_entry_with_password(&data, &entries[0], Some(RAR5_PASSWORD)).unwrap();
        assert_eq!(plain, b"stored secret contents, RAR5 AES-256!\n".repeat(3));
        // Unencrypted neighbour ignores the password.
        assert_eq!(
            read_rar_entry_with_password(&data, &entries[1], Some(RAR5_PASSWORD)).unwrap(),
            b"public neighbour\n"
        );
        // Compressed+encrypted now decrypts then unpacks; this
        // fixture's payload is not a real compressed stream, so
        // with the password proven by the check value it fails
        // as a named refusal, never as fake extracted bytes.
        // The decrypted payload's first block header carries a
        // reserved size, named Unsupported by the PR #67
        // stream-refusal depth (previously a generic Invalid).
        assert_unsupported(
            read_rar_entry_with_password(&data, &entries[2], Some(RAR5_PASSWORD)),
            "rar5 reserved compressed block header size",
        );
        // Extract with the password aborts unwritten on the
        // corrupt compressed entry (pre-check), so nothing is
        // written.
        let dest = std::env::temp_dir().join(format!("crabby-rar-crypt-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dest);
        assert!(extract_rar_with_password(&data, &dest, Some(RAR5_PASSWORD)).is_err());
        assert!(!dest.join("secret.txt").exists());
        let _ = fs::remove_dir_all(&dest);
    }

    #[test]
    fn rar5_encrypted_headers_need_password_to_list() {
        let data = hex_bytes(RAR5_HEADER_CRYPT_HEX);
        let err = list_rar(&data).unwrap_err();
        assert!(err.to_string().contains("password required"), "{err}");
        let err = list_rar_with_password(&data, Some(b"wrong")).unwrap_err();
        assert!(err.to_string().contains("wrong password"), "{err}");
        let entries = list_rar_with_password(&data, Some(RAR5_PASSWORD)).unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].name, "hidden/name.txt");
        assert!(entries[0].encrypted && entries[0].is_decryptable_stored());
        assert!(!entries[0].checksum_tweaked());
        assert_eq!(
            read_rar_entry_with_password(&data, &entries[0], Some(RAR5_PASSWORD)).unwrap(),
            b"header-encrypted archive payload 0123456789"
        );
        assert_eq!(
            read_rar_entry_index_with_password(&data, 0, Some(RAR5_PASSWORD)).unwrap(),
            b"header-encrypted archive payload 0123456789"
        );
        // Extract end to end; wrong password writes nothing.
        let dest = std::env::temp_dir().join(format!("crabby-rar-hcrypt-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dest);
        assert!(extract_rar_with_password(&data, &dest, Some(b"wrong")).is_err());
        assert!(!dest.join("hidden/name.txt").exists());
        let written = extract_rar_with_password(&data, &dest, Some(RAR5_PASSWORD)).unwrap();
        assert_eq!(written.len(), 1);
        assert_eq!(
            fs::read(dest.join("hidden/name.txt")).unwrap(),
            b"header-encrypted archive payload 0123456789"
        );
        let _ = fs::remove_dir_all(&dest);
    }

    #[test]
    fn service_headers_skipped_and_link_entries_not_created() {
        // Comment service header (name "CMT") between files.
        let mut fields = Vec::new();
        vint(&mut fields, 0); // file flags
        vint(&mut fields, 7); // unpacked size
        vint(&mut fields, 0); // attributes
        vint(&mut fields, 0); // compression: stored
        vint(&mut fields, 1); // host OS
        vint(&mut fields, 3);
        fields.extend_from_slice(b"CMT");
        let comment = block(HEADER_SERVICE, 0, &fields, &[], b"comment");

        // Symlink via redirection extra record.
        let mut payload = Vec::new();
        vint(&mut payload, 1); // unix symlink
        vint(&mut payload, 0); // flags
        vint(&mut payload, 9);
        payload.extend_from_slice(b"target.tx");
        let mut link = stored("link.txt", b"");
        link.extra = extra_record(EXTRA_REDIRECTION, &payload);

        let data = archive(&[
            comment,
            file_block(&stored("real.txt", b"real")),
            file_block(&link),
        ]);
        let entries = list_rar(&data).unwrap();
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[1].link_target.as_deref(), Some("target.tx"));

        let dest = std::env::temp_dir().join(format!("crabby-rar-test-l-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dest);
        let written = extract_rar(&data, &dest).unwrap();
        assert_eq!(written.len(), 1);
        assert!(!dest.join("link.txt").exists());
        let _ = fs::remove_dir_all(&dest);
    }

    #[test]
    fn corrupt_and_unsafe_archives_rejected() {
        let data = archive(&[file_block(&stored("a.txt", b"abc"))]);
        // Flip a header byte: header CRC must catch it.
        let mut corrupt = data.clone();
        let at = corrupt.len() - 20;
        corrupt[at] ^= 0xff;
        assert!(list_rar(&corrupt).is_err());
        // Truncation inside the data area.
        assert!(list_rar(&data[..data.len() - 12]).is_err());
        // Garbage / empty.
        assert!(list_rar(b"not an archive").is_err());
        assert!(list_rar(&[]).is_err());
        // Data CRC mismatch (header CRC recomputed by builder over
        // a wrong data CRC is hard to craft here; instead corrupt
        // the stored data byte, which the data CRC covers).
        let mut bad_data = data.clone();
        let pos = bad_data.windows(3).position(|w| w == b"abc").unwrap();
        bad_data[pos] = b'z';
        let entries = list_rar(&bad_data).unwrap();
        assert!(matches!(
            read_rar_entry(&bad_data, &entries[0]),
            Err(ArchiveError::CrcMismatch { .. })
        ));
        // Zip-slip name must not extract outside dest.
        let evil = archive(&[file_block(&stored("../evil.txt", b"x"))]);
        let dest = std::env::temp_dir().join(format!("crabby-rar-test-e-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dest);
        assert!(matches!(
            extract_rar(&evil, &dest),
            Err(ArchiveError::UnsafePath(_))
        ));
        let _ = fs::remove_dir_all(&dest);
    }

    #[test]
    fn sfx_prefix_and_dispatch() {
        let mut data = b"MZ fake sfx stub".to_vec();
        data.extend_from_slice(&archive(&[file_block(&stored("a.txt", b"abc"))]));
        let entries = list_rar(&data).unwrap();
        assert_eq!(entries[0].name, "a.txt");
        assert_eq!(read_rar_entry(&data, &entries[0]).unwrap(), b"abc");

        // Format dispatch (magic at offset 0).
        let plain = archive(&[file_block(&stored("a.txt", b"abc"))]);
        assert_eq!(
            crate::archive::detect_format(&plain),
            Some(crate::archive::ArchiveFormat::Rar)
        );
        assert_eq!(
            crate::archive::list_archive(&plain).unwrap()[0].name,
            "a.txt"
        );
        assert_eq!(
            crate::archive::read_archive_entry(&plain, 0).unwrap(),
            b"abc"
        );
    }
    // ---- RAR4 spec-crafted fixtures ----
    // Block: HEAD_CRC u16 (low half of header CRC-32), type,
    // flags, HEAD_SIZE, then type fields; data area follows.
    fn rar4_block(header_type: u8, flags: u16, fields: &[u8], data: &[u8]) -> Vec<u8> {
        let head_size = (7 + fields.len()) as u16;
        let mut header = vec![0u8, 0, header_type];
        header.extend_from_slice(&flags.to_le_bytes());
        header.extend_from_slice(&head_size.to_le_bytes());
        header.extend_from_slice(fields);
        let crc = crc32(&header[2..]) as u16;
        header[0..2].copy_from_slice(&crc.to_le_bytes());
        header.extend_from_slice(data);
        header
    }

    fn rar4_main(flags: u16) -> Vec<u8> {
        rar4_block(HEAD3_MAIN, flags, &[0u8; 6], &[])
    }

    fn rar4_end() -> Vec<u8> {
        rar4_block(HEAD3_ENDARC, 0, &[], &[])
    }

    struct Rar4Spec<'a> {
        name: &'a [u8],
        data: &'a [u8],
        method: u8,
        flags: u16,
        host: u8,
        attr: u32,
        /// DOS datetime packed as (date << 16) | time.
        ftime: u32,
        unp_size: Option<u64>,
        salt: bool,
        salt_byte: u8,
        exttime: &'a [u8],
        high_sizes: Option<(u32, u32)>,
        crc_override: Option<u32>,
        unp_ver: u8,
    }

    fn rar4_stored<'a>(name: &'a [u8], data: &'a [u8]) -> Rar4Spec<'a> {
        // 2023-11-14 22:13:20 (DOS, UTC-naive) = unix 1700000000.
        let date: u32 = ((2023 - 1980) << 9) | (11 << 5) | 14;
        let time: u32 = (22 << 11) | (13 << 5) | 10;
        Rar4Spec {
            name,
            data,
            method: 0x30,
            flags: 0,
            host: 3, // unix
            attr: 0o100644,
            ftime: (date << 16) | time,
            unp_size: None,
            salt: false,
            salt_byte: 0xab,
            exttime: &[],
            high_sizes: None,
            crc_override: None,
            unp_ver: 29,
        }
    }

    fn rar4_file(spec: &Rar4Spec) -> Vec<u8> {
        let mut flags = HD_ADD_SIZE | spec.flags;
        if spec.salt {
            flags |= LHD_SALT;
        }
        if !spec.exttime.is_empty() {
            flags |= LHD_EXTTIME;
        }
        if spec.high_sizes.is_some() {
            flags |= LHD_LARGE;
        }
        let mut fields = Vec::new();
        fields.extend_from_slice(&(spec.data.len() as u32).to_le_bytes()); // pack
        let unp = spec.unp_size.unwrap_or(spec.data.len() as u64);
        fields.extend_from_slice(&(unp as u32).to_le_bytes());
        fields.push(spec.host);
        fields.extend_from_slice(
            &spec
                .crc_override
                .unwrap_or_else(|| crc32(spec.data))
                .to_le_bytes(),
        );
        fields.extend_from_slice(&spec.ftime.to_le_bytes());
        fields.push(spec.unp_ver); // unpack version
        fields.push(spec.method);
        fields.extend_from_slice(&(spec.name.len() as u16).to_le_bytes());
        fields.extend_from_slice(&spec.attr.to_le_bytes());
        if let Some((high_pack, high_unp)) = spec.high_sizes {
            fields.extend_from_slice(&high_pack.to_le_bytes());
            fields.extend_from_slice(&high_unp.to_le_bytes());
        }
        fields.extend_from_slice(spec.name);
        if spec.salt {
            fields.extend_from_slice(&[spec.salt_byte; 8]);
        }
        fields.extend_from_slice(spec.exttime);
        rar4_block(HEAD3_FILE, flags, &fields, spec.data)
    }

    fn rar4_archive(blocks: &[Vec<u8>]) -> Vec<u8> {
        let mut out = RAR4_SIGNATURE.to_vec();
        out.extend_from_slice(&rar4_main(0));
        for b in blocks {
            out.extend_from_slice(b);
        }
        out.extend_from_slice(&rar4_end());
        out
    }

    #[test]
    fn rar4_stored_entries_list_read_extract() {
        let mut dir = rar4_stored(b"docs\\", b"");
        dir.host = 2; // windows: backslash separators, DOS attr
        dir.attr = 0x10;
        dir.flags = LHD_DICT_MASK; // directory marker
        let mut win_file = rar4_stored(b"docs\\readme.txt", b"hello rar4");
        win_file.host = 2;
        win_file.attr = 0x20;
        // Old comment block (0x75) and a service header (0x7a,
        // file-shaped) between entries: both skipped.
        let mut comment_fields = Vec::new();
        comment_fields.extend_from_slice(&7u32.to_le_bytes()); // ADD_SIZE
        comment_fields.extend_from_slice(&[0u8; 6]);
        let comment = rar4_block(0x75, HD_ADD_SIZE, &comment_fields, b"comment");
        let mut service_spec = rar4_stored(b"CMT", b"service-data");
        service_spec.flags = LHD_SOLID;
        let service = {
            let block = rar4_file(&service_spec);
            // Retype the file block as a service header and fix CRC.
            let mut block = block;
            block[2] = HEAD3_SERVICE;
            let head_size = u16::from_le_bytes(block[5..7].try_into().unwrap()) as usize;
            let crc = crc32(&block[2..head_size]) as u16;
            block[0..2].copy_from_slice(&crc.to_le_bytes());
            block
        };
        let data = rar4_archive(&[
            rar4_file(&dir),
            comment,
            rar4_file(&win_file),
            service,
            rar4_file(&rar4_stored("ünïcode.bin".as_bytes(), &[0u8, 1, 2, 255])),
            rar4_file(&rar4_stored(b"empty.txt", b"")),
        ]);
        assert!(is_rar4(&data));
        let entries = list_rar(&data).unwrap();
        assert_eq!(entries.len(), 4);
        assert!(entries[0].is_dir);
        assert_eq!(entries[0].name, "docs");
        assert_eq!(entries[1].name, "docs/readme.txt");
        assert_eq!(entries[1].size, 10);
        assert_eq!(entries[1].packed_size, 10);
        assert_eq!(entries[1].method, 0);
        assert_eq!(entries[1].algorithm_version, 29);
        assert_eq!(entries[1].host_os, 0);
        assert_eq!(entries[1].mtime_unix, Some(1_700_000_000));
        assert_eq!(entries[1].crc32(), Some(crc32(b"hello rar4")));
        assert!(entries[1].is_stored());
        assert_eq!(read_rar_entry(&data, &entries[1]).unwrap(), b"hello rar4");
        assert_eq!(entries[2].host_os, 1);
        assert_eq!(entries[2].mode, Some(0o644));
        assert_eq!(
            read_rar_entry(&data, &entries[2]).unwrap(),
            vec![0, 1, 2, 255]
        );
        assert_eq!(read_rar_entry(&data, &entries[3]).unwrap(), b"");

        let dest = std::env::temp_dir().join(format!("crabby-rar4-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dest);
        let written = extract_rar(&data, &dest).unwrap();
        assert_eq!(written.len(), 3);
        assert_eq!(
            fs::read(dest.join("docs/readme.txt")).unwrap(),
            b"hello rar4"
        );
        let _ = fs::remove_dir_all(&dest);

        // Format dispatch sees RAR4 too.
        assert_eq!(
            crate::archive::detect_format(&data),
            Some(crate::archive::ArchiveFormat::Rar)
        );
        assert_eq!(
            crate::archive::list_archive(&data).unwrap()[1].name,
            "docs/readme.txt"
        );
        assert_eq!(
            crate::archive::read_archive_entry(&data, 1).unwrap(),
            b"hello rar4"
        );
    }

    #[test]
    fn rar4_compressed_encrypted_split_list_only() {
        // Compressed (method 0x33 = normal) solid garbage: lists,
        // read/extract fail on the stream and nothing is written.
        let mut spec = rar4_stored(b"packed.txt", b"not really compressed");
        spec.method = 0x33;
        spec.unp_size = Some(1000);
        spec.flags = LHD_SOLID;
        let data = rar4_archive(&[rar4_file(&spec)]);
        let entries = list_rar(&data).unwrap();
        assert_eq!(entries[0].method, 3);
        assert_eq!(entries[0].size, 1000);
        assert!(entries[0].solid);
        assert!(!entries[0].is_stored());
        assert!(read_rar_entry(&data, &entries[0]).is_err());
        let dest = std::env::temp_dir().join(format!("crabby-rar4-test-c-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dest);
        assert!(extract_rar(&data, &dest).is_err());
        assert!(!dest.join("packed.txt").exists());
        let _ = fs::remove_dir_all(&dest);

        // Encrypted stored entry with salt: never returned as plain.
        let mut spec = rar4_stored(b"secret.txt", b"ciphertext123456");
        spec.flags = LHD_PASSWORD;
        spec.salt = true;
        let data = rar4_archive(&[rar4_file(&spec)]);
        let entries = list_rar(&data).unwrap();
        assert!(entries[0].encrypted);
        assert!(matches!(
            read_rar_entry(&data, &entries[0]),
            Err(ArchiveError::Unsupported(_))
        ));

        // Split before/after: detection error on read.
        for flag in [LHD_SPLIT_BEFORE, LHD_SPLIT_AFTER] {
            let mut spec = rar4_stored(b"part.bin", b"half");
            spec.flags = flag;
            let data = rar4_archive(&[rar4_file(&spec)]);
            let entries = list_rar(&data).unwrap();
            assert!(entries[0].split);
            assert!(matches!(
                read_rar_entry(&data, &entries[0]),
                Err(ArchiveError::Unsupported(_))
            ));
        }

        // Encrypted headers (main-header password flag).
        let mut data = RAR4_SIGNATURE.to_vec();
        data.extend_from_slice(&rar4_main(MHD_PASSWORD));
        data.extend_from_slice(&[0u8; 32]);
        assert!(matches!(list_rar(&data), Err(ArchiveError::Unsupported(_))));
    }

    fn hex_fixture(text: &str) -> Vec<u8> {
        let text = text.trim();
        (0..text.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
            .collect()
    }

    #[test]
    fn rar4_kdf_matches_hashcat_example() {
        // Published hashcat mode-12500 (RAR3-hp) example:
        // password "hashcat", salt 45109af8ab5f297a, ciphertext
        // adbf6c5385d7a40373e8f77d7b89d317 decrypts to an
        // end-of-archive header (type 0x7b, flags 0x4000, size 7).
        let salt: [u8; 8] = [0x45, 0x10, 0x9a, 0xf8, 0xab, 0x5f, 0x29, 0x7a];
        let cipher = hex_fixture("adbf6c5385d7a40373e8f77d7b89d317");
        let plain = rar4_decrypt(b"hashcat", &salt, &cipher).unwrap();
        assert_eq!(plain[2], HEAD3_ENDARC);
        assert_eq!(u16_le(&plain, 3).unwrap(), 0x4000);
        assert_eq!(u16_le(&plain, 5).unwrap(), 7);
        assert_eq!(crc32(&plain[2..7]) as u16, u16_le(&plain, 0).unwrap());
    }

    // Fixtures generated independently of the product code:
    // Python hashlib SHA-1 KDF (262144 rounds, counter/IV/key
    // rules as documented on rar4_derive_key_iv) + OpenSSL
    // AES-128-CBC, spec-crafted headers, password
    // "pässwörd-🔑" (UTF-8 bytes here, UTF-16LE in the KDF).
    const RAR4_PW: &[u8] = "pässwörd-🔑".as_bytes();
    const RAR4_SECRET: &[u8] = b"RAR4 stored secret contents, AES-128 CBC.\nRAR4 stored secret contents, AES-128 CBC.\nRAR4 stored secret contents, AES-128 CBC.\n";

    #[test]
    fn rar4_encrypted_stored_entry_decrypts() {
        let data = hex_fixture(include_str!("rar4_fixture_entry_crypt.hex"));
        let entries = list_rar(&data).unwrap();
        assert_eq!(entries.len(), 3);
        assert!(entries[0].encrypted);
        assert!(entries[0].is_decryptable_stored());
        assert_eq!(entries[0].size, RAR4_SECRET.len() as u64);
        assert_eq!(entries[0].packed_size, 128); // padded to 16
                                                 // No password / wrong password: honest refusal, no data.
        let err = read_rar_entry(&data, &entries[0]).unwrap_err();
        assert!(err.to_string().contains("password required"), "{err}");
        let err = read_rar_entry_with_password(&data, &entries[0], Some(b"wrong")).unwrap_err();
        assert!(err.to_string().contains("wrong password"), "{err}");
        // Correct password decrypts + CRC-verifies; the plain
        // neighbour ignores the password.
        assert_eq!(
            read_rar_entry_with_password(&data, &entries[0], Some(RAR4_PW)).unwrap(),
            RAR4_SECRET
        );
        assert_eq!(
            read_rar_entry_with_password(&data, &entries[1], Some(RAR4_PW)).unwrap(),
            b"plain neighbour\n"
        );
        // Compressed + encrypted: decryptable in principle, but
        // this fixture's decrypted payload is zero filler, not a
        // real unpack-version-29 stream, so it fails as
        // wrong-password-or-corrupt, never as fake bytes. Real
        // decrypt-then-unpack coverage is in
        // rar4_encrypted_compressed_decrypts_and_unpacks.
        assert!(entries[2].encrypted);
        assert!(entries[2].is_decryptable());
        assert!(!entries[2].is_decryptable_stored());
        let err = read_rar_entry_with_password(&data, &entries[2], Some(RAR4_PW)).unwrap_err();
        assert!(
            err.to_string().contains("wrong password or corrupt"),
            "{err}"
        );
        // Extract with a wrong password writes nothing (the
        // compressed entry also blocks a full extract, so use a
        // single-entry selection through the index reader).
        assert_eq!(
            read_rar_entry_index_with_password(&data, 0, Some(RAR4_PW)).unwrap(),
            RAR4_SECRET
        );
    }

    #[test]
    fn rar4_encrypted_headers_list_and_read() {
        let data = hex_fixture(include_str!("rar4_fixture_header_crypt.hex"));
        // Cannot even list without the password.
        let err = list_rar(&data).unwrap_err();
        assert!(err.to_string().contains("password required"), "{err}");
        let err = list_rar_with_password(&data, Some(b"wrong")).unwrap_err();
        assert!(err.to_string().contains("wrong password"), "{err}");
        let entries = list_rar_with_password(&data, Some(RAR4_PW)).unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].name, "hidden.txt");
        assert!(entries[0].is_decryptable_stored());
        assert_eq!(
            read_rar_entry_with_password(&data, &entries[0], Some(RAR4_PW)).unwrap(),
            RAR4_SECRET
        );
        let dest = std::env::temp_dir().join(format!("crabby-rar4-hp-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dest);
        assert!(extract_rar_with_password(&data, &dest, Some(b"wrong")).is_err());
        assert!(!dest.join("hidden.txt").exists());
        let report = extract_rar_with_password_and_report(&data, &dest, Some(RAR4_PW)).unwrap();
        assert_eq!(report.written.len(), 1);
        assert_eq!(fs::read(dest.join("hidden.txt")).unwrap(), RAR4_SECRET);
        let _ = fs::remove_dir_all(&dest);
    }

    #[test]
    fn rar4_split_encrypted_stored_reassembles() {
        // Ciphertext split mid-block across two volumes; the
        // merged entry decrypts as one CBC stream. Encryption
        // here uses the production KDF/AES (split reassembly is
        // what this covers; crypto is proven by the fixtures
        // above and the hashcat vector).
        let plain: Vec<u8> = (0..100u8).collect();
        let salt = [0x5au8; 8];
        let (key, iv) = rar4_derive_key_iv(RAR4_PW, &salt).unwrap();
        let aes = foundation::aes::Aes::new(&key).unwrap();
        let mut padded = plain.clone();
        padded.resize(112, 0);
        let mut cipher = Vec::new();
        let mut previous = iv;
        for block in padded.chunks_exact(16) {
            let mut input = [0u8; 16];
            for i in 0..16 {
                input[i] = block[i] ^ previous[i];
            }
            previous = aes.encrypt_block(&input);
            cipher.extend_from_slice(&previous);
        }
        let frag = |data: &[u8], flags: u16| {
            let mut spec = rar4_stored(b"split-secret.bin", data);
            spec.flags = flags | LHD_PASSWORD;
            spec.salt = true;
            spec.unp_size = Some(plain.len() as u64);
            spec.crc_override = Some(crc32(&plain));
            rar4_file(&spec)
        };
        // rar4_file writes a fixed 0xab salt; patch it to `salt`
        // and fix the header CRC.
        let patch_salt = |mut block: Vec<u8>| {
            let head_size = u16::from_le_bytes(block[5..7].try_into().unwrap()) as usize;
            block[head_size - 8..head_size].copy_from_slice(&salt);
            let crc = crc32(&block[2..head_size]) as u16;
            block[0..2].copy_from_slice(&crc.to_le_bytes());
            block
        };
        let vol1 = {
            let mut out = RAR4_SIGNATURE.to_vec();
            out.extend_from_slice(&rar4_main(MHD_VOLUME));
            out.extend_from_slice(&patch_salt(frag(&cipher[..50], LHD_SPLIT_AFTER)));
            out.extend_from_slice(&rar4_block(HEAD3_ENDARC, EARC_NEXT_VOLUME, &[], &[]));
            out
        };
        let vol2 = {
            let mut out = RAR4_SIGNATURE.to_vec();
            out.extend_from_slice(&rar4_main(MHD_VOLUME));
            out.extend_from_slice(&patch_salt(frag(&cipher[50..], LHD_SPLIT_BEFORE)));
            out.extend_from_slice(&rar4_end());
            out
        };
        let entries = list_rar_volumes(&[&vol1, &vol2]).unwrap();
        assert_eq!(entries.len(), 1);
        assert!(entries[0].is_decryptable_stored());
        assert_eq!(
            read_rar_entry_volumes_with_password(&[&vol1, &vol2], &entries[0], Some(RAR4_PW))
                .unwrap(),
            plain
        );
        let err = read_rar_entry_volumes_with_password(&[&vol1, &vol2], &entries[0], Some(b"nope"))
            .unwrap_err();
        assert!(err.to_string().contains("wrong password"), "{err}");
    }

    #[test]
    fn rar4_unicode_names() {
        // Encoded-Unicode form, hand-assembled per the opcode
        // layout: plain "h?llo?.txt" + 0 + encoding of
        // "héllo→.txt" (literal, high-byte, plain run,
        // literal UTF-16 unit, plain run).
        let mut name = b"h?llo?.txt".to_vec();
        name.push(0);
        name.extend_from_slice(&[0x00, 0x1e, b'h', 0xe9, 0x01, 0x92, 0x21, 0xc0, 0x02]);
        let mut spec = rar4_stored(&name, b"x");
        spec.flags = LHD_UNICODE;
        // Cyrillic via shared high byte 0x04: "привет.txt".
        let mut name2 = b"??????.txt".to_vec();
        name2.push(0);
        name2.extend_from_slice(&[0x04, 0x55, 0x3f, 0x40, 0x38, 0x32, 0x5c, 0x35, 0x42, 0x02]);
        let mut spec2 = rar4_stored(&name2, b"y");
        spec2.flags = LHD_UNICODE;
        // UTF-8 form: unicode flag, no zero byte.
        let mut spec3 = rar4_stored("café.txt".as_bytes(), b"z");
        spec3.flags = LHD_UNICODE;
        let data = rar4_archive(&[rar4_file(&spec), rar4_file(&spec2), rar4_file(&spec3)]);
        let entries = list_rar(&data).unwrap();
        assert_eq!(entries[0].name, "héllo→.txt");
        assert_eq!(entries[1].name, "привет.txt");
        assert_eq!(entries[2].name, "café.txt");

        // Correction run: plain "abc" shifted by 0 with high
        // byte 0x04 gives U+0461 U+0462 U+0463.
        let mut raw = b"abc".to_vec();
        raw.push(0);
        raw.extend_from_slice(&[0x04, 0xc0, 0x81, 0x00]);
        assert_eq!(
            decode_rar4_name(&raw, LHD_UNICODE).unwrap(),
            "\u{461}\u{462}\u{463}"
        );
        // Run overrunning the plain name is rejected.
        let mut raw = b"ab".to_vec();
        raw.push(0);
        raw.extend_from_slice(&[0x00, 0xc0, 0x7f]);
        assert!(decode_rar4_name(&raw, LHD_UNICODE).is_err());
    }

    #[test]
    fn rar4_large_exttime_symlink_and_corruption() {
        // 64-bit size halves present (zero high halves here; a
        // nonzero high packed size truncates against real data).
        let mut spec = rar4_stored(b"big.bin", b"small");
        spec.high_sizes = Some((0, 0));
        // Extended time: mtime present + add-one-second, ctime
        // present with a DOS field to skip.
        let mut spec2 = rar4_stored(b"odd.txt", b"odd");
        let exttime: [u8; 6] = [0x00, 0xc8, 0, 0, 0, 0]; // flags 0xc800 + ctime
        spec2.exttime = &exttime;
        // Unix symlink: listed with target, never created.
        let mut link = rar4_stored(b"link.txt", b"target.txt");
        link.attr = 0o120777;
        let data = rar4_archive(&[rar4_file(&spec), rar4_file(&spec2), rar4_file(&link)]);
        let entries = list_rar(&data).unwrap();
        assert_eq!(read_rar_entry(&data, &entries[0]).unwrap(), b"small");
        assert_eq!(entries[1].mtime_unix, Some(1_700_000_001));
        assert_eq!(entries[2].link_target.as_deref(), Some("target.txt"));
        assert!(matches!(
            read_rar_entry(&data, &entries[2]),
            Err(ArchiveError::Unsupported(_))
        ));
        let dest = std::env::temp_dir().join(format!("crabby-rar4-test-l-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dest);
        let written = extract_rar(&data, &dest).unwrap();
        assert_eq!(written.len(), 2);
        assert!(!dest.join("link.txt").exists());
        let _ = fs::remove_dir_all(&dest);

        let mut spec = rar4_stored(b"huge.bin", b"small");
        spec.high_sizes = Some((1, 1));
        assert!(list_rar(&rar4_archive(&[rar4_file(&spec)])).is_err());

        // Header CRC, data CRC, truncation, zip-slip, unknown
        // header types.
        let data = rar4_archive(&[rar4_file(&rar4_stored(b"a.txt", b"abc"))]);
        let mut corrupt = data.clone();
        corrupt[20] ^= 0xff; // inside main/file header area
        assert!(list_rar(&corrupt).is_err());
        let mut bad_data = data.clone();
        let pos = bad_data.windows(3).position(|w| w == b"abc").unwrap();
        bad_data[pos] = b'z';
        let entries = list_rar(&bad_data).unwrap();
        assert!(matches!(
            read_rar_entry(&bad_data, &entries[0]),
            Err(ArchiveError::CrcMismatch { .. })
        ));
        assert!(list_rar(&data[..data.len() - 10]).is_err());
        let evil = rar4_archive(&[rar4_file(&rar4_stored(b"../evil.txt", b"x"))]);
        let dest = std::env::temp_dir().join(format!("crabby-rar4-test-e-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dest);
        assert!(matches!(
            extract_rar(&evil, &dest),
            Err(ArchiveError::UnsafePath(_))
        ));
        let _ = fs::remove_dir_all(&dest);

        let unknown = rar4_archive(&[rar4_block(0x7c, 0, &[0u8; 4], &[])]);
        assert!(matches!(
            list_rar(&unknown),
            Err(ArchiveError::Unsupported(_))
        ));
        let skippable = rar4_archive(&[
            rar4_block(
                0x7c,
                HD_SKIP_UNKNOWN | HD_ADD_SIZE,
                &3u32.to_le_bytes(),
                b"xyz",
            ),
            rar4_file(&rar4_stored(b"a.txt", b"abc")),
        ]);
        assert_eq!(list_rar(&skippable).unwrap()[0].name, "a.txt");

        // SFX stub before the RAR4 signature.
        let mut sfx = b"MZ fake sfx stub".to_vec();
        sfx.extend_from_slice(&data);
        let entries = list_rar(&sfx).unwrap();
        assert_eq!(read_rar_entry(&sfx, &entries[0]).unwrap(), b"abc");
    }
    // ---- multi-volume fixtures ----
    // RAR5 volume: main header archive flags 0x0001 (volume set)
    // | 0x0002 (volume number present, 0-based); end header flags
    // 0x0001 when more volumes follow.
    fn rar5_volume(number: u64, blocks: &[Vec<u8>], more: bool) -> Vec<u8> {
        let mut main_fields = Vec::new();
        vint(&mut main_fields, 0x0003);
        vint(&mut main_fields, number);
        let mut out = RAR5_SIGNATURE.to_vec();
        out.extend_from_slice(&block(HEADER_MAIN, 0, &main_fields, &[], &[]));
        for b in blocks {
            out.extend_from_slice(b);
        }
        let mut end_fields = Vec::new();
        vint(&mut end_fields, if more { 0x0003 } else { 0x0002 });
        vint(&mut end_fields, number);
        out.extend_from_slice(&block(HEADER_END, 0, &end_fields, &[], &[]));
        out
    }

    fn split_spec<'a>(
        name: &'a str,
        fragment: &'a [u8],
        full: &[u8],
        header_flags: u64,
    ) -> FileSpec<'a> {
        FileSpec {
            header_flags,
            unpacked_size: Some(full.len() as u64),
            crc_override: Some(crc32(full)),
            ..stored(name, fragment)
        }
    }

    /// Three RAR5 volumes: a whole file, a stored file split
    /// across all three, then a whole file in the last volume.
    fn rar5_three_volumes() -> (Vec<u8>, Vec<u8>, Vec<u8>, Vec<u8>) {
        let full: Vec<u8> = (0u8..=255).cycle().take(1000).collect();
        let v1 = rar5_volume(
            0,
            &[
                file_block(&stored("first.txt", b"first")),
                file_block(&split_spec(
                    "big.bin",
                    &full[..400],
                    &full,
                    FLAG_SPLIT_AFTER,
                )),
            ],
            true,
        );
        let v2 = rar5_volume(
            1,
            &[file_block(&split_spec(
                "big.bin",
                &full[400..700],
                &full,
                FLAG_SPLIT_BEFORE | FLAG_SPLIT_AFTER,
            ))],
            true,
        );
        let v3 = rar5_volume(
            2,
            &[
                file_block(&split_spec(
                    "big.bin",
                    &full[700..],
                    &full,
                    FLAG_SPLIT_BEFORE,
                )),
                file_block(&stored("last.txt", b"last")),
            ],
            false,
        );
        (v1, v2, v3, full)
    }

    #[test]
    fn rar5_split_stored_reassembles_across_volumes() {
        let (v1, v2, v3, full) = rar5_three_volumes();
        let volumes: Vec<&[u8]> = vec![&v1, &v2, &v3];
        let entries = list_rar_volumes(&volumes).unwrap();
        assert_eq!(entries.len(), 3);
        assert_eq!(entries[0].name, "first.txt");
        let big = &entries[1];
        assert_eq!(big.name, "big.bin");
        assert_eq!(big.size, 1000);
        assert_eq!(big.packed_size, 1000);
        assert!(big.split);
        assert!(!big.split_before && !big.split_after);
        assert_eq!(big.fragment_count(), 3);
        assert!(big.is_stored());
        assert_eq!(big.crc32(), Some(crc32(&full)));
        assert_eq!(read_rar_entry_volumes(&volumes, big).unwrap(), full);
        // Entry wholly in volume 3 reads through the set, and is
        // refused through the single-volume reader (its fragment
        // offset belongs to volume 3, not volume 1).
        assert_eq!(
            read_rar_entry_volumes(&volumes, &entries[2]).unwrap(),
            b"last"
        );
        assert!(matches!(
            read_rar_entry(&v1, &entries[2]),
            Err(ArchiveError::Unsupported(_))
        ));
        assert!(matches!(
            read_rar_entry(&v1, big),
            Err(ArchiveError::Unsupported(_))
        ));

        let dest = std::env::temp_dir().join(format!("crabby-rar-mv-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dest);
        let written = extract_rar_volumes(&volumes, &dest).unwrap();
        assert_eq!(written.len(), 3);
        assert_eq!(fs::read(dest.join("big.bin")).unwrap(), full);
        assert_eq!(fs::read(dest.join("first.txt")).unwrap(), b"first");
        assert_eq!(fs::read(dest.join("last.txt")).unwrap(), b"last");
        let _ = fs::remove_dir_all(&dest);

        // Incomplete set: missing-volume error, not a partial list.
        assert!(matches!(
            list_rar_volumes(&[&v1, &v2]),
            Err(ArchiveError::MissingVolume(_))
        ));
        // Starting mid-set (continuation without its first volume).
        assert!(matches!(
            list_rar_volumes(&[&v2, &v3]),
            Err(ArchiveError::MissingVolume(_))
        ));
        // Extra volume after the final one.
        assert!(list_rar_volumes(&[&v1, &v2, &v3, &v3]).is_err());
        // Volumes out of order: volume numbers betray it.
        assert!(list_rar_volumes(&[&v2, &v1, &v3]).is_err());
    }

    #[test]
    fn rar5_split_blake2sp_packed_fragments_and_unpacked() {
        // Non-final fragment's hash record covers its packed
        // bytes, the final fragment's covers the whole unpacked
        // data (digests computed independently via Python
        // hashlib tree mode).
        let full: Vec<u8> = b"0123456789abcdef".repeat(8);
        let frag_digest: [u8; 32] =
            hex_bytes("2f31cdbdd61c2749dde071c3d9df52df0e4debd4e03891d209484c7196117b6b")
                .try_into()
                .unwrap();
        let full_digest: [u8; 32] =
            hex_bytes("8aa4f5af58b100069f2e29d8f519e6c80ecf0cc5dc4730d1c28fe7af86575e6c")
                .try_into()
                .unwrap();
        let build = |first: &[u8]| {
            let mut a = split_spec("big.bin", first, &full, FLAG_SPLIT_AFTER);
            a.extra = hash_extra(&frag_digest);
            let mut b = split_spec("big.bin", &full[64..], &full, FLAG_SPLIT_BEFORE);
            b.extra = hash_extra(&full_digest);
            (
                rar5_volume(0, &[file_block(&a)], true),
                rar5_volume(1, &[file_block(&b)], false),
            )
        };
        let (v1, v2) = build(&full[..64]);
        // A lone first volume lists the fragment without an
        // unpacked hash (its record is the packed fragment's).
        let lone = list_rar(&v1).unwrap();
        assert_eq!(lone[0].blake2sp(), None);
        let entries = list_rar_volumes(&[&v1, &v2]).unwrap();
        assert_eq!(entries[0].blake2sp(), Some(full_digest));
        assert_eq!(
            read_rar_entry_volumes(&[&v1, &v2], &entries[0]).unwrap(),
            full
        );
        // Corrupt the first fragment's packed bytes (its CRC
        // override still carries the full-data CRC, which the
        // merged entry would only fail after reassembly): the
        // packed-fragment hash catches it as HashMismatch.
        let mut bad_first = full[..64].to_vec();
        bad_first[0] ^= 0xff;
        let (v1, v2) = build(&bad_first);
        let entries = list_rar_volumes(&[&v1, &v2]).unwrap();
        assert!(matches!(
            read_rar_entry_volumes(&[&v1, &v2], &entries[0]),
            Err(ArchiveError::HashMismatch { expected, .. }) if expected == frag_digest
        ));
    }

    #[test]
    fn rar5_split_encrypted_stored_decrypts_across_volumes() {
        // Ciphertext sliced mid-block across two volumes; the
        // fragments reassemble before CBC decryption. Crypto
        // itself is proven by the Python fixtures above; this
        // covers split reassembly + merge of identical records.
        let plain: Vec<u8> = (0u8..100).collect();
        let salt = [0x42u8; 16];
        let iv = [0x24u8; 16];
        let keys = derive_rar5_keys(RAR5_PASSWORD, &salt, 10).unwrap();
        let cipher = foundation::aes::Aes::new(&keys.key).unwrap();
        let mut padded = plain.clone();
        padded.resize(112, 0);
        let mut ciphertext = Vec::new();
        let mut previous = iv;
        for chunk in padded.chunks_exact(16) {
            let block: [u8; 16] = std::array::from_fn(|i| chunk[i] ^ previous[i]);
            previous = cipher.encrypt_block(&block);
            ciphertext.extend_from_slice(&previous);
        }
        let mut record_payload = Vec::new();
        vint(&mut record_payload, 0); // version AES-256
        vint(&mut record_payload, 0x0003); // check value + tweaked CRC
        record_payload.push(10); // KDF count
        record_payload.extend_from_slice(&salt);
        record_payload.extend_from_slice(&iv);
        record_payload.extend_from_slice(&keys.check_value);
        record_payload.extend_from_slice(&foundation::crypto::sha256(&keys.check_value)[..4]);
        let record = extra_record(EXTRA_ENCRYPTION, &record_payload);
        let tweaked = tweaked_crc32(crc32(&plain), &keys.hash_key);
        let mut a = split_spec("secret.bin", &ciphertext[..50], &plain, FLAG_SPLIT_AFTER);
        a.crc_override = Some(tweaked);
        a.extra = record.clone();
        let mut b = split_spec("secret.bin", &ciphertext[50..], &plain, FLAG_SPLIT_BEFORE);
        b.crc_override = Some(tweaked);
        b.extra = record;
        let v1 = rar5_volume(0, &[file_block(&a)], true);
        let v2 = rar5_volume(1, &[file_block(&b)], false);
        let entries = list_rar_volumes(&[&v1, &v2]).unwrap();
        assert_eq!(entries.len(), 1);
        assert!(entries[0].split && entries[0].is_decryptable_stored());
        let err = read_rar_entry_volumes(&[&v1, &v2], &entries[0]).unwrap_err();
        assert!(err.to_string().contains("password required"), "{err}");
        assert_eq!(
            read_rar_entry_volumes_with_password(&[&v1, &v2], &entries[0], Some(RAR5_PASSWORD))
                .unwrap(),
            plain
        );
        let dest = std::env::temp_dir().join(format!("crabby-rar-mv-crypt-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dest);
        assert!(extract_rar_volumes_with_password(&[&v1, &v2], &dest, Some(b"wrong")).is_err());
        assert!(!dest.join("secret.bin").exists());
        extract_rar_volumes_with_password(&[&v1, &v2], &dest, Some(RAR5_PASSWORD)).unwrap();
        assert_eq!(fs::read(dest.join("secret.bin")).unwrap(), plain);
        let _ = fs::remove_dir_all(&dest);
    }

    #[test]
    fn rar5_split_between_files_and_empty_fragment() {
        // Volume boundary between files (no split entry): the set
        // still sequences via the end header's more-volumes flag.
        let v1 = rar5_volume(0, &[file_block(&stored("a.txt", b"a"))], true);
        let v2 = rar5_volume(1, &[file_block(&stored("b.txt", b"b"))], false);
        let entries = list_rar_volumes(&[&v1, &v2]).unwrap();
        assert_eq!(entries.len(), 2);
        assert_eq!(
            read_rar_entry_volumes(&[&v1, &v2], &entries[1]).unwrap(),
            b"b"
        );
        assert!(matches!(
            list_rar_volumes(&[&v1]),
            Err(ArchiveError::MissingVolume(_))
        ));

        // Zero-length middle fragment still reassembles.
        let full = b"0123456789";
        let v1 = rar5_volume(
            0,
            &[file_block(&split_spec(
                "x.bin",
                &full[..4],
                full,
                FLAG_SPLIT_AFTER,
            ))],
            true,
        );
        let v2 = rar5_volume(
            1,
            &[file_block(&split_spec(
                "x.bin",
                &[],
                full,
                FLAG_SPLIT_BEFORE | FLAG_SPLIT_AFTER,
            ))],
            true,
        );
        let v3 = rar5_volume(
            2,
            &[file_block(&split_spec(
                "x.bin",
                &full[4..],
                full,
                FLAG_SPLIT_BEFORE,
            ))],
            false,
        );
        let entries = list_rar_volumes(&[&v1, &v2, &v3]).unwrap();
        assert_eq!(
            read_rar_entry_volumes(&[&v1, &v2, &v3], &entries[0]).unwrap(),
            full
        );
    }

    #[test]
    fn rar5_split_compressed_encrypted_corrupt_and_evil() {
        let full = b"0123456789abcdef";
        // Garbage compressed split entry: merges for listing,
        // read/extract refuse (its first byte claims a reserved
        // block-size field width) and nothing is written. (A
        // real compressed split entry decodes; see
        // rar5_compressed_literals_matches_and_repeats.)
        let mut a = split_spec("packed.bin", &full[..8], full, FLAG_SPLIT_AFTER);
        a.method = 3;
        let mut b = split_spec("packed.bin", &full[8..], full, FLAG_SPLIT_BEFORE);
        b.method = 3;
        let v1 = rar5_volume(0, &[file_block(&a)], true);
        let v2 = rar5_volume(1, &[file_block(&b)], false);
        let entries = list_rar_volumes(&[&v1, &v2]).unwrap();
        assert_eq!(entries.len(), 1);
        assert!(entries[0].split && !entries[0].is_stored());
        assert!(matches!(
            read_rar_entry_volumes(&[&v1, &v2], &entries[0]),
            Err(ArchiveError::Unsupported(_))
        ));
        let dest = std::env::temp_dir().join(format!("crabby-rar-mv-c-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dest);
        assert!(extract_rar_volumes(&[&v1, &v2], &dest).is_err());
        assert!(!dest.join("packed.bin").exists());
        let _ = fs::remove_dir_all(&dest);

        // Encrypted split entry likewise.
        let mut a = split_spec("secret.bin", &full[..8], full, FLAG_SPLIT_AFTER);
        a.extra = extra_record(EXTRA_ENCRYPTION, &[0u8; 24]);
        let mut b = split_spec("secret.bin", &full[8..], full, FLAG_SPLIT_BEFORE);
        b.extra = extra_record(EXTRA_ENCRYPTION, &[0u8; 24]);
        let v1 = rar5_volume(0, &[file_block(&a)], true);
        let v2 = rar5_volume(1, &[file_block(&b)], false);
        let entries = list_rar_volumes(&[&v1, &v2]).unwrap();
        assert!(entries[0].encrypted);
        assert!(matches!(
            read_rar_entry_volumes(&[&v1, &v2], &entries[0]),
            Err(ArchiveError::Unsupported(_))
        ));

        // Corrupt byte in the second fragment: CRC over the
        // reassembled data catches it; extract writes nothing.
        let (v1, v2, v3, _full) = rar5_three_volumes();
        let mut v2_bad = v2.clone();
        let pos = v2_bad.len() - 30;
        v2_bad[pos] ^= 0xff;
        // (If that byte landed in a header, listing fails instead;
        // either way the set must not extract.)
        let dest = std::env::temp_dir().join(format!("crabby-rar-mv-x-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dest);
        assert!(extract_rar_volumes(&[&v1, &v2_bad, &v3], &dest).is_err());
        assert!(!dest.join("big.bin").exists());
        let _ = fs::remove_dir_all(&dest);

        // Mismatched continuation (different name) is invalid.
        let v1 = rar5_volume(
            0,
            &[file_block(&split_spec(
                "a.bin",
                &full[..8],
                full,
                FLAG_SPLIT_AFTER,
            ))],
            true,
        );
        let v2 = rar5_volume(
            1,
            &[file_block(&split_spec(
                "b.bin",
                &full[8..],
                full,
                FLAG_SPLIT_BEFORE,
            ))],
            false,
        );
        assert!(matches!(
            list_rar_volumes(&[&v1, &v2]),
            Err(ArchiveError::Invalid(_))
        ));

        // Zip-slip split entry: refused before writing.
        let v1 = rar5_volume(
            0,
            &[file_block(&split_spec(
                "../evil.bin",
                &full[..8],
                full,
                FLAG_SPLIT_AFTER,
            ))],
            true,
        );
        let v2 = rar5_volume(
            1,
            &[file_block(&split_spec(
                "../evil.bin",
                &full[8..],
                full,
                FLAG_SPLIT_BEFORE,
            ))],
            false,
        );
        let dest = std::env::temp_dir().join(format!("crabby-rar-mv-e-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dest);
        assert!(matches!(
            extract_rar_volumes(&[&v1, &v2], &dest),
            Err(ArchiveError::UnsafePath(_))
        ));
        let _ = fs::remove_dir_all(&dest);

        // Bomb budget: declared 20 MiB from 16 packed bytes trips
        // the ratio limit before anything is written.
        let mut a = split_spec("bomb.bin", &full[..8], full, FLAG_SPLIT_AFTER);
        a.unpacked_size = Some(20 * 1024 * 1024);
        let mut b = split_spec("bomb.bin", &full[8..], full, FLAG_SPLIT_BEFORE);
        b.unpacked_size = Some(20 * 1024 * 1024);
        let v1 = rar5_volume(0, &[file_block(&a)], true);
        let v2 = rar5_volume(1, &[file_block(&b)], false);
        let dest = std::env::temp_dir().join(format!("crabby-rar-mv-b-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dest);
        assert!(matches!(
            extract_rar_volumes(&[&v1, &v2], &dest),
            Err(ArchiveError::LimitExceeded(_))
        ));
        assert!(!dest.join("bomb.bin").exists());
        let _ = fs::remove_dir_all(&dest);
    }

    #[test]
    fn volume_naming_sequences() {
        assert_eq!(
            rar_first_volume_name("movie.part3.rar").unwrap(),
            "movie.part1.rar"
        );
        assert_eq!(
            next_rar_volume_name("movie.part3.rar").unwrap(),
            "movie.part4.rar"
        );
        assert_eq!(
            rar_volume_name_for("movie.part01.rar", 2).unwrap(),
            "movie.part02.rar"
        );
        assert_eq!(
            rar_volume_name_for("movie.part001.rar", 12).unwrap(),
            "movie.part012.rar"
        );
        assert_eq!(
            next_rar_volume_name("movie.part99.rar").unwrap(),
            "movie.part100.rar"
        );
        assert_eq!(
            next_rar_volume_name("Movie.PART2.RAR").unwrap(),
            "Movie.PART3.RAR"
        );
        // Legacy: .rar, .r00, .r01, ... .r99, .r100
        assert_eq!(next_rar_volume_name("old.rar").unwrap(), "old.r00");
        assert_eq!(next_rar_volume_name("old.r00").unwrap(), "old.r01");
        assert_eq!(next_rar_volume_name("old.r99").unwrap(), "old.r100");
        assert_eq!(rar_first_volume_name("old.r07").unwrap(), "old.rar");
        assert_eq!(rar_volume_name_for("old.r07", 3).unwrap(), "old.r01");
        assert_eq!(next_rar_volume_name("OLD.R00").unwrap(), "OLD.R01");
        assert_eq!(rar_first_volume_name("OLD.R00").unwrap(), "OLD.RAR");
        // Not volume names.
        assert!(rar_first_volume_name("movie.part0.rar").is_none());
        // Not part naming, but a plain .rar: legacy volume 1 of
        // its own set.
        assert_eq!(
            rar_first_volume_name("movie.partx.rar").unwrap(),
            "movie.partx.rar"
        );
        assert!(rar_first_volume_name("movie.zip").is_none());
        assert!(rar_volume_name_for("movie.part1.rar", 0).is_none());
    }

    #[test]
    fn load_volume_set_from_disk_part_naming() {
        let (v1, v2, v3, full) = rar5_three_volumes();
        let dir = std::env::temp_dir().join(format!("crabby-rar-mv-disk-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("set.part01.rar"), &v1).unwrap();
        fs::write(dir.join("set.part02.rar"), &v2).unwrap();
        fs::write(dir.join("set.part03.rar"), &v3).unwrap();

        // Opening the middle volume loads the whole set.
        let set = load_rar_volume_set(&dir.join("set.part02.rar")).unwrap();
        assert_eq!(set.volume_count(), 3);
        assert!(set.is_multivolume() && set.is_rar5());
        assert_eq!(
            set.volume_names(),
            ["set.part01.rar", "set.part02.rar", "set.part03.rar"]
        );
        assert_eq!(set.entries().len(), 3);
        assert_eq!(set.read_entry(1).unwrap(), full);
        let dest = dir.join("out");
        let written = set.extract(&dest).unwrap();
        assert_eq!(written.len(), 3);
        assert_eq!(fs::read(dest.join("big.bin")).unwrap(), full);

        // Missing middle volume: error names the expected file.
        fs::remove_file(dir.join("set.part02.rar")).unwrap();
        match load_rar_volume_set(&dir.join("set.part01.rar")) {
            Err(ArchiveError::MissingVolume(name)) => assert_eq!(name, "set.part02.rar"),
            other => panic!("expected MissingVolume, got {other:?}"),
        }
        // Missing first volume, opened from a later one.
        fs::remove_file(dir.join("set.part01.rar")).unwrap();
        match load_rar_volume_set(&dir.join("set.part03.rar")) {
            Err(ArchiveError::MissingVolume(name)) => assert_eq!(name, "set.part01.rar"),
            other => panic!("expected MissingVolume, got {other:?}"),
        }
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn rar4_legacy_volume_set_from_disk() {
        // Legacy naming: old.rar (MHD_VOLUME | first-volume
        // 0x0100), old.r00, old.r01; end headers flag the next
        // volume (EARC_NEXT_VOLUME).
        let full: Vec<u8> = (0u8..200).collect();
        let frag = |name: &'static [u8], data: &'static [u8], flags: u16| {
            let mut spec = rar4_stored(name, data);
            spec.flags = flags;
            spec.unp_size = Some(200);
            spec.crc_override = Some(crc32(&full));
            spec
        };
        // Leak fragment slices so the specs can borrow them.
        let f1: &'static [u8] = Box::leak(full[..80].to_vec().into_boxed_slice());
        let f2: &'static [u8] = Box::leak(full[80..150].to_vec().into_boxed_slice());
        let f3: &'static [u8] = Box::leak(full[150..].to_vec().into_boxed_slice());
        let volume = |main_flags: u16, blocks: &[Vec<u8>], more: bool| {
            let mut out = RAR4_SIGNATURE.to_vec();
            out.extend_from_slice(&rar4_main(main_flags));
            for b in blocks {
                out.extend_from_slice(b);
            }
            out.extend_from_slice(&rar4_block(
                HEAD3_ENDARC,
                if more { EARC_NEXT_VOLUME } else { 0 },
                &[],
                &[],
            ));
            out
        };
        let v1 = volume(
            MHD_VOLUME | 0x0100,
            &[
                rar4_file(&rar4_stored(b"first.txt", b"first")),
                rar4_file(&frag(b"big.bin", f1, LHD_SPLIT_AFTER)),
            ],
            true,
        );
        let v2 = volume(
            MHD_VOLUME,
            &[rar4_file(&frag(
                b"big.bin",
                f2,
                LHD_SPLIT_BEFORE | LHD_SPLIT_AFTER,
            ))],
            true,
        );
        let v3 = volume(
            MHD_VOLUME,
            &[
                rar4_file(&frag(b"big.bin", f3, LHD_SPLIT_BEFORE)),
                rar4_file(&rar4_stored(b"last.txt", b"last")),
            ],
            false,
        );

        let entries = list_rar_volumes(&[&v1, &v2, &v3]).unwrap();
        assert_eq!(entries.len(), 3);
        assert_eq!(entries[1].size, 200);
        assert_eq!(entries[1].fragment_count(), 3);
        assert_eq!(
            read_rar_entry_volumes(&[&v1, &v2, &v3], &entries[1]).unwrap(),
            full
        );

        let dir = std::env::temp_dir().join(format!("crabby-rar4-mv-disk-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("old.rar"), &v1).unwrap();
        fs::write(dir.join("old.r00"), &v2).unwrap();
        fs::write(dir.join("old.r01"), &v3).unwrap();
        // Open from .r01: sequences back to old.rar.
        let set = load_rar_volume_set(&dir.join("old.r01")).unwrap();
        assert!(!set.is_rar5());
        assert_eq!(set.volume_names(), ["old.rar", "old.r00", "old.r01"]);
        assert_eq!(set.read_entry(1).unwrap(), full);
        let dest = dir.join("out");
        set.extract(&dest).unwrap();
        assert_eq!(fs::read(dest.join("big.bin")).unwrap(), full);

        // Missing .r00 names it.
        fs::remove_file(dir.join("old.r00")).unwrap();
        match load_rar_volume_set(&dir.join("old.rar")) {
            Err(ArchiveError::MissingVolume(name)) => assert_eq!(name, "old.r00"),
            other => panic!("expected MissingVolume, got {other:?}"),
        }
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn plain_rar_first_volume_falls_back_to_part_naming() {
        // First volume renamed to plain name.rar, continuation
        // still name.part2.rar: the loader finds it.
        let (v1, v2, v3, full) = rar5_three_volumes();
        let dir = std::env::temp_dir().join(format!("crabby-rar-mv-plain-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("set.rar"), &v1).unwrap();
        fs::write(dir.join("set.part2.rar"), &v2).unwrap();
        fs::write(dir.join("set.part3.rar"), &v3).unwrap();
        let set = load_rar_volume_set(&dir.join("set.rar")).unwrap();
        assert_eq!(
            set.volume_names(),
            ["set.rar", "set.part2.rar", "set.part3.rar"]
        );
        assert_eq!(set.read_entry(1).unwrap(), full);
        let _ = fs::remove_dir_all(&dir);

        // Single-volume plain archive loads as a one-volume set.
        let single = archive(&[file_block(&stored("a.txt", b"abc"))]);
        let dir = std::env::temp_dir().join(format!("crabby-rar-single-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("one.rar"), &single).unwrap();
        let set = load_rar_volume_set(&dir.join("one.rar")).unwrap();
        assert_eq!(set.volume_count(), 1);
        assert!(!set.is_multivolume());
        assert_eq!(set.read_entry(0).unwrap(), b"abc");
        let _ = fs::remove_dir_all(&dir);
    }

    fn mtime_of(path: &Path) -> i64 {
        let modified = fs::metadata(path).unwrap().modified().unwrap();
        match modified.duration_since(std::time::UNIX_EPOCH) {
            Ok(d) => d.as_secs() as i64,
            Err(e) => -(e.duration().as_secs() as i64),
        }
    }

    #[test]
    fn extract_restores_mtimes_and_skips_link_stamp() {
        // The fixture stamps every entry 1_700_000_000; the dir
        // must keep it after its child is written, and the link
        // entry is neither created nor stamped.
        let dir_entry = FileSpec {
            directory: true,
            ..stored("docs", b"")
        };
        let mut payload = Vec::new();
        vint(&mut payload, 1); // unix symlink
        vint(&mut payload, 0); // flags
        vint(&mut payload, 9);
        payload.extend_from_slice(b"target.tx");
        let mut link = stored("link.txt", b"");
        link.extra = extra_record(EXTRA_REDIRECTION, &payload);
        let data = archive(&[
            file_block(&dir_entry),
            file_block(&stored("docs/readme.txt", b"hello rar")),
            file_block(&link),
        ]);
        let dest = std::env::temp_dir().join(format!("crabby-rar-mtime-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dest);
        let report = extract_rar_with_report(&data, &dest).unwrap();
        assert_eq!(report.written.len(), 1);
        assert_eq!(report.mtimes_restored, 2, "{:?}", report.mtime_warnings);
        assert!(report.mtime_warnings.is_empty());
        assert_eq!(mtime_of(&dest.join("docs")), 1_700_000_000);
        assert_eq!(mtime_of(&dest.join("docs/readme.txt")), 1_700_000_000);
        assert!(!dest.join("link.txt").exists());
        let _ = fs::remove_dir_all(&dest);
    }

    // ---- RAR5 compressed-stream fixtures ----
    // Spec-built encoder for the compressed format (no rar tool
    // exists in the VM): complete canonical Huffman tables
    // (306 literal/length, 64 distance, 16 low-distance, 44
    // repeat), nibble-coded bit-length alphabet, MSB-first bits,
    // block headers with the 0x5A checksum. Expected outputs are
    // constructed independently of the decoder.
    fn nc_lengths() -> Vec<u8> {
        (0..HUFF_NC).map(|i| if i < 206 { 8 } else { 9 }).collect()
    }
    fn dc_lengths() -> Vec<u8> {
        (0..HUFF_DC)
            .map(|i| {
                if i < 4 {
                    5
                } else if i < 60 {
                    6
                } else {
                    0
                }
            })
            .collect()
    }
    fn ldc_lengths() -> Vec<u8> {
        vec![4; HUFF_LDC]
    }
    fn rc_lengths() -> Vec<u8> {
        (0..HUFF_RC).map(|i| if i < 20 { 5 } else { 6 }).collect()
    }
    fn bd_lengths() -> Vec<u8> {
        let mut lengths = vec![0u8; HUFF_BC];
        // Complete code: 17 at length 2, the other six used
        // symbols (4, 5, 6, 8, 9, 18) at length 3.
        for i in [4, 5, 6, 8, 9, 18] {
            lengths[i] = 3;
        }
        lengths[17] = 2;
        lengths
    }

    #[derive(Default)]
    struct BitWriter {
        bytes: Vec<u8>,
        nbits: usize,
    }

    impl BitWriter {
        fn bits(&mut self, value: u32, n: u32) {
            for i in (0..n).rev() {
                if self.nbits % 8 == 0 {
                    self.bytes.push(0);
                }
                if (value >> i) & 1 == 1 {
                    let at = self.bytes.len() - 1;
                    self.bytes[at] |= 1 << (7 - (self.nbits % 8));
                }
                self.nbits += 1;
            }
        }

        fn align(&mut self) {
            while self.nbits % 8 != 0 {
                self.bits(0, 1);
            }
        }

        fn code(&mut self, lengths: &[u8], symbol: usize) {
            let target = lengths[symbol];
            assert!(target > 0, "symbol {symbol} has no code");
            let mut code = 0u32;
            for len in 1..target {
                code = (code + lengths.iter().filter(|&&l| l == len).count() as u32) << 1;
            }
            code += lengths[..symbol].iter().filter(|&&l| l == target).count() as u32;
            self.bits(code, target as u32);
        }

        fn literal(&mut self, byte: u8) {
            self.code(&nc_lengths(), byte as usize);
        }

        fn tables(&mut self) {
            // Nibble-coded bit-length alphabet, 15 = escape
            // (15,0 = literal 15; 15,n = n+2 zeroes).
            let bd = bd_lengths();
            let mut i = 0;
            while i < bd.len() {
                if bd[i] == 0 {
                    let run = bd[i..].iter().take_while(|&&l| l == 0).count();
                    if run >= 3 {
                        let mut chunk = run.min(16);
                        if run - chunk == 1 || run - chunk == 2 {
                            chunk -= 3;
                        }
                        self.bits(15, 4);
                        self.bits((chunk - 2) as u32, 4);
                        i += chunk;
                        continue;
                    }
                }
                if bd[i] == 15 {
                    self.bits(15, 4);
                    self.bits(0, 4);
                } else {
                    self.bits(bd[i] as u32, 4);
                }
                i += 1;
            }
            // The 430 table lengths, run-coded through the
            // bit-length alphabet (16/17 repeat previous,
            // 18/19 zero run; bd_lengths gives 18 a code but not
            // 16/19, so repeats use 17 and short zero runs 18).
            let mut table = nc_lengths();
            table.extend(dc_lengths());
            table.extend(ldc_lengths());
            table.extend(rc_lengths());
            assert_eq!(table.len(), HUFF_TABLE_SIZE);
            let mut i = 0;
            while i < table.len() {
                let value = table[i];
                let run = table[i..].iter().take_while(|&&l| l == value).count();
                if value == 0 && run >= 3 {
                    // 18: zero run of 3 + 3 bits (this fixture's
                    // only zero run is 4 long).
                    assert!(run <= 10);
                    self.code(&bd, 18);
                    self.bits((run - 3) as u32, 3);
                    i += run;
                    continue;
                }
                self.code(&bd, value as usize);
                i += 1;
                let mut remaining = run - 1;
                while remaining > 0 {
                    if remaining < 11 {
                        // No code for 16 in this fixture: repeat
                        // the literal length instead.
                        for _ in 0..remaining {
                            self.code(&bd, value as usize);
                        }
                        remaining = 0;
                    } else {
                        let mut chunk = remaining.min(138);
                        if remaining - chunk == 1 || remaining - chunk == 2 {
                            chunk -= 9;
                        }
                        self.code(&bd, 17);
                        self.bits((chunk - 11) as u32, 7);
                        remaining -= chunk;
                    }
                }
                i += run - 1;
            }
        }

        fn filter(&mut self, start: u32, len: u32, kind: u32, channels: Option<u32>) {
            self.code(&nc_lengths(), 256);
            for value in [start, len] {
                let bytes = if value < 256 {
                    1
                } else if value < 65536 {
                    2
                } else {
                    3
                };
                self.bits(bytes - 1, 2);
                for i in 0..bytes {
                    self.bits((value >> (i * 8)) & 0xff, 8);
                }
            }
            self.bits(kind, 3);
            if let Some(channels) = channels {
                self.bits(channels - 1, 5);
            }
        }
    }

    fn compressed_block(writer: BitWriter, table_present: bool, last: bool) -> Vec<u8> {
        let size = writer.bytes.len();
        let byte_count = if size <= 0xff {
            0
        } else if size <= 0xffff {
            1
        } else {
            2
        };
        let bit_size = if writer.nbits == 0 {
            7
        } else {
            ((writer.nbits - 1) % 8) as u8
        };
        let flags =
            (table_present as u8) << 7 | (last as u8) << 6 | (byte_count as u8) << 3 | bit_size;
        let checksum = 0x5Au8 ^ flags ^ (size as u8) ^ ((size >> 8) as u8) ^ ((size >> 16) as u8);
        let mut out = vec![flags, checksum];
        out.extend_from_slice(&size.to_le_bytes()[..byte_count + 1]);
        out.extend_from_slice(&writer.bytes);
        out
    }

    fn compressed_spec<'a>(name: &'a str, packed: &'a [u8], expected: &[u8]) -> FileSpec<'a> {
        FileSpec {
            method: 3,
            unpacked_size: Some(expected.len() as u64),
            crc_override: Some(crc32(expected)),
            ..stored(name, packed)
        }
    }

    /// "abc" + match(len 9, dist 3) in a table block, then
    /// repeat-last and a repeat-distance match in a second block
    /// reusing the tables: 28 bytes of "abc" pattern.
    fn abc_packed() -> (Vec<u8>, Vec<u8>) {
        let mut first = BitWriter::default();
        first.tables();
        for byte in b"abc" {
            first.literal(*byte);
        }
        first.code(&nc_lengths(), 262 + 7); // length slot 7 => len 9
        first.code(&dc_lengths(), 2); // distance slot 2 => dist 3
        let mut second = BitWriter::default();
        second.code(&nc_lengths(), 257); // repeat last match
        second.code(&nc_lengths(), 258); // repeat distance cache[0]
        second.code(&rc_lengths(), 5); // repeat length slot 5 => len 7
        let mut packed = compressed_block(first, true, false);
        packed.extend(compressed_block(second, false, true));
        let expected: Vec<u8> = b"abc".iter().copied().cycle().take(28).collect();
        (packed, expected)
    }

    /// AES-CBC encrypt with zero padding to a 16-byte multiple
    /// (test-side counterpart of the decrypt paths; the crypto
    /// itself is proven by the independent fixtures above, this
    /// only composes it with a spec-built compressed stream).
    fn aes_cbc_encrypt(key: &[u8], iv: &[u8; 16], plain: &[u8]) -> Vec<u8> {
        let cipher = foundation::aes::Aes::new(key).unwrap();
        let mut padded = plain.to_vec();
        while padded.len() % 16 != 0 {
            padded.push(0);
        }
        let mut out = Vec::new();
        let mut previous = *iv;
        for block in padded.chunks_exact(16) {
            let mut input = [0u8; 16];
            for i in 0..16 {
                input[i] = block[i] ^ previous[i];
            }
            previous = cipher.encrypt_block(&input);
            out.extend_from_slice(&previous);
        }
        out
    }

    /// One RAR5 encrypted compressed entry: `packed` is a real
    /// compressed stream for `expected`, encrypted under
    /// `packed-pw` (KDF count 10). Returns (archive, ciphertext,
    /// extra record) so split/mutation variants can reuse them.
    fn rar5_encrypted_compressed(
        packed: &[u8],
        expected: &[u8],
        check_value: bool,
        tweaked: bool,
    ) -> (Vec<u8>, Vec<u8>, Vec<u8>) {
        let salt = [0x42u8; 16];
        let iv = [0x24u8; 16];
        let keys = derive_rar5_keys(b"packed-pw", &salt, 10).unwrap();
        let cipher = aes_cbc_encrypt(&keys.key, &iv, packed);
        let mut payload = Vec::new();
        vint(&mut payload, 0); // encryption version
        vint(
            &mut payload,
            u64::from(check_value) | (u64::from(tweaked) << 1),
        );
        payload.push(10); // KDF count
        payload.extend_from_slice(&salt);
        payload.extend_from_slice(&iv);
        if check_value {
            payload.extend_from_slice(&keys.check_value);
            payload.extend_from_slice(&foundation::crypto::sha256(&keys.check_value)[..4]);
        }
        let extra = extra_record(EXTRA_ENCRYPTION, &payload);
        let mut spec = compressed_spec("abc.txt", &cipher, expected);
        spec.extra = extra.clone();
        if tweaked {
            spec.crc_override = Some(tweaked_crc32(crc32(expected), &keys.hash_key));
        }
        (archive(&[file_block(&spec)]), cipher, extra)
    }

    #[test]
    fn rar5_encrypted_compressed_decrypts_and_unpacks() {
        let (packed, expected) = abc_packed();
        // Password check value + tweaked CRC over the unpacked
        // bytes, CBC padding after the stream's last block.
        let (data, cipher, extra) = rar5_encrypted_compressed(&packed, &expected, true, true);
        assert_eq!(cipher.len() % 16, 0);
        let entries = list_rar(&data).unwrap();
        assert!(entries[0].encrypted);
        assert!(entries[0].is_decryptable());
        assert!(!entries[0].is_decryptable_stored());
        assert!(!entries[0].is_readable());
        assert!(entries[0].checksum_tweaked());
        let err = read_rar_entry(&data, &entries[0]).unwrap_err();
        assert!(err.to_string().contains("password required"), "{err}");
        let err = read_rar_entry_with_password(&data, &entries[0], Some(b"wrong")).unwrap_err();
        assert!(err.to_string().contains("wrong password"), "{err}");
        assert_eq!(
            read_rar_entry_with_password(&data, &entries[0], Some(b"packed-pw")).unwrap(),
            expected
        );
        // Extract end to end; wrong password writes nothing.
        let dest =
            std::env::temp_dir().join(format!("crabby-rar5-enc-comp-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dest);
        assert!(extract_rar_with_password(&data, &dest, Some(b"wrong")).is_err());
        assert!(!dest.join("abc.txt").exists());
        let written = extract_rar_with_password(&data, &dest, Some(b"packed-pw")).unwrap();
        assert_eq!(written.len(), 1);
        assert_eq!(fs::read(dest.join("abc.txt")).unwrap(), expected);
        let _ = fs::remove_dir_all(&dest);

        // Split across volumes mid-ciphertext-block: fragments
        // reassemble, then decrypt-then-unpack as one stream.
        let half = cipher.len() / 2 + 1;
        let keys = derive_rar5_keys(b"packed-pw", &[0x42u8; 16], 10).unwrap();
        let frag = |bytes: &[u8], flags: u64| {
            let mut spec = split_spec("abc.txt", bytes, &expected, flags);
            spec.method = 3;
            spec.extra = extra.clone();
            spec.crc_override = Some(tweaked_crc32(crc32(&expected), &keys.hash_key));
            file_block(&spec)
        };
        let v1 = rar5_volume(0, &[frag(&cipher[..half], FLAG_SPLIT_AFTER)], true);
        let v2 = rar5_volume(1, &[frag(&cipher[half..], FLAG_SPLIT_BEFORE)], false);
        let entries = list_rar_volumes(&[&v1, &v2]).unwrap();
        assert!(entries[0].split && entries[0].is_decryptable());
        assert_eq!(
            read_rar_entry_volumes_with_password(&[&v1, &v2], &entries[0], Some(b"packed-pw"))
                .unwrap(),
            expected
        );

        // No check value, plain CRC: a wrong password surfaces as
        // wrong-password-or-corrupt from the unpack failure.
        let (data, _, _) = rar5_encrypted_compressed(&packed, &expected, false, false);
        let entries = list_rar(&data).unwrap();
        assert_eq!(
            read_rar_entry_with_password(&data, &entries[0], Some(b"packed-pw")).unwrap(),
            expected
        );
        let err = read_rar_entry_with_password(&data, &entries[0], Some(b"wrong")).unwrap_err();
        assert!(
            err.to_string().contains("wrong password or corrupt"),
            "{err}"
        );
    }

    #[test]
    fn blake2sp_compressed_and_encrypted_tweaked() {
        let (packed, expected) = abc_packed();
        let digest = foundation::crypto::blake2sp(&expected);
        // Plain compressed entry: hash over the unpacked bytes.
        let mut spec = compressed_spec("abc.txt", &packed, &expected);
        spec.extra = hash_extra(&digest);
        let data = archive(&[file_block(&spec)]);
        let entries = list_rar(&data).unwrap();
        assert_eq!(entries[0].blake2sp(), Some(digest));
        assert_eq!(read_rar_entry(&data, &entries[0]).unwrap(), expected);
        let mut bad = digest;
        bad[0] ^= 0xff;
        spec.extra = hash_extra(&bad);
        let data = archive(&[file_block(&spec)]);
        let entries = list_rar(&data).unwrap();
        assert!(matches!(
            read_rar_entry(&data, &entries[0]),
            Err(ArchiveError::HashMismatch { .. })
        ));

        // Encrypted + tweaked: stored digest is the HMAC
        // transform under the hash key, alongside the encryption
        // record. Correct password reads; a tampered stored
        // digest is HashMismatch (check value proves the
        // password); a wrong password stays wrong-password.
        let (_data, cipher, extra) = rar5_encrypted_compressed(&packed, &expected, true, true);
        let keys = derive_rar5_keys(b"packed-pw", &[0x42u8; 16], 10).unwrap();
        let tweaked = tweaked_blake2sp(&digest, &keys.hash_key);
        let build = |stored: &[u8; 32]| {
            let mut spec = compressed_spec("abc.txt", &cipher, &expected);
            spec.extra = extra.clone();
            spec.extra.extend(hash_extra(stored));
            spec.crc_override = Some(tweaked_crc32(crc32(&expected), &keys.hash_key));
            archive(&[file_block(&spec)])
        };
        let data = build(&tweaked);
        let entries = list_rar(&data).unwrap();
        assert_eq!(entries[0].blake2sp(), Some(tweaked));
        assert!(entries[0].checksum_tweaked());
        assert_eq!(
            read_rar_entry_with_password(&data, &entries[0], Some(b"packed-pw")).unwrap(),
            expected
        );
        let err = read_rar_entry_with_password(&data, &entries[0], Some(b"wrong")).unwrap_err();
        assert!(err.to_string().contains("wrong password"), "{err}");
        let mut bad = tweaked;
        bad[31] ^= 0xff;
        let data = build(&bad);
        let entries = list_rar(&data).unwrap();
        assert!(matches!(
            read_rar_entry_with_password(&data, &entries[0], Some(b"packed-pw")),
            Err(ArchiveError::HashMismatch { .. })
        ));

        // Encrypted, not tweaked, hash-only (no CRC, no check
        // value): the plain hash is what catches a wrong
        // password, reported as wrong-password-or-corrupt.
        let (_data, cipher, extra) = rar5_encrypted_compressed(&packed, &expected, false, false);
        let mut spec = compressed_spec("abc.txt", &cipher, &expected);
        spec.extra = extra;
        spec.extra.extend(hash_extra(&digest));
        spec.omit_crc = true;
        let data = archive(&[file_block(&spec)]);
        let entries = list_rar(&data).unwrap();
        assert_eq!(
            read_rar_entry_with_password(&data, &entries[0], Some(b"packed-pw")).unwrap(),
            expected
        );
        let err = read_rar_entry_with_password(&data, &entries[0], Some(b"wrong")).unwrap_err();
        assert!(
            err.to_string().contains("wrong password or corrupt"),
            "{err}"
        );
    }

    #[test]
    fn rar5_encrypted_compressed_truncation_mutation_and_limits() {
        let (packed, expected) = abc_packed();
        let (_data, cipher, extra) = rar5_encrypted_compressed(&packed, &expected, true, false);
        let rebuild = |cipher: &[u8]| {
            let mut spec = compressed_spec("abc.txt", cipher, &expected);
            spec.extra = extra.clone();
            archive(&[file_block(&spec)])
        };
        // Truncated ciphertext: not a whole number of blocks, and
        // a whole-block prefix whose stream never completes.
        for cut in [cipher.len() - 1, 16, 0] {
            let data = rebuild(&cipher[..cut]);
            let entries = list_rar(&data).unwrap();
            assert!(
                read_rar_entry_with_password(&data, &entries[0], Some(b"packed-pw")).is_err(),
                "cut {cut}"
            );
        }
        // Mutate every ciphertext byte in turn: never a panic,
        // and any successful read still passes check value +
        // unpack + CRC, so it must equal the expected bytes
        // (only padding-region flips can survive).
        for at in 0..cipher.len() {
            let mut bad = cipher.clone();
            bad[at] ^= 0xff;
            let data = rebuild(&bad);
            let entries = list_rar(&data).unwrap();
            if let Ok(bytes) = read_rar_entry_with_password(&data, &entries[0], Some(b"packed-pw"))
            {
                assert_eq!(bytes, expected, "mutated byte {at}");
            }
        }
        // More than 15 bytes after the last block is not CBC
        // padding: refused, not silently skipped.
        let mut over_padded = packed.clone();
        over_padded.extend_from_slice(&[0u8; 32]);
        let (data, _, _) = rar5_encrypted_compressed(&over_padded, &expected, true, false);
        let entries = list_rar(&data).unwrap();
        assert!(matches!(
            read_rar_entry_with_password(&data, &entries[0], Some(b"packed-pw")),
            Err(ArchiveError::Invalid(_))
        ));
        // RAR 7.0 algorithm-version-1 encrypted compressed
        // entries stay Unsupported even with the password (and
        // are not marked decryptable). A solid-flagged first
        // entry decrypts against the empty chain.
        let mut spec = compressed_spec("abc.txt", &cipher, &expected);
        spec.extra = extra.clone();
        spec.compression_extra = 0x40;
        let data = archive(&[file_block(&spec)]);
        let entries = list_rar(&data).unwrap();
        assert!(entries[0].solid && entries[0].is_decryptable());
        assert_eq!(
            read_rar_entry_with_password(&data, &entries[0], Some(b"packed-pw")).unwrap(),
            expected
        );
        for extra_bits in [1u64] {
            let mut spec = compressed_spec("abc.txt", &cipher, &expected);
            spec.extra = extra.clone();
            spec.compression_extra = extra_bits;
            let data = archive(&[file_block(&spec)]);
            let entries = list_rar(&data).unwrap();
            assert!(!entries[0].is_decryptable(), "bits {extra_bits:#x}");
            assert!(matches!(
                read_rar_entry_with_password(&data, &entries[0], Some(b"packed-pw")),
                Err(ArchiveError::Unsupported(_))
            ));
        }
    }

    #[test]
    fn rar5_compressed_literals_matches_and_repeats() {
        let (packed, expected) = abc_packed();
        let data = archive(&[file_block(&compressed_spec("abc.txt", &packed, &expected))]);
        let entries = list_rar(&data).unwrap();
        assert_eq!(entries[0].method, 3);
        assert!(!entries[0].is_stored());
        assert!(entries[0].is_readable());
        assert_eq!(read_rar_entry(&data, &entries[0]).unwrap(), expected);

        let dest = std::env::temp_dir().join(format!("crabby-rar-comp-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dest);
        let written = extract_rar(&data, &dest).unwrap();
        assert_eq!(written.len(), 1);
        assert_eq!(fs::read(dest.join("abc.txt")).unwrap(), expected);
        let _ = fs::remove_dir_all(&dest);

        // Split across two volumes: fragments merge, then decode.
        let half = packed.len() / 2;
        let mut a = split_spec("abc.txt", &packed[..half], &expected, FLAG_SPLIT_AFTER);
        a.method = 3;
        let mut b = split_spec("abc.txt", &packed[half..], &expected, FLAG_SPLIT_BEFORE);
        b.method = 3;
        let v1 = rar5_volume(0, &[file_block(&a)], true);
        let v2 = rar5_volume(1, &[file_block(&b)], false);
        let entries = list_rar_volumes(&[&v1, &v2]).unwrap();
        assert!(entries[0].split && entries[0].is_readable());
        assert_eq!(
            read_rar_entry_volumes(&[&v1, &v2], &entries[0]).unwrap(),
            expected
        );
    }

    #[test]
    fn rar5_compressed_large_distances_and_low_bits() {
        let pattern: Vec<u8> = (0..260).map(|i| ((i * 7 + 3) % 256) as u8).collect();
        let mut writer = BitWriter::default();
        writer.tables();
        for &byte in &pattern {
            writer.literal(byte);
        }
        // Match len 9 (+1 because dist > 0x100) at dist 260:
        // distance slot 16 (dbits 7, base 257), extra 3 split as
        // 3 raw high bits (0) then low-distance symbol 3.
        writer.code(&nc_lengths(), 262 + 7);
        writer.code(&dc_lengths(), 16);
        writer.bits(0, 3);
        writer.code(&ldc_lengths(), 3);
        // Match len 5 at dist 10: slot 6 (dbits 2, base 9), extra 1.
        writer.code(&nc_lengths(), 262 + 3);
        writer.code(&dc_lengths(), 6);
        writer.bits(1, 2);
        let packed = compressed_block(writer, true, true);
        let mut expected = pattern.clone();
        expected.extend_from_slice(&pattern[..10]);
        expected.extend_from_slice(&pattern[..5]);
        let data = archive(&[file_block(&compressed_spec("big.bin", &packed, &expected))]);
        let entries = list_rar(&data).unwrap();
        assert_eq!(read_rar_entry(&data, &entries[0]).unwrap(), expected);
    }

    #[test]
    fn rar5_compressed_filters_delta_e8_arm() {
        // Delta (2 channels) over "hello world!", then an E8 call
        // and an ARM BL word; filters declared up front, matches
        // would read the unfiltered bytes.
        let desired = b"hello world!";
        let mut raw_delta = Vec::new();
        for channel in 0..2 {
            let mut prev = 0u8;
            let mut at = channel;
            while at < desired.len() {
                raw_delta.push(prev.wrapping_sub(desired[at]));
                prev = desired[at];
                at += 2;
            }
        }
        let raw_e8 = [0xE8u8, 0x10, 0, 0, 0, 0x90, 0x90, 0x90];
        let raw_arm = [0x10u8, 0, 0, 0xEB, 0x78, 0x56, 0x34, 0x12];
        let mut writer = BitWriter::default();
        writer.tables();
        writer.filter(0, 12, 0, Some(2));
        writer.filter(12, 8, 1, None);
        writer.filter(20, 8, 3, None);
        for &byte in raw_delta.iter().chain(&raw_e8).chain(&raw_arm) {
            writer.literal(byte);
        }
        let packed = compressed_block(writer, true, true);
        let mut expected = desired.to_vec();
        // E8 at output 12: addr 0x10 - (1 + 12) = 3.
        expected.extend_from_slice(&[0xE8, 3, 0, 0, 0, 0x90, 0x90, 0x90]);
        // ARM at output 20: offset 0x10 - 20/4 = 0x0B.
        expected.extend_from_slice(&[0x0B, 0, 0, 0xEB, 0x78, 0x56, 0x34, 0x12]);
        let data = archive(&[file_block(&compressed_spec("filt.bin", &packed, &expected))]);
        let entries = list_rar(&data).unwrap();
        assert_eq!(read_rar_entry(&data, &entries[0]).unwrap(), expected);
    }

    #[test]
    fn rar5_compressed_empty_unknown_size_and_honest_limits() {
        // Empty compressed entry: one empty last block.
        let packed = compressed_block(BitWriter::default(), false, true);
        let data = archive(&[file_block(&compressed_spec("empty.txt", &packed, b""))]);
        let entries = list_rar(&data).unwrap();
        assert_eq!(read_rar_entry(&data, &entries[0]).unwrap(), b"");

        // Unknown unpacked size: decode to the stream's end.
        let (packed, expected) = abc_packed();
        let mut spec = compressed_spec("abc.txt", &packed, &expected);
        spec.unknown_size = true;
        spec.unpacked_size = None;
        let data = archive(&[file_block(&spec)]);
        let entries = list_rar(&data).unwrap();
        assert_eq!(read_rar_entry(&data, &entries[0]).unwrap(), expected);

        // A solid-flagged first entry decodes against the
        // empty chain; RAR 7.0 (algorithm version 1) stays
        // Unsupported even with a decodable stream.
        let mut spec = compressed_spec("abc.txt", &packed, &expected);
        spec.compression_extra = 0x40;
        let data = archive(&[file_block(&spec)]);
        let entries = list_rar(&data).unwrap();
        assert!(entries[0].solid && entries[0].is_readable());
        assert_eq!(read_rar_entry(&data, &entries[0]).unwrap(), expected);
        for extra in [1u64] {
            let mut spec = compressed_spec("abc.txt", &packed, &expected);
            spec.compression_extra = extra;
            let data = archive(&[file_block(&spec)]);
            let entries = list_rar(&data).unwrap();
            assert!(!entries[0].is_readable());
            assert!(matches!(
                read_rar_entry(&data, &entries[0]),
                Err(ArchiveError::Unsupported(_))
            ));
        }

        // Wrong data CRC over correctly decoded bytes.
        let mut spec = compressed_spec("abc.txt", &packed, &expected);
        spec.crc_override = Some(crc32(b"other"));
        let data = archive(&[file_block(&spec)]);
        let entries = list_rar(&data).unwrap();
        assert!(matches!(
            read_rar_entry(&data, &entries[0]),
            Err(ArchiveError::CrcMismatch { .. })
        ));

        // Corrupt block checksum and a truncated stream are
        // Invalid, never silently mis-decoded.
        let mut bad = packed.clone();
        bad[1] ^= 0xff;
        let data = archive(&[file_block(&compressed_spec("abc.txt", &bad, &expected))]);
        let entries = list_rar(&data).unwrap();
        assert!(matches!(
            read_rar_entry(&data, &entries[0]),
            Err(ArchiveError::Invalid(_))
        ));
        let short = &packed[..packed.len() - 3];
        let data = archive(&[file_block(&compressed_spec("abc.txt", short, &expected))]);
        let entries = list_rar(&data).unwrap();
        assert!(read_rar_entry(&data, &entries[0]).is_err());
    }

    // ---- RAR4 compressed-stream fixtures ----
    // Spec-built encoder for the unpack-version-29 LZ stream
    // (no rar tool exists in the VM; the same encoder design in
    // Python was cross-checked against the system libarchive
    // 3.7.2 RAR reader, which decoded the multi-block,
    // large-distance/low-offset-repeat and delta-changed-table
    // fixtures byte-exact). Complete canonical Huffman tables
    // (299 main, 60 offset, 17 low-offset, 28 length), MSB-first
    // bits, byte-aligned blocks. Expected outputs are
    // constructed independently of the decoder.
    fn rar4_main_lengths() -> Vec<u8> {
        (0..RAR4_MAIN)
            .map(|i| if i < 213 { 8 } else { 9 })
            .collect()
    }
    fn rar4_offset_lengths() -> Vec<u8> {
        (0..RAR4_OFFSET)
            .map(|i| if i < 4 { 5 } else { 6 })
            .collect()
    }
    fn rar4_low_lengths() -> Vec<u8> {
        (0..RAR4_LOW_OFFSET)
            .map(|i| if i < 15 { 4 } else { 5 })
            .collect()
    }
    fn rar4_length_lengths() -> Vec<u8> {
        (0..RAR4_LENGTH)
            .map(|i| if i < 4 { 4 } else { 5 })
            .collect()
    }
    fn rar4_table_lengths() -> Vec<u8> {
        let mut table = rar4_main_lengths();
        table.extend(rar4_offset_lengths());
        table.extend(rar4_low_lengths());
        table.extend(rar4_length_lengths());
        assert_eq!(table.len(), RAR4_TABLE_SIZE);
        table
    }

    /// Complete pre-code lengths for the used symbols.
    fn rar4_precode_lengths(used: &[usize]) -> Vec<u8> {
        let mut symbols: Vec<usize> = used.to_vec();
        symbols.sort_unstable();
        symbols.dedup();
        let mut lengths = vec![0u8; HUFF_BC];
        if symbols.len() == 1 {
            lengths[symbols[0]] = 1;
            return lengths;
        }
        let level = (usize::BITS - 1 - symbols.len().leading_zeros()) as u8;
        let short = (1usize << (level + 1)) - symbols.len();
        for (i, symbol) in symbols.iter().enumerate() {
            lengths[*symbol] = if i < short { level } else { level + 1 };
        }
        lengths
    }

    /// Emit one LZ block header: byte align, PPM flag 0,
    /// keep-table flag, nibble-coded pre-code, then the 404
    /// lengths delta/run-coded against `old` (or zero).
    fn rar4_emit_tables(w: &mut BitWriter, new: &[u8], old: &[u8], keep: bool) {
        w.align();
        w.bits(0, 1); // not PPMd
        w.bits(u32::from(keep), 1);
        let base: Vec<u8> = if keep {
            old.to_vec()
        } else {
            vec![0; RAR4_TABLE_SIZE]
        };
        // Decide the op list first so the pre-code covers it.
        let mut ops: Vec<(usize, u32, u32)> = Vec::new(); // symbol, extra, extra bits
        let mut i = 0;
        while i < new.len() {
            let value = new[i];
            let run = new[i..].iter().take_while(|&&v| v == value).count();
            if value == 0 && run >= 3 {
                let mut chunk = run.min(138);
                if run - chunk == 1 || run - chunk == 2 {
                    chunk -= 9;
                }
                if chunk <= 10 {
                    ops.push((18, (chunk - 3) as u32, 3));
                } else {
                    ops.push((19, (chunk - 11) as u32, 7));
                }
                i += chunk;
                continue;
            }
            if i > 0 && value == new[i - 1] && run >= 3 {
                let mut chunk = run.min(138);
                if run - chunk == 1 || run - chunk == 2 {
                    chunk -= 9;
                }
                if chunk <= 10 {
                    ops.push((16, (chunk - 3) as u32, 3));
                } else {
                    ops.push((17, (chunk - 11) as u32, 7));
                }
                i += chunk;
                continue;
            }
            ops.push((usize::from(value.wrapping_sub(base[i]) & 0x0f), 0, 0));
            i += 1;
        }
        let bd = rar4_precode_lengths(&ops.iter().map(|op| op.0).collect::<Vec<_>>());
        let mut i = 0;
        while i < bd.len() {
            if bd[i] == 0 {
                let run = bd[i..].iter().take_while(|&&l| l == 0).count();
                if run >= 3 {
                    let mut chunk = run.min(17);
                    if run - chunk == 1 || run - chunk == 2 {
                        chunk -= 3;
                    }
                    w.bits(15, 4);
                    w.bits((chunk - 2) as u32, 4);
                    i += chunk;
                    continue;
                }
            }
            w.bits(u32::from(bd[i]), 4);
            i += 1;
        }
        for (symbol, extra, extra_bits) in ops {
            w.code(&bd, symbol);
            if extra_bits > 0 {
                w.bits(extra, extra_bits);
            }
        }
    }

    fn rar4_lit(w: &mut BitWriter, main: &[u8], byte: u8) {
        w.code(main, usize::from(byte));
    }

    fn rar4_end_block(w: &mut BitWriter, main: &[u8], new_file: bool) {
        w.code(main, 256);
        if new_file {
            w.bits(0, 1); // file ends
            w.bits(1, 1); // next file carries new tables
        } else {
            w.bits(1, 1); // new block in this file
        }
    }

    /// Long match; `low` tracks (last low offset, repeats left,
    /// force the repeat-16 symbol on the next low offset).
    fn rar4_long_match(w: &mut BitWriter, len: usize, dist: usize, low: &mut (usize, usize, bool)) {
        let mut adjusted = len;
        if dist >= 0x4_0000 {
            adjusted -= 1;
        }
        if dist >= 0x2000 {
            adjusted -= 1;
        }
        let slot = (0..RAR4_LENGTH)
            .find(|&s| {
                let lo = RAR4_LENGTH_BASES[s] + 3;
                (lo..lo + (1usize << RAR4_LENGTH_BITS[s])).contains(&adjusted)
            })
            .expect("length slot");
        w.code(&rar4_main_lengths(), 271 + slot);
        if RAR4_LENGTH_BITS[slot] > 0 {
            w.bits(
                (adjusted - RAR4_LENGTH_BASES[slot] - 3) as u32,
                RAR4_LENGTH_BITS[slot],
            );
        }
        let slot = (0..RAR4_OFFSET)
            .find(|&s| {
                let lo = RAR4_OFFSET_BASES[s] + 1;
                let max_extra = if s > 9 && RAR4_OFFSET_BITS[s] > 0 {
                    if RAR4_OFFSET_BITS[s] > 4 {
                        ((1usize << (RAR4_OFFSET_BITS[s] - 4)) - 1) * 16 + 15
                    } else {
                        15
                    }
                } else {
                    (1usize << RAR4_OFFSET_BITS[s]) - 1
                };
                (lo..=lo + max_extra).contains(&dist)
            })
            .expect("offset slot");
        w.code(&rar4_offset_lengths(), slot);
        let extra = dist - RAR4_OFFSET_BASES[slot] - 1;
        if RAR4_OFFSET_BITS[slot] > 0 {
            if slot > 9 {
                if RAR4_OFFSET_BITS[slot] > 4 {
                    w.bits((extra >> 4) as u32, RAR4_OFFSET_BITS[slot] - 4);
                }
                let low_offset = extra & 0x0f;
                if low.1 > 0 {
                    assert_eq!(low_offset, low.0);
                    low.1 -= 1;
                } else if low.2 {
                    assert_eq!(low_offset, low.0);
                    w.code(&rar4_low_lengths(), 16);
                    low.1 = 15;
                    low.2 = false;
                } else {
                    w.code(&rar4_low_lengths(), low_offset);
                    low.0 = low_offset;
                }
            } else {
                w.bits(extra as u32, RAR4_OFFSET_BITS[slot]);
            }
        }
    }

    fn rar4_short_match(w: &mut BitWriter, dist: usize) {
        let slot = (0..8)
            .find(|&s| {
                let lo = RAR4_SHORT_BASES[s] + 1;
                (lo..lo + (1usize << RAR4_SHORT_BITS[s])).contains(&dist)
            })
            .expect("short slot");
        w.code(&rar4_main_lengths(), 263 + slot);
        w.bits(
            (dist - RAR4_SHORT_BASES[slot] - 1) as u32,
            RAR4_SHORT_BITS[slot],
        );
    }

    fn rar4_rep_match(w: &mut BitWriter, index: usize, len: usize) {
        w.code(&rar4_main_lengths(), 259 + index);
        let slot = (0..RAR4_LENGTH)
            .find(|&s| {
                let lo = RAR4_LENGTH_BASES[s] + 2;
                (lo..lo + (1usize << RAR4_LENGTH_BITS[s])).contains(&len)
            })
            .expect("rep length slot");
        w.code(&rar4_length_lengths(), slot);
        if RAR4_LENGTH_BITS[slot] > 0 {
            w.bits(
                (len - RAR4_LENGTH_BASES[slot] - 2) as u32,
                RAR4_LENGTH_BITS[slot],
            );
        }
    }

    fn rar4_compressed_spec<'a>(name: &'a [u8], packed: &'a [u8], expected: &[u8]) -> Rar4Spec<'a> {
        let mut spec = rar4_stored(name, packed);
        spec.method = 0x33; // normal
        spec.flags = 0x00c0; // 4 MiB dictionary
        spec.unp_size = Some(expected.len() as u64);
        spec.crc_override = Some(crc32(expected));
        spec
    }

    /// Literals, long/repeat-last/repeat-distance/short matches,
    /// then a second block reusing the tables (keep flag, all
    /// deltas zero): 39 bytes.
    fn rar4_abc_packed() -> (Vec<u8>, Vec<u8>) {
        let main = rar4_main_lengths();
        let table = rar4_table_lengths();
        let mut w = BitWriter::default();
        rar4_emit_tables(&mut w, &table, &[0; RAR4_TABLE_SIZE], false);
        for byte in b"abc" {
            rar4_lit(&mut w, &main, *byte);
        }
        let mut low = (0, 0, false);
        rar4_long_match(&mut w, 9, 3, &mut low); // 12 bytes
        w.code(&main, 258); // repeat last match: 21
        rar4_rep_match(&mut w, 0, 7); // distance 3 again: 28
        rar4_short_match(&mut w, 3); // length 2: 30
        rar4_end_block(&mut w, &main, false);
        rar4_emit_tables(&mut w, &table, &table, true);
        for byte in b"XYZ" {
            rar4_lit(&mut w, &main, *byte);
        }
        rar4_long_match(&mut w, 6, 3, &mut low);
        rar4_end_block(&mut w, &main, true);
        w.align();
        let mut expected: Vec<u8> = b"abc".iter().copied().cycle().take(30).collect();
        expected.extend_from_slice(b"XYZXYZXYZ");
        (w.bytes, expected)
    }

    #[test]
    fn rar4_compressed_literals_matches_and_repeats() {
        let (packed, expected) = rar4_abc_packed();
        let data = rar4_archive(&[rar4_file(&rar4_compressed_spec(
            b"abc.txt", &packed, &expected,
        ))]);
        let entries = list_rar(&data).unwrap();
        assert_eq!(entries[0].method, 3);
        assert_eq!(entries[0].algorithm_version, 29);
        assert!(!entries[0].is_stored());
        assert!(entries[0].is_readable());
        assert_eq!(read_rar_entry(&data, &entries[0]).unwrap(), expected);
        // Format dispatch reads it too (Archive app preview path).
        assert_eq!(
            crate::archive::read_archive_entry(&data, 0).unwrap(),
            expected
        );

        let dest = std::env::temp_dir().join(format!("crabby-rar4-comp-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dest);
        let written = extract_rar(&data, &dest).unwrap();
        assert_eq!(written.len(), 1);
        assert_eq!(fs::read(dest.join("abc.txt")).unwrap(), expected);
        let _ = fs::remove_dir_all(&dest);

        // Split across two legacy volumes: fragments merge, then
        // the compressed stream decodes.
        let half = packed.len() / 2;
        let frag = |data: &[u8], flags: u16| {
            let mut spec = rar4_compressed_spec(b"abc.txt", data, &expected);
            spec.flags |= flags;
            rar4_file(&spec)
        };
        let mut v1 = RAR4_SIGNATURE.to_vec();
        v1.extend_from_slice(&rar4_main(MHD_VOLUME | 0x0100));
        v1.extend_from_slice(&frag(&packed[..half], LHD_SPLIT_AFTER));
        v1.extend_from_slice(&rar4_block(HEAD3_ENDARC, EARC_NEXT_VOLUME, &[], &[]));
        let mut v2 = RAR4_SIGNATURE.to_vec();
        v2.extend_from_slice(&rar4_main(MHD_VOLUME));
        v2.extend_from_slice(&frag(&packed[half..], LHD_SPLIT_BEFORE));
        v2.extend_from_slice(&rar4_end());
        let entries = list_rar_volumes(&[&v1, &v2]).unwrap();
        assert!(entries[0].split && entries[0].is_readable());
        assert_eq!(
            read_rar_entry_volumes(&[&v1, &v2], &entries[0]).unwrap(),
            expected
        );
    }

    /// One RAR4 encrypted compressed entry: `packed` is a real
    /// unpack-version-29 stream for `expected`, AES-128-CBC
    /// encrypted under RAR4_PW with the builder's fixed 0xab salt.
    /// Returns (archive, ciphertext).
    fn rar4_encrypted_compressed(packed: &[u8], expected: &[u8]) -> (Vec<u8>, Vec<u8>) {
        let (key, iv) = rar4_derive_key_iv(RAR4_PW, &[0xabu8; 8]).unwrap();
        let cipher = aes_cbc_encrypt(&key, &iv, packed);
        let mut spec = rar4_compressed_spec(b"abc.txt", &cipher, expected);
        spec.flags |= LHD_PASSWORD;
        spec.salt = true;
        (rar4_archive(&[rar4_file(&spec)]), cipher)
    }

    #[test]
    fn rar4_encrypted_compressed_decrypts_and_unpacks() {
        let (packed, expected) = rar4_abc_packed();
        let (data, cipher) = rar4_encrypted_compressed(&packed, &expected);
        assert_eq!(cipher.len() % 16, 0);
        let entries = list_rar(&data).unwrap();
        assert!(entries[0].encrypted);
        assert!(entries[0].is_decryptable());
        assert!(!entries[0].is_decryptable_stored());
        assert!(!entries[0].is_readable());
        let err = read_rar_entry(&data, &entries[0]).unwrap_err();
        assert!(err.to_string().contains("password required"), "{err}");
        // No password-check value in RAR4: wrong password is
        // wrong-password-or-corrupt, never garbage bytes.
        let err = read_rar_entry_with_password(&data, &entries[0], Some(b"wrong")).unwrap_err();
        assert!(
            err.to_string().contains("wrong password or corrupt"),
            "{err}"
        );
        assert_eq!(
            read_rar_entry_with_password(&data, &entries[0], Some(RAR4_PW)).unwrap(),
            expected
        );
        // Extract end to end; wrong password writes nothing.
        let dest =
            std::env::temp_dir().join(format!("crabby-rar4-enc-comp-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dest);
        assert!(extract_rar_with_password(&data, &dest, Some(b"wrong")).is_err());
        assert!(!dest.join("abc.txt").exists());
        let written = extract_rar_with_password(&data, &dest, Some(RAR4_PW)).unwrap();
        assert_eq!(written.len(), 1);
        assert_eq!(fs::read(dest.join("abc.txt")).unwrap(), expected);
        let _ = fs::remove_dir_all(&dest);

        // Split across legacy volumes mid-ciphertext-block.
        let half = cipher.len() / 2 + 1;
        let frag = |bytes: &[u8], flags: u16| {
            let mut spec = rar4_compressed_spec(b"abc.txt", bytes, &expected);
            spec.flags |= LHD_PASSWORD | flags;
            spec.salt = true;
            rar4_file(&spec)
        };
        let mut v1 = RAR4_SIGNATURE.to_vec();
        v1.extend_from_slice(&rar4_main(MHD_VOLUME | 0x0100));
        v1.extend_from_slice(&frag(&cipher[..half], LHD_SPLIT_AFTER));
        v1.extend_from_slice(&rar4_block(HEAD3_ENDARC, EARC_NEXT_VOLUME, &[], &[]));
        let mut v2 = RAR4_SIGNATURE.to_vec();
        v2.extend_from_slice(&rar4_main(MHD_VOLUME));
        v2.extend_from_slice(&frag(&cipher[half..], LHD_SPLIT_BEFORE));
        v2.extend_from_slice(&rar4_end());
        let entries = list_rar_volumes(&[&v1, &v2]).unwrap();
        assert!(entries[0].split && entries[0].is_decryptable());
        assert_eq!(
            read_rar_entry_volumes_with_password(&[&v1, &v2], &entries[0], Some(RAR4_PW)).unwrap(),
            expected
        );
    }

    #[test]
    fn rar4_encrypted_compressed_truncation_mutation_and_limits() {
        let (packed, expected) = rar4_abc_packed();
        let (_data, cipher) = rar4_encrypted_compressed(&packed, &expected);
        let rebuild = |cipher: &[u8]| {
            let mut spec = rar4_compressed_spec(b"abc.txt", cipher, &expected);
            spec.flags |= LHD_PASSWORD;
            spec.salt = true;
            rar4_archive(&[rar4_file(&spec)])
        };
        // Truncated ciphertext: partial block, whole-block prefix,
        // and empty all refuse.
        for cut in [cipher.len() - 1, 16, 0] {
            let data = rebuild(&cipher[..cut]);
            let entries = list_rar(&data).unwrap();
            assert!(
                read_rar_entry_with_password(&data, &entries[0], Some(RAR4_PW)).is_err(),
                "cut {cut}"
            );
        }
        // Mutate every ciphertext byte in turn: never a panic,
        // and any successful read still passes unpack + CRC, so
        // it must equal the expected bytes.
        for at in 0..cipher.len() {
            let mut bad = cipher.clone();
            bad[at] ^= 0xff;
            let data = rebuild(&bad);
            let entries = list_rar(&data).unwrap();
            if let Ok(bytes) = read_rar_entry_with_password(&data, &entries[0], Some(RAR4_PW)) {
                assert_eq!(bytes, expected, "mutated byte {at}");
            }
        }
        // A solid-flagged first entry decrypts against the empty
        // dictionary; pre-29 unpack versions stay Unsupported
        // even with the password (not marked decryptable).
        let mut spec = rar4_compressed_spec(b"abc.txt", &cipher, &expected);
        spec.flags |= LHD_PASSWORD | LHD_SOLID;
        spec.salt = true;
        let data = rar4_archive(&[rar4_file(&spec)]);
        let entries = list_rar(&data).unwrap();
        assert!(entries[0].solid && entries[0].is_decryptable());
        assert_eq!(
            read_rar_entry_with_password(&data, &entries[0], Some(RAR4_PW)).unwrap(),
            expected
        );
        for (flags, unp_ver) in [(0u16, 26u8), (0, 20)] {
            let mut spec = rar4_compressed_spec(b"abc.txt", &cipher, &expected);
            spec.flags |= LHD_PASSWORD | flags;
            spec.salt = true;
            spec.unp_ver = unp_ver;
            let data = rar4_archive(&[rar4_file(&spec)]);
            let entries = list_rar(&data).unwrap();
            assert!(
                !entries[0].is_decryptable(),
                "flags {flags:#x} ver {unp_ver}"
            );
            assert!(matches!(
                read_rar_entry_with_password(&data, &entries[0], Some(RAR4_PW)),
                Err(ArchiveError::Unsupported(_))
            ));
        }
        // A PPMd block inside a correctly decrypted stream
        // decodes (spec-built "ab" + EOF stream).
        let packed = hex_bytes("a30061030a7723f100");
        let (data, _) = rar4_encrypted_compressed(&packed, b"ab");
        let entries = list_rar(&data).unwrap();
        assert!(entries[0].is_decryptable());
        assert_eq!(
            read_rar_entry_with_password(&data, &entries[0], Some(RAR4_PW)).unwrap(),
            b"ab"
        );
    }

    #[test]
    fn rar4_compressed_delta_tables_and_large_distances() {
        // Second block with delta-changed main lengths (the 8/9
        // split moves), keep-table flag set.
        let table = rar4_table_lengths();
        let main2: Vec<u8> = (0..RAR4_MAIN).map(|i| if i < 86 { 9 } else { 8 }).collect();
        let mut table2 = main2.clone();
        table2.extend(rar4_offset_lengths());
        table2.extend(rar4_low_lengths());
        table2.extend(rar4_length_lengths());
        let mut w = BitWriter::default();
        rar4_emit_tables(&mut w, &table, &[0; RAR4_TABLE_SIZE], false);
        for byte in b"hello " {
            rar4_lit(&mut w, &rar4_main_lengths(), *byte);
        }
        rar4_end_block(&mut w, &rar4_main_lengths(), false);
        rar4_emit_tables(&mut w, &table2, &table, true);
        for byte in b"world" {
            rar4_lit(&mut w, &main2, *byte);
        }
        rar4_end_block(&mut w, &main2, true);
        w.align();
        let data = rar4_archive(&[rar4_file(&rar4_compressed_spec(
            b"hello.txt",
            &w.bytes,
            b"hello world",
        ))]);
        let entries = list_rar(&data).unwrap();
        assert_eq!(read_rar_entry(&data, &entries[0]).unwrap(), b"hello world");

        // Large distances: >= 0x2000 length increment, low-offset
        // symbol, then repeat-16 and its repeat counter.
        let pattern: Vec<u8> = (0..9000).map(|i| ((i * 7 + 3) % 256) as u8).collect();
        let mut w = BitWriter::default();
        rar4_emit_tables(&mut w, &table, &[0; RAR4_TABLE_SIZE], false);
        for &byte in &pattern {
            rar4_lit(&mut w, &rar4_main_lengths(), byte);
        }
        let mut low = (0, 0, false);
        rar4_long_match(&mut w, 10, 9000, &mut low);
        // Find distances whose low offset repeats the recorded one.
        let find_dist = |target: usize, from: usize| {
            (from..9000)
                .find(|&d| {
                    (0..RAR4_OFFSET).any(|s| {
                        s > 9
                            && RAR4_OFFSET_BITS[s] > 0
                            && d > RAR4_OFFSET_BASES[s]
                            && d - RAR4_OFFSET_BASES[s] - 1
                                <= if RAR4_OFFSET_BITS[s] > 4 {
                                    ((1usize << (RAR4_OFFSET_BITS[s] - 4)) - 1) * 16 + 15
                                } else {
                                    15
                                }
                            && (d - RAR4_OFFSET_BASES[s] - 1) & 0x0f == target
                    })
                })
                .expect("distance with matching low offset")
        };
        let d2 = find_dist(low.0, 8200);
        low.2 = true; // emit low-offset symbol 16
        rar4_long_match(&mut w, 8, d2, &mut low);
        let d3 = find_dist(low.0, 8300);
        rar4_long_match(&mut w, 8, d3, &mut low); // consumes a repeat
        rar4_end_block(&mut w, &rar4_main_lengths(), true);
        w.align();
        let mut expected = pattern.clone();
        expected.extend_from_slice(&pattern[..10]);
        for _ in 0..8 {
            let byte = expected[expected.len() - d2];
            expected.push(byte);
        }
        for _ in 0..8 {
            let byte = expected[expected.len() - d3];
            expected.push(byte);
        }
        let data = rar4_archive(&[rar4_file(&rar4_compressed_spec(
            b"big.bin", &w.bytes, &expected,
        ))]);
        let entries = list_rar(&data).unwrap();
        assert_eq!(read_rar_entry(&data, &entries[0]).unwrap(), expected);
    }

    #[test]
    fn rar4_compressed_honest_limits_and_corruption() {
        let (packed, expected) = rar4_abc_packed();

        // A solid-flagged first entry decodes against the empty
        // dictionary; older unpack versions list but refuse.
        let mut spec = rar4_compressed_spec(b"abc.txt", &packed, &expected);
        spec.flags = 0x00c0 | LHD_SOLID;
        let data = rar4_archive(&[rar4_file(&spec)]);
        let entries = list_rar(&data).unwrap();
        assert!(entries[0].solid && entries[0].is_readable());
        assert_eq!(read_rar_entry(&data, &entries[0]).unwrap(), expected);
        for (flags, unp_ver) in [(0x00c0u16, 20u8), (0x00c0, 26)] {
            let mut spec = rar4_compressed_spec(b"abc.txt", &packed, &expected);
            spec.flags = flags;
            spec.unp_ver = unp_ver;
            let data = rar4_archive(&[rar4_file(&spec)]);
            let entries = list_rar(&data).unwrap();
            assert!(!entries[0].is_readable(), "flags {flags:#x} ver {unp_ver}");
            assert!(matches!(
                read_rar_entry(&data, &entries[0]),
                Err(ArchiveError::Unsupported(_))
            ));
        }

        // A PPMd flag with no model reset is corrupt, not a
        // refusal: PPMd blocks themselves decode.
        let mut w = BitWriter::default();
        w.bits(1, 1); // PPMd flag
        w.bits(0, 7);
        w.align();
        let data = rar4_archive(&[rar4_file(&rar4_compressed_spec(
            b"ppm.txt",
            &w.bytes,
            b"some text",
        ))]);
        let entries = list_rar(&data).unwrap();
        assert!(entries[0].is_readable());
        assert!(matches!(
            read_rar_entry(&data, &entries[0]),
            Err(ArchiveError::Invalid(_))
        ));

        // VM filter symbol with a custom print-only program:
        // print is a no-op and the byte passes through.
        let table = rar4_table_lengths();
        let mut w = BitWriter::default();
        rar4_emit_tables(&mut w, &table, &[0; RAR4_TABLE_SIZE], false);
        w.code(&rar4_main_lengths(), 257);
        for byte in vm_descriptor_print() {
            w.bits(u32::from(byte), 8);
        }
        w.code(&rar4_main_lengths(), usize::from(b'f'));
        w.align();
        let data = rar4_archive(&[rar4_file(&rar4_compressed_spec(
            b"filt.bin",
            &w.bytes,
            b"f",
        ))]);
        let entries = list_rar(&data).unwrap();
        assert_eq!(read_rar_entry(&data, &entries[0]).unwrap(), b"f");
        let dest = std::env::temp_dir().join(format!("crabby-rar4-filt-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dest);
        extract_rar(&data, &dest).unwrap();
        assert_eq!(fs::read(dest.join("filt.bin")).unwrap(), b"f");
        let _ = fs::remove_dir_all(&dest);

        // Garbage, truncated and size-lying streams are Invalid,
        // never panics or silent mis-decodes. Every truncation
        // of the valid stream must error (or, only where the
        // full output precedes the cut, still decode exactly).
        let garbage = b"not really compressed bytes at all";
        let data = rar4_archive(&[rar4_file(&rar4_compressed_spec(
            b"g.bin", garbage, &expected,
        ))]);
        let entries = list_rar(&data).unwrap();
        assert!(read_rar_entry(&data, &entries[0]).is_err());
        for cut in 0..packed.len() {
            let data = rar4_archive(&[rar4_file(&rar4_compressed_spec(
                b"abc.txt",
                &packed[..cut],
                &expected,
            ))]);
            let entries = list_rar(&data).unwrap();
            match read_rar_entry(&data, &entries[0]) {
                Ok(bytes) => assert_eq!(bytes, expected, "cut {cut}"),
                Err(_) => {}
            }
        }
        // Corrupt every packed byte in turn: no panic, and any
        // successful decode still passes the data CRC (so it
        // must equal the expected bytes).
        for at in 0..packed.len() {
            let mut bad = packed.clone();
            bad[at] ^= 0xff;
            let data = rar4_archive(&[rar4_file(&rar4_compressed_spec(
                b"abc.txt", &bad, &expected,
            ))]);
            let entries = list_rar(&data).unwrap();
            if let Ok(bytes) = read_rar_entry(&data, &entries[0]) {
                assert_eq!(bytes, expected, "corrupt byte {at}");
            }
        }
        // Wrong data CRC over correctly decoded bytes.
        let mut spec = rar4_compressed_spec(b"abc.txt", &packed, &expected);
        spec.crc_override = Some(crc32(b"other"));
        let data = rar4_archive(&[rar4_file(&spec)]);
        let entries = list_rar(&data).unwrap();
        assert!(matches!(
            read_rar_entry(&data, &entries[0]),
            Err(ArchiveError::CrcMismatch { .. })
        ));
        // Empty compressed entry.
        let data = rar4_archive(&[rar4_file(&rar4_compressed_spec(b"empty.txt", &[], b""))]);
        let entries = list_rar(&data).unwrap();
        assert_eq!(read_rar_entry(&data, &entries[0]).unwrap(), b"");
    }

    // ---- honest-refusal depth (VM / unknown
    // compression features) ----
    // All fixtures below are synthetic: hand-built headers over
    // the spec-crafted streams above, plus a hand-built minimal
    // RAR4 LZ block. No WinRAR/rar-produced archive is claimed.
    const RAR4_LZ_PACKED_1: &str = "11111111111113c911237fee4e701011c23c3c718eeba53c8a68304d0be0551a19481c5d5a58dac8189c9bdddb88199bde081a9d5b5c1cc81bdd995c881d1a19481b185e9e48191bd9cb883fd2b0c0c4c8ccd0d4d8dce0e7f4fbfe5a3fe5affc822a72210fd0";
    const RAR4_LZ_PLAIN_1: &[u8] = b"The quick brown fox jumps over the lazy dog. The quick brown fox jumps over the lazy dog. 01234567895678quick brown fox jumps over the lazy dog. The quickEND!";

    fn assert_unsupported<T: std::fmt::Debug>(result: Result<T>, needle: &str) {
        match result {
            Err(ArchiveError::Unsupported(message)) => {
                assert!(
                    message.contains(needle),
                    "message {message:?} should name {needle:?}"
                );
            }
            other => panic!("expected Unsupported naming {needle:?}, got {other:?}"),
        }
    }

    fn assert_extract_writes_nothing(data: &[u8], tag: &str, needle: &str) {
        let dest =
            std::env::temp_dir().join(format!("crabby-rar-refuse-{}-{tag}", std::process::id()));
        let _ = fs::remove_dir_all(&dest);
        assert_unsupported(extract_rar(data, &dest), needle);
        assert!(!dest.exists(), "refused extract must write nothing");
        let _ = fs::remove_dir_all(&dest);
    }

    #[test]
    fn rar5_header_refusals_are_named_up_front() {
        // A decodable stream under each header feature: refusal
        // must come from the header, before any decoding.
        let (packed, expected) = abc_packed();
        let cases: [(u64, u64, &str); 5] = [
            (3, 1, "rar 7.0 compression algorithm version 1"),
            (3, 2, "rar unknown compression algorithm version"),
            (6, 0, "rar5 unknown compression method"),
            (7, 0, "rar5 unknown compression method"),
            (3, 1 << 14, "rar5 reserved compression-information flags"),
        ];
        for (index, (method, extra, needle)) in cases.into_iter().enumerate() {
            let mut spec = compressed_spec("abc.txt", &packed, &expected);
            spec.method = method;
            spec.compression_extra = extra;
            let data = archive(&[file_block(&spec)]);
            let entries = list_rar(&data).unwrap();
            assert_eq!(entries.len(), 1, "case {index} still lists");
            assert!(!entries[0].is_readable(), "case {index}");
            assert!(
                entries[0]
                    .unsupported_reason()
                    .is_some_and(|r| r.contains(needle)),
                "case {index}: {:?}",
                entries[0].unsupported_reason()
            );
            assert_unsupported(read_rar_entry(&data, &entries[0]), needle);
            assert_extract_writes_nothing(&data, &format!("rar5-{index}"), needle);
        }
        // Stored data at an unrecognized algorithm version also
        // refuses: the header semantics themselves are unknown.
        for (extra, needle) in [
            (1u64, "rar 7.0 compression algorithm version 1"),
            (9, "rar unknown compression algorithm version"),
        ] {
            let mut spec = stored("plain.txt", b"plain");
            spec.compression_extra = extra;
            let data = archive(&[file_block(&spec)]);
            let entries = list_rar(&data).unwrap();
            assert!(!entries[0].is_stored() && !entries[0].is_readable());
            assert_unsupported(read_rar_entry(&data, &entries[0]), needle);
        }
        // A good entry before a refused one: extract pre-checks,
        // so the good file is not written either.
        let mut bad = compressed_spec("abc.txt", &packed, &expected);
        bad.method = 6;
        let data = archive(&[file_block(&stored("good.txt", b"good")), file_block(&bad)]);
        assert_extract_writes_nothing(&data, "rar5-good-first", "unknown compression method");
    }

    #[test]
    fn archive_level_solid_marks_later_entries() {
        let (packed, expected) = abc_packed();
        let solid_archive = |blocks: &[Vec<u8>]| {
            let mut out = RAR5_SIGNATURE.to_vec();
            out.extend_from_slice(&block(HEADER_MAIN, 0, &[0x04], &[], &[])); // solid
            for b in blocks {
                out.extend_from_slice(b);
            }
            out.extend_from_slice(&end_header());
            out
        };
        // First compressed entry is self-contained and reads;
        // the second is solid by archive declaration alone (its
        // per-file flag is clear) and reads against the chain.
        let data = solid_archive(&[
            file_block(&compressed_spec("one.txt", &packed, &expected)),
            file_block(&compressed_spec("two.txt", &packed, &expected)),
        ]);
        let entries = list_rar(&data).unwrap();
        assert!(!entries[0].solid && entries[0].is_readable());
        assert_eq!(read_rar_entry(&data, &entries[0]).unwrap(), expected);
        assert!(entries[1].solid && entries[1].is_readable());
        assert_eq!(entries[1].unsupported_reason(), None);
        assert_eq!(read_rar_entry(&data, &entries[1]).unwrap(), expected);
        // A leading directory contributes no dictionary, so the
        // first data entry after it still reads.
        let dir = FileSpec {
            directory: true,
            ..stored("docs", b"")
        };
        let data = solid_archive(&[
            file_block(&dir),
            file_block(&compressed_spec("one.txt", &packed, &expected)),
        ]);
        let entries = list_rar(&data).unwrap();
        assert!(entries[1].is_readable());
        assert_eq!(read_rar_entry(&data, &entries[1]).unwrap(), expected);
        // A stored first entry does feed the dictionary: the
        // compressed entry after it is solid.
        let data = solid_archive(&[
            file_block(&stored("seed.txt", b"seed")),
            file_block(&compressed_spec("two.txt", &packed, &expected)),
        ]);
        let entries = list_rar(&data).unwrap();
        assert!(entries[0].is_readable());
        assert!(entries[1].solid && entries[1].is_readable());
        assert_eq!(read_rar_entry(&data, &entries[1]).unwrap(), expected);

        // RAR4 MHD_SOLID marks the same way, but the RAR4
        // solid chain is implemented: the second entry reads
        // against the stored seed's window.
        let packed4 = hex_bytes(RAR4_LZ_PACKED_1);
        let mut out = RAR4_SIGNATURE.to_vec();
        out.extend_from_slice(&rar4_main(MHD_SOLID));
        out.extend_from_slice(&rar4_file(&rar4_stored(b"seed.txt", b"seed")));
        out.extend_from_slice(&rar4_file(&rar4_compressed_spec(
            b"two.txt",
            &packed4,
            RAR4_LZ_PLAIN_1,
        )));
        out.extend_from_slice(&rar4_end());
        let entries = list_rar(&out).unwrap();
        assert!(entries[0].is_readable());
        assert!(entries[1].solid && entries[1].is_readable());
        assert_eq!(read_rar_entry(&out, &entries[1]).unwrap(), RAR4_LZ_PLAIN_1);
    }

    #[test]
    fn rar4_header_refusals_are_named_up_front() {
        let packed = hex_bytes(RAR4_LZ_PACKED_1);
        for (version, needle) in [
            (15u8, "unpack version 15 (RAR 1.5)"),
            (20, "unpack version 20 (RAR 2.0)"),
            (26, "unpack version 26 (RAR 2.6)"),
        ] {
            let mut spec = rar4_compressed_spec(b"packed.txt", &packed, RAR4_LZ_PLAIN_1);
            spec.unp_ver = version;
            let data = rar4_archive(&[rar4_file(&spec)]);
            let entries = list_rar(&data).unwrap();
            assert!(!entries[0].is_readable());
            assert!(entries[0]
                .unsupported_reason()
                .is_some_and(|r| r.contains(needle)));
            assert_unsupported(read_rar_entry(&data, &entries[0]), needle);
            // Stored entries at the same old version still read:
            // stored bytes need no dictionary or algorithm.
            let mut spec = rar4_stored(b"plain.txt", b"plain");
            spec.unp_ver = version;
            let data = rar4_archive(&[rar4_file(&spec)]);
            let entries = list_rar(&data).unwrap();
            assert!(entries[0].is_stored() && entries[0].is_readable());
            assert_eq!(read_rar_entry(&data, &entries[0]).unwrap(), b"plain");
        }
        // Unknown unpack version refuses compressed and stored.
        for (method, version) in [(0x33u8, 30u8), (0x30, 99)] {
            let mut spec = rar4_stored(b"odd.txt", b"odd");
            spec.method = method;
            spec.unp_ver = version;
            let data = rar4_archive(&[rar4_file(&spec)]);
            let entries = list_rar(&data).unwrap();
            assert!(!entries[0].is_readable());
            assert_unsupported(
                read_rar_entry(&data, &entries[0]),
                "rar4 unknown unpack version",
            );
        }
        // Unknown method bytes list (the rest of the archive
        // lists too) and refuse by name, byte preserved.
        for byte in [0x36u8, 0x2f, 0x00] {
            let mut spec = rar4_stored(b"odd.txt", b"odd");
            spec.method = byte;
            let data = rar4_archive(&[
                rar4_file(&rar4_stored(b"good.txt", b"good")),
                rar4_file(&spec),
            ]);
            let entries = list_rar(&data).unwrap();
            assert_eq!(entries.len(), 2);
            assert_eq!(entries[1].method, 0xff);
            assert_eq!(entries[1].method_byte, Some(byte));
            assert!(!entries[1].is_readable() && !entries[1].is_stored());
            assert_unsupported(
                read_rar_entry(&data, &entries[1]),
                "rar4 unknown compression method byte",
            );
            assert_extract_writes_nothing(
                &data,
                &format!("rar4-method-{byte:02x}"),
                "unknown compression method byte",
            );
        }
        // A solid-flagged first RAR4 entry decodes against the
        // empty dictionary and has no unsupported reason.
        let mut spec = rar4_compressed_spec(b"packed.txt", &packed, RAR4_LZ_PLAIN_1);
        spec.flags = LHD_SOLID;
        let data = rar4_archive(&[rar4_file(&spec)]);
        let entries = list_rar(&data).unwrap();
        assert!(entries[0].solid && entries[0].is_readable());
        assert_eq!(entries[0].unsupported_reason(), None);
        assert_eq!(read_rar_entry(&data, &entries[0]).unwrap(), RAR4_LZ_PLAIN_1);
    }

    /// Hand-built minimal RAR4 version-29 LZ block: incomplete
    /// Huffman table with only 'a' (code 00), end-of-block 256
    /// (01) and VM-filter 257 (10) at length 2, delta-coded
    /// through a two-symbol pre-code. `tail` appends raw bits
    /// after the table; the caller adds commands.
    fn rar4_minimal_lz_block() -> BitWriter {
        let mut writer = BitWriter::default();
        writer.bits(0, 1); // LZ block, not PPMd
        writer.bits(0, 1); // fresh table
                           // Pre-code lengths: symbol 0 and 2 at length 1, rest 0
                           // (nibbles 1, 0, 1, then a 17-zero escape run).
        for nibble in [1u32, 0, 1, 15, 15] {
            writer.bits(nibble, 4);
        }
        // 404 delta lengths: pre-code symbol 2 (bit 1) for the
        // three used main symbols, symbol 0 (bit 0) elsewhere.
        for i in 0..RAR4_TABLE_SIZE {
            writer.bits(u32::from([97, 256, 257].contains(&i)), 1);
        }
        writer
    }

    /// Descriptor bytes for a VM filter declaring a fresh
    /// program (bytecode after its XOR checksum byte is
    /// `code`) over a `block_len`-byte block at the current
    /// position, resetting the program list.
    fn vm_descriptor_program(code: &[u8], block_len: u32) -> Vec<u8> {
        vm_descriptor_program_at(code, block_len, 0)
    }

    fn vm_descriptor_program_at(code: &[u8], block_len: u32, start_delta: u32) -> Vec<u8> {
        fn number(w: &mut BitWriter, v: u32) {
            if v < 16 {
                w.bits(0, 2);
                w.bits(v, 4);
            } else if v < 256 {
                w.bits(1, 2);
                w.bits(v, 8);
            } else {
                w.bits(2, 2);
                w.bits(v, 16);
            }
        }
        let mut desc = BitWriter::default();
        number(&mut desc, 0); // reset program list
        number(&mut desc, start_delta);
        number(&mut desc, block_len);
        number(&mut desc, code.len() as u32 + 1); // code length
        desc.bits(u32::from(code.iter().fold(0u8, |a, b| a ^ b)), 8); // XOR checksum
        for byte in code {
            desc.bits(u32::from(*byte), 8);
        }
        while desc.nbits % 8 != 0 {
            desc.bits(0, 1);
        }
        // Flags: program number + block length present, low
        // bits encode the descriptor length (directly up to
        // 6, then the 7/8 extended forms).
        let len = desc.bytes.len();
        let mut out = if len <= 6 {
            vec![0x80 | 0x20 | (len - 1) as u8]
        } else if len <= 262 {
            vec![0x80 | 0x20 | 6, (len - 7) as u8]
        } else {
            vec![0x80 | 0x20 | 7, (len >> 8) as u8, len as u8]
        };
        out.extend_from_slice(&desc.bytes);
        out
    }

    /// Descriptor for a custom program consisting of a lone
    /// `print` opcode (39), executed as a no-op.
    fn vm_descriptor_print() -> Vec<u8> {
        // print: 1 flag bit + 5-bit (39 + 24), padded.
        vm_descriptor_program(&[0b1111_1100], 1)
    }

    /// Hand-assemble a custom VM program (see `vm_decode` for
    /// the encoding): opcode/byte-mode/operand emitters.
    struct VmAsm(BitWriter);
    impl VmAsm {
        fn op(&mut self, op: u32, byte: bool) {
            if op < 8 {
                self.0.bits(0, 1);
                self.0.bits(op, 3);
            } else {
                self.0.bits(1, 1);
                self.0.bits(op + 24, 5);
            }
            const BYTE_MODE: [u32; 20] = [
                0, 1, 2, 3, 6, 7, 9, 10, 11, 12, 23, 24, 25, 26, 27, 34, 35, 36, 37, 38,
            ];
            if BYTE_MODE.contains(&op) {
                self.0.bits(u32::from(byte), 1);
            }
        }
        fn number(&mut self, v: u32) {
            if v < 16 {
                self.0.bits(0, 2);
                self.0.bits(v, 4);
            } else if v < 256 {
                self.0.bits(1, 2);
                self.0.bits(v, 8);
            } else if v < 65536 {
                self.0.bits(2, 2);
                self.0.bits(v, 16);
            } else {
                self.0.bits(3, 2);
                self.0.bits(v, 32);
            }
        }
        fn reg(&mut self, r: u32) {
            self.0.bits(1, 1);
            self.0.bits(r, 3);
        }
        fn imm(&mut self, v: u32) {
            self.0.bits(0b00, 2);
            self.number(v);
        }
        fn mem_reg(&mut self, r: u32) {
            self.0.bits(0b01, 2);
            self.0.bits(0, 1);
            self.0.bits(r, 3);
        }
        fn mem_direct(&mut self, addr: u32) {
            self.0.bits(0b01, 2);
            self.0.bits(0b11, 2);
            self.number(addr);
        }
        fn mem_base_disp(&mut self, r: u32, disp: u32) {
            self.0.bits(0b01, 2);
            self.0.bits(0b10, 2);
            self.0.bits(r, 3);
            self.number(disp);
        }
        fn finish(mut self) -> Vec<u8> {
            self.0.align();
            self.0.bytes
        }
    }

    #[test]
    fn rar4_vm_standard_filter_transforms() {
        let filter = |fingerprint, registers| VmFilter {
            fingerprint,
            start: 0,
            len: 0,
            registers,
            code: Vec::new(),
            global: Vec::new(),
            program: 0,
        };
        // Delta, 2 channels: grouped source de-interleaves
        // with a running subtraction per channel.
        let raw = [10u8, 5, 20, 7];
        let mut out = vec![0u8; 4];
        let mut f = filter(VM_FP_DELTA, [2, 0, 0, 0, 4, 0, 0, 0]);
        f.len = 4;
        apply_vm_filter(&mut out, &raw, &f).unwrap();
        assert_eq!(out, vec![246, 236, 241, 229]);
        // E8: stored absolute address converts back relative
        // to the call position; a negative stored address
        // gains the file size.
        let mut raw = vec![0xE8, 10, 0, 0, 0, 0xE8, 0xFB, 0xFF, 0xFF, 0xFF];
        let mut out = vec![0u8; 10];
        let mut f = filter(VM_FP_E8, [0; 8]);
        f.len = 10;
        apply_vm_filter(&mut out, &raw, &f).unwrap();
        assert_eq!(&out[1..5], &9u32.to_le_bytes());
        assert_eq!(&out[6..10], &(0x100_0000u32.wrapping_sub(5)).to_le_bytes());
        raw[5] = 0xE9;
        // E8 alone leaves E9 alone; E8E9 converts it.
        apply_vm_filter(&mut out, &raw, &f).unwrap();
        assert_eq!(&out[6..10], &0xFFFF_FFFBu32.to_le_bytes());
        f.fingerprint = VM_FP_E8E9;
        apply_vm_filter(&mut out, &raw, &f).unwrap();
        assert_eq!(&out[6..10], &(0x100_0000u32.wrapping_sub(5)).to_le_bytes());
        // RGB, stride 6 (two pixels wide), green added back
        // into red/blue; expected values hand-derived from
        // the predictor.
        let raw = [10u8, 20, 30, 40, 1, 2, 3, 4, 5, 6, 7, 8];
        let mut out = vec![0u8; 12];
        let mut f = filter(VM_FP_RGB, [6, 0, 0, 0, 12, 0, 0, 0]);
        f.len = 12;
        apply_vm_filter(&mut out, &raw, &f).unwrap();
        assert_eq!(
            out,
            vec![245, 255, 250, 223, 253, 242, 190, 250, 232, 146, 246, 220]
        );
        // Audio, one channel: predictor starts at zero.
        let raw = [10u8, 20];
        let mut out = vec![0u8; 2];
        let mut f = filter(VM_FP_AUDIO, [1, 0, 0, 0, 2, 0, 0, 0]);
        f.len = 2;
        apply_vm_filter(&mut out, &raw, &f).unwrap();
        assert_eq!(out, vec![246, 226]);
        // Itanium: hand-built IA-64 bundles. Template 0x16
        // (mask 7) lets all three slots branch; a slot with
        // type field 5 has its 20-bit offset reduced by the
        // bundle's file position (r6 >> 4, plus bundle index),
        // other slots and templates below 0x10 pass through.
        let bundle = |template: u128, slots: [(u128, u128); 3]| {
            let mut bits = template;
            for (slot, (op_type, offset)) in slots.iter().enumerate() {
                let slot_start = slot * 41 + 5;
                bits |= op_type << (slot_start + 37);
                bits |= offset << (slot_start + 13);
            }
            bits.to_le_bytes()
        };
        let offset_of = |bytes: &[u8], slot: usize| {
            let bits = u128::from_le_bytes(bytes.try_into().unwrap());
            ((bits >> (slot * 41 + 5 + 13)) & 0xF_FFFF) as u32
        };
        let mut raw = Vec::new();
        raw.extend_from_slice(&bundle(0x16, [(5, 100), (4, 100), (5, 0)]));
        raw.extend_from_slice(&bundle(0x16, [(5, 100), (5, 100), (5, 100)]));
        raw.extend_from_slice(&bundle(0x02, [(5, 100), (5, 100), (5, 100)]));
        let mut out = vec![0u8; 48];
        let mut f = filter(VM_FP_ITANIUM, [0, 0, 0, 0, 48, 0, 0x20, 0]);
        f.len = 48;
        apply_vm_filter(&mut out, &raw, &f).unwrap();
        // Bundle 0: file position 2; branch slots convert,
        // the type-4 slot does not, offset 0 wraps.
        assert_eq!(offset_of(&out[0..16], 0), 98);
        assert_eq!(offset_of(&out[0..16], 1), 100);
        assert_eq!(offset_of(&out[0..16], 2), 0xF_FFFE);
        // Bundle 1: file position 3.
        assert_eq!(offset_of(&out[16..32], 0), 97);
        assert_eq!(offset_of(&out[16..32], 2), 97);
        // Bundle 2 is within 21 bytes of the end: untouched,
        // as is a template below 0x10 anywhere.
        assert_eq!(&out[32..48], &raw[32..48]);
        let mut raw = Vec::new();
        raw.extend_from_slice(&bundle(0x02, [(5, 100), (5, 100), (5, 100)]));
        raw.extend_from_slice(&[0u8; 16]);
        let mut out = vec![0u8; 32];
        let mut f = filter(VM_FP_ITANIUM, [0; 8]);
        f.len = 32;
        apply_vm_filter(&mut out, &raw, &f).unwrap();
        assert_eq!(out, raw);
        // Blocks under 21 bytes are invalid parameters.
        let mut f = filter(VM_FP_ITANIUM, [0; 8]);
        f.len = 20;
        assert!(matches!(
            apply_vm_filter(&mut vec![0u8; 20], &[0u8; 20], &f),
            Err(ArchiveError::Invalid(_))
        ));
        // A custom program with no retained code refuses by
        // name (the interpreter itself is tested below).
        let mut f = filter(0x1234, [0; 8]);
        f.len = 4;
        assert_unsupported(
            apply_vm_filter(&mut vec![0u8; 4], &[0u8; 4], &f),
            "without retained code",
        );
    }

    #[test]
    fn rar4_vm_custom_program_interpreter() {
        let run = |code: Vec<u8>, raw: &[u8], global: Vec<u8>| {
            let filter = VmFilter {
                fingerprint: 0x1234,
                start: 0,
                len: raw.len(),
                registers: [0, 0, 0, 0x3C000, raw.len() as u32, 0, 0, 0x40000],
                code,
                global,
                program: 0,
            };
            let mut out = vec![0u8; raw.len()];
            let global = apply_vm_filter(&mut out, raw, &filter).unwrap();
            (out, global.unwrap())
        };
        // Loop over the block: xor each byte with 0x5A.
        //   mov r0,#0 / loop: xorb [r0],#0x5A / inc r0 /
        //   cmp r0,r4 / jnz loop / ret
        let mut asm = VmAsm(BitWriter::default());
        asm.op(0, false);
        asm.reg(0);
        asm.imm(0);
        asm.op(9, true);
        asm.mem_reg(0);
        asm.imm(0x5A);
        asm.op(6, false);
        asm.reg(0);
        asm.op(1, false);
        asm.reg(0);
        asm.reg(4);
        asm.op(5, false);
        asm.imm(1);
        asm.op(22, false);
        let (out, _) = run(asm.finish(), &[0, 1, 2, 0xFF], Vec::new());
        assert_eq!(out, [0x5A, 0x5B, 0x58, 0xA5]);

        // Static user global counter, base+disp and direct
        // memory, byte store, call/ret:
        //   mov r0,[r3+#64] / inc r0 / mov [r3+#64],r0 /
        //   movb [#4],r0 / call sub / ret /
        //   sub: addb [#0],#7 / ret
        let mut asm = VmAsm(BitWriter::default());
        asm.op(0, false);
        asm.reg(0);
        asm.mem_base_disp(3, 64);
        asm.op(6, false);
        asm.reg(0);
        asm.op(0, false);
        asm.mem_base_disp(3, 64);
        asm.reg(0);
        asm.op(0, true);
        asm.mem_direct(4);
        asm.reg(0);
        asm.op(21, false);
        asm.imm(6);
        asm.op(22, false);
        asm.op(2, true);
        asm.mem_direct(0);
        asm.imm(7);
        asm.op(22, false);
        let (out, global) = run(asm.finish(), &[0u8; 8], vec![41, 0, 0, 0]);
        assert_eq!(out, [7, 0, 0, 0, 42, 0, 0, 0]);
        assert_eq!(global[0], 42);

        // `print` is an operand-less no-op: it preserves
        // registers and flags, emits no host output, and
        // execution continues with the transform.
        //   mov r0,#0 / cmp r0,#0 / print / jz ok /
        //   movb [#0],#0x78 / ok: xorb [r0],#0x5A / print / ret
        let mut asm = VmAsm(BitWriter::default());
        asm.op(0, false);
        asm.reg(0);
        asm.imm(0);
        asm.op(1, false);
        asm.reg(0);
        asm.imm(0);
        asm.op(39, false);
        asm.op(4, false);
        asm.imm(5);
        asm.op(0, true);
        asm.mem_direct(0);
        asm.imm(0x78);
        asm.op(9, true);
        asm.mem_reg(0);
        asm.imm(0x5A);
        asm.op(39, false);
        asm.op(22, false);
        let (out, _) = run(asm.finish(), b"a", Vec::new());
        assert_eq!(out, b";");
        let filter = VmFilter {
            fingerprint: 0x1234,
            start: 0,
            len: 1,
            registers: [0, 0, 0, 0x3C000, 1, 0, 0, 0x40000],
            code: Vec::new(),
            global: Vec::new(),
            program: 0,
        };
        // Dynamic output: relocate the new block to 0x1000
        // and expand a 1-byte input block to "xyz" through
        // the fixed global position/size slots.
        let mut asm = VmAsm(BitWriter::default());
        asm.op(0, false);
        asm.mem_direct(0x1000);
        asm.imm(0x007A_7978);
        asm.op(0, false);
        asm.mem_direct(0x3C000);
        asm.imm(0x1000);
        asm.op(0, false);
        asm.mem_direct(0x3C004);
        asm.imm(3);
        asm.op(22, false);
        let (out, _) = run(asm.finish(), b"a", Vec::new());
        assert_eq!(out, b"xyz");
        // Dynamic output can also shrink in place: the
        // position slot defaults to 0, only the size changes.
        let mut asm = VmAsm(BitWriter::default());
        asm.op(0, false);
        asm.mem_direct(0x3C004);
        asm.imm(2);
        asm.op(22, false);
        let (out, _) = run(asm.finish(), b"abcd", Vec::new());
        assert_eq!(out, b"ab");
        // An out-of-range dynamic block is invalid and
        // writes nothing.
        let mut asm = VmAsm(BitWriter::default());
        asm.op(0, false);
        asm.mem_direct(0x3C000);
        asm.imm(0x3_FFFE);
        asm.op(0, false);
        asm.mem_direct(0x3C004);
        asm.imm(4);
        asm.op(22, false);
        let filter = VmFilter {
            code: asm.finish(),
            ..filter
        };
        let mut out = vec![9u8; 1];
        assert!(matches!(
            apply_vm_filter(&mut out, &[9u8; 1], &filter),
            Err(ArchiveError::Invalid(
                "rar4 VM custom program dynamic output block out of range"
            ))
        ));
        assert_eq!(out, vec![9]);

        // Archive level: a hand-assembled custom program in
        // the LZ stream transforms the following byte.
        let mut asm = VmAsm(BitWriter::default());
        asm.op(9, true); // xorb [r0],#0x5A with r0 = 0
        asm.mem_reg(0);
        asm.imm(0x5A);
        asm.op(22, false);
        let mut writer = rar4_minimal_lz_block();
        writer.bits(0b00, 2); // literal 'a'
        writer.bits(0b10, 2); // VM filter command
        for byte in vm_descriptor_program(&asm.finish(), 1) {
            writer.bits(u32::from(byte), 8);
        }
        writer.bits(0b00, 2); // literal 'a', filtered to ';'
        let spec = rar4_compressed_spec(b"packed.txt", &writer.bytes, b"a;");
        let data = rar4_archive(&[rar4_file(&spec)]);
        let entries = list_rar(&data).unwrap();
        assert_eq!(read_rar_entry(&data, &entries[0]).unwrap(), b"a;");

        // Archive-level dynamic expansion: a 1-byte block
        // becomes "xyz", reaching the unpacked size with no
        // further symbols.
        let mut asm = VmAsm(BitWriter::default());
        asm.op(0, false);
        asm.mem_direct(0x1000);
        asm.imm(0x007A_7978);
        asm.op(0, false);
        asm.mem_direct(0x3C000);
        asm.imm(0x1000);
        asm.op(0, false);
        asm.mem_direct(0x3C004);
        asm.imm(3);
        asm.op(22, false);
        let mut writer = rar4_minimal_lz_block();
        writer.bits(0b00, 2); // literal 'a'
        writer.bits(0b10, 2); // VM filter over the next byte
        for byte in vm_descriptor_program(&asm.finish(), 1) {
            writer.bits(u32::from(byte), 8);
        }
        writer.bits(0b00, 2); // literal 'a', replaced by "xyz"
        let spec = rar4_compressed_spec(b"packed.txt", &writer.bytes, b"axyz");
        let data = rar4_archive(&[rar4_file(&spec)]);
        let entries = list_rar(&data).unwrap();
        assert_eq!(read_rar_entry(&data, &entries[0]).unwrap(), b"axyz");

        // Archive-level dynamic shrink: a 2-byte block
        // becomes 1 byte, then decoding continues.
        let mut asm = VmAsm(BitWriter::default());
        asm.op(0, false);
        asm.mem_direct(0x3C004);
        asm.imm(1);
        asm.op(22, false);
        let mut writer = rar4_minimal_lz_block();
        writer.bits(0b10, 2); // VM filter over the first 2 bytes
        for byte in vm_descriptor_program(&asm.finish(), 2) {
            writer.bits(u32::from(byte), 8);
        }
        writer.bits(0b00, 2);
        writer.bits(0b00, 2);
        writer.bits(0b00, 2);
        let spec = rar4_compressed_spec(b"packed.txt", &writer.bytes, b"aa");
        let data = rar4_archive(&[rar4_file(&spec)]);
        let entries = list_rar(&data).unwrap();
        assert_eq!(read_rar_entry(&data, &entries[0]).unwrap(), b"aa");
    }

    /// Test-only PPMd encoder mirroring `decode_symbol`'s
    /// context walk, so escape-3 fixtures can be spec-built
    /// in-tree (no WinRAR interop claimed): a carry-less
    /// range encoder plus symbol selection in place of the
    /// decoder's threshold search, with identical model
    /// updates.
    struct PpmdTestEncoder {
        model: PpmdModel,
        low: u64,
        range: u32,
        cache: u8,
        cache_size: u64,
        out: Vec<u8>,
    }
    impl PpmdTestEncoder {
        fn new() -> Self {
            Self {
                model: PpmdModel::new(1 << 20, 4),
                low: 0,
                range: 0xFFFF_FFFF,
                cache: 0,
                cache_size: 0,
                out: Vec::new(),
            }
        }
        fn shift_low(&mut self) {
            if self.cache_size == 0 {
                // RAR's decoder loads the code register from
                // the first stream bytes, so no leading cache
                // byte is emitted.
                self.cache = (self.low >> 24) as u8;
                self.cache_size = 1;
                self.low = (self.low & 0x00FF_FFFF) << 8;
                return;
            }
            if self.low < 0xFF00_0000 || self.low >> 32 != 0 {
                let carry = (self.low >> 32) as u8;
                self.out.push(self.cache.wrapping_add(carry));
                for _ in 1..self.cache_size {
                    self.out.push(0xFFu8.wrapping_add(carry));
                }
                self.cache = (self.low >> 24) as u8;
                self.cache_size = 0;
            }
            self.cache_size += 1;
            self.low = (self.low & 0x00FF_FFFF) << 8;
        }
        fn normalize(&mut self) {
            // Mirror the decoder's carry-less renormalisation:
            // shift only while the interval's top byte is
            // settled, clamping a narrow unsettled range to
            // the next 0x8000 boundary first.
            loop {
                let low = self.low as u32;
                if low ^ low.wrapping_add(self.range) < 1 << 24 {
                    // Top byte settled: shift it out.
                } else if self.range < 0x8000 {
                    self.range = low.wrapping_neg() & 0x7FFF;
                } else {
                    return;
                }
                self.range <<= 8;
                self.shift_low();
            }
        }
        fn encode(&mut self, start: u32, size: u32, total: u32) {
            self.range /= total;
            self.low += u64::from(start) * u64::from(self.range);
            self.range *= size;
            self.normalize();
        }
        fn encode_bit(&mut self, prob0: u32, bit: bool) {
            let bound = (self.range >> 14) * prob0;
            if bit {
                self.low += u64::from(bound);
                self.range -= bound;
            } else {
                self.range = bound;
            }
            self.normalize();
        }
        fn symbol(&mut self, symbol: u8) {
            let mut masked = [false; 256];
            let mut num_masked;
            if self.model.num_stats(self.model.min_context) != 1 {
                let context = self.model.min_context;
                let num_stats = self.model.num_stats(context);
                let summ = self.model.summ_freq(context);
                let stats = self.model.stats(context);
                let mut start = 0;
                let mut found = None;
                for i in 0..num_stats {
                    let state = stats + i * 6;
                    let freq = self.model.freq(state);
                    if self.model.symbol(state) == symbol {
                        found = Some((state, start, freq, i));
                        break;
                    }
                    start += freq;
                }
                match found {
                    Some((state, start, freq, 0)) => {
                        self.encode(start, freq, summ);
                        self.model.found_state = state;
                        self.model.update1_0();
                        return;
                    }
                    Some((state, start, freq, _)) => {
                        self.encode(start, freq, summ);
                        self.model.prev_success = 0;
                        self.model.found_state = state;
                        self.model.update1();
                        return;
                    }
                    None => {
                        self.encode(start, summ - start, summ);
                        self.model.prev_success = 0;
                        for i in 0..num_stats {
                            masked[self.model.symbol(stats + i * 6) as usize] = true;
                        }
                        num_masked = num_stats;
                    }
                }
            } else {
                let context = self.model.min_context;
                let one = context + 2;
                let freq = self.model.freq(one);
                self.model.hi_bits_flag = u32::from(
                    self.model.hb2flag[self.model.symbol(self.model.found_state) as usize],
                );
                let suffix = self.model.suffix(context);
                let suffix_stats = if suffix == 0 {
                    256
                } else {
                    self.model.num_stats(suffix)
                };
                let column = self.model.prev_success as usize
                    + self.model.ns2bsindx[(suffix_stats - 1) as usize] as usize
                    + self.model.hi_bits_flag as usize
                    + 2 * self.model.hb2flag[self.model.symbol(one) as usize] as usize
                    + ((self.model.run_length >> 26) & 0x20) as usize;
                let prob = self.model.bin_summ[(freq - 1) as usize][column];
                if self.model.symbol(one) == symbol {
                    self.encode_bit(u32::from(prob), false);
                    self.model.bin_summ[(freq - 1) as usize][column] =
                        ppmd_bin_prob_update(prob, false);
                    self.model.found_state = one;
                    self.model.update_bin();
                    return;
                }
                self.encode_bit(u32::from(prob), true);
                let prob = ppmd_bin_prob_update(prob, true);
                self.model.bin_summ[(freq - 1) as usize][column] = prob;
                self.model.init_esc = u32::from(PPMD_EXP_ESCAPE[(prob >> 10) as usize]);
                masked[self.model.symbol(one) as usize] = true;
                self.model.prev_success = 0;
                num_masked = 1;
            }
            loop {
                loop {
                    self.model.order_fall += 1;
                    assert_ne!(self.model.suffix(self.model.min_context), 0);
                    self.model.min_context = self.model.suffix(self.model.min_context);
                    if self.model.num_stats(self.model.min_context) != num_masked {
                        break;
                    }
                }
                let context = self.model.min_context;
                let num_stats = self.model.num_stats(context);
                let (see, esc_freq) = self.model.make_esc_freq(num_masked);
                let stats = self.model.stats(context);
                let mut sum = 0;
                for i in 0..num_stats {
                    let state = stats + i * 6;
                    if !masked[self.model.symbol(state) as usize] {
                        sum += self.model.freq(state);
                    }
                }
                let mut start = 0;
                let mut found = None;
                for i in 0..num_stats {
                    let state = stats + i * 6;
                    if masked[self.model.symbol(state) as usize] {
                        continue;
                    }
                    let freq = self.model.freq(state);
                    if self.model.symbol(state) == symbol {
                        found = Some((state, start, freq));
                        break;
                    }
                    start += freq;
                }
                match found {
                    Some((state, start, freq)) => {
                        self.encode(start, freq, sum + esc_freq);
                        match see {
                            Some((row, index)) => self.model.see[row][index].update(),
                            None => self.model.dummy_see.update(),
                        }
                        self.model.found_state = state;
                        self.model.update2();
                        return;
                    }
                    None => {
                        self.encode(sum, esc_freq, sum + esc_freq);
                        match see {
                            Some((row, index)) => {
                                self.model.see[row][index].summ = self.model.see[row][index]
                                    .summ
                                    .wrapping_add((sum + esc_freq) as u16);
                            }
                            None => {
                                self.model.dummy_see.summ = self
                                    .model
                                    .dummy_see
                                    .summ
                                    .wrapping_add((sum + esc_freq) as u16);
                            }
                        }
                        for i in 0..num_stats {
                            masked[self.model.symbol(stats + i * 6) as usize] = true;
                        }
                        num_masked = num_stats;
                    }
                }
            }
        }
        fn finish(mut self) -> Vec<u8> {
            for _ in 0..5 {
                self.shift_low();
            }
            self.out
        }
    }

    #[test]
    fn rar4_vm_ppmd_and_cross_file_filters() {
        // Custom xor program used by every fixture below:
        // xorb [r0],#0x5A / ret, over a 1-byte block.
        let xor_code = {
            let mut asm = VmAsm(BitWriter::default());
            asm.op(9, true);
            asm.mem_reg(0);
            asm.imm(0x5A);
            asm.op(22, false);
            asm.finish()
        };
        // PPMd escape 3: 'a', escape+3+descriptor, 'a'
        // (filtered to ';'), escape+2 EOF. Spec-built with
        // the test encoder above; header a3 00 is a reset
        // block, order 4, 1 MiB, escape byte 2.
        let mut encoder = PpmdTestEncoder::new();
        encoder.symbol(b'a');
        encoder.symbol(2);
        encoder.symbol(3);
        for byte in vm_descriptor_program(&xor_code, 1) {
            encoder.symbol(byte);
        }
        encoder.symbol(b'a');
        encoder.symbol(2);
        encoder.symbol(2);
        let mut packed = vec![0xA3, 0x00];
        packed.extend_from_slice(&encoder.finish());
        packed.extend_from_slice(&[0u8; 8]); // range-coder flush padding
        assert_eq!(decompress_rar4_fresh(&packed, 2, 0).unwrap(), b"a;");

        // Cross-file: the first solid entry declares the
        // filter over the byte after its own end; the block
        // lands at the start of the second solid entry.
        let first = {
            let mut writer = rar4_minimal_lz_block();
            writer.bits(0b00, 2); // literal 'a'
            writer.bits(0b10, 2); // VM filter, block at offset 2
            for byte in vm_descriptor_program_at(&xor_code, 1, 1) {
                writer.bits(u32::from(byte), 8);
            }
            writer.bits(0b00, 2); // literal 'a'
            writer.bits(0b01, 2); // end of block
            writer.bits(0, 1); // end of file
            writer.bits(1, 1); // new tables next file
            writer.bytes
        };
        let second = {
            let mut writer = rar4_minimal_lz_block();
            writer.bits(0b00, 2); // literal 'a', filtered to ';'
            writer.bits(0b01, 2);
            writer.bits(0, 1);
            writer.bits(1, 1);
            writer.bytes
        };
        let mut spec2 = rar4_compressed_spec(b"second.txt", &second, b";");
        spec2.flags |= LHD_SOLID;
        let data = rar4_archive(&[
            rar4_file(&rar4_compressed_spec(b"first.txt", &first, b"aa")),
            rar4_file(&spec2),
        ]);
        let entries = list_rar(&data).unwrap();
        assert_eq!(read_rar_entry(&data, &entries[0]).unwrap(), b"aa");
        assert_eq!(read_rar_entry(&data, &entries[1]).unwrap(), b";");

        // The block can also land in a stored solid entry.
        let mut stored = rar4_stored(b"second.txt", b"a");
        stored.flags = LHD_SOLID;
        stored.crc_override = Some(crc32(b";"));
        let data = rar4_archive(&[
            rar4_file(&rar4_compressed_spec(b"first.txt", &first, b"aa")),
            rar4_file(&stored),
        ]);
        let entries = list_rar(&data).unwrap();
        assert_eq!(read_rar_entry(&data, &entries[1]).unwrap(), b";");

        // A block overlapping the entry boundary buffers the
        // first entry provisionally, decodes ahead into the
        // second to complete the block, then CRC-verifies and
        // returns the finalized first entry. The xor program
        // transforms only the block's first byte.
        let overlap = {
            let mut writer = rar4_minimal_lz_block();
            writer.bits(0b10, 2); // VM filter at offset 0, len 2
            for byte in vm_descriptor_program(&xor_code, 2) {
                writer.bits(u32::from(byte), 8);
            }
            writer.bits(0b00, 2); // literal 'a' (file is 1 byte)
            writer.bits(0b01, 2);
            writer.bits(0, 1);
            writer.bits(1, 1);
            writer.bytes
        };
        let mut spec2 = rar4_compressed_spec(b"second.txt", &second, b"a");
        spec2.flags |= LHD_SOLID;
        let data = rar4_archive(&[
            rar4_file(&rar4_compressed_spec(b"first.txt", &overlap, b";")),
            rar4_file(&spec2),
        ]);
        let entries = list_rar(&data).unwrap();
        assert_eq!(read_rar_entry(&data, &entries[0]).unwrap(), b";");
        assert_eq!(read_rar_entry(&data, &entries[1]).unwrap(), b"a");
        // Through a read session, reading the first entry
        // decodes ahead and caches the second.
        let set =
            RarVolumeSet::from_single_volume("overlap.rar".into(), data.clone(), None).unwrap();
        assert_eq!(set.read_entry(0).unwrap(), b";");
        assert_eq!(set.read_entry(1).unwrap(), b"a");
        let dest =
            std::env::temp_dir().join(format!("crabby-rar-vm-overlap-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dest);
        extract_rar(&data, &dest).unwrap();
        assert_eq!(fs::read(dest.join("first.txt")).unwrap(), b";");
        assert_eq!(fs::read(dest.join("second.txt")).unwrap(), b"a");
        let _ = fs::remove_dir_all(&dest);

        // The overlapping block can also land in a stored
        // solid entry.
        let mut stored = rar4_stored(b"second.txt", b"a");
        stored.flags = LHD_SOLID;
        let data = rar4_archive(&[
            rar4_file(&rar4_compressed_spec(b"first.txt", &overlap, b";")),
            rar4_file(&stored),
        ]);
        let entries = list_rar(&data).unwrap();
        assert_eq!(read_rar_entry(&data, &entries[0]).unwrap(), b";");
        assert_eq!(read_rar_entry(&data, &entries[1]).unwrap(), b"a");

        // With no later solid entry, the overlapping block
        // refuses by name and extraction writes nothing.
        let data = rar4_archive(&[rar4_file(&rar4_compressed_spec(
            b"first.txt",
            &overlap,
            b";",
        ))]);
        let entries = list_rar(&data).unwrap();
        assert_unsupported(
            read_rar_entry(&data, &entries[0]),
            "overlaps an entry boundary with no later solid entry",
        );
        assert_extract_writes_nothing(&data, "rar4-vm-overlap", "overlaps an entry boundary");

        // A block spanning multiple entry boundaries refuses
        // precisely rather than buffering indefinitely.
        let overlap3 = {
            let mut writer = rar4_minimal_lz_block();
            writer.bits(0b10, 2); // VM filter at offset 0, len 3
            for byte in vm_descriptor_program(&xor_code, 3) {
                writer.bits(u32::from(byte), 8);
            }
            writer.bits(0b00, 2);
            writer.bits(0b01, 2);
            writer.bits(0, 1);
            writer.bits(1, 1);
            writer.bytes
        };
        let mut spec2 = rar4_compressed_spec(b"second.txt", &second, b"a");
        spec2.flags |= LHD_SOLID;
        let mut spec3 = rar4_compressed_spec(b"third.txt", &second, b"a");
        spec3.flags |= LHD_SOLID;
        let data = rar4_archive(&[
            rar4_file(&rar4_compressed_spec(b"first.txt", &overlap3, b";")),
            rar4_file(&spec2),
            rar4_file(&spec3),
        ]);
        let entries = list_rar(&data).unwrap();
        assert_unsupported(
            read_rar_entry(&data, &entries[0]),
            "overlaps multiple entry boundaries",
        );

        // A pending block with no later solid entry refuses
        // at the end of the archive, writing nothing.
        let data = rar4_archive(&[rar4_file(&rar4_compressed_spec(
            b"first.txt",
            &first,
            b"aa",
        ))]);
        let entries = list_rar(&data).unwrap();
        assert_unsupported(
            read_rar_entry(&data, &entries[0]),
            "never lands in a later solid entry",
        );
        assert_extract_writes_nothing(&data, "rar4-vm-pending", "never lands");
    }

    #[test]
    fn rar4_ppmd_and_vm_refusals_no_partial_output() {
        // PPMd as a later block, after an LZ block produced a
        // byte and declared a fresh table block follows.
        let mut writer = rar4_minimal_lz_block();
        writer.bits(0b00, 2); // literal 'a'
        writer.bits(0b01, 2); // end of block
        writer.bits(1, 1); // a fresh block follows
        while writer.nbits % 8 != 0 {
            writer.bits(0, 1); // byte-align
        }
        writer.bits(0x80, 8); // PPMd block flag byte
        let spec = rar4_compressed_spec(b"packed.txt", &writer.bytes, b"ab");
        let data = rar4_archive(&[rar4_file(&spec)]);
        let entries = list_rar(&data).unwrap();
        // A non-reset PPMd block with no model to continue is
        // corrupt, and the literal before it is not returned.
        assert!(matches!(
            read_rar_entry(&data, &entries[0]),
            Err(ArchiveError::Invalid(_))
        ));

        // VM-filter command after a literal, carrying a
        // well-formed descriptor for a custom (non-standard)
        // print-only program: `print` is a no-op, so the
        // filtered byte passes through unchanged.
        let mut writer = rar4_minimal_lz_block();
        writer.bits(0b00, 2); // literal 'a'
        writer.bits(0b10, 2); // VM filter command
        for byte in vm_descriptor_print() {
            writer.bits(u32::from(byte), 8);
        }
        writer.bits(0b00, 2); // literal 'a'
        let spec = rar4_compressed_spec(b"packed.txt", &writer.bytes, b"aa");
        let data = rar4_archive(&[
            rar4_file(&rar4_stored(b"good.txt", b"good")),
            rar4_file(&spec),
        ]);
        let entries = list_rar(&data).unwrap();
        assert_eq!(read_rar_entry(&data, &entries[1]).unwrap(), b"aa");

        // A PPMd empty entry carrying its escape EOF marker
        // (order 2, 1 MiB) decodes to empty; a bare PPMd flag
        // byte with no stream is corrupt. An LZ-marked empty
        // entry is accepted as empty.
        let packed = hex_bytes("a10001fefc1c");
        let spec = rar4_compressed_spec(b"empty.txt", &packed, b"");
        let data = rar4_archive(&[rar4_file(&spec)]);
        let entries = list_rar(&data).unwrap();
        assert_eq!(read_rar_entry(&data, &entries[0]).unwrap(), b"");
        let spec = rar4_compressed_spec(b"empty.txt", &[0x80], b"");
        let data = rar4_archive(&[rar4_file(&spec)]);
        let entries = list_rar(&data).unwrap();
        assert!(matches!(
            read_rar_entry(&data, &entries[0]),
            Err(ArchiveError::Invalid(_))
        ));
        let spec = rar4_compressed_spec(b"empty.txt", &[0x00], b"");
        let data = rar4_archive(&[rar4_file(&spec)]);
        let entries = list_rar(&data).unwrap();
        assert_eq!(read_rar_entry(&data, &entries[0]).unwrap(), b"");
    }

    const PPMD_PLAIN_HEX: &str = concat!(
        "74686520717569636b2062726f776e20666f78206a756d7073206f7665722074",
        "6865206c617a7920646f672e2074686520717569636b2062726f776e20666f78",
        "206a756d7073206f76657220746865206c617a7920646f672e20746865207175",
        "69636b2062726f776e20666f78206a756d7073206f76657220746865206c617a",
        "7920646f672e2074686520717569636b2062726f776e20666f78206a756d7073",
        "206f76657220746865206c617a7920646f672e2074686520717569636b206272",
        "6f776e20666f78206a756d7073206f76657220746865206c617a7920646f672e",
        "2074686520717569636b2062726f776e20666f78206a756d7073206f76657220",
        "746865206c617a7920646f672e2074686520717569636b2062726f776e20666f",
        "78206a756d7073206f76657220746865206c617a7920646f672e207468652071",
        "7569636b2062726f776e20666f78206a756d7073206f76657220746865206c61",
        "7a7920646f672e20616161616161616161616161616161616161616161616161",
        "6161616161616161616161616161616161616161616161616161616161616161",
        "6161616161616161616161616161616161616161616161616161616161616161",
        "6161616161616161616161616161616161616161616161616161616161616161",
        "6161616161616161616161616161616161616161616161616161616161616161",
        "6161616161616161616161616161616161616161616161616161616161616161",
        "6161616161616161616161616161616161616161616161616161616161616161",
        "6161616161616161616161616161616161616161616161616161616161616161",
        "6161616161616161616161616161616161616161616161616161616161616161",
        "6161616161616161616161616161616161616161616261626162616261626162",
        "6162616261626162616261626162616261626162616261626162616261626162",
        "6162616261626162616261626162616261626162616261626162616261626162",
        "6162616261626162616261626162616261626162616261626162616261626162",
        "6162616261626162616261626162616261626162616261626162616261626162",
        "6162616261626162616261626162616261626162616261626162616261626162",
        "6162616261626162616261626162616261626162616261626162616200010203",
        "0405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20212223",
        "2425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f00010203",
        "0405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20212223",
        "2425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f02706163",
        "6b206d7920626f782077697468206669766520646f7a656e206c6971756f7220",
        "6a75677321207061636b206d7920626f782077697468206669766520646f7a65",
        "6e206c6971756f72206a75677321207061636b206d7920626f78207769746820",
        "6669766520646f7a656e206c6971756f72206a75677321207061636b206d7920",
        "626f782077697468206669766520646f7a656e206c6971756f72206a75677321",
        "20"
    );
    const PPMD_PACKED_HEX: &str = concat!(
        "a30073f26f2ce2d39ab06a90381d103f89d90bbb3c35e6c8d65be96e9dda860a",
        "a4b1a44aa28b347eae4995b3167be4367126ad131c4db2fd528a5bc791ef7910",
        "bab0ce3242edff5130baa0f8cf301f4f080dcd4ab88ed8b521360df399dd3c84",
        "d62a225778fff6feb33cdce928cbff2c00b558528d4c7159a50f6c3d519b3992",
        "424ef2beb049a2f2a58760726b5113e766ca5e06f76e4ce87f460e073b3cae1b",
        "1c914ee5f6bb5b105a6c9004131e5506faa9ba9533b7f2b077d79d3bdceb553c",
        "eae87812b26aaa9bcf541b97bbf531f252c7417ad0d0f215e84f34a393c63499",
        "68dd8bde8e6964a2c3f34f6ca4cd8505cb87012fec4b405dc60107b9596bff6e",
        "c5ba07ae64ce1062097881ba286216c30ac65e79d9aea63f2ad7f26d9616a7ea",
        "536be6ed74c19d609e3b8f85e3cf914085ee9f5200"
    );
    const PPMD_SMALL_SYMS_HEX: &str = concat!(
        "6761656664656a67636662676569636a6963666269676a696363646264666661",
        "68666169676161636a63656267626a636764696a6661646268646963656a6769",
        "63616365616364666966636766616161686267636166646962686a616168666a",
        "676964666269636268636664646363656369626961636168636a626569676268",
        "67636463616666636763636a696467696766626268646a6a64636964666a6563",
        "6969616567616669696a62626366616568666765686a65656868616568616466",
        "63616261626a64676863656664656667626a6566616764636263656466676461",
        "6362696166676661646268636a64656a69666365616262696469696769616963",
        "6a69666a636867686166616766696a61666868616666676563676a6a616a6268",
        "62626a63616165646962686868616764646663676a6964686364696a69646368",
        "61646262696262656a6464656468666867696468696269616969666467686267",
        "686266646865676a6263646a67656a6361696561686664656167666469656462",
        "6465696161636a6a636664636a6a656965616467676a67686a69656965696268",
        "686367616262656667676862676267646a6168636166636563676365666a6667",
        "6166646a6861666768636a666a6569636868616866646768646a696668656a64",
        "6766626363696162676366626464616266656a64696a656a6a65666667616a62",
        "6a68686664656263656169636369646564656661626364616361616367676a67",
        "6163636969636862666263616266636666646564696667626663656869636963",
        "67616863656363696a65656561696a666769646762626963686963626a626267",
        "6361686267656563696964636267636564626667696a656466676561656a6768",
        "6768626868646a616663696464626a696463636361626361616562696561686a",
        "6a64666261616762656862626763686668636967646763676664676168666268",
        "66626a656269646162676669686364656761636263676462646761646a686769",
        "666a6767656761636266686165616869626968676361626363686a6861666766",
        "666769696865666762636468686a696266656966686669656966636662626867",
        "68686a646764646668666767696261666861646163666a616461656769636466",
        "6666676464686164646a646863616863636869666a6466616263636262666a67",
        "6a666966646762676468646263636966626265636664696a6861656568666166",
        "696961666a6461626a636466656868616169626a6a6266646a676669616a6269",
        "646a656363676a64686663676663666468676865646762646763696a69616a66",
        "65686166676568626566646961616663636365676962686a626667626a6a6762",
        "626963616366616464696a646a62676366676562616666686265616465666165",
        "66616867696861696262696a626765626667626a6667626669616a6966616467",
        "69626669656665616863616765636a6262646965676167696765626162626264",
        "6361646463666662646167666268646569686467626467686a65686467666965",
        "6a6767696261666265656965636967686562676565676169696966676563666a",
        "6364636662666464676a636661686a6662696168686263656a64696564656369",
        "686362666261636a6361626963666a6662616265676368656867656863636267",
        "69676667676161656a656561636767676361616669676868646469656a676965",
        "626762666a626963676265636663616962656564676a6165666a636465696863",
        "6669696664696961676161696163656765656562686764646365616963666867",
        "69616164626a6a696a65686961636861626a6a62646167626566626661646162",
        "69676763616a616a69686168666a666a63616865676168626969696a65646662",
        "63676362686666686a6865666362646365666163646569676368666269696a61",
        "61626765616765616a636a6a626a6a6769666261656164646564686169676369",
        "63666a61646a6763646464696a6167646763646262676a656663646a64686865",
        "6866686166696563656466686468626366636464676165616366636765686265",
        "6769676468696568616a6161626663626662676a636162636368696363656663",
        "61616669646765676369646a6168666a6a636867656363676a66686562656964",
        "6661616268666461626468696a6768626669626465646868636665696a676165",
        "6a626562686864696a6465626562656466616569626565686661686962616568",
        "6169616268676664676467656a646869656269686261666763626a6265696362",
        "65686269686768686a69616763626a6564696264666768626868626967626764",
        "6168646a6a6a6468626668626161676a6665696a61656366656a656363616a65",
        "6768626663666968646563626a66616968616966646165616a626963696a6962",
        "6861626468686665616862696561626567666468666a696a6964656864666a64",
        "6661646569656665696669686567666a61616a69686668656464696568626367",
        "6764636968636765696164626168666667616667676366626465676663646468",
        "656a616562686269676265626168626769626a61666a676867646a6363666865",
        "646a61626368616163666a666a6962616363656a626662656265616162656767",
        "6162616168656565636465696a686564616665646a626a686269696667616768",
        "6666636a66666661636863696962686365636762676a6269636a686566626568",
        "646169676262626a68656862636667666a6968686861636663616a6261646265",
        "646164626464636a69686a626a62696a68686567616a6369646a686368686363",
        "6465656266626166686561656562656a66636168666964676964676861626965",
        "666461656a6969616a6968696567626a646664676a6363636362626168626265",
        "616161686468626469636863686869656666656365676362626a6a6a68676468",
        "696867666967696162696869616366686167616a646369636a62646765636168",
        "676a6a6766636768646969646964676669646a62626462616166696869666363",
        "636863616962636565626967626a6a646962616a66616463696768626a666a67",
        "686a6a686562686468696661616261616861646867656a61696a636967646265",
        "6461686a66626868686a63646a656a6769686662696a67616168666765646562",
        "686a65656a65616362666368656a6a616a6561666166646169686169666a6a62",
        "63646a6563696662636867696361656566626663646765686562616666696864",
        "6564666769666767696462666862686263666a65636765636165656767626165",
        "6168656a6867646265636169626565666a6267646264626963686763656a6867",
        "62636564626663646969626562686561686567616269696867616a6265676763",
        "62666169676a6663616664636866636661626562616162696a616863636a6a68",
        "6366696966676a6869616762696a676567626a67626665656a63686a61626462",
        "646566676a62646861636763626a6864686667636461676463616267616a6665",
        "6a65696561656a656365626665696a6a69646563676969666a6462686362636a",
        "646663666462626961646a6769686a676a6a6461696169646263686763676566",
        "686665626a6865636568696a6761666761646767676a6361646666656269656a",
        "666966686964636463666166666a62616163656a666567636a6a6561686a6a65",
        "616266646a686a62636966676261616469646666656a61696a63686863636a69",
        "666765676165666367696369686261626367626662646162666a616a646a616a",
        "69646965626969666762656967656766646a6366676569656168646263646a68",
        "61636763696363636a616168666a6866636a64686165616761666a6662656a62",
        "6469636264646165616166646364676468686367686665626364636568666165",
        "6962646a65696666626967636266666461686161686668656963656562696364",
        "66696a6863616a6567696466646a6765646164656765676767646569676a6967",
        "63656462656963646863666561656a64676a6567626164616767666362616163",
        "6563686566636668626a6a616562626463616769626863666164666565696669",
        "6a666668646368616a616a6468696767686367686969636a666a656969616368",
        "65646664686663636365636464696965616a636a656262656a69686567636965",
        "68636a64686768616962696961666867666968656a676263656861616a646562",
        "686661676462666768646261636869626369696a636761696362696968686a68",
        "68666264696761616963686664666a636366676a676366696962666666636a64",
        "696864646a656866626861626462626162646564626162616367656967686566",
        "666a62636964646761656a6763646967656a63626a66616966696163646a6261",
        "6a68656464666264676565646661676866636667626965696963666366656764",
        "63696a65676a6265616663636465696962626762686767676267686469656163",
        "6664666863616963686368666a686561676a6364686766676762676362666161",
        "636966636462656667686a6a6566656967676361646464686161626565636769",
        "66616567646a6868696761636962636768676a656162666261686a616a696a67",
        "686468666867676467616364666565676a676864616a686a6262626a65686264",
        "626964626566686264656a6165646565666667616661676769616666686a6768",
        "676369656563616a696a6466636a676765666367666766696868656a66626963",
        "646a6a6a696a686163666565636164646265616569686767626a6267666a6969",
        "64676465696669696466656963676a6a6666636364626a69696a646968676166",
        "636567676a666a65656865686868616a6261676467616868696a666768646767",
        "636765626665626a6a6361686665666468626566646361666a6368686468696a",
        "6966626a68676269626a6a61656163676169616468646263696a616666636765",
        "646765696169676a666866686964686663616263696863626166616567626a63",
        "646267616a6861636568656a6a6a67666567666365656461676a6a6a6262686a",
        "64646961686a6769616869696664666869686563676865636361686869696465",
        "66636565666a656361676a696965656664696562616564656167676a62666669",
        "6961656a6265646563646a6663696668616865676a646a65636a666167676468",
        "636165616763636a66696967686769676762666a6563636a6a6a616563636567",
        "6468676568696a6761656963616a666364686a6a696666636562656667636369",
        "626961646a616668616463656964696a67656567656a69646168636366616469",
        "62626562616a67666a67656a6464676466626767616464626862686661696367",
        "6a6363676562626a636464626365656266686363656864696568626963626a61",
        "666361676865656a6767616466646866666966666268646167666a636a66656a",
        "676666686869626a616964616363646367646366696668696363656a65646869",
        "64616a65646266666468626163686764616566636761646768626464696a6a64",
        "6267656869666261626966696361676a67656269616968656461626568686164",
        "646a6664686764646769616a686763626665616861636766656a656764636861",
        "68676a69656163666567676663616667666468676866626865646563686a6a67",
        "666664656268646164666765696965696a656163696767666467666967626464",
        "6a6261626a68696762676661666562666664686969656a6a656465626a666666",
        "6a61696162656a676169666161666a666163636a68646663656a686266666962",
        "6561676661666668696567666367666965676563616764696366656961656164",
        "64666467636166616a6569686863666762616968636263676264636962656166",
        "6368666961656862646569696a62636a656a6161666767626a63626167616963",
        "67666962676767636168626961646a6466686865636761656a65686964626269",
        "6167626168646a68686365696469676a6a696366696769696661676a62646364",
        "63656266686a66676261676363696266686a686a69696a6a6864616562696a61",
        "676a696566646266696a676a61636664686462676a676365646a636662696864",
        "63666762656663646a6263666762656564666463696a66636267676268636169",
        "6568636369686369686868696a67666667616469616963616862696665626a63",
        "63616166696a69616a616168626662656967636764686366626464676664686a",
        "6667646a686a6666666966696168686862636761686568646262666967656668",
        "676664636365626a6a6a6565686168656a6862666265636a6263626162686268",
        "656a66646168616a62676866646164636466636a616a61626a6361696264656a",
        "686466626664666a626462686368636761666965686164666369626966676868",
        "656362696366656a64676a6563696566616766646567686169616266666a6267",
        "67676a656765676164626a656866646864666965626667656862616a6862616a",
        "6468656a65676763626369636662636869636964656468636a66646461676267",
        "65666465636964676361636265616a676166636a636167686a62686a66646263",
        "686a61666969666665636569666668676462666966676a6963696a6166616665",
        "6361646a616361656369616768626867696967646462646966626a6267646169",
        "6762626761636367696968686a616461646a6169656563686265666467646168",
        "64646a62646867666365646561676267696967626463696461636a636368686a",
        "68646668626462696569666269646466696a6465636a6a636a65686767696863",
        "626a6468646669636a65636369676768626264676667656465646864656a6762",
        "666969686a626964646a61656361636566676466656a696a6261626963656763",
        "696a6763666568656867676a656969656161686461656662686a646263636469",
        "6463676367676566656563666165666563686167626867646365646661646963",
        "6769626a68666961646463636965646468646269676162646863626367646a61",
        "63686565686a626a6a6362616467646a62656367696864666266696a67666168",
        "666365626464646162666364696567676a6767666a6a676862616a6367696265",
        "656a646a6a6a68666a6867696668646469666964686a61616465656161646161",
        "686a656662676a68636561616464656563676467696761646765626163666363",
        "616a66646862686964626a6363686a64696269666366666a6769636165666161",
        "6a62626463616a64686a656a6465656965666167686462676a67646468696365",
        "6a61626866686a686a646966616963626265676a6a6761656169676a68616262",
        "67616267616362656a64636a6a676665696361666763656162676a6966676863",
        "686a626a63616264656165646862696562686666646565696461626168636369",
        "64656a66626a666565696968656269616468676a67696a63696a6763676a6968",
        "6a6166676a6a6a63646a616163676a6764636464696769696569666561656163",
        "69626361656965636867616269626165686264626962616a63696364636a6162",
        "6161696969636668626964616564666267626663696264666669626467656965",
        "6563696369646a6766656863656462646162686366636a6269696161636a6365",
        "6966656a656a6869696468666968656463686964676962636565696665616766",
        "656367696a6a696a6a626a6667696962666a6764616364626969646567666268",
        "6667696a676a6961616962646365686464636669636a62636467616462686763",
        "6a6467636a61686a686a6a6265636a6666676664656166696661696a6a616a61",
        "646665616667696466626a63676466646665666a61636a626261676865686764",
        "6462616767656569656769636461686769636364626766676769636566666262",
        "6662676763636961636666656269636661656666616662626567666261686769",
        "66686869616761656369656a6a68616861686862666661666665676468616361",
        "6a6a696462626168646369626367666664626969676563646a63686669636a68",
        "68666162646561686167656362636965696a626168686a656a61666a666a666a",
        "616961646763646364686867636a696561686562626967676262656164636967",
        "666162676a63616a646566666469656468696168616661696662666466676765",
        "6764626a6467656461656661646365646262626766656464686163656a616264",
        "6668656964646a6a6a68636562636667"
    );
    const PPMD_SMALL_STREAM_HEX: &str = concat!(
        "66f88f78de64d9e31777d0b74cbd263f47293d57a0d63de38c96b9df70e81e10",
        "e1ddeb9de0f2ff78d12bfbee8594a83f152aaad7c5be3a1d42ac5ff4548c3a50",
        "4e80bcfde58b4387ceaaaef952bb876af11d9632861f8bf6746c49d2a01ea4ca",
        "4fad7e211580877cf05591cbb78c47f42ba6893cc250fa200a09291176eb0a9f",
        "2ec793a5f44b3d5772efed20209b60ceadd996d8efeed7724995559591e04294",
        "8f3e003efa0caa8fa9bfdf7265f51225ec793d64474310bd7ebbc14b7645cdc6",
        "f8edfaab2c5a64920689d18a13bb407e4116fa6c6877eead4d821654a2575cd0",
        "14c80c3c333469c0a343f21a5acf20971368319dd3e9caa3e49844b76ee18f0d",
        "b7012135e170ea76c9b895e44300cc9ce06acd0f5c854b885243187c3a3d6fbd",
        "7a6b2d48f470ba7a900647abae6bf559b66e9073159fd369d808f6f2fc1d1256",
        "02eb761675e720381e4044c096845010f0ec40aa8436054e06b451881c1880c8",
        "fd03c7eb8265a0a4d4a7f4c482dc5f7b3e14703c921688f46cec6a7c6bc16989",
        "fc0f90b2ce2fbba1a369600d6b8d70e697d0d598eba4a4373845418fb83d8dee",
        "bfb272dd1e4ef196de97a2181599e387d2a93b4144e5b3ece130ca65992e305f",
        "0cf9088426e826b8ae129ab87f69ecc45027b0208d879af54d85bd71d0c315d0",
        "bab41d64090391efd53f730a733f90603a6d614a7df6a4db43d37636f3c834bc",
        "29afed2c26681fdba434c5e0164b67a1d82551021f0202a96bba4e7f9d0e34f3",
        "0cd9bfd62479123aa35d2a5d859e135004e40a0511ca2c1af12daca95e293ea2",
        "594d8cb421627c3862c42534e157485b109b376ed939139035030c0a8592db60",
        "292558f1e7b8b540d65cbd09b8fe59bd7113737cc64392e22a6c53862e2c41d9",
        "5e595144d65a325a7b23e5d22ec7ca30a666410ef984c579ef110e511e13b4fc",
        "af5ec770b429a074bce95e5d39b78e80e8b2bdce87a63eaaf802cc5e32864901",
        "16a1a2f170ccb8b25885c4c5e5602406a1c9a75db9f70775d40775db806541e5",
        "21cec6b1e24fe51dcc8fedfd3532883c5906722c69a0ee2ae4e191b2b1d8c204",
        "dd5a078e6af38949b47c4670fd48ae44a758d9354fe1af91191b8eea7a81e402",
        "cf48ab11b18dcae48d558091e856813c9aff4de4604e396ab0d240803752eeb9",
        "b573abfba8a98abf4af1c6ce90a10bcfe136c8587133203ca861ba3a79926f3f",
        "751bfb96223c3d13ed92e4e5896ec854ed413894b58f77ef0ca71ae8690ecfdc",
        "d3bef8c2bd0e1f55fcbcd474d994c01eb64d6bcb29bed33eaaa9715020493a3c",
        "a72509e1259c05162794d4da3389768d26598267703ae72538f57348807e23cc",
        "ece8d3b3dab43bae2fe1fb30ecd0a09743bd78e22da6b7378533e81313a6d9a7",
        "55bc56356cef25a5f4fd4d2c593a4f7d8a69db5daf1d230a5b3fbf2336f0295d",
        "cf71ad0e721a2db62f08d7d277926d419ecae6b4bea941204def7aa13aea2da4",
        "2c8aa4dc580a3e96b66f8c6fa427dd1a21a7e767289ba981e54b8ce41836f64e",
        "22345c2e1fd6e1d5ed614b6f1650434bb5f248abf48f5d1e7b57fbdb4b20f3bc",
        "b0d81baba0a60de76188d570446d8ddc4ecdb2b71edc2d5875b8a16abba318a2",
        "b8a878b22d18941b8e0fd5ff8cb51a1a8cf5a3c658c5e64234d71bd8c04d8036",
        "341b07c63f61fc19d955fee7be8699ea89011a76f4d6ea7d324e0491d59f2680",
        "aeb4f4e00ec154bdd6bb2c7a97862c2957b09b7dd864178aca6895c0d47acd8b",
        "64e2ffab0ac74f4191391219b904ce6acc2d2f5eb3663605a4c52d45828e826b",
        "147e77028da3bc3bbf8ad680b9c5b6bf3584bf1f71f1ae0d86088aecc00099cd",
        "b768d614d5cdeecd2ef5ed80c5d18654a4a554d86497c4e36777563102be8c81",
        "60fc3efa35d3e4a157de731f36a5dbf6c35af372703a1871ca0f5d726a9398d7",
        "70246572e39fb2edb175de9fd68fe4248f7e2eaa65278aebfff71bdd4c14bd54",
        "cf3f5e4fa479c1a714f1066ba10cad7e5f2e936d923bd091235af32c32e8703e",
        "b99f61dc314963bf9004ada8835ace615f22429d1914f74be2ffd58c16bd13d6",
        "84ac62c882e63b0a4b0ea0e37c416c02cf8f81620928727d62b7a6ca4d82dd2c",
        "0730a99fea64d7a2c48c905be382aa65e33978a902102243501b9349681c821a",
        "34a15381d964f3a71765e7c2f3b3909ec39656bd0f2f1065442e0d0e31f9a033",
        "444be35ef69f7ca99d1c887eb2971687d026663860c99c5e9d9cc027fc7502e4",
        "d31dd3f505109b31ae7986068943ebbeb561e722a2de400df59b58e877d04c65",
        "c50e86af5f6b7aafb201fdf62338f8605798df12c469f60ce7152f31901ea82d",
        "a58bac0b734d7fe291d21dff04042ffc7221bf62efbdbb18a01d5f833c7ee2ad",
        "dbf3a9ba07b2f7501389c8c4988d9794f94e705d597328e631f5dbbde42c8a21",
        "fa4103809ca85315d89b51a4fa28238eee693bf313ca1d75907087f13fd750e6",
        "48e1eb8441ce2a3b07edd39b4fb2997ba8bfc6cac8bc203ed3ce6be9354cf424",
        "6cbb479994c8b12f6750a482ec0af8c2317929526e4e134ad51beac42bcaf59a",
        "f6d45e66dbe2936d8d72385378736d1d541d7182c602ac5a0a422d9c8b2fd666",
        "8447f9f6303995a2d4ef02bb16c0ffe7cd9ce2c6adbb3fde284cf79b95cf700f",
        "db7720f440afda6ab05f1052593c79e2144ef1e4029347e8bf5d96f3a7234066",
        "bab3e512b5928774efe2cecb3b8577741bce693fdc9eb1f09ca3e1ca98bc59f1",
        "eb42582388fabc67d7cb1e25e11b03cea31d2f0f30522da569e1d82aa3fe6a9f",
        "81cc484971d6348e09b65a4420fa1ff60ea8115d3299aec8d776ff7df21f6daa",
        "e18f28af76517f25fb0c0af145746a62ef61e5078390baeda3e9923dd6f04332",
        "a9b38e50582ea21d5a80926904ff16ab61e66d7fe6ded20516160d4cb08effe7",
        "d01f69a1813837f9c6895524283290bbf5ce66b32dbd8f642162cbcd3f4f2ea3",
        "4ec9256f88c1fde5b532a5de1fd48e0947c36836605764f071172416362a05a4",
        "56705ae163bd79d51c7afe8b53171a4686af82b6586280ce334a5d70bb6ad591",
        "0f115e19019deabb216827087146a18a329807ef1cfe863ac44d923a6cf65926",
        "41716bfd3143f8a88fd4ef081468f11e3a7207428f99f55ed1c1d0ba2015d5cb",
        "1fb0324a57eec7d94a951412db8ef26b395dbfa290f946246eda200e2351e2a9",
        "b35ffc289532a09950107dfbcacee274fcaf7de217ca6b73f75f055408e710b3",
        "1ed5040f5f388679b24716d8d14085a14cadbf07ce5fa7a91f8ab622b5966ee8",
        "3d0df797dbcd925b0ba2aea81aeda6d08843cea831ec6b2d5c5d6ed4cb71239c",
        "6572ebe65316617ea894366651f5e397db9dd719b23c69c18aa18cb741e62f80",
        "40e5ff65286e054c66088881a2b6de6acaca8e4a39a1128f66b6ed9d3c8cb2d1",
        "69429bd7f098ff586188eb5abbf65d67ad26a709e105174f5aa0bfbc7f96e39f",
        "6a4b4bbf96b1d66fd6523882a0b541671a7d648dfffb9ca505b41851995abed2",
        "4265220defb6bf959f1a2f5e8977233f0c16b16af518574e580bb0abae3781b2",
        "ed0f0ffc015597eb2561b03df45eddf51760bf768d0089a1aa065b82089142ea",
        "3407124422251b3e0bd0892b21082eb29c3e9824e68b1b4d41bbd7517091175d",
        "8b7cf9693bfafe3db20efd13234be85151060751361ffc1d382e1875bf160f75",
        "5f7e23496316558200297e1f53a08b52f90ebd2daea41d3468b0b848f2e99e71",
        "67cb87b9f0f73be9f21a776b37f21901be29bc08854ddb6213413625512f9521",
        "6f44b8d8e8f0d6b15f7455bc4eb412f6a9f225fb40f14e3bf70d6166d83a451b",
        "319621b7c8c293487a504483fee037db730fe645d63329536dea6d0d0d112edb",
        "cebd6f384dcbc0314b79681aef7f0c038bfff81901178f112a5ea22f41948535",
        "eaded8efc1fe3035104ebe3620df5283d60c12dead6e3f8c96193821913447ea",
        "bae10c7ddcc00aed7de8176bd14247c0c6ff88eb51ffcd73ea02399403d79c6e",
        "95ebe6b94834a2ac8db0f478899a5bd8ef43e789d87ab3ccccd6e308c9e81933",
        "0564d3026a35756a16bc352528b37cf8ad4209561c7ab7e7d782e8b621212720",
        "bec7ce24484b4d72533272c17f0f42821d279c3c0801032e828c11a4bc453e55",
        "454bdb2a3820"
    );

    // ---- PPMd variant H stage 2 (context model + dispatch) ----
    //
    // Packed fixtures below were produced by an independent
    // spec-built PPMd encoder (a separate Python implementation
    // of the published variant-H model and RAR range coder,
    // written for these tests), never captured from this code
    // and not from WinRAR/7-Zip, neither of which exists on
    // this VM: they verify the model, masking, rescale,
    // allocator/restart and escape dispatch against that
    // encoder, and claim no real-archiver interop.

    #[test]
    fn rar4_ppmd_text_decodes() {
        // Order 4, 1 MiB model. 1153 bytes: repeated prose,
        // a 300-byte run and an alternating run (binary
        // contexts, frequency rescale), bytes 0..64 twice
        // (escapes to shorter contexts, masking; the escape
        // byte itself as a literal via code 1), then prose.
        let packed = hex_bytes(PPMD_PACKED_HEX);
        let plain = hex_bytes(PPMD_PLAIN_HEX);
        assert_eq!(
            decompress_rar4_fresh(&packed, plain.len() as u64, 0).unwrap(),
            plain
        );
        // Through a whole archive, CRC-verified.
        let data = rar4_archive(&[rar4_file(&rar4_compressed_spec(
            b"ppm.txt", &packed, &plain,
        ))]);
        let entries = list_rar(&data).unwrap();
        assert_eq!(read_rar_entry(&data, &entries[0]).unwrap(), plain);
    }

    #[test]
    fn rar4_ppmd_escape_dispatch() {
        // "abcd", escape-4 match (offset 2 -> distance 4,
        // length 0+32), "x", escape-5 run (length 10+4),
        // escape-1 literal escape byte, "end", escape-2 EOF.
        let packed = hex_bytes("a30061036df51025790887e6c71d824a58755366cbb47a00");
        let mut expected = b"abcd".to_vec();
        expected.extend_from_slice(&b"abcd".repeat(8));
        expected.extend_from_slice(&[b'x'; 15]);
        expected.push(2);
        expected.extend_from_slice(b"end");
        assert_eq!(
            decompress_rar4_fresh(&packed, expected.len() as u64, 0).unwrap(),
            expected
        );
        // A match distance past the dictionary size is Invalid.
        assert!(matches!(
            decompress_rar4_fresh(&packed, expected.len() as u64, 2),
            Err(ArchiveError::Invalid(_))
        ));

        // Explicit escape byte 200, order 6: byte 2 is an
        // ordinary literal, 200 is escaped with code 1.
        let packed =
            hex_bytes("e500c86510065506173c11aa8befe0a3d54f3791d684629a833442a66dbad487740300");
        let plain = b"escape test \xc8 and \x02 bytes \xc8\xc8 end";
        assert_eq!(
            decompress_rar4_fresh(&packed, plain.len() as u64, 0).unwrap(),
            plain
        );

        // Escape-3 VM filter with a truncated descriptor
        // stream errors, no partial output (a well-formed
        // PPMd-carried descriptor is tested above).
        let packed = hex_bytes("a30061030a7c879700");
        assert!(decompress_rar4_fresh(&packed, 10, 0).is_err());

        // EOF before the unpacked size, a non-reset first block
        // (no model to continue), and a truncated range stream
        // are all Invalid, distinctly.
        let packed = hex_bytes("a30061030a7723f100"); // "ab" + EOF
        assert_eq!(decompress_rar4_fresh(&packed, 2, 0).unwrap(), b"ab");
        assert!(matches!(
            decompress_rar4_fresh(&packed, 3, 0),
            Err(ArchiveError::Invalid(_))
        ));
        assert!(matches!(
            decompress_rar4_fresh(&[0x80, 0, 0, 0, 0], 1, 0),
            Err(ArchiveError::Invalid(_))
        ));
        assert!(matches!(
            decompress_rar4_fresh(&[0xa3, 0, 0x40], 1, 0),
            Err(ArchiveError::Invalid(_))
        ));
    }

    #[test]
    fn rar4_ppmd_block_switching() {
        // PPMd "hello " + escape-0, then an LZ block of 'a's:
        // the LZ block starts at the byte the range decoder
        // reached (its read-ahead is the encoder's flush).
        let mut packed = hex_bytes("a30067fb8354d74c7f6d940000");
        let mut writer = rar4_minimal_lz_block();
        for _ in 0..3 {
            writer.bits(0b00, 2); // literal 'a'
        }
        packed.extend_from_slice(&writer.bytes);
        assert_eq!(decompress_rar4_fresh(&packed, 9, 0).unwrap(), b"hello aaa");

        // LZ 'a', end-of-block with a fresh block following,
        // byte-aligned PPMd "bc" + EOF.
        let mut writer = rar4_minimal_lz_block();
        writer.bits(0b00, 2); // literal 'a'
        writer.bits(0b01, 2); // end of block
        writer.bits(1, 1); // a fresh block follows
        while writer.nbits % 8 != 0 {
            writer.bits(0, 1);
        }
        let mut packed = writer.bytes;
        packed.extend_from_slice(&hex_bytes("a3006203059424bc00"));
        assert_eq!(decompress_rar4_fresh(&packed, 3, 0).unwrap(), b"abc");
    }

    #[test]
    fn rar4_ppmd_continuation_and_large_declared_model() {
        // Escape-0 into a non-reset PPMd block: the model
        // continues across the block switch, only the range
        // coder restarts.
        let packed = hex_bytes("a30067fb8354d74c7f6d94000080862fe37c5c00aea000");
        assert_eq!(
            decompress_rar4_fresh(&packed, 11, 0).unwrap(),
            b"hello world"
        );
        // Order 64 with a 256 MiB declared model on a 21-byte
        // file: the sparse backing store decodes it without
        // allocating the declared size.
        let packed = hex_bytes("bfff6209457e9ccee8b0ebe5ba3c56b89f7396d7f8ab57422a3c00");
        assert_eq!(
            decompress_rar4_fresh(&packed, 21, 0).unwrap(),
            b"big model, small file"
        );
    }

    #[test]
    fn rar4_ppmd_corruption_never_panics() {
        // Every truncation and single-byte corruption of the
        // text fixture: an error, or (only where the output
        // was already complete / the mutation landed in flush
        // bytes) the exact output -- never a panic, a hang, or
        // a wrong-length success.
        let packed = hex_bytes(PPMD_PACKED_HEX);
        let plain = hex_bytes(PPMD_PLAIN_HEX);
        for cut in 0..packed.len() {
            if let Ok(out) = decompress_rar4_fresh(&packed[..cut], plain.len() as u64, 0) {
                assert_eq!(out, plain, "truncation at {cut}");
            }
        }
        for i in 0..packed.len() {
            let mut mutated = packed.clone();
            mutated[i] ^= 0xff;
            if let Ok(out) = decompress_rar4_fresh(&mutated, plain.len() as u64, 0) {
                assert_eq!(out.len(), plain.len(), "mutation at {i}");
            }
        }
    }

    #[test]
    fn rar4_ppmd_small_model_restart_and_allocator() {
        // A 16 KiB model (below the 1 MiB header minimum, so
        // driven directly) over 6000 symbols from a 10-symbol
        // alphabet: text meets the units and the model
        // restarts, free blocks glue and split, and every
        // symbol still matches the independent encoder's.
        let stream = hex_bytes(PPMD_SMALL_STREAM_HEX);
        let expected = hex_bytes(PPMD_SMALL_SYMS_HEX);
        let mut model = PpmdModel::new(16 << 10, 4);
        let mut rc = PpmdRangeDecoder::new(&stream, 0).unwrap();
        let mut out = Vec::new();
        for _ in 0..expected.len() {
            out.push(model.decode_symbol(&mut rc).unwrap().unwrap());
        }
        assert_eq!(out, expected);
    }

    // ---- solid RAR5 chain (dictionary + tables + cache) ----
    //
    // Spec-built streams (the encoder fixtures above): the
    // solid second file's only block omits the Huffman tables
    // and opens with repeat-last / repeat-distance commands,
    // so it decodes only if tables, distance cache, repeat
    // length and dictionary window all continue across the
    // file boundary. No WinRAR-produced solid archive is
    // claimed; none exists on this VM. (PR #115's solid work
    // is not in this base; chief sequences/rebase against it.)

    fn rar5_solid_spec<'a>(name: &'a str, packed: &'a [u8], expected: &[u8]) -> FileSpec<'a> {
        let mut spec = compressed_spec(name, packed, expected);
        spec.compression_extra = 0x40;
        spec
    }

    /// "hello " + match(len 6, dist 6) with tables:
    /// "hello hello ", cache[0] = 6, last_len = 6.
    fn hello_packed() -> Vec<u8> {
        let mut writer = BitWriter::default();
        writer.tables();
        for byte in b"hello " {
            writer.literal(*byte);
        }
        writer.code(&nc_lengths(), 262 + 4); // length slot 4 => len 6
        writer.code(&dc_lengths(), 4); // dist slot 4: base 5, 1 extra bit
        writer.bits(1, 1); // dist 6
        compressed_block(writer, true, true)
    }

    /// Table-less continuation: repeat-last (len 6, dist 6),
    /// repeat-distance cache[0] at len 5, then a fresh match
    /// len 4 at dist 12 reaching back into the previous file.
    /// After "hello hello " this yields "hello hello hel".
    fn hello_continuation_packed() -> Vec<u8> {
        let mut writer = BitWriter::default();
        writer.code(&nc_lengths(), 257); // repeat last match
        writer.code(&nc_lengths(), 258); // repeat distance cache[0]
        writer.code(&rc_lengths(), 3); // repeat length slot 3 => len 5
        writer.code(&nc_lengths(), 262 + 2); // length slot 2 => len 4
        writer.code(&dc_lengths(), 6); // dist slot 6: base 9, 2 extra bits
        writer.bits(3, 2); // dist 12
        compressed_block(writer, false, true)
    }

    #[test]
    fn rar5_solid_chain_window_tables_cache_and_reset() {
        let hello = hello_packed();
        let continuation = hello_continuation_packed();
        // Stored solid entry feeds the window; the next solid
        // compressed entry matches into it table-lessly.
        let mut seed_match = BitWriter::default();
        seed_match.code(&nc_lengths(), 262 + 3); // len 5
        seed_match.code(&dc_lengths(), 4); // dist slot 4: base 5, 1 extra bit
        seed_match.bits(0, 1); // dist 5
        seed_match.literal(b'?');
        let seed_match = compressed_block(seed_match, false, true);
        // Non-solid reset: abc_packed replaces tables/cache, so
        // the following solid repeat-last uses its cache
        // (dist 3, len 7), not the earlier dist-5 state.
        let (abc, abc_expected) = abc_packed();
        let mut repeat = BitWriter::default();
        repeat.code(&nc_lengths(), 257);
        let repeat = compressed_block(repeat, false, true);
        let data = archive(&[
            file_block(&compressed_spec("one.txt", &hello, b"hello hello ")),
            file_block(&rar5_solid_spec(
                "two.txt",
                &continuation,
                b"hello hello hel",
            )),
            file_block(&{
                let mut spec = stored("seed.txt", b"seed!");
                spec.compression_extra = 0x40;
                spec
            }),
            file_block(&rar5_solid_spec("four.txt", &seed_match, b"seed!?")),
            file_block(&compressed_spec("five.txt", &abc, &abc_expected)),
            file_block(&rar5_solid_spec("six.txt", &repeat, b"bcabcab")),
        ]);
        let entries = list_rar(&data).unwrap();
        assert!(!entries[0].solid && entries[1].solid && entries[2].solid);
        assert!(entries.iter().all(|e| e.is_readable()));
        assert_eq!(entries[1].unsupported_reason(), None);
        // Reading the solid entries directly rebuilds the chain.
        assert_eq!(
            read_rar_entry(&data, &entries[1]).unwrap(),
            b"hello hello hel"
        );
        assert_eq!(read_rar_entry(&data, &entries[3]).unwrap(), b"seed!?");
        assert_eq!(read_rar_entry(&data, &entries[5]).unwrap(), b"bcabcab");
        // Extract end to end.
        let dest = std::env::temp_dir().join(format!("crabby-rar5-solid-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dest);
        let written = extract_rar(&data, &dest).unwrap();
        assert_eq!(written.len(), 6);
        assert_eq!(fs::read(dest.join("two.txt")).unwrap(), b"hello hello hel");
        assert_eq!(fs::read(dest.join("six.txt")).unwrap(), b"bcabcab");
        let _ = fs::remove_dir_all(&dest);

        // A table-less solid first entry has no tables to
        // continue: corrupt, not Unsupported, no partial data.
        let data = archive(&[file_block(&rar5_solid_spec(
            "two.txt",
            &continuation,
            b"hello hello hel",
        ))]);
        let entries = list_rar(&data).unwrap();
        let err = read_rar_entry(&data, &entries[0]).unwrap_err();
        assert!(matches!(err, ArchiveError::Invalid(_)), "{err}");
        assert!(err.to_string().contains("no Huffman tables"), "{err}");

        // A predecessor that fails CRC fails the solid read
        // with that error; extract writes nothing.
        let mut bad = compressed_spec("one.txt", &hello, b"hello hello ");
        bad.crc_override = Some(crc32(b"other"));
        let data = archive(&[
            file_block(&bad),
            file_block(&rar5_solid_spec(
                "two.txt",
                &continuation,
                b"hello hello hel",
            )),
        ]);
        let entries = list_rar(&data).unwrap();
        assert!(matches!(
            read_rar_entry(&data, &entries[1]),
            Err(ArchiveError::CrcMismatch { .. })
        ));
        let dest =
            std::env::temp_dir().join(format!("crabby-rar5-solid-bad-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dest);
        assert!(extract_rar(&data, &dest).is_err());
        assert!(!dest.exists());
        let _ = fs::remove_dir_all(&dest);

        // An unsupported predecessor (unknown method) likewise
        // fails the solid read by name, with no partial output.
        let mut bad = compressed_spec("one.txt", &hello, b"hello hello ");
        bad.method = 6;
        let data = archive(&[
            file_block(&bad),
            file_block(&rar5_solid_spec(
                "two.txt",
                &continuation,
                b"hello hello hel",
            )),
        ]);
        let entries = list_rar(&data).unwrap();
        assert_unsupported(
            read_rar_entry(&data, &entries[1]),
            "rar5 unknown compression method",
        );
    }

    #[test]
    fn rar_read_session_forward_backward_and_invalidation() {
        let hello = hello_packed();
        let continuation = hello_continuation_packed();
        let data = archive(&[
            file_block(&compressed_spec("one.txt", &hello, b"hello hello ")),
            file_block(&rar5_solid_spec(
                "two.txt",
                &continuation,
                b"hello hello hel",
            )),
        ]);
        // Forward reads through a volume set decode each
        // predecessor once: the session advances entry by
        // entry and caches the last result.
        let set = RarVolumeSet::from_single_volume("solid.rar".into(), data.clone(), None).unwrap();
        assert_eq!(set.read_entry(0).unwrap(), b"hello hello ");
        assert_eq!(set.session.borrow().decoded_through, Some(0));
        assert_eq!(set.read_entry(1).unwrap(), b"hello hello hel");
        assert_eq!(set.session.borrow().decoded_through, Some(1));
        // Repeat read is the cached bytes; a password change
        // (ignored by unencrypted entries) resets the session
        // and still reads correctly.
        assert_eq!(set.read_entry(1).unwrap(), b"hello hello hel");
        assert_eq!(
            set.read_entry_with_password(1, Some(b"ignored")).unwrap(),
            b"hello hello hel"
        );
        assert_eq!(set.session.borrow().decoded_through, Some(1));
        // Backward read rebuilds the chain from the start.
        assert_eq!(set.read_entry(0).unwrap(), b"hello hello ");
        assert_eq!(set.session.borrow().decoded_through, Some(0));
        assert_eq!(set.read_entry(1).unwrap(), b"hello hello hel");

        // A decode failure invalidates the session; the next
        // read rebuilds instead of reusing a half-advanced
        // chain (here it fails the same honest way).
        let mut bad = compressed_spec("one.txt", &hello, b"hello hello ");
        bad.crc_override = Some(crc32(b"other"));
        let data = archive(&[
            file_block(&bad),
            file_block(&rar5_solid_spec(
                "two.txt",
                &continuation,
                b"hello hello hel",
            )),
        ]);
        let set = RarVolumeSet::from_single_volume("bad.rar".into(), data, None).unwrap();
        assert!(matches!(
            set.read_entry(1),
            Err(ArchiveError::CrcMismatch { .. })
        ));
        assert_eq!(set.session.borrow().decoded_through, None);
        assert!(matches!(
            set.read_entry(1),
            Err(ArchiveError::CrcMismatch { .. })
        ));
    }

    #[test]
    fn rar5_solid_dictionary_size_parsed_and_enforced() {
        // Dictionary bits 10-13: 128 KiB << n.
        let (packed, expected) = abc_packed();
        let mut spec = compressed_spec("abc.txt", &packed, &expected);
        spec.compression_extra = 2 << 10;
        let data = archive(&[file_block(&spec)]);
        let entries = list_rar(&data).unwrap();
        assert_eq!(entries[0].dict_size, 512 * 1024);
        assert_eq!(read_rar_entry(&data, &entries[0]).unwrap(), expected);

        // A solid match reaching 150_000 bytes back exceeds the
        // 128 KiB dictionary the header declares (bits 0), even
        // though the window holds the bytes: corrupt.
        let seed = vec![b'x'; 200_000];
        let mut writer = BitWriter::default();
        writer.tables();
        writer.code(&nc_lengths(), 262); // len slot 0 => 2, +3 dist increments = 5
        writer.code(&dc_lengths(), 34); // dist slot 34: dbits 16, base 131073
        writer.bits(1182, 12); // extra high bits: (150000-131073) >> 4
        writer.code(&ldc_lengths(), 15); // low-distance symbol: extra low bits
        let packed = compressed_block(writer, true, true);
        let data = archive(&[
            file_block(&stored("seed.bin", &seed)),
            file_block(&rar5_solid_spec("two.bin", &packed, b"xxxxx")),
        ]);
        let entries = list_rar(&data).unwrap();
        let err = read_rar_entry(&data, &entries[1]).unwrap_err();
        assert!(matches!(err, ArchiveError::Invalid(_)), "{err}");
        assert!(err.to_string().contains("dictionary size"), "{err}");
    }

    #[test]
    fn rar5_solid_encrypted_and_split_composition() {
        // Encrypted solid continuation: each file decrypts
        // under its own salt/IV, then unpacks against the
        // chain the plain first file left.
        let hello = hello_packed();
        let continuation = hello_continuation_packed();
        let salt = [0x42u8; 16];
        let iv = [0x24u8; 16];
        let keys = derive_rar5_keys(b"packed-pw", &salt, 10).unwrap();
        let cipher = aes_cbc_encrypt(&keys.key, &iv, &continuation);
        let mut payload = Vec::new();
        vint(&mut payload, 0); // encryption version
        vint(&mut payload, 1); // check value present
        payload.push(10); // KDF count
        payload.extend_from_slice(&salt);
        payload.extend_from_slice(&iv);
        payload.extend_from_slice(&keys.check_value);
        payload.extend_from_slice(&foundation::crypto::sha256(&keys.check_value)[..4]);
        let extra = extra_record(EXTRA_ENCRYPTION, &payload);
        let mut spec = rar5_solid_spec("two.txt", &cipher, b"hello hello hel");
        spec.extra = extra.clone();
        let data = archive(&[
            file_block(&compressed_spec("one.txt", &hello, b"hello hello ")),
            file_block(&spec),
        ]);
        let entries = list_rar(&data).unwrap();
        assert!(entries[1].solid && entries[1].encrypted);
        assert!(entries[1].is_decryptable());
        assert_eq!(entries[1].unsupported_reason(), None);
        let err = read_rar_entry(&data, &entries[1]).unwrap_err();
        assert!(err.to_string().contains("password required"), "{err}");
        let err = read_rar_entry_with_password(&data, &entries[1], Some(b"wrong")).unwrap_err();
        assert!(err.to_string().contains("wrong password"), "{err}");
        assert_eq!(
            read_rar_entry_with_password(&data, &entries[1], Some(b"packed-pw")).unwrap(),
            b"hello hello hel"
        );

        // The same encrypted solid entry split across volumes
        // mid-ciphertext: fragments reassemble, decrypt, then
        // unpack against the chain built in the first volume.
        let half = cipher.len() / 2 + 1;
        let frag = |bytes: &[u8], flags: u64| {
            let mut spec = split_spec("two.txt", bytes, b"hello hello hel", flags);
            spec.method = 3;
            spec.compression_extra = 0x40;
            spec.extra = extra.clone();
            file_block(&spec)
        };
        let v1 = rar5_volume(
            0,
            &[
                file_block(&compressed_spec("one.txt", &hello, b"hello hello ")),
                frag(&cipher[..half], FLAG_SPLIT_AFTER),
            ],
            true,
        );
        let v2 = rar5_volume(1, &[frag(&cipher[half..], FLAG_SPLIT_BEFORE)], false);
        let entries = list_rar_volumes(&[&v1, &v2]).unwrap();
        assert_eq!(entries.len(), 2);
        assert!(entries[1].split && entries[1].solid && entries[1].is_decryptable());
        assert_eq!(
            read_rar_entry_volumes_with_password(&[&v1, &v2], &entries[1], Some(b"packed-pw"))
                .unwrap(),
            b"hello hello hel"
        );
        let err = read_rar_entry_volumes_with_password(&[&v1, &v2], &entries[1], Some(b"wrong"))
            .unwrap_err();
        assert!(err.to_string().contains("wrong password"), "{err}");
    }

    // ---- solid RAR4 chain (dictionary + tables + PPMd model) ----
    //
    // The PPMd packed streams are the independent spec-encoder
    // fixtures above, split at a block boundary across files:
    // "hello " + escape-0 (new block) in the first file, then a
    // non-reset PPMd block carrying "world" in the solid second
    // file. That only decodes if the model (including the
    // trailing escape pair's updates) continues across the
    // file boundary while the range coder restarts from the
    // second file's bytes. No WinRAR-produced solid archive is
    // claimed; none exists on this VM.

    fn rar4_solid_spec<'a>(
        name: &'a [u8],
        packed: &'a [u8],
        expected: &[u8],
        solid: bool,
    ) -> Rar4Spec<'a> {
        let mut spec = rar4_compressed_spec(name, packed, expected);
        if solid {
            spec.flags |= LHD_SOLID;
        }
        spec
    }

    const PPMD_HELLO_PACKED: &str = "a30067fb8354d74c7f6d940000";
    const PPMD_WORLD_PACKED: &str = "80862fe37c5c00aea000";

    #[test]
    fn rar4_solid_ppmd_model_continuation_and_reset() {
        let hello = hex_bytes(PPMD_HELLO_PACKED);
        let world = hex_bytes(PPMD_WORLD_PACKED);
        let ab = hex_bytes("a30061030a7723f100"); // reset, "ab" + EOF
        let empty = hex_bytes("a10001fefc1c"); // reset, EOF only
                                               // Solid LZ file after the PPMd files: fresh tables, one
                                               // match reaching back over the whole window
                                               // ("hello worldab", distance 13, length 11).
        let table = rar4_table_lengths();
        let main = rar4_main_lengths();
        let mut w = BitWriter::default();
        rar4_emit_tables(&mut w, &table, &[0; RAR4_TABLE_SIZE], false);
        let mut low = (0, 0, false);
        rar4_long_match(&mut w, 11, 13, &mut low);
        rar4_end_block(&mut w, &main, true);
        w.align();
        let window_match = w.bytes;
        let data = rar4_archive(&[
            rar4_file(&rar4_solid_spec(b"hello.txt", &hello, b"hello ", false)),
            rar4_file(&rar4_solid_spec(b"world.txt", &world, b"world", true)),
            rar4_file(&rar4_solid_spec(b"ab.txt", &ab, b"ab", true)),
            rar4_file(&rar4_solid_spec(b"empty.txt", &empty, b"", true)),
            rar4_file(&rar4_solid_spec(
                b"again.txt",
                &window_match,
                b"hello world",
                true,
            )),
        ]);
        let entries = list_rar(&data).unwrap();
        assert!(!entries[0].solid && entries[0].is_readable());
        for (index, expected) in [
            (0, &b"hello "[..]),
            (1, b"world"),
            (2, b"ab"),
            (3, b""),
            (4, b"hello world"),
        ] {
            assert!(entries[index].is_readable(), "entry {index}");
            assert_eq!(entries[index].unsupported_reason(), None);
            assert_eq!(
                read_rar_entry(&data, &entries[index]).unwrap(),
                expected,
                "entry {index}"
            );
        }
        // Extract end to end.
        let dest =
            std::env::temp_dir().join(format!("crabby-rar4-solid-ppmd-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dest);
        let written = extract_rar(&data, &dest).unwrap();
        assert_eq!(written.len(), 5);
        assert_eq!(fs::read(dest.join("world.txt")).unwrap(), b"world");
        assert_eq!(fs::read(dest.join("again.txt")).unwrap(), b"hello world");
        let _ = fs::remove_dir_all(&dest);

        // A non-reset PPMd block with no earlier file to
        // continue is corrupt, not Unsupported.
        let data = rar4_archive(&[rar4_file(&rar4_solid_spec(
            b"world.txt",
            &world,
            b"world",
            true,
        ))]);
        let entries = list_rar(&data).unwrap();
        assert!(matches!(
            read_rar_entry(&data, &entries[0]),
            Err(ArchiveError::Invalid(_))
        ));

        // A reset block replaces the model: the "world"
        // continuation stream no longer decodes after it.
        let data = rar4_archive(&[
            rar4_file(&rar4_solid_spec(b"hello.txt", &hello, b"hello ", false)),
            rar4_file(&rar4_solid_spec(b"ab.txt", &ab, b"ab", true)),
            rar4_file(&rar4_solid_spec(b"world.txt", &world, b"world", true)),
        ]);
        let entries = list_rar(&data).unwrap();
        assert!(read_rar_entry(&data, &entries[2]).is_err());

        // A predecessor that fails CRC verification fails the
        // solid read; no partial output.
        let mut bad = rar4_solid_spec(b"hello.txt", &hello, b"hello ", false);
        bad.crc_override = Some(crc32(b"other!"));
        let data = rar4_archive(&[
            rar4_file(&bad),
            rar4_file(&rar4_solid_spec(b"world.txt", &world, b"world", true)),
        ]);
        let entries = list_rar(&data).unwrap();
        assert!(matches!(
            read_rar_entry(&data, &entries[1]),
            Err(ArchiveError::CrcMismatch { .. })
        ));
    }

    #[test]
    fn rar4_solid_lz_window_tables_carry_and_reset() {
        let table = rar4_table_lengths();
        let main = rar4_main_lengths();
        // File 0: literals "abc", long match (3, dist 3), end
        // marker promising the tables carry over (256, 0, 0).
        let mut w = BitWriter::default();
        rar4_emit_tables(&mut w, &table, &[0; RAR4_TABLE_SIZE], false);
        for byte in b"abc" {
            rar4_lit(&mut w, &main, *byte);
        }
        let mut low = (0, 0, false);
        rar4_long_match(&mut w, 3, 3, &mut low);
        w.code(&main, 256);
        w.bits(0, 1); // file ends
        w.bits(0, 1); // tables carry over
        w.align();
        let first = w.bytes;
        // File 1 (solid, no block header): repeat-last match
        // (cache state from file 0) for "abc", then end marker
        // promising new tables next file.
        let mut w = BitWriter::default();
        w.code(&main, 258); // repeat last match: "abc"
        rar4_end_block(&mut w, &main, true);
        w.align();
        let second = w.bytes;
        // File 2 (solid): keep-table block delta-coded against
        // file 0/1's lengths (all zero deltas), literal 'X',
        // match back to the window start (dist 10, len 5:
        // window "abcabcabc", then 'X', so "abcab").
        let mut w = BitWriter::default();
        rar4_emit_tables(&mut w, &table, &table, true);
        rar4_lit(&mut w, &main, b'X');
        let mut low = (0, 0, false);
        rar4_long_match(&mut w, 5, 10, &mut low);
        rar4_end_block(&mut w, &main, true);
        w.align();
        let third = w.bytes;
        // File 4 (solid, after a non-solid stored reset):
        // fresh tables, match over the stored bytes only.
        let mut w = BitWriter::default();
        rar4_emit_tables(&mut w, &table, &[0; RAR4_TABLE_SIZE], false);
        let mut low = (0, 0, false);
        rar4_long_match(&mut w, 6, 6, &mut low);
        rar4_end_block(&mut w, &main, true);
        w.align();
        let fifth = w.bytes;
        let data = rar4_archive(&[
            rar4_file(&rar4_solid_spec(b"one.txt", &first, b"abcabc", false)),
            rar4_file(&rar4_solid_spec(b"two.txt", &second, b"abc", true)),
            rar4_file(&rar4_solid_spec(b"three.txt", &third, b"Xabcab", true)),
            rar4_file(&rar4_stored(b"seed.txt", b"reset!")),
            rar4_file(&rar4_solid_spec(b"four.txt", &fifth, b"reset!", true)),
        ]);
        let entries = list_rar(&data).unwrap();
        for (index, expected) in [
            (0, &b"abcabc"[..]),
            (1, b"abc"),
            (2, b"Xabcab"),
            (3, b"reset!"),
            (4, b"reset!"),
        ] {
            assert_eq!(
                read_rar_entry(&data, &entries[index]).unwrap(),
                expected,
                "entry {index}"
            );
        }

        // A match reaching before the solid window is corrupt.
        let mut w = BitWriter::default();
        rar4_emit_tables(&mut w, &table, &[0; RAR4_TABLE_SIZE], false);
        let mut low = (0, 0, false);
        rar4_long_match(&mut w, 4, 10, &mut low);
        rar4_end_block(&mut w, &main, true);
        w.align();
        let packed = w.bytes;
        let data = rar4_archive(&[
            rar4_file(&rar4_stored(b"seed.txt", b"abc")),
            rar4_file(&rar4_solid_spec(b"bad.txt", &packed, b"abcd", true)),
        ]);
        let entries = list_rar(&data).unwrap();
        assert!(matches!(
            read_rar_entry(&data, &entries[1]),
            Err(ArchiveError::Invalid(_))
        ));
    }

    #[test]
    fn rar4_solid_ppmd_encrypted_and_split() {
        let hello = hex_bytes(PPMD_HELLO_PACKED);
        let world = hex_bytes(PPMD_WORLD_PACKED);
        let (key, iv) = rar4_derive_key_iv(RAR4_PW, &[0xabu8; 8]).unwrap();
        let hello_cipher = aes_cbc_encrypt(&key, &iv, &hello);
        let world_cipher = aes_cbc_encrypt(&key, &iv, &world);
        let enc_spec =
            |name: &'static [u8], cipher: &[u8], plain: &[u8], solid: bool, flags: u16| {
                let mut spec = rar4_solid_spec(name, cipher, plain, solid);
                spec.flags |= LHD_PASSWORD | flags;
                spec.salt = true;
                rar4_file(&spec)
            };
        // Encrypted solid PPMd: each file decrypts under its
        // own salt, then unpacks against the continuing model.
        let data = rar4_archive(&[
            enc_spec(b"hello.txt", &hello_cipher, b"hello ", false, 0),
            enc_spec(b"world.txt", &world_cipher, b"world", true, 0),
        ]);
        let entries = list_rar(&data).unwrap();
        assert!(entries[1].solid && entries[1].is_decryptable());
        assert_eq!(entries[1].unsupported_reason(), None);
        assert_unsupported(read_rar_entry(&data, &entries[1]), "password required");
        assert!(
            read_rar_entry_with_password(&data, &entries[1], Some(b"wrong")).is_err(),
            "wrong password fails the chain read"
        );
        assert_eq!(
            read_rar_entry_with_password(&data, &entries[1], Some(RAR4_PW)).unwrap(),
            b"world"
        );

        // Split-volume solid PPMd, encrypted: the solid second
        // entry's ciphertext is split across volumes; fragments
        // reassemble, decrypt, and unpack against the model
        // the first volume's entry built.
        let half = world_cipher.len() / 2;
        let v1 = rar4_volume(
            &[
                enc_spec(b"hello.txt", &hello_cipher, b"hello ", false, 0),
                enc_spec(
                    b"world.txt",
                    &world_cipher[..half],
                    b"world",
                    true,
                    LHD_SPLIT_AFTER,
                ),
            ],
            true,
        );
        let v2 = rar4_volume(
            &[enc_spec(
                b"world.txt",
                &world_cipher[half..],
                b"world",
                true,
                LHD_SPLIT_BEFORE,
            )],
            false,
        );
        let entries = list_rar_volumes(&[&v1, &v2]).unwrap();
        assert_eq!(entries.len(), 2);
        assert!(entries[1].solid && entries[1].split && entries[1].is_decryptable());
        assert_eq!(
            read_rar_entry_volumes_with_password(&[&v1, &v2], &entries[1], Some(RAR4_PW)).unwrap(),
            b"world"
        );
        // A lone fragment still names the split, not solid.
        let lone = list_rar(&v1).unwrap();
        assert_unsupported(read_rar_entry(&v1, &lone[1]), "rar multi-volume entry");

        // Plain split-volume solid PPMd (no encryption), the
        // packed stream split mid-range-code.
        let cut = world.len() / 2;
        let frag = |part: &[u8], flags: u16| {
            let mut spec = rar4_solid_spec(b"world.txt", part, b"world", true);
            spec.flags |= flags;
            rar4_file(&spec)
        };
        let v1 = rar4_volume(
            &[
                rar4_file(&rar4_solid_spec(b"hello.txt", &hello, b"hello ", false)),
                frag(&world[..cut], LHD_SPLIT_AFTER),
            ],
            true,
        );
        let v2 = rar4_volume(&[frag(&world[cut..], LHD_SPLIT_BEFORE)], false);
        let entries = list_rar_volumes(&[&v1, &v2]).unwrap();
        assert!(entries[1].solid && entries[1].split && entries[1].is_readable());
        assert_eq!(
            read_rar_entry_volumes(&[&v1, &v2], &entries[1]).unwrap(),
            b"world"
        );
    }

    // ---- PPMd variant H stage 1 (header + coder primitives) ----
    //
    // Fixtures are spec-built bit streams; the range-decoder and
    // SEE expected values were computed independently of this
    // code (hand arithmetic on the published coder rules), not
    // captured from it.

    #[test]
    fn rar4_ppmd_block_header_parsing() {
        // Reset, order 6 (low bits 5), 16 MiB (memory byte 15),
        // default escape 2. First byte: PPMd bit + flags 0x25.
        let data = [0xa5, 15, 0x40, 0, 0, 0];
        let mut reader = BitReader {
            data: &data,
            pos: 1,
        };
        let header = parse_ppmd_block_header(&mut reader).unwrap();
        assert_eq!(
            header,
            PpmdBlockHeader {
                reset: true,
                order: Some(6),
                memory_bytes: Some(16 << 20),
                escape: 2,
            }
        );
        assert_eq!(reader.pos, 16);

        // Reset + explicit escape, order 16, 1 MiB: flags 0x6f,
        // memory byte precedes the escape byte.
        let data = [0xef, 0, 200];
        let mut reader = BitReader {
            data: &data,
            pos: 1,
        };
        let header = parse_ppmd_block_header(&mut reader).unwrap();
        assert_eq!(header.order, Some(16));
        assert_eq!(header.memory_bytes, Some(1 << 20));
        assert_eq!(header.escape, 200);
        assert_eq!(reader.pos, 24);

        // Order stretching above 16: code 16 -> 19, code 31 -> 64;
        // memory byte 255 -> 256 MiB.
        for (code, order) in [(16u8, 19u8), (31, 64)] {
            let data = [0x80 | 0x20 | code, 255];
            let mut reader = BitReader {
                data: &data,
                pos: 1,
            };
            let header = parse_ppmd_block_header(&mut reader).unwrap();
            assert_eq!(header.order, Some(order));
            assert_eq!(header.memory_bytes, Some(256 << 20));
        }

        // No reset: explicit escape only, model continues.
        let data = [0xc0, 7];
        let mut reader = BitReader {
            data: &data,
            pos: 1,
        };
        let header = parse_ppmd_block_header(&mut reader).unwrap();
        assert_eq!(
            header,
            PpmdBlockHeader {
                reset: false,
                order: None,
                memory_bytes: None,
                escape: 7,
            }
        );

        // No reset, no escape byte: defaults, nothing consumed
        // past the flag byte.
        let data = [0x80];
        let mut reader = BitReader {
            data: &data,
            pos: 1,
        };
        let header = parse_ppmd_block_header(&mut reader).unwrap();
        assert!(!header.reset);
        assert_eq!(header.escape, 2);
        assert_eq!(reader.pos, 8);

        // Order 1 on a reset block is corrupt, not a model.
        let data = [0xa0, 0];
        let mut reader = BitReader {
            data: &data,
            pos: 1,
        };
        assert!(matches!(
            parse_ppmd_block_header(&mut reader),
            Err(ArchiveError::Invalid(_))
        ));

        // Truncated parameter bytes are Invalid.
        for data in [&[0xa5][..], &[0xef, 0][..], &[0xc0][..]] {
            let mut reader = BitReader { data, pos: 1 };
            assert!(
                matches!(
                    parse_ppmd_block_header(&mut reader),
                    Err(ArchiveError::Invalid(_))
                ),
                "{data:02x?}"
            );
        }
    }

    #[test]
    fn rar4_ppmd_range_decoder_vectors() {
        // Code register loads big-endian; threshold/decode pairs
        // chosen consistently (start <= threshold < start+size),
        // states computed independently.
        let data = [0x40, 0, 0, 0, 0x80, 0xff, 0x12, 0x34];
        let mut rc = PpmdRangeDecoder::new(&data, 0).unwrap();
        assert_eq!(
            (rc.low, rc.code, rc.range, rc.pos),
            (0, 0x4000_0000, 0xffff_ffff, 4)
        );

        assert_eq!(rc.threshold(4), 1);
        rc.decode(1, 1).unwrap();
        assert_eq!((rc.low, rc.range, rc.pos), (0x3fff_ffff, 0x3fff_ffff, 4));

        assert_eq!(rc.threshold(2), 0);
        rc.decode(0, 1).unwrap();
        assert_eq!((rc.low, rc.range), (0x3fff_ffff, 0x1fff_ffff));

        assert_eq!(rc.threshold(256), 0);
        rc.decode(0, 1).unwrap();
        assert_eq!(rc.range, 0x001f_ffff);

        assert_eq!(rc.threshold(16), 0);
        rc.decode(0, 1).unwrap();
        assert_eq!(rc.range, 0x0001_ffff);

        // Narrow range with unsettled top byte: the carry-less
        // clamp (range = distance to the next 0x8000 boundary)
        // fires twice, shifting in 0x80 then 0xff.
        assert_eq!(rc.threshold(1000), 0);
        rc.decode(0, 1).unwrap();
        assert_eq!(
            (rc.low, rc.code, rc.range, rc.pos),
            (0xffff_0000, 0x0000_80ff, 0x0001_0000, 6)
        );

        // Binary decisions on the 2^14 probability scale.
        let mut rc = PpmdRangeDecoder::new(&data, 0).unwrap();
        assert!(!rc.decode_bit(8192).unwrap());
        assert_eq!((rc.low, rc.range), (0, 0x7fff_e000));
        assert!(rc.decode_bit(4096).unwrap());
        assert_eq!((rc.low, rc.range), (0x1fff_f000, 0x5fff_f000));
        assert!(!rc.decode_bit(16383).unwrap());
        assert_eq!((rc.low, rc.range), (0x1fff_f000, 0x5ffe_4001));
        assert!(rc.decode_bit(1).unwrap());
        assert_eq!((rc.low, rc.range), (0x2001_6ff9, 0x5ffc_c008));

        // Clamp in isolation: range 0x4000 below an unsettled top
        // byte clamps to 0x100 before shifting.
        let tail = [0x5a, 0xa5];
        let mut rc = PpmdRangeDecoder {
            data: &tail,
            pos: 0,
            low: 0x00ff_ff00,
            code: 0x00ff_ff80,
            range: 0x4000,
        };
        rc.normalize().unwrap();
        assert_eq!(
            (rc.low, rc.code, rc.range, rc.pos),
            (0xffff_0000, 0xffff_805a, 0x0001_0000, 1)
        );

        // Truncation and underflow are Invalid, never a guess.
        assert!(matches!(
            PpmdRangeDecoder::new(&[0x40, 0, 0], 0),
            Err(ArchiveError::Invalid(_))
        ));
        let mut rc = PpmdRangeDecoder {
            data: &[],
            pos: 0,
            low: 0,
            code: 0,
            range: 0,
        };
        assert!(matches!(rc.normalize(), Err(ArchiveError::Invalid(_))));
    }

    #[test]
    fn rar4_ppmd_see_and_bin_prob_vectors() {
        // SEE row 0: summ 80, shift 3; escape estimate 10 leaves
        // summ 70. Four updates exhaust the count: summ doubles,
        // period lengthens to 24, shift grows to 4.
        let mut see = PpmdSee::new(0);
        assert_eq!((see.summ, see.shift, see.count), (80, 3, 4));
        assert_eq!(see.escape_freq(), 10);
        assert_eq!(see.summ, 70);
        for _ in 0..4 {
            see.update();
        }
        assert_eq!((see.summ, see.shift, see.count), (140, 4, 24));
        assert_eq!(see.escape_freq(), 8);
        assert_eq!(see.summ, 132);

        // SEE row 24 (largest): summ 1040, estimate 130.
        let mut see = PpmdSee::new(24);
        assert_eq!(see.summ, 1040);
        assert_eq!(see.escape_freq(), 130);
        assert_eq!(see.summ, 910);

        // No bump at r == 1; the r == 0 bump keeps a drained
        // cell's escape at 1, never 0.
        let mut see = PpmdSee {
            summ: 8,
            shift: 3,
            count: 4,
        };
        assert_eq!(see.escape_freq(), 1);
        assert_eq!(see.summ, 7);
        let mut see = PpmdSee {
            summ: 7,
            shift: 3,
            count: 4,
        };
        assert_eq!(see.escape_freq(), 1);
        assert_eq!(see.summ, 7);

        // Binary probability adaptation, mean step (8192+32)>>7=64.
        assert_eq!(ppmd_bin_prob_update(8192, false), 8256);
        assert_eq!(ppmd_bin_prob_update(8192, true), 8128);
        assert_eq!(ppmd_bin_prob_update(16384, false), 16384 + 128 - 128);
        assert_eq!(PPMD_EXP_ESCAPE[0], 25);
        assert_eq!(PPMD_EXP_ESCAPE[15], 2);
        assert_eq!(PPMD_EXP_ESCAPE[8192 >> 10], 4);
    }

    #[test]
    fn rar4_ppmd_truncated_header_is_invalid() {
        // A truncated PPMd header (reset flag, memory byte
        // missing) is corrupt data, and extraction writes
        // nothing.
        let data = rar4_archive(&[rar4_file(&rar4_compressed_spec(
            b"ppm.txt",
            &[0xa5],
            b"some text",
        ))]);
        let entries = list_rar(&data).unwrap();
        assert!(matches!(
            read_rar_entry(&data, &entries[0]),
            Err(ArchiveError::Invalid(_))
        ));
    }

    #[test]
    fn rar5_stream_refusals_are_named() {
        // Unknown output filter types (kinds 4-7) refuse as
        // Unsupported, distinct from a corrupt filter length.
        for kind in [4u32, 7] {
            let mut writer = BitWriter::default();
            writer.tables();
            writer.filter(0, 8, kind, None);
            for byte in b"abcdefgh" {
                writer.literal(*byte);
            }
            let packed = compressed_block(writer, true, true);
            let data = archive(&[file_block(&compressed_spec("f.bin", &packed, b"abcdefgh"))]);
            let entries = list_rar(&data).unwrap();
            assert_unsupported(
                read_rar_entry(&data, &entries[0]),
                "rar5 unknown output filter type",
            );
        }
        let mut writer = BitWriter::default();
        writer.tables();
        writer.filter(0, 3, 1, None); // E8 but length below minimum
        for byte in b"abcdefgh" {
            writer.literal(*byte);
        }
        let packed = compressed_block(writer, true, true);
        let data = archive(&[file_block(&compressed_spec("f.bin", &packed, b"abcdefgh"))]);
        let entries = list_rar(&data).unwrap();
        assert!(matches!(
            read_rar_entry(&data, &entries[0]),
            Err(ArchiveError::Invalid(_))
        ));

        // Reserved compressed-block header size refuses by name.
        let packed = vec![0x40 | (3 << 3) | 7, 0, 1, 0, 0, 0];
        let data = archive(&[file_block(&compressed_spec("x.bin", &packed, b"x"))]);
        let entries = list_rar(&data).unwrap();
        assert_unsupported(
            read_rar_entry(&data, &entries[0]),
            "rar5 reserved compressed block header size",
        );
    }

    #[test]
    fn solid_split_entry_names_split_alone_and_reads_merged() {
        // A lone solid fragment names the split (the dictionary
        // chain is implemented; the missing volume is the
        // problem), and the merged split entry reads against
        // the empty chain as a solid-flagged first entry.
        let (packed, expected) = abc_packed();
        let half = packed.len() / 2;
        let mut a = split_spec("abc.txt", &packed[..half], &expected, FLAG_SPLIT_AFTER);
        a.method = 3;
        a.compression_extra = 0x40;
        let mut b = split_spec("abc.txt", &packed[half..], &expected, FLAG_SPLIT_BEFORE);
        b.method = 3;
        b.compression_extra = 0x40;
        let v1 = rar5_volume(0, &[file_block(&a)], true);
        let entries = list_rar(&v1).unwrap();
        assert_unsupported(read_rar_entry(&v1, &entries[0]), "multi-volume");
        let v2 = rar5_volume(1, &[file_block(&b)], false);
        let entries = list_rar_volumes(&[&v1, &v2]).unwrap();
        assert!(entries[0].split && entries[0].solid && entries[0].is_readable());
        assert_eq!(
            read_rar_entry_volumes(&[&v1, &v2], &entries[0]).unwrap(),
            expected
        );
        let dest =
            std::env::temp_dir().join(format!("crabby-rar-solid-split-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dest);
        let written = extract_rar_volumes(&[&v1, &v2], &dest).unwrap();
        assert_eq!(written.len(), 1);
        assert_eq!(fs::read(dest.join("abc.txt")).unwrap(), expected);
        let _ = fs::remove_dir_all(&dest);
    }

    // ---- split-volume compressed / encrypted depth ----
    // Fixtures are synthetic (spec-shaped headers over the
    // spec-crafted compressed streams above; encrypted entries
    // carry placeholder ciphertext). No WinRAR/rar-produced
    // archive is claimed. Reconciled with main's RAR
    // encryption: decryptable encrypted entries (RAR5 AES-256 /
    // RAR4 AES-128, stored or compressed, solid or not, split or
    // not) have no unsupported reason and ask for their
    // password; only entries a password cannot help with refuse
    // by exact combination.

    /// Spec-shaped RAR5 file-encryption extra record payload:
    /// version 0, flags 0 (no password check value), KDF count
    /// 15, 16-byte salt, 16-byte IV. Synthetic placeholder
    /// parameters; ciphertext in fixtures using it is not real
    /// AES output and must never be returned as plaintext.
    fn encryption_payload(salt_byte: u8) -> Vec<u8> {
        let mut payload = vec![0u8, 0, 15];
        payload.extend_from_slice(&[salt_byte; 16]);
        payload.extend_from_slice(&[0x5au8; 16]);
        payload
    }

    fn rar4_volume(blocks: &[Vec<u8>], more: bool) -> Vec<u8> {
        let mut out = RAR4_SIGNATURE.to_vec();
        out.extend_from_slice(&rar4_main(MHD_VOLUME));
        for block in blocks {
            out.extend_from_slice(block);
        }
        out.extend_from_slice(&rar4_block(
            HEAD3_ENDARC,
            if more { EARC_NEXT_VOLUME } else { 0 },
            &[],
            &[],
        ));
        out
    }

    #[test]
    fn split_compressed_every_cut_point_both_generations() {
        // RAR5: the volume boundary may fall at any byte of the
        // packed stream, including empty first/last fragments;
        // fragments reassemble before decoding.
        let (packed, expected) = abc_packed();
        for cut in 0..=packed.len() {
            let mut a = split_spec("abc.txt", &packed[..cut], &expected, FLAG_SPLIT_AFTER);
            a.method = 3;
            let mut b = split_spec("abc.txt", &packed[cut..], &expected, FLAG_SPLIT_BEFORE);
            b.method = 3;
            let v1 = rar5_volume(0, &[file_block(&a)], true);
            let v2 = rar5_volume(1, &[file_block(&b)], false);
            let entries = list_rar_volumes(&[&v1, &v2]).unwrap();
            assert_eq!(entries.len(), 1, "rar5 cut {cut}");
            assert!(
                entries[0].split && entries[0].is_readable(),
                "rar5 cut {cut}"
            );
            assert_eq!(entries[0].fragment_count(), 2, "rar5 cut {cut}");
            assert_eq!(
                read_rar_entry_volumes(&[&v1, &v2], &entries[0]).unwrap(),
                expected,
                "rar5 cut {cut}"
            );
        }
        // Three volumes, 1-byte outer fragments, through extract.
        let mut a = split_spec("abc.txt", &packed[..1], &expected, FLAG_SPLIT_AFTER);
        a.method = 3;
        let mut b = split_spec(
            "abc.txt",
            &packed[1..packed.len() - 1],
            &expected,
            FLAG_SPLIT_BEFORE | FLAG_SPLIT_AFTER,
        );
        b.method = 3;
        let mut c = split_spec(
            "abc.txt",
            &packed[packed.len() - 1..],
            &expected,
            FLAG_SPLIT_BEFORE,
        );
        c.method = 3;
        let v1 = rar5_volume(0, &[file_block(&a)], true);
        let v2 = rar5_volume(1, &[file_block(&b)], true);
        let v3 = rar5_volume(2, &[file_block(&c)], false);
        let dest = std::env::temp_dir().join(format!("crabby-rar-split5-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dest);
        let written = extract_rar_volumes(&[&v1, &v2, &v3], &dest).unwrap();
        assert_eq!(written.len(), 1);
        assert_eq!(fs::read(dest.join("abc.txt")).unwrap(), expected);
        let _ = fs::remove_dir_all(&dest);

        // RAR4 version-29: same every-cut-point sweep, with
        // proper volume main/end headers (MHD_VOLUME,
        // EARC_NEXT_VOLUME).
        let (packed4, expected4) = rar4_abc_packed();
        let frag4 = |part: &[u8], flags: u16| {
            let mut spec = rar4_compressed_spec(b"packed.txt", part, &expected4);
            spec.flags = flags;
            rar4_file(&spec)
        };
        for cut in 0..=packed4.len() {
            let v1 = rar4_volume(&[frag4(&packed4[..cut], LHD_SPLIT_AFTER)], true);
            let v2 = rar4_volume(&[frag4(&packed4[cut..], LHD_SPLIT_BEFORE)], false);
            let entries = list_rar_volumes(&[&v1, &v2]).unwrap();
            assert_eq!(entries.len(), 1, "rar4 cut {cut}");
            assert!(
                entries[0].split && entries[0].is_readable(),
                "rar4 cut {cut}"
            );
            assert_eq!(
                read_rar_entry_volumes(&[&v1, &v2], &entries[0]).unwrap(),
                expected4,
                "rar4 cut {cut}"
            );
        }
        // Three RAR4 volumes through extract.
        let v1 = rar4_volume(&[frag4(&packed4[..1], LHD_SPLIT_AFTER)], true);
        let v2 = rar4_volume(
            &[frag4(
                &packed4[1..packed4.len() - 1],
                LHD_SPLIT_BEFORE | LHD_SPLIT_AFTER,
            )],
            true,
        );
        let v3 = rar4_volume(
            &[frag4(&packed4[packed4.len() - 1..], LHD_SPLIT_BEFORE)],
            false,
        );
        let dest = std::env::temp_dir().join(format!("crabby-rar-split4-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dest);
        let written = extract_rar_volumes(&[&v1, &v2, &v3], &dest).unwrap();
        assert_eq!(written.len(), 1);
        assert_eq!(fs::read(dest.join("packed.txt")).unwrap(), expected4);
        let _ = fs::remove_dir_all(&dest);
    }

    #[test]
    fn split_encrypted_refusals_are_distinct() {
        let full = b"0123456789abcdef";
        // Decryptable RAR5 encrypted split entries, stored and
        // compressed: no unsupported reason, marked decryptable,
        // and without a password they ask for one (generation
        // named) instead of refusing as unsupported. A lone
        // fragment names the split, because the complete set
        // plus password would read it.
        for method in [0u64, 3] {
            let mut a = split_spec("secret.bin", &full[..8], full, FLAG_SPLIT_AFTER);
            a.method = method;
            a.extra = extra_record(EXTRA_ENCRYPTION, &encryption_payload(0));
            let mut b = split_spec("secret.bin", &full[8..], full, FLAG_SPLIT_BEFORE);
            b.method = method;
            b.extra = extra_record(EXTRA_ENCRYPTION, &encryption_payload(0));
            let v1 = rar5_volume(0, &[file_block(&a)], true);
            let v2 = rar5_volume(1, &[file_block(&b)], false);
            let entries = list_rar_volumes(&[&v1, &v2]).unwrap();
            assert_eq!(entries.len(), 1);
            assert!(entries[0].encrypted && entries[0].split && !entries[0].is_readable());
            assert!(entries[0].is_decryptable(), "method {method}");
            assert_eq!(entries[0].unsupported_reason(), None, "method {method}");
            assert_eq!(entries[0].fragment_count(), 2);
            assert_unsupported(
                read_rar_entry_volumes(&[&v1, &v2], &entries[0]),
                "rar5 encrypted entry (password required)",
            );
            let dest = std::env::temp_dir().join(format!(
                "crabby-rar-enc-split5-{method}-{}",
                std::process::id()
            ));
            let _ = fs::remove_dir_all(&dest);
            assert_unsupported(
                extract_rar_volumes(&[&v1, &v2], &dest),
                "rar5 encrypted entry (password required)",
            );
            assert!(!dest.exists(), "refused extract must write nothing");
            let lone = list_rar(&v1).unwrap();
            assert_unsupported(read_rar_entry(&v1, &lone[0]), "rar multi-volume entry");
        }
        // Malformed-record RAR5 encrypted entries are the
        // still-unsupported combination: exact split/stored/
        // compressed wording, and a lone fragment names the
        // malformed record rather than a missing volume.
        for (method, needle) in [
            (
                0u64,
                "rar5 encrypted split-volume stored entry with malformed encryption record",
            ),
            (
                3,
                "rar5 encrypted split-volume compressed entry with malformed encryption record",
            ),
        ] {
            let mut a = split_spec("secret.bin", &full[..8], full, FLAG_SPLIT_AFTER);
            a.method = method;
            a.extra = extra_record(EXTRA_ENCRYPTION, &[0u8; 24]);
            let mut b = split_spec("secret.bin", &full[8..], full, FLAG_SPLIT_BEFORE);
            b.method = method;
            b.extra = extra_record(EXTRA_ENCRYPTION, &[0u8; 24]);
            let v1 = rar5_volume(0, &[file_block(&a)], true);
            let v2 = rar5_volume(1, &[file_block(&b)], false);
            let entries = list_rar_volumes(&[&v1, &v2]).unwrap();
            assert!(!entries[0].is_decryptable());
            assert!(
                entries[0]
                    .unsupported_reason()
                    .is_some_and(|r| r.contains(needle)),
                "{:?}",
                entries[0].unsupported_reason()
            );
            assert_unsupported(read_rar_entry_volumes(&[&v1, &v2], &entries[0]), needle);
            let lone = list_rar(&v1).unwrap();
            assert_unsupported(read_rar_entry(&v1, &lone[0]), needle);
        }
        // Unsplit malformed-record entries name the unsplit form.
        for (method, needle) in [
            (
                0u64,
                "rar5 encrypted stored entry with malformed encryption record",
            ),
            (
                3,
                "rar5 encrypted compressed entry with malformed encryption record",
            ),
        ] {
            let mut spec = stored("secret.bin", full);
            spec.method = method;
            spec.extra = extra_record(EXTRA_ENCRYPTION, &[0u8; 24]);
            let data = archive(&[file_block(&spec)]);
            let entries = list_rar(&data).unwrap();
            assert!(entries[0].encrypted && !entries[0].split);
            assert_unsupported(read_rar_entry(&data, &entries[0]), needle);
        }

        // RAR4 decryptable encrypted split entries (salt repeated
        // in each fragment header): password-required, no reason.
        for method in [0x30u8, 0x33] {
            let frag = |part: &'static [u8], flags: u16| {
                let mut spec = rar4_stored(b"secret.bin", part);
                spec.method = method;
                spec.flags = flags | LHD_PASSWORD;
                spec.salt = true;
                spec.unp_size = Some(full.len() as u64);
                spec.crc_override = Some(crc32(full));
                rar4_file(&spec)
            };
            let v1 = rar4_volume(&[frag(b"01234567", LHD_SPLIT_AFTER)], true);
            let v2 = rar4_volume(&[frag(b"89abcdef", LHD_SPLIT_BEFORE)], false);
            let entries = list_rar_volumes(&[&v1, &v2]).unwrap();
            assert_eq!(entries.len(), 1);
            assert!(entries[0].encrypted && entries[0].split && entries[0].is_decryptable());
            assert_eq!(entries[0].unsupported_reason(), None);
            assert_unsupported(
                read_rar_entry_volumes(&[&v1, &v2], &entries[0]),
                "rar4 encrypted entry (password required)",
            );
            let lone = list_rar(&v1).unwrap();
            assert_unsupported(read_rar_entry(&v1, &lone[0]), "rar multi-volume entry");
        }
        // RAR4 encrypted split solid entries are decryptable
        // (stored and compressed alike); pre-AES and saltless
        // combinations still refuse by exact combination.
        let rar4_case = |method: u8, extra_flags: u16, salt: bool, unp_ver: u8, needle: &str| {
            let frag = |part: &'static [u8], flags: u16| {
                let mut spec = rar4_stored(b"secret.bin", part);
                spec.method = method;
                spec.flags = flags | LHD_PASSWORD | extra_flags;
                spec.salt = salt;
                spec.unp_ver = unp_ver;
                spec.unp_size = Some(full.len() as u64);
                spec.crc_override = Some(crc32(full));
                rar4_file(&spec)
            };
            let v1 = rar4_volume(&[frag(b"01234567", LHD_SPLIT_AFTER)], true);
            let v2 = rar4_volume(&[frag(b"89abcdef", LHD_SPLIT_BEFORE)], false);
            let entries = list_rar_volumes(&[&v1, &v2]).unwrap();
            assert!(!entries[0].is_decryptable(), "{needle}");
            assert!(
                entries[0]
                    .unsupported_reason()
                    .is_some_and(|r| r.contains(needle)),
                "{:?}",
                entries[0].unsupported_reason()
            );
            assert_unsupported(read_rar_entry_volumes(&[&v1, &v2], &entries[0]), needle);
            let lone = list_rar(&v1).unwrap();
            assert_unsupported(read_rar_entry(&v1, &lone[0]), needle);
        };
        for method in [0x30u8, 0x33] {
            let frag = |part: &'static [u8], flags: u16| {
                let mut spec = rar4_stored(b"secret.bin", part);
                spec.method = method;
                spec.flags = flags | LHD_PASSWORD | LHD_SOLID;
                spec.salt = true;
                spec.unp_size = Some(full.len() as u64);
                spec.crc_override = Some(crc32(full));
                rar4_file(&spec)
            };
            let v1 = rar4_volume(&[frag(b"01234567", LHD_SPLIT_AFTER)], true);
            let v2 = rar4_volume(&[frag(b"89abcdef", LHD_SPLIT_BEFORE)], false);
            let entries = list_rar_volumes(&[&v1, &v2]).unwrap();
            assert!(entries[0].solid && entries[0].is_decryptable());
            assert_eq!(entries[0].unsupported_reason(), None);
            assert_unsupported(
                read_rar_entry_volumes(&[&v1, &v2], &entries[0]),
                "rar4 encrypted entry (password required)",
            );
        }
        rar4_case(
            0x30,
            0,
            true,
            20,
            "rar4 encrypted split-volume stored entry from the pre-AES",
        );
        rar4_case(
            0x33,
            0,
            true,
            26,
            "rar4 encrypted split-volume compressed entry from the pre-AES",
        );
        rar4_case(
            0x30,
            0,
            false,
            29,
            "rar4 encrypted split-volume stored entry without a salt",
        );
        rar4_case(
            0x33,
            0,
            false,
            29,
            "rar4 encrypted split-volume compressed entry without a salt",
        );
    }

    #[test]
    fn header_encrypted_and_fragment_mismatch_refusals() {
        let full = b"0123456789abcdef";
        // RAR5 header-encrypted volume without a password:
        // generation named alone, split-volume set named when a
        // set is supplied, whichever position it occupies. With
        // a password these decrypt (covered by the fixture
        // tests); the refusal stays password-required.
        let mut enc5 = RAR5_SIGNATURE.to_vec();
        enc5.extend_from_slice(&block(HEADER_ENCRYPTION, 0, &[0, 0, 15], &[0u8; 16], &[]));
        assert_unsupported(
            list_rar(&enc5),
            "rar5 encrypted headers (password required)",
        );
        let plain_v2 = rar5_volume(1, &[file_block(&stored("a.txt", b"a"))], false);
        assert_unsupported(
            list_rar_volumes(&[&enc5, &plain_v2]),
            "rar5 encrypted headers in a split-volume set (password required)",
        );
        let split_v1 = rar5_volume(
            0,
            &[file_block(&split_spec(
                "big.bin",
                &full[..8],
                full,
                FLAG_SPLIT_AFTER,
            ))],
            true,
        );
        assert_unsupported(
            list_rar_volumes(&[&split_v1, &enc5]),
            "rar5 encrypted headers in a split-volume set (password required)",
        );
        let dest = std::env::temp_dir().join(format!("crabby-rar-hdrenc-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dest);
        assert_unsupported(
            extract_rar_volumes(&[&split_v1, &enc5], &dest),
            "rar5 encrypted headers in a split-volume set (password required)",
        );
        assert!(!dest.exists());

        // RAR4 header-encrypted volume (MHD_PASSWORD), same
        // distinction.
        let mut enc4 = RAR4_SIGNATURE.to_vec();
        enc4.extend_from_slice(&rar4_main(MHD_VOLUME | MHD_PASSWORD));
        enc4.extend_from_slice(&rar4_end());
        assert_unsupported(
            list_rar(&enc4),
            "rar4 encrypted headers (password required)",
        );
        let mut plain4_v1 = RAR4_SIGNATURE.to_vec();
        plain4_v1.extend_from_slice(&rar4_main(MHD_VOLUME));
        let mut frag = rar4_stored(b"big.bin", b"01234567");
        frag.flags = LHD_SPLIT_AFTER;
        frag.unp_size = Some(full.len() as u64);
        frag.crc_override = Some(crc32(full));
        plain4_v1.extend_from_slice(&rar4_file(&frag));
        plain4_v1.extend_from_slice(&rar4_block(HEAD3_ENDARC, EARC_NEXT_VOLUME, &[], &[]));
        assert_unsupported(
            list_rar_volumes(&[&plain4_v1, &enc4]),
            "rar4 encrypted headers in a split-volume set (password required)",
        );

        // On disk: part naming proves the set before parsing,
        // so a header-encrypted first volume reports the
        // split-volume form, not a missing volume.
        let dir =
            std::env::temp_dir().join(format!("crabby-rar-hdrenc-disk-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("set.part1.rar"), &enc5).unwrap();
        fs::write(dir.join("set.part2.rar"), &plain_v2).unwrap();
        assert_unsupported(
            load_rar_volume_set(&dir.join("set.part1.rar")),
            "rar5 encrypted headers in a split-volume set (password required)",
        );
        let _ = fs::remove_dir_all(&dir);

        // Malformed RAR5 encryption records list as encrypted
        // (listing resilience) and refuse precisely on read:
        // too short for salt/IV, and password-check flag set
        // without the check value.
        let mut spec = stored("secret.bin", full);
        spec.extra = extra_record(EXTRA_ENCRYPTION, &[0u8; 24]);
        let data = archive(&[file_block(&spec)]);
        let entries = list_rar(&data).unwrap();
        assert!(entries[0].encrypted && !entries[0].is_decryptable());
        assert_unsupported(
            read_rar_entry(&data, &entries[0]),
            "rar5 encrypted stored entry with malformed encryption record",
        );
        let mut payload = vec![0u8, 1, 15]; // version, check-present, KDF
        payload.extend_from_slice(&[0u8; 32]); // salt + IV, no check value
        let mut spec = stored("secret.bin", full);
        spec.extra = extra_record(EXTRA_ENCRYPTION, &payload);
        let data = archive(&[file_block(&spec)]);
        let entries = list_rar(&data).unwrap();
        assert!(entries[0].encrypted && !entries[0].is_decryptable());
        assert_unsupported(
            read_rar_entry(&data, &entries[0]),
            "rar5 encrypted stored entry with malformed encryption record",
        );

        // Fragments whose repeated encryption parameters differ
        // do not merge: RAR5 record salt, then RAR4 salt.
        let mut a = split_spec("secret.bin", &full[..8], full, FLAG_SPLIT_AFTER);
        a.extra = extra_record(EXTRA_ENCRYPTION, &encryption_payload(0));
        let mut b = split_spec("secret.bin", &full[8..], full, FLAG_SPLIT_BEFORE);
        b.extra = extra_record(EXTRA_ENCRYPTION, &encryption_payload(1));
        let v1 = rar5_volume(0, &[file_block(&a)], true);
        let v2 = rar5_volume(1, &[file_block(&b)], false);
        assert!(matches!(
            list_rar_volumes(&[&v1, &v2]),
            Err(ArchiveError::Invalid(
                "rar split continuation does not match the entry it continues"
            ))
        ));
        let frag = |part: &'static [u8], flags: u16, salt_byte: u8| {
            let mut spec = rar4_stored(b"secret.bin", part);
            spec.flags = flags | LHD_PASSWORD;
            spec.salt = true;
            spec.salt_byte = salt_byte;
            spec.unp_size = Some(full.len() as u64);
            spec.crc_override = Some(crc32(full));
            rar4_file(&spec)
        };
        let v1 = rar4_volume(&[frag(b"01234567", LHD_SPLIT_AFTER, 0xab)], true);
        let v2 = rar4_volume(&[frag(b"89abcdef", LHD_SPLIT_BEFORE, 0xcd)], false);
        assert!(matches!(
            list_rar_volumes(&[&v1, &v2]),
            Err(ArchiveError::Invalid(
                "rar split continuation does not match the entry it continues"
            ))
        ));

        // Continuation header drift beyond encryption also
        // refuses to merge: RAR5 unknown-size flag or reserved
        // compression flags present on only one fragment.
        let mut a = split_spec("big.bin", &full[..8], full, FLAG_SPLIT_AFTER);
        a.unknown_size = true;
        let b = split_spec("big.bin", &full[8..], full, FLAG_SPLIT_BEFORE);
        let v1 = rar5_volume(0, &[file_block(&a)], true);
        let v2 = rar5_volume(1, &[file_block(&b)], false);
        assert!(matches!(
            list_rar_volumes(&[&v1, &v2]),
            Err(ArchiveError::Invalid(
                "rar split continuation does not match the entry it continues"
            ))
        ));
        let mut a = split_spec("big.bin", &full[..8], full, FLAG_SPLIT_AFTER);
        a.compression_extra = 1 << 14;
        let b = split_spec("big.bin", &full[8..], full, FLAG_SPLIT_BEFORE);
        let v1 = rar5_volume(0, &[file_block(&a)], true);
        let v2 = rar5_volume(1, &[file_block(&b)], false);
        assert!(matches!(
            list_rar_volumes(&[&v1, &v2]),
            Err(ArchiveError::Invalid(
                "rar split continuation does not match the entry it continues"
            ))
        ));
        // An unknown RAR4 method byte lists (method reported as
        // 0xff, raw byte kept) and refuses by name on read,
        // rather than failing the whole listing at parse time.
        let mut spec = rar4_stored(b"odd.bin", b"01234567");
        spec.method = 0x36;
        let data = rar4_archive(&[rar4_file(&spec)]);
        let entries = list_rar(&data).unwrap();
        assert_eq!(entries[0].method, 0xff);
        assert_eq!(entries[0].method_byte, Some(0x36));
        assert_unsupported(
            read_rar_entry(&data, &entries[0]),
            "unknown compression method byte",
        );
    }

    // ---- solid-archive extraction ----
    // Fixtures are spec-built synthetic streams (no rar/unrar/
    // 7z tool exists on this VM, so no WinRAR-produced solid
    // archive is claimed): the second entry's stream carries no
    // Huffman tables and its matches reach back into the first
    // entry's unpacked bytes, so it can only decode through the
    // solid dictionary chain. Expected outputs are computed
    // independently of the decoder (pattern arithmetic below).

    /// RAR5 solid continuation for `abc_packed`'s 28-byte output:
    /// no tables (carried from the previous file), one match of
    /// length 9 at distance 28 (the whole previous file), then
    /// repeat-last. Yields 18 bytes of the "abc" pattern.
    fn rar5_solid_continuation() -> (Vec<u8>, Vec<u8>) {
        let mut writer = BitWriter::default();
        writer.code(&nc_lengths(), 262 + 7); // length slot 7 => len 9
        writer.code(&dc_lengths(), 9); // distance slot 9: base 25
        writer.bits(3, 3); // +3 => distance 28
        writer.code(&nc_lengths(), 257); // repeat last match
        let packed = compressed_block(writer, false, true);
        let expected: Vec<u8> = b"abc".iter().copied().cycle().take(18).collect();
        (packed, expected)
    }

    fn solid_spec<'a>(name: &'a str, packed: &'a [u8], expected: &[u8]) -> FileSpec<'a> {
        let mut spec = compressed_spec(name, packed, expected);
        spec.compression_extra = 0x40; // solid
        spec
    }

    #[test]
    fn rar5_solid_chain_tables_window_stored_and_reset() {
        let (packed1, expected1) = abc_packed();
        let (packed2, expected2) = rar5_solid_continuation();
        // Stored solid entry feeds the window; the next solid
        // entry (fresh tables) matches the stored bytes, then
        // reaches all the way back to the first file.
        let stored_bytes = b"XYZ!";
        let mut writer = BitWriter::default();
        writer.tables();
        writer.code(&nc_lengths(), 262 + 2); // len 4
        writer.code(&dc_lengths(), 3); // distance 4: the stored bytes
        writer.code(&nc_lengths(), 262 + 4); // len 6
        writer.code(&dc_lengths(), 11); // distance base 49
        writer.code(&ldc_lengths(), 5); // low distance +5 => 54
        let packed4 = compressed_block(writer, true, true);
        let expected4 = b"XYZ!abcabc".to_vec();
        let mut stored_spec = stored("seed.bin", stored_bytes);
        stored_spec.compression_extra = 0x40;
        let data = archive(&[
            file_block(&compressed_spec("one.txt", &packed1, &expected1)),
            file_block(&solid_spec("two.txt", &packed2, &expected2)),
            file_block(&stored_spec),
            file_block(&solid_spec("four.txt", &packed4, &expected4)),
        ]);
        let entries = list_rar(&data).unwrap();
        assert!(!entries[0].solid);
        assert!(entries[1..].iter().all(|e| e.solid && e.is_readable()));
        assert!(entries.iter().all(|e| e.unsupported_reason().is_none()));
        // Reading a solid entry alone rebuilds its context.
        assert_eq!(read_rar_entry(&data, &entries[1]).unwrap(), expected2);
        assert_eq!(read_rar_entry(&data, &entries[3]).unwrap(), expected4);
        assert_eq!(
            read_rar_entry_index_with_password(&data, 3, None).unwrap(),
            expected4
        );
        let dest = std::env::temp_dir().join(format!("crabby-rar5-solid-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dest);
        let written = extract_rar(&data, &dest).unwrap();
        assert_eq!(written.len(), 4);
        assert_eq!(fs::read(dest.join("two.txt")).unwrap(), expected2);
        assert_eq!(fs::read(dest.join("four.txt")).unwrap(), expected4);
        let _ = fs::remove_dir_all(&dest);

        // Archive-level solid declaration: per-file flags clear,
        // the table-less continuation still decodes in context.
        let mut solid_archive = RAR5_SIGNATURE.to_vec();
        solid_archive.extend_from_slice(&block(HEADER_MAIN, 0, &[0x04], &[], &[]));
        solid_archive.extend_from_slice(&file_block(&compressed_spec(
            "one.txt", &packed1, &expected1,
        )));
        solid_archive.extend_from_slice(&file_block(&compressed_spec(
            "two.txt", &packed2, &expected2,
        )));
        solid_archive.extend_from_slice(&end_header());
        let entries = list_rar(&solid_archive).unwrap();
        assert!(entries[1].solid && entries[1].is_readable());
        assert_eq!(
            read_rar_entry(&solid_archive, &entries[1]).unwrap(),
            expected2
        );

        // A non-solid entry resets the chain: the solid entry
        // after it matches the reset entry's bytes, not older
        // dictionary content (distance 6 from "reset!").
        let mut writer = BitWriter::default();
        writer.tables();
        writer.code(&nc_lengths(), 262 + 4); // len 6
        writer.code(&dc_lengths(), 4); // distance base 5, 1 extra bit
        writer.bits(1, 1); // distance 6
        let packed_reset = compressed_block(writer, true, true);
        let data = archive(&[
            file_block(&compressed_spec("one.txt", &packed1, &expected1)),
            file_block(&solid_spec("two.txt", &packed2, &expected2)),
            file_block(&stored("reset.txt", b"reset!")),
            file_block(&solid_spec("after.txt", &packed_reset, b"reset!")),
        ]);
        let entries = list_rar(&data).unwrap();
        assert_eq!(read_rar_entry(&data, &entries[3]).unwrap(), b"reset!");
    }

    #[test]
    fn rar5_solid_filter_and_failure_modes() {
        let (packed1, expected1) = abc_packed();
        // Solid entry with a delta filter over its first 12
        // bytes, then a match back into the first file. Filter
        // ranges address this entry; the match reads the window.
        let desired = b"hello world!";
        let mut raw_delta = Vec::new();
        for channel in 0..2 {
            let mut prev = 0u8;
            let mut at = channel;
            while at < desired.len() {
                raw_delta.push(prev.wrapping_sub(desired[at]));
                prev = desired[at];
                at += 2;
            }
        }
        let mut writer = BitWriter::default();
        writer.tables();
        writer.filter(0, 12, 0, Some(2));
        for &byte in &raw_delta {
            writer.literal(byte);
        }
        writer.code(&nc_lengths(), 262 + 4); // len 6
        writer.code(&dc_lengths(), 10); // distance base 33
        writer.code(&ldc_lengths(), 7); // +7 => distance 40
        let packed2 = compressed_block(writer, true, true);
        let mut expected2 = desired.to_vec();
        expected2.extend_from_slice(b"abcabc");
        let data = archive(&[
            file_block(&compressed_spec("one.txt", &packed1, &expected1)),
            file_block(&solid_spec("two.bin", &packed2, &expected2)),
        ]);
        let entries = list_rar(&data).unwrap();
        assert_eq!(read_rar_entry(&data, &entries[1]).unwrap(), expected2);

        // A match reaching before the window is Invalid, never a
        // panic or mis-decode.
        let mut writer = BitWriter::default();
        writer.code(&nc_lengths(), 262 + 2); // len 4
        writer.code(&dc_lengths(), 12); // distance base 65
        writer.bits(2, 1); // high extra: +32
        writer.code(&ldc_lengths(), 3); // +3 => distance 100 > 28
        let packed_far = compressed_block(writer, false, true);
        let data = archive(&[
            file_block(&compressed_spec("one.txt", &packed1, &expected1)),
            file_block(&solid_spec("far.txt", &packed_far, b"abcd")),
        ]);
        let entries = list_rar(&data).unwrap();
        assert!(matches!(
            read_rar_entry(&data, &entries[1]),
            Err(ArchiveError::Invalid(_))
        ));

        // An earlier entry that fails CRC verification fails the
        // solid target too, and extract writes nothing.
        let (packed2, expected2) = rar5_solid_continuation();
        let mut first = compressed_spec("one.txt", &packed1, &expected1);
        first.crc_override = Some(crc32(b"other"));
        let data = archive(&[
            file_block(&first),
            file_block(&solid_spec("two.txt", &packed2, &expected2)),
        ]);
        let entries = list_rar(&data).unwrap();
        assert!(matches!(
            read_rar_entry(&data, &entries[1]),
            Err(ArchiveError::CrcMismatch { .. })
        ));
        let dest =
            std::env::temp_dir().join(format!("crabby-rar5-solid-bad-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dest);
        assert!(extract_rar(&data, &dest).is_err());
        assert!(!dest.exists());
        let _ = fs::remove_dir_all(&dest);

        // A solid entry read against an archive that does not
        // contain it refuses for missing dictionary context.
        let good = archive(&[
            file_block(&compressed_spec("one.txt", &packed1, &expected1)),
            file_block(&solid_spec("two.txt", &packed2, &expected2)),
        ]);
        let entries = list_rar(&good).unwrap();
        let other = archive(&[file_block(&stored("x.txt", b"x"))]);
        assert_unsupported(
            read_rar_entry(&other, &entries[1]),
            "dictionary context unavailable",
        );
    }

    /// RAR4 solid pair: first entry ends with the table-carry
    /// end marker (256, file-end 0, new-tables 0); the solid
    /// second entry has no table header at all and matches back
    /// into the first file, then repeats that distance.
    fn rar4_solid_pair() -> (Vec<u8>, Vec<u8>, Vec<u8>, Vec<u8>) {
        let main = rar4_main_lengths();
        let table = rar4_table_lengths();
        let mut w = BitWriter::default();
        rar4_emit_tables(&mut w, &table, &[0; RAR4_TABLE_SIZE], false);
        for byte in b"abc" {
            rar4_lit(&mut w, &main, *byte);
        }
        let mut low = (0, 0, false);
        rar4_long_match(&mut w, 9, 3, &mut low); // 12 bytes
        w.code(&main, 256);
        w.bits(0, 1); // file ends
        w.bits(0, 1); // tables carry to the next solid file
        w.align();
        let expected1: Vec<u8> = b"abc".iter().copied().cycle().take(12).collect();
        let packed1 = w.bytes;

        let mut w = BitWriter::default();
        let mut low = (0, 0, false);
        rar4_long_match(&mut w, 12, 12, &mut low); // whole first file
        rar4_rep_match(&mut w, 0, 6); // distance 12 again
        rar4_end_block(&mut w, &main, true); // next file: new tables
        w.align();
        let expected2: Vec<u8> = b"abc".iter().copied().cycle().take(18).collect();
        (packed1, expected1, w.bytes, expected2)
    }

    #[test]
    fn rar4_solid_chain_table_carry_keep_tables_and_stored_seed() {
        let (packed1, expected1, packed2, expected2) = rar4_solid_pair();
        // Third solid entry carries delta tables (keep flag, all
        // deltas zero) after the second declared new tables.
        let main = rar4_main_lengths();
        let table = rar4_table_lengths();
        let mut w = BitWriter::default();
        rar4_emit_tables(&mut w, &table, &table, true);
        for byte in b"XYZ" {
            rar4_lit(&mut w, &main, *byte);
        }
        let mut low = (0, 0, false);
        rar4_long_match(&mut w, 6, 3, &mut low);
        rar4_end_block(&mut w, &main, true);
        w.align();
        let packed3 = w.bytes;
        let expected3 = b"XYZXYZXYZ".to_vec();
        let solid4 = |name: &'static [u8], packed: &'static [u8], expected: &[u8]| {
            let mut spec = rar4_compressed_spec(name, packed, expected);
            spec.flags |= LHD_SOLID;
            spec
        };
        // Leak the packed buffers so specs can borrow them.
        let packed1: &'static [u8] = Box::leak(packed1.into_boxed_slice());
        let packed2: &'static [u8] = Box::leak(packed2.into_boxed_slice());
        let packed3: &'static [u8] = Box::leak(packed3.into_boxed_slice());
        let data = rar4_archive(&[
            rar4_file(&rar4_compressed_spec(b"one.txt", packed1, &expected1)),
            rar4_file(&solid4(b"two.txt", packed2, &expected2)),
            rar4_file(&solid4(b"three.txt", packed3, &expected3)),
        ]);
        let entries = list_rar(&data).unwrap();
        assert!(!entries[0].solid);
        assert!(entries[1..].iter().all(|e| e.solid && e.is_readable()));
        assert_eq!(read_rar_entry(&data, &entries[1]).unwrap(), expected2);
        assert_eq!(read_rar_entry(&data, &entries[2]).unwrap(), expected3);
        let dest = std::env::temp_dir().join(format!("crabby-rar4-solid-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dest);
        extract_rar(&data, &dest).unwrap();
        assert_eq!(fs::read(dest.join("two.txt")).unwrap(), expected2);
        assert_eq!(fs::read(dest.join("three.txt")).unwrap(), expected3);
        let _ = fs::remove_dir_all(&dest);

        // Archive-level MHD_SOLID: per-file flags clear, the
        // table-less continuation still decodes in context.
        let mut out = RAR4_SIGNATURE.to_vec();
        out.extend_from_slice(&rar4_main(MHD_SOLID));
        out.extend_from_slice(&rar4_file(&rar4_compressed_spec(
            b"one.txt", packed1, &expected1,
        )));
        out.extend_from_slice(&rar4_file(&rar4_compressed_spec(
            b"two.txt", packed2, &expected2,
        )));
        out.extend_from_slice(&rar4_end());
        let entries = list_rar(&out).unwrap();
        assert!(entries[1].solid && entries[1].is_readable());
        assert_eq!(read_rar_entry(&out, &entries[1]).unwrap(), expected2);

        // A stored seed feeds the dictionary a solid match
        // reaches into.
        let mut w = BitWriter::default();
        rar4_emit_tables(&mut w, &table, &[0; RAR4_TABLE_SIZE], false);
        let mut low = (0, 0, false);
        rar4_long_match(&mut w, 8, 8, &mut low);
        rar4_end_block(&mut w, &main, true);
        w.align();
        let packed_seed: &'static [u8] = Box::leak(w.bytes.into_boxed_slice());
        let data = rar4_archive(&[
            rar4_file(&rar4_stored(b"seed.txt", b"seedseed")),
            rar4_file(&solid4(b"two.txt", packed_seed, b"seedseed")),
        ]);
        let entries = list_rar(&data).unwrap();
        assert_eq!(read_rar_entry(&data, &entries[1]).unwrap(), b"seedseed");
    }

    #[test]
    fn rar4_solid_bare_ppmd_flag_and_vm_refuse_no_partial_output() {
        // First entry ends declaring new tables for the next
        // file, so the solid second entry starts a fresh block
        // (PPMd flag / VM command are then visible as such).
        let (packed1, expected1) = rar4_abc_packed();
        let packed1: &'static [u8] = Box::leak(packed1.into_boxed_slice());
        // Solid PPMd entry after a good first entry.
        let mut spec = rar4_compressed_spec(b"two.txt", &[0x80], b"ab");
        spec.flags |= LHD_SOLID;
        let data = rar4_archive(&[
            rar4_file(&rar4_compressed_spec(b"one.txt", packed1, &expected1)),
            rar4_file(&spec),
        ]);
        let entries = list_rar(&data).unwrap();
        assert!(entries[1].solid);
        // PPMd decodes now, but a bare flag byte is a truncated
        // non-reset header with no model to continue: corrupt,
        // and no partial output.
        assert!(matches!(
            read_rar_entry(&data, &entries[1]),
            Err(ArchiveError::Invalid(_))
        ));
        let dest = std::env::temp_dir().join(format!(
            "crabby-rar-refuse-{}-rar4-solid-ppmd",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dest);
        assert!(extract_rar(&data, &dest).is_err());
        assert!(!dest.exists(), "failed extract must write nothing");
        let _ = fs::remove_dir_all(&dest);
        // Solid VM-filter entry (minimal LZ tables, then the VM
        // command symbol).
        let mut writer = rar4_minimal_lz_block();
        writer.bits(0b10, 2); // VM filter command
        writer.align();
        let packed_vm: &'static [u8] = Box::leak(writer.bytes.into_boxed_slice());
        let mut spec = rar4_compressed_spec(b"two.txt", packed_vm, b"ab");
        spec.flags |= LHD_SOLID;
        let data = rar4_archive(&[
            rar4_file(&rar4_compressed_spec(b"one.txt", packed1, &expected1)),
            rar4_file(&spec),
        ]);
        let entries = list_rar(&data).unwrap();
        // Standard VM programs decode now; a bare VM symbol with
        // no descriptor bytes is a truncated descriptor: Invalid,
        // and extract writes nothing.
        assert!(matches!(
            read_rar_entry(&data, &entries[1]),
            Err(ArchiveError::Invalid(_))
        ));
        let dest = std::env::temp_dir().join(format!(
            "crabby-rar-refuse-{}-rar4-solid-vm",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dest);
        assert!(extract_rar(&data, &dest).is_err());
        assert!(!dest.exists(), "failed extract must write nothing");
        let _ = fs::remove_dir_all(&dest);
    }

    #[test]
    fn encrypted_solid_entries_decrypt_then_unpack_in_chain() {
        // RAR5: encrypted compressed first entry, solid encrypted
        // compressed continuation (own record, table-less stream
        // matching into the first file's plaintext).
        let (packed1, expected1) = abc_packed();
        let (_, cipher1, extra) = rar5_encrypted_compressed(&packed1, &expected1, true, false);
        let (packed2, expected2) = rar5_solid_continuation();
        let keys = derive_rar5_keys(b"packed-pw", &[0x42u8; 16], 10).unwrap();
        let cipher2 = aes_cbc_encrypt(&keys.key, &[0x24u8; 16], &packed2);
        let mut first = compressed_spec("one.txt", &cipher1, &expected1);
        first.extra = extra.clone();
        let mut second = solid_spec("two.txt", &cipher2, &expected2);
        second.extra = extra;
        let data = archive(&[file_block(&first), file_block(&second)]);
        let entries = list_rar(&data).unwrap();
        assert!(entries[1].solid && entries[1].encrypted && entries[1].is_decryptable());
        assert_eq!(entries[1].unsupported_reason(), None);
        let err = read_rar_entry(&data, &entries[1]).unwrap_err();
        assert!(err.to_string().contains("password required"), "{err}");
        assert!(read_rar_entry_with_password(&data, &entries[1], Some(b"wrong")).is_err());
        assert_eq!(
            read_rar_entry_with_password(&data, &entries[1], Some(b"packed-pw")).unwrap(),
            expected2
        );
        let dest =
            std::env::temp_dir().join(format!("crabby-rar5-solid-enc-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dest);
        extract_rar_with_password(&data, &dest, Some(b"packed-pw")).unwrap();
        assert_eq!(fs::read(dest.join("two.txt")).unwrap(), expected2);
        let _ = fs::remove_dir_all(&dest);

        // RAR4: encrypted compressed first entry, solid encrypted
        // table-less continuation.
        let (packed1, expected1, packed2, expected2) = rar4_solid_pair();
        let (_, cipher1) = rar4_encrypted_compressed(&packed1, &expected1);
        let (key, iv) = rar4_derive_key_iv(RAR4_PW, &[0xabu8; 8]).unwrap();
        let cipher2 = aes_cbc_encrypt(&key, &iv, &packed2);
        let cipher1: &'static [u8] = Box::leak(cipher1.into_boxed_slice());
        let cipher2: &'static [u8] = Box::leak(cipher2.into_boxed_slice());
        let mut first = rar4_compressed_spec(b"one.txt", cipher1, &expected1);
        first.flags |= LHD_PASSWORD;
        first.salt = true;
        let mut second = rar4_compressed_spec(b"two.txt", cipher2, &expected2);
        second.flags |= LHD_PASSWORD | LHD_SOLID;
        second.salt = true;
        let data = rar4_archive(&[rar4_file(&first), rar4_file(&second)]);
        let entries = list_rar(&data).unwrap();
        assert!(entries[1].solid && entries[1].encrypted && entries[1].is_decryptable());
        assert!(read_rar_entry_with_password(&data, &entries[1], None).is_err());
        assert_eq!(
            read_rar_entry_with_password(&data, &entries[1], Some(RAR4_PW)).unwrap(),
            expected2
        );
        let dest =
            std::env::temp_dir().join(format!("crabby-rar4-solid-enc-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dest);
        extract_rar_with_password(&data, &dest, Some(RAR4_PW)).unwrap();
        assert_eq!(fs::read(dest.join("two.txt")).unwrap(), expected2);
        let _ = fs::remove_dir_all(&dest);

        // RAR4 encrypted stored solid entry after a plain seed.
        let plain = b"secretseed";
        let cipher = aes_cbc_encrypt(&key, &iv, plain);
        let cipher: &'static [u8] = Box::leak(cipher.into_boxed_slice());
        let mut spec = rar4_stored(b"two.txt", cipher);
        spec.flags |= LHD_PASSWORD | LHD_SOLID;
        spec.salt = true;
        spec.unp_size = Some(plain.len() as u64);
        spec.crc_override = Some(crc32(plain));
        let data = rar4_archive(&[
            rar4_file(&rar4_stored(b"seed.txt", b"seedseed")),
            rar4_file(&spec),
        ]);
        let entries = list_rar(&data).unwrap();
        assert!(entries[1].solid && entries[1].is_decryptable());
        assert_eq!(
            read_rar_entry_with_password(&data, &entries[1], Some(RAR4_PW)).unwrap(),
            plain
        );
    }

    #[test]
    fn split_solid_entries_decode_with_prior_context() {
        // RAR5: solid continuation split across two volumes,
        // its dictionary seed wholly in volume 1.
        let (packed1, expected1) = abc_packed();
        let (packed2, expected2) = rar5_solid_continuation();
        let half = packed2.len() / 2;
        let mut a = split_spec("two.txt", &packed2[..half], &expected2, FLAG_SPLIT_AFTER);
        a.method = 3;
        a.compression_extra = 0x40;
        let mut b = split_spec("two.txt", &packed2[half..], &expected2, FLAG_SPLIT_BEFORE);
        b.method = 3;
        b.compression_extra = 0x40;
        let v1 = rar5_volume(
            0,
            &[
                file_block(&compressed_spec("one.txt", &packed1, &expected1)),
                file_block(&a),
            ],
            true,
        );
        let v2 = rar5_volume(1, &[file_block(&b)], false);
        let entries = list_rar_volumes(&[&v1, &v2]).unwrap();
        assert_eq!(entries.len(), 2);
        assert!(entries[1].split && entries[1].solid && entries[1].is_readable());
        assert_eq!(
            read_rar_entry_volumes(&[&v1, &v2], &entries[1]).unwrap(),
            expected2
        );
        let dest =
            std::env::temp_dir().join(format!("crabby-rar5-solid-split-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dest);
        extract_rar_volumes(&[&v1, &v2], &dest).unwrap();
        assert_eq!(fs::read(dest.join("two.txt")).unwrap(), expected2);
        let _ = fs::remove_dir_all(&dest);

        // RAR4: same shape in legacy volumes.
        let (packed1, expected1, packed2, expected2) = rar4_solid_pair();
        let packed1: &'static [u8] = Box::leak(packed1.into_boxed_slice());
        let packed2: &'static [u8] = Box::leak(packed2.into_boxed_slice());
        let half = packed2.len() / 2;
        let frag = |data: &'static [u8], flags: u16| {
            let mut spec = rar4_compressed_spec(b"two.txt", data, &expected2);
            spec.flags |= LHD_SOLID | flags;
            rar4_file(&spec)
        };
        let v1 = rar4_volume(
            &[
                rar4_file(&rar4_compressed_spec(b"one.txt", packed1, &expected1)),
                frag(&packed2[..half], LHD_SPLIT_AFTER),
            ],
            true,
        );
        let v2 = rar4_volume(&[frag(&packed2[half..], LHD_SPLIT_BEFORE)], false);
        let entries = list_rar_volumes(&[&v1, &v2]).unwrap();
        assert_eq!(entries.len(), 2);
        assert!(entries[1].split && entries[1].solid && entries[1].is_readable());
        assert_eq!(
            read_rar_entry_volumes(&[&v1, &v2], &entries[1]).unwrap(),
            expected2
        );
        let dest =
            std::env::temp_dir().join(format!("crabby-rar4-solid-split-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dest);
        extract_rar_volumes(&[&v1, &v2], &dest).unwrap();
        assert_eq!(fs::read(dest.join("two.txt")).unwrap(), expected2);
        let _ = fs::remove_dir_all(&dest);
    }
}
