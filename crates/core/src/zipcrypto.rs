//! ZIP password decryption for stored and deflated entries:
//! traditional ZipCrypto (APPNOTE §6.1) and WinZip AES
//! (method 99, AE-1/AE-2 with AES-128/192/256).
//!
//! WinZip AES layout (WinZip AES specification): the AES extra
//! field (0x9901) carries the vendor version (1 = AE-1, which
//! stores a real CRC-32; 2 = AE-2, CRC field zero), vendor id
//! "AE", key strength (1/2/3 = 128/192/256), and the actual
//! compression method. The entry payload is
//! `salt || password-verification (2) || ciphertext ||
//! authentication code (10)`, with salt length key_len/2.
//! PBKDF2-HMAC-SHA1 (1000 iterations) derives
//! `encryption key || MAC key || password-verification value`;
//! the cipher is AES in CTR mode with a little-endian counter
//! starting at 1; the authentication code is HMAC-SHA1 over
//! the ciphertext truncated to 10 bytes. The SHA-1/HMAC/PBKDF2
//! primitives are the audited RustCrypto crates behind
//! `foundation::crypto` (adopted 2026-12-16 for exactly this
//! legacy-format use; SHA-1 is collision-broken and used here
//! only inside HMAC/PBKDF2, never for signatures), and the AES
//! block cipher is `foundation::aes` — the CTR construction
//! over it is ours, like CMAC/CCM there. Strong-encryption
//! flag (bit 6) entries and encrypted entries whose actual
//! compression method is other than stored (0) / deflate (8)
//! are refused, never guessed at.
//!
//! ZipCrypto itself is a weak, legacy cipher (known-plaintext
//! attacks are practical). Implementing the *decryptors* is
//! format compatibility for archives users already have; this
//! crate deliberately offers no encrypted-ZIP *writer* in its
//! public API, so we never steer anyone into creating new
//! password-protected archives with these legacy schemes. The
//! encryptors below exist only under `#[cfg(test)]` /
//! the `test-fixtures` feature to
//! generate fixtures programmatically.
//!
//! Passwords are raw bytes. The ZIP spec historically used
//! code-page bytes; modern tools write UTF-8 (flag bit 11).
//! Callers pass exactly the bytes the creating tool used —
//! for a GUI prompt that is the UTF-8 encoding of the typed
//! password, matching Info-ZIP/7-Zip behaviour for non-ASCII
//! passwords created on UTF-8 systems.
//!
//! Wrong-password handling is honest. ZipCrypto: the 12-byte
//! encryption header's check byte rejects ~255/256 of wrong
//! passwords immediately, and the survivors are caught by the
//! deflate stream, the uncompressed-size check, and the entry
//! CRC-32 (post-header failures say "wrong password or
//! corrupt entry", because those two are indistinguishable
//! once the check byte has passed by chance). WinZip AES: the
//! 2-byte password-verification value rejects wrong passwords
//! up front, and the HMAC-SHA1 authentication code (verified
//! before any decompression) catches tampering or corruption
//! with its own message. A wrong password therefore never
//! yields `Ok` bytes from either scheme.

use crate::archive::{crc32, inflate_capped, ArchiveError, ExtractionBudget, Result};

/// How a ZIP entry is protected, as far as the central
/// directory says. Used to give precise refusals instead of a
/// generic "password-protected".
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ZipEncryption {
    /// Flag bit 0 clear.
    None,
    /// Traditional ZipCrypto: decryptable with a password via
    /// [`decrypt_zip_entry`].
    Traditional,
    /// WinZip AES (method 99, AE-1/AE-2): decryptable with a
    /// password via [`decrypt_zip_entry`].
    WinZipAes,
    /// Strong-encryption flag (bit 6): refused.
    Strong,
}

impl ZipEncryption {
    pub fn label(&self) -> &'static str {
        match self {
            ZipEncryption::None => "not encrypted",
            ZipEncryption::Traditional => "traditional ZIP password (ZipCrypto)",
            ZipEncryption::WinZipAes => "WinZip AES",
            ZipEncryption::Strong => "ZIP strong encryption",
        }
    }
    /// The refusal for kinds we cannot decrypt, `None` for
    /// kinds we can (or that need no decryption).
    pub fn refusal(&self) -> Option<ArchiveError> {
        match self {
            ZipEncryption::None | ZipEncryption::Traditional | ZipEncryption::WinZipAes => None,
            ZipEncryption::Strong => Some(ArchiveError::Unsupported("ZIP strong-encryption entry")),
        }
    }
}

/// One central-directory record, with the fields core's
/// `ZipEntry` drops (flags, DOS time) that decryption needs.
pub(crate) struct CentralEntry {
    flags: u16,
    method: u16,
    dos_time: u16,
    crc32: u32,
    compressed_size: u64,
    uncompressed_size: u64,
    local_header_offset: u64,
    /// Central-directory extra fields (WinZip AES parameters
    /// live in the 0x9901 field here and/or in the local
    /// header).
    extra: Vec<u8>,
}

impl CentralEntry {
    fn encryption(&self) -> ZipEncryption {
        if self.method == 99 {
            ZipEncryption::WinZipAes
        } else if self.flags & 0x0040 != 0 {
            ZipEncryption::Strong
        } else if self.flags & 0x0001 != 0 {
            ZipEncryption::Traditional
        } else {
            ZipEncryption::None
        }
    }
    /// Encryption-header check byte (APPNOTE §6.1): high byte
    /// of the CRC-32, or — when flag bit 3 says a data
    /// descriptor follows the data (so the local CRC was not
    /// known when the header was written) — high byte of the
    /// DOS modification time.
    fn check_byte(&self) -> u8 {
        if self.flags & 0x0008 != 0 {
            (self.dos_time >> 8) as u8
        } else {
            (self.crc32 >> 24) as u8
        }
    }
}

fn u16le(d: &[u8], o: usize) -> Result<u16> {
    d.get(o..o + 2)
        .map(|s| u16::from_le_bytes([s[0], s[1]]))
        .ok_or(ArchiveError::Invalid("truncated zip"))
}
fn u32le(d: &[u8], o: usize) -> Result<u32> {
    d.get(o..o + 4)
        .map(|s| u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
        .ok_or(ArchiveError::Invalid("truncated zip"))
}

/// Walk the central directory. ZIP64 and multi-disk archives
/// are refused (core's lister refuses them too, so an
/// `ArchiveDoc` never contains one; this keeps the standalone
/// API equally honest).
pub(crate) fn central_entries(data: &[u8]) -> Result<Vec<CentralEntry>> {
    if data.len() < 22 {
        return Err(ArchiveError::Invalid("too small for zip"));
    }
    let search_start = data.len().saturating_sub(22 + 65536);
    let mut eocd = None;
    for i in (search_start..=data.len() - 22).rev() {
        if &data[i..i + 4] == b"PK\x05\x06" {
            let comment_len = u16le(data, i + 20)? as usize;
            if i + 22 + comment_len == data.len() {
                eocd = Some(i);
                break;
            }
        }
    }
    let eocd = eocd.ok_or(ArchiveError::Invalid("end of central directory not found"))?;
    if u16le(data, eocd + 4)? != 0 || u16le(data, eocd + 6)? != 0 {
        return Err(ArchiveError::Unsupported("multi-disk zip"));
    }
    let total = u16le(data, eocd + 10)? as usize;
    let cd_offset = u32le(data, eocd + 16)?;
    if total == 0xFFFF || cd_offset == 0xFFFF_FFFF {
        return Err(ArchiveError::Unsupported("zip64"));
    }
    // Bound the reservation by the declared directory size
    // (every central entry is at least its 46-byte fixed part)
    // and by the file itself: a tiny file declaring 65k entries
    // and a multi-megabyte directory must not reserve for
    // them. Entries physically present beyond a lying cd_size
    // still parse; the vec just grows.
    let cd_size = u32le(data, eocd + 12)? as usize;
    let mut entries = Vec::with_capacity(total.min(cd_size.min(data.len()) / 46));
    let mut pos = cd_offset as usize;
    for _ in 0..total {
        if data.get(pos..pos + 4) != Some(b"PK\x01\x02") {
            return Err(ArchiveError::Invalid("bad central directory signature"));
        }
        let name_len = u16le(data, pos + 28)? as usize;
        let extra_len = u16le(data, pos + 30)? as usize;
        let comment_len = u16le(data, pos + 32)? as usize;
        let extra_start = pos
            .checked_add(46 + name_len)
            .ok_or(ArchiveError::Invalid("central directory overflow"))?;
        let extra = data
            .get(extra_start..extra_start + extra_len)
            .ok_or(ArchiveError::Invalid("truncated central directory"))?
            .to_vec();
        let entry = CentralEntry {
            flags: u16le(data, pos + 8)?,
            method: u16le(data, pos + 10)?,
            dos_time: u16le(data, pos + 12)?,
            crc32: u32le(data, pos + 16)?,
            compressed_size: u32le(data, pos + 20)? as u64,
            uncompressed_size: u32le(data, pos + 24)? as u64,
            local_header_offset: u32le(data, pos + 42)? as u64,
            extra,
        };
        if entry.compressed_size == 0xFFFF_FFFF
            || entry.uncompressed_size == 0xFFFF_FFFF
            || entry.local_header_offset == 0xFFFF_FFFF
        {
            return Err(ArchiveError::Unsupported("zip64"));
        }
        entries.push(entry);
        pos = pos
            .checked_add(46 + name_len + extra_len + comment_len)
            .ok_or(ArchiveError::Invalid("central directory overflow"))?;
    }
    Ok(entries)
}

/// Classify entry `index`'s protection without a password.
pub fn zip_entry_encryption(data: &[u8], index: usize) -> Result<ZipEncryption> {
    let entries = central_entries(data)?;
    entries
        .get(index)
        .map(|e| e.encryption())
        .ok_or(ArchiveError::Invalid("archive entry index"))
}

/// Classify every entry's protection in one central-directory
/// pass (listing code must not re-parse per entry).
pub fn zip_entry_encryptions(data: &[u8]) -> Result<Vec<ZipEncryption>> {
    Ok(central_entries(data)?
        .iter()
        .map(|e| e.encryption())
        .collect())
}

impl ZipEncryption {
    /// Whether a password can decrypt this kind here.
    pub fn decryptable(&self) -> bool {
        matches!(self, ZipEncryption::Traditional | ZipEncryption::WinZipAes)
    }
    /// Whether the entry is protected at all.
    pub fn is_encrypted(&self) -> bool {
        !matches!(self, ZipEncryption::None)
    }
}

// ---------- ZipCrypto key schedule (APPNOTE §6.1) ----------

const fn make_crc_table() -> [u32; 256] {
    let mut table = [0u32; 256];
    let mut i = 0;
    while i < 256 {
        let mut c = i as u32;
        let mut k = 0;
        while k < 8 {
            c = if c & 1 != 0 {
                0xEDB8_8320 ^ (c >> 1)
            } else {
                c >> 1
            };
            k += 1;
        }
        table[i] = c;
        i += 1;
    }
    table
}
const CRC_TABLE: [u32; 256] = make_crc_table();

/// Raw CRC-32 step as the key schedule uses it: no pre/post
/// inversion (unlike the file CRC-32 in `crabby_core`).
fn crc32_raw(crc: u32, byte: u8) -> u32 {
    (crc >> 8) ^ CRC_TABLE[((crc ^ byte as u32) & 0xFF) as usize]
}

struct Keys {
    key0: u32,
    key1: u32,
    key2: u32,
}

impl Keys {
    fn new(password: &[u8]) -> Self {
        let mut keys = Keys {
            key0: 0x1234_5678,
            key1: 0x2345_6789,
            key2: 0x3456_7890,
        };
        for &b in password {
            keys.update(b);
        }
        keys
    }
    fn update(&mut self, plain: u8) {
        self.key0 = crc32_raw(self.key0, plain);
        self.key1 = self
            .key1
            .wrapping_add(self.key0 & 0xFF)
            .wrapping_mul(134_775_813)
            .wrapping_add(1);
        self.key2 = crc32_raw(self.key2, (self.key1 >> 24) as u8);
    }
    fn magic_byte(&self) -> u8 {
        let temp = self.key2 | 2;
        ((temp.wrapping_mul(temp ^ 1)) >> 8) as u8
    }
    fn decrypt_byte(&mut self, cipher: u8) -> u8 {
        let plain = cipher ^ self.magic_byte();
        self.update(plain);
        plain
    }
    #[cfg(any(test, feature = "test-fixtures"))]
    fn encrypt_byte(&mut self, plain: u8) -> u8 {
        let cipher = plain ^ self.magic_byte();
        self.update(plain);
        cipher
    }
    /// Best-effort scrub of password-derived state.
    fn scrub(&mut self) {
        self.key0 = 0;
        self.key1 = 0;
        self.key2 = 0;
        std::hint::black_box(&*self);
    }
}

/// Decrypt encrypted ZIP entry `index` of the ZIP in `data`
/// with `password` (raw bytes, see module docs) and return
/// the decompressed, verified contents. Handles traditional
/// ZipCrypto and WinZip AES (AE-1/AE-2, AES-128/192/256),
/// each with stored or deflated payloads.
///
/// Refuses honestly: unencrypted entries (`Invalid`, caller
/// should use the plain reader), strong encryption and
/// non-stored-non-deflate actual methods (`Unsupported` with
/// the reason), ZIP64 and multi-disk archives
/// (`Unsupported`), malformed AES extra fields (`Invalid`),
/// and wrong passwords (`Invalid`, never `Ok` garbage).
/// Declared sizes go through core's extraction budget before
/// any decryption or inflation.
pub fn decrypt_zip_entry(data: &[u8], index: usize, password: &[u8]) -> Result<Vec<u8>> {
    let entries = central_entries(data)?;
    let entry = entries
        .get(index)
        .ok_or(ArchiveError::Invalid("archive entry index"))?;
    decrypt_central_entry(data, entry, password)
}

/// Decrypt one already-parsed central entry. Extraction parses
/// the central directory once for the whole archive instead of
/// re-parsing (and identity-searching) it per encrypted entry,
/// which was quadratic in entry count.
pub(crate) fn decrypt_central_entry(
    data: &[u8],
    entry: &CentralEntry,
    password: &[u8],
) -> Result<Vec<u8>> {
    let kind = entry.encryption();
    match kind {
        ZipEncryption::Traditional | ZipEncryption::WinZipAes => {}
        ZipEncryption::None => {
            return Err(ArchiveError::Invalid("zip entry is not encrypted"));
        }
        other => return Err(other.refusal().expect("refusal for unsupported kind")),
    }
    // Budget on declared sizes before allocating or inflating.
    ExtractionBudget::default()
        .check_single(entry.uncompressed_size, Some(entry.compressed_size))?;
    let (payload, local_extra) = local_payload(data, entry)?;
    match kind {
        ZipEncryption::Traditional => decrypt_traditional(entry, payload, password),
        ZipEncryption::WinZipAes => decrypt_winzip_aes(entry, &local_extra, payload, password),
        _ => unreachable!("kind checked above"),
    }
}

/// The entry's payload bytes (exactly `compressed_size` of
/// them, starting after the local header) and the local
/// header's extra fields.
fn local_payload<'a>(data: &'a [u8], entry: &CentralEntry) -> Result<(&'a [u8], Vec<u8>)> {
    let pos = usize::try_from(entry.local_header_offset)
        .map_err(|_| ArchiveError::Invalid("local header offset overflow"))?;
    if data.get(pos..pos + 4) != Some(b"PK\x03\x04") {
        return Err(ArchiveError::Invalid("bad local header signature"));
    }
    let name_len = u16le(data, pos + 26)? as usize;
    let extra_len = u16le(data, pos + 28)? as usize;
    let extra_start = pos
        .checked_add(30 + name_len)
        .ok_or(ArchiveError::Invalid("local header overflow"))?;
    let extra = data
        .get(extra_start..extra_start + extra_len)
        .ok_or(ArchiveError::Invalid("truncated local header"))?
        .to_vec();
    let start = extra_start
        .checked_add(extra_len)
        .ok_or(ArchiveError::Invalid("local header overflow"))?;
    let payload_len = usize::try_from(entry.compressed_size)
        .map_err(|_| ArchiveError::Invalid("compressed size overflow"))?;
    let end = start
        .checked_add(payload_len)
        .ok_or(ArchiveError::Invalid("entry data overflow"))?;
    let payload = data
        .get(start..end)
        .ok_or(ArchiveError::Invalid("truncated entry data"))?;
    Ok((payload, extra))
}

fn decrypt_traditional(entry: &CentralEntry, payload: &[u8], password: &[u8]) -> Result<Vec<u8>> {
    if !matches!(entry.method, 0 | 8) {
        return Err(ArchiveError::Unsupported(
            "encrypted zip entry compression method (only stored/deflate decrypt)",
        ));
    }
    if entry.compressed_size < 12 {
        return Err(ArchiveError::Invalid(
            "encrypted zip entry shorter than its 12-byte encryption header",
        ));
    }
    let mut keys = Keys::new(password);
    let mut plain = Vec::with_capacity(payload.len());
    for &c in payload {
        plain.push(keys.decrypt_byte(c));
    }
    keys.scrub();
    // plain[..11] is random padding; plain[11] is the check byte.
    if plain[11] != entry.check_byte() {
        return Err(ArchiveError::Invalid(
            "wrong password for encrypted zip entry",
        ));
    }
    let compressed = &plain[12..];
    // From here a failure is either a wrong password that
    // passed the 1-byte check by chance or a corrupt entry;
    // the two are indistinguishable, so say both.
    let out = match entry.method {
        0 => compressed.to_vec(),
        8 => inflate_capped(compressed, entry.uncompressed_size)
            .map_err(|_| ArchiveError::Invalid("wrong password or corrupt encrypted zip entry"))?,
        _ => unreachable!("method checked above"),
    };
    if out.len() as u64 != entry.uncompressed_size || crc32(&out) != entry.crc32 {
        return Err(ArchiveError::Invalid(
            "wrong password or corrupt encrypted zip entry",
        ));
    }
    Ok(out)
}

// ---------- WinZip AES (method 99, AE-1/AE-2) ----------

/// Parsed AES extra field (0x9901).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct AesExtra {
    /// Vendor version: 1 = AE-1 (real CRC-32 stored),
    /// 2 = AE-2 (CRC field zero, HMAC is the integrity check).
    vendor_version: u16,
    /// Key length in bytes: 16/24/32 for strength 1/2/3.
    key_len: usize,
    /// Actual compression method (0 stored, 8 deflate).
    actual_method: u16,
}

/// Find and parse the 0x9901 field in an extra-fields block.
/// `Ok(None)` when the block has no AES field; malformed
/// blocks/fields are `Invalid`, unknown vendor versions
/// `Unsupported`.
fn parse_aes_extra(extra: &[u8]) -> Result<Option<AesExtra>> {
    let mut pos = 0usize;
    while pos + 4 <= extra.len() {
        let id = u16le(extra, pos)?;
        let size = u16le(extra, pos + 2)? as usize;
        let body = extra
            .get(pos + 4..pos + 4 + size)
            .ok_or(ArchiveError::Invalid("truncated zip extra field"))?;
        if id == 0x9901 {
            if size != 7 {
                return Err(ArchiveError::Invalid("malformed WinZip AES extra field"));
            }
            let vendor_version = u16le(body, 0)?;
            if !matches!(vendor_version, 1 | 2) {
                return Err(ArchiveError::Unsupported(
                    "WinZip AES vendor version (only AE-1/AE-2 decrypt)",
                ));
            }
            if &body[2..4] != b"AE" {
                return Err(ArchiveError::Invalid(
                    "WinZip AES extra field with unknown vendor id",
                ));
            }
            let key_len = match body[4] {
                1 => 16,
                2 => 24,
                3 => 32,
                _ => {
                    return Err(ArchiveError::Invalid(
                        "WinZip AES extra field with unknown key strength",
                    ))
                }
            };
            return Ok(Some(AesExtra {
                vendor_version,
                key_len,
                actual_method: u16le(body, 5)?,
            }));
        }
        pos += 4 + size;
    }
    if pos != extra.len() {
        return Err(ArchiveError::Invalid("truncated zip extra field"));
    }
    Ok(None)
}

/// Constant-time-ish equality for verification values and
/// authentication codes (lengths are fixed by the format).
fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn decrypt_winzip_aes(
    entry: &CentralEntry,
    local_extra: &[u8],
    payload: &[u8],
    password: &[u8],
) -> Result<Vec<u8>> {
    // The AES extra field is written to both headers by
    // WinZip/7-Zip/pyzipper; accept either, refuse a
    // disagreement between them rather than guessing.
    let central = parse_aes_extra(&entry.extra)?;
    let local = parse_aes_extra(local_extra)?;
    let aes = match (central, local) {
        (Some(c), Some(l)) if c != l => {
            return Err(ArchiveError::Invalid(
                "WinZip AES extra fields disagree between local and central headers",
            ));
        }
        (Some(c), _) => c,
        (None, Some(l)) => l,
        (None, None) => {
            return Err(ArchiveError::Invalid(
                "WinZip AES entry without an AES extra field (0x9901)",
            ));
        }
    };
    if !matches!(aes.actual_method, 0 | 8) {
        return Err(ArchiveError::Unsupported(
            "WinZip AES entry compression method (only stored/deflate decrypt)",
        ));
    }
    let salt_len = aes.key_len / 2;
    // Payload: salt || password-verification (2) ||
    // ciphertext || authentication code (10).
    let overhead = salt_len + 2 + 10;
    if payload.len() < overhead {
        return Err(ArchiveError::Invalid(
            "WinZip AES entry shorter than its salt/verification/authentication overhead",
        ));
    }
    let (salt, rest) = payload.split_at(salt_len);
    let (stored_pv, rest) = rest.split_at(2);
    let (ciphertext, stored_auth) = rest.split_at(rest.len() - 10);

    // PBKDF2-HMAC-SHA1, 1000 iterations (WinZip AES spec):
    // encryption key || MAC key || password-verification.
    let mut derived =
        foundation::crypto::pbkdf2_hmac_sha1(password, salt, 1000, 2 * aes.key_len + 2);
    let (enc_key, rest) = derived.split_at(aes.key_len);
    let (mac_key, pv) = rest.split_at(aes.key_len);
    if !ct_eq(pv, stored_pv) {
        derived.iter_mut().for_each(|b| *b = 0);
        return Err(ArchiveError::Invalid(
            "wrong password for encrypted zip entry",
        ));
    }
    // Authenticate before decrypting/decompressing anything:
    // HMAC-SHA1 over the ciphertext, truncated to 10 bytes.
    let auth = foundation::crypto::hmac_sha1(mac_key, ciphertext);
    if !ct_eq(&auth[..10], stored_auth) {
        derived.iter_mut().for_each(|b| *b = 0);
        return Err(ArchiveError::Invalid(
            "corrupt WinZip AES entry (authentication code mismatch)",
        ));
    }
    // AES-CTR: counter is a 128-bit little-endian integer
    // starting at 1 (no nonce/IV in the format).
    let cipher =
        foundation::aes::Aes::new(enc_key).ok_or(ArchiveError::Invalid("WinZip AES key length"))?;
    derived.iter_mut().for_each(|b| *b = 0);
    std::hint::black_box(&derived);
    let mut compressed = Vec::with_capacity(ciphertext.len());
    for (i, chunk) in ciphertext.chunks(16).enumerate() {
        let counter = (i as u128 + 1).to_le_bytes();
        let keystream = cipher.encrypt_block(&counter);
        compressed.extend(chunk.iter().zip(keystream.iter()).map(|(c, k)| c ^ k));
    }
    let out = match aes.actual_method {
        0 => compressed,
        8 => inflate_capped(&compressed, entry.uncompressed_size)
            .map_err(|_| ArchiveError::Invalid("corrupt WinZip AES entry (deflate stream)"))?,
        _ => unreachable!("actual method checked above"),
    };
    if out.len() as u64 != entry.uncompressed_size {
        return Err(ArchiveError::Invalid(
            "corrupt WinZip AES entry (size mismatch)",
        ));
    }
    // AE-1 stores a real CRC-32; AE-2 stores zero and relies
    // on the authentication code verified above.
    if aes.vendor_version == 1 && crc32(&out) != entry.crc32 {
        return Err(ArchiveError::Invalid(
            "corrupt WinZip AES entry (CRC-32 mismatch)",
        ));
    }
    Ok(out)
}

#[cfg(any(test, feature = "test-fixtures"))]
pub mod test_fixtures {
    //! Programmatic ZipCrypto/WinZip-AES fixture builders
    //! (tests only — see module docs for why there is no
    //! public writer).
    //! Builds a classic (non-ZIP64) ZIP with traditional
    //! encryption, stored or deflated, with or without a
    //! data descriptor (flag bit 3), from a caller-supplied
    //! 11-byte encryption-header pad so fixtures are
    //! deterministic. Cross-checked against Info-ZIP `zip`
    //! output and Python `zipfile` during development; the
    //! known-vector tests below pin that interop in-tree.

    use super::*;
    use crate::archive::deflate;

    pub struct FixtureEntry<'a> {
        pub name: &'a str,
        pub data: &'a [u8],
        pub compress: bool,
        /// `None` = stored unencrypted in the same archive.
        pub password: Option<&'a [u8]>,
        pub data_descriptor: bool,
        pub header_pad: [u8; 11],
    }

    impl<'a> FixtureEntry<'a> {
        pub fn encrypted(name: &'a str, data: &'a [u8], password: &'a [u8]) -> Self {
            Self {
                name,
                data,
                compress: false,
                password: Some(password),
                data_descriptor: false,
                header_pad: *b"crabby-pad!",
            }
        }
    }

    pub fn build_zip(entries: &[FixtureEntry<'_>]) -> Vec<u8> {
        // Fixed DOS date/time: 2024-01-02 03:04:06.
        let dos_time: u16 = (3 << 11) | (4 << 5) | 3;
        let dos_date: u16 = ((2024 - 1980) << 9) | (1 << 5) | 2;
        let mut out = Vec::new();
        let mut central = Vec::new();
        for e in entries {
            let crc = crc32(e.data);
            let (method, compressed) = if e.compress {
                (8u16, deflate(e.data))
            } else {
                (0u16, e.data.to_vec())
            };
            let mut flags: u16 = 0;
            let payload = match e.password {
                Some(password) => {
                    flags |= 0x0001;
                    if e.data_descriptor {
                        flags |= 0x0008;
                    }
                    let check = if e.data_descriptor {
                        (dos_time >> 8) as u8
                    } else {
                        (crc >> 24) as u8
                    };
                    let mut keys = Keys::new(password);
                    let mut enc = Vec::with_capacity(12 + compressed.len());
                    for &b in e.header_pad.iter().chain(std::iter::once(&check)) {
                        enc.push(keys.encrypt_byte(b));
                    }
                    for &b in &compressed {
                        enc.push(keys.encrypt_byte(b));
                    }
                    keys.scrub();
                    enc
                }
                None => compressed,
            };
            let local_offset = out.len() as u32;
            let (local_crc, local_csize, local_usize) = if e.data_descriptor && e.password.is_some()
            {
                (0, 0, 0)
            } else {
                (crc, payload.len() as u32, e.data.len() as u32)
            };
            out.extend_from_slice(b"PK\x03\x04");
            out.extend_from_slice(&20u16.to_le_bytes()); // version needed
            out.extend_from_slice(&flags.to_le_bytes());
            out.extend_from_slice(&method.to_le_bytes());
            out.extend_from_slice(&dos_time.to_le_bytes());
            out.extend_from_slice(&dos_date.to_le_bytes());
            out.extend_from_slice(&local_crc.to_le_bytes());
            out.extend_from_slice(&local_csize.to_le_bytes());
            out.extend_from_slice(&local_usize.to_le_bytes());
            out.extend_from_slice(&(e.name.len() as u16).to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes()); // extra len
            out.extend_from_slice(e.name.as_bytes());
            out.extend_from_slice(&payload);
            if e.data_descriptor && e.password.is_some() {
                out.extend_from_slice(b"PK\x07\x08");
                out.extend_from_slice(&crc.to_le_bytes());
                out.extend_from_slice(&(payload.len() as u32).to_le_bytes());
                out.extend_from_slice(&(e.data.len() as u32).to_le_bytes());
            }
            central.extend_from_slice(b"PK\x01\x02");
            central.extend_from_slice(&20u16.to_le_bytes()); // version made by
            central.extend_from_slice(&20u16.to_le_bytes()); // version needed
            central.extend_from_slice(&flags.to_le_bytes());
            central.extend_from_slice(&method.to_le_bytes());
            central.extend_from_slice(&dos_time.to_le_bytes());
            central.extend_from_slice(&dos_date.to_le_bytes());
            central.extend_from_slice(&crc.to_le_bytes());
            central.extend_from_slice(&(payload.len() as u32).to_le_bytes());
            central.extend_from_slice(&(e.data.len() as u32).to_le_bytes());
            central.extend_from_slice(&(e.name.len() as u16).to_le_bytes());
            central.extend_from_slice(&0u16.to_le_bytes()); // extra
            central.extend_from_slice(&0u16.to_le_bytes()); // comment
            central.extend_from_slice(&0u16.to_le_bytes()); // disk start
            central.extend_from_slice(&0u16.to_le_bytes()); // internal attrs
            central.extend_from_slice(&0u32.to_le_bytes()); // external attrs
            central.extend_from_slice(&local_offset.to_le_bytes());
            central.extend_from_slice(e.name.as_bytes());
        }
        let cd_offset = out.len() as u32;
        out.extend_from_slice(&central);
        out.extend_from_slice(b"PK\x05\x06");
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&(entries.len() as u16).to_le_bytes());
        out.extend_from_slice(&(entries.len() as u16).to_le_bytes());
        out.extend_from_slice(&(central.len() as u32).to_le_bytes());
        out.extend_from_slice(&cd_offset.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out
    }

    /// One WinZip AES entry for [`build_winzip_aes_zip`]
    /// (tests only, same no-public-writer rule as above).
    /// Deterministic: caller supplies the salt. The pinned
    /// pyzipper/AE-1 hex fixtures in the tests are the
    /// independent interop anchor; this builder exists for
    /// shape variants (strengths, methods, malformed extras)
    /// around them.
    pub struct AesFixtureEntry<'a> {
        pub name: &'a str,
        pub data: &'a [u8],
        pub password: &'a [u8],
        /// 1 = AE-1 (real CRC), 2 = AE-2 (zero CRC).
        pub vendor_version: u16,
        /// 1/2/3 = AES-128/192/256.
        pub strength: u8,
        /// Actual compression method written to the extra
        /// field; the payload is really stored/deflated for
        /// 0/8 and stored bytes otherwise (refusal tests).
        pub actual_method: u16,
        pub salt: &'a [u8],
        /// Write the AES extra field to the local header,
        /// the central header, or both (real tools write
        /// both; the decryptor accepts either).
        pub extra_in_local: bool,
        pub extra_in_central: bool,
    }

    impl<'a> AesFixtureEntry<'a> {
        pub fn new(name: &'a str, data: &'a [u8], password: &'a [u8]) -> Self {
            Self {
                name,
                data,
                password,
                vendor_version: 2,
                strength: 3,
                actual_method: 8,
                salt: b"crabby-salt-16by",
                extra_in_local: true,
                extra_in_central: true,
            }
        }
    }

    pub fn build_winzip_aes_zip(entries: &[AesFixtureEntry<'_>]) -> Vec<u8> {
        let dos_time: u16 = (3 << 11) | (4 << 5) | 3;
        let dos_date: u16 = ((2024 - 1980) << 9) | (1 << 5) | 2;
        let mut out = Vec::new();
        let mut central = Vec::new();
        for e in entries {
            let key_len = match e.strength {
                1 => 16,
                2 => 24,
                _ => 32,
            };
            assert_eq!(e.salt.len(), key_len / 2, "salt length for strength");
            let compressed = if e.actual_method == 8 {
                deflate(e.data)
            } else {
                e.data.to_vec()
            };
            let derived =
                foundation::crypto::pbkdf2_hmac_sha1(e.password, e.salt, 1000, 2 * key_len + 2);
            let (enc_key, rest) = derived.split_at(key_len);
            let (mac_key, pv) = rest.split_at(key_len);
            let cipher = foundation::aes::Aes::new(enc_key).expect("key length");
            let mut ciphertext = Vec::with_capacity(compressed.len());
            for (i, chunk) in compressed.chunks(16).enumerate() {
                let keystream = cipher.encrypt_block(&(i as u128 + 1).to_le_bytes());
                ciphertext.extend(chunk.iter().zip(keystream.iter()).map(|(c, k)| c ^ k));
            }
            let auth = foundation::crypto::hmac_sha1(mac_key, &ciphertext);
            let mut payload = Vec::new();
            payload.extend_from_slice(e.salt);
            payload.extend_from_slice(pv);
            payload.extend_from_slice(&ciphertext);
            payload.extend_from_slice(&auth[..10]);

            let mut extra = Vec::new();
            extra.extend_from_slice(&0x9901u16.to_le_bytes());
            extra.extend_from_slice(&7u16.to_le_bytes());
            extra.extend_from_slice(&e.vendor_version.to_le_bytes());
            extra.extend_from_slice(b"AE");
            extra.push(e.strength);
            extra.extend_from_slice(&e.actual_method.to_le_bytes());
            let local_extra: &[u8] = if e.extra_in_local { &extra } else { &[] };
            let central_extra: &[u8] = if e.extra_in_central { &extra } else { &[] };
            let crc = if e.vendor_version == 1 {
                crc32(e.data)
            } else {
                0
            };
            let local_offset = out.len() as u32;
            out.extend_from_slice(b"PK\x03\x04");
            out.extend_from_slice(&51u16.to_le_bytes()); // version needed (AES)
            out.extend_from_slice(&0x0001u16.to_le_bytes()); // flags: encrypted
            out.extend_from_slice(&99u16.to_le_bytes()); // method: WinZip AES
            out.extend_from_slice(&dos_time.to_le_bytes());
            out.extend_from_slice(&dos_date.to_le_bytes());
            out.extend_from_slice(&crc.to_le_bytes());
            out.extend_from_slice(&(payload.len() as u32).to_le_bytes());
            out.extend_from_slice(&(e.data.len() as u32).to_le_bytes());
            out.extend_from_slice(&(e.name.len() as u16).to_le_bytes());
            out.extend_from_slice(&(local_extra.len() as u16).to_le_bytes());
            out.extend_from_slice(e.name.as_bytes());
            out.extend_from_slice(local_extra);
            out.extend_from_slice(&payload);

            central.extend_from_slice(b"PK\x01\x02");
            central.extend_from_slice(&51u16.to_le_bytes()); // version made by
            central.extend_from_slice(&51u16.to_le_bytes()); // version needed
            central.extend_from_slice(&0x0001u16.to_le_bytes());
            central.extend_from_slice(&99u16.to_le_bytes());
            central.extend_from_slice(&dos_time.to_le_bytes());
            central.extend_from_slice(&dos_date.to_le_bytes());
            central.extend_from_slice(&crc.to_le_bytes());
            central.extend_from_slice(&(payload.len() as u32).to_le_bytes());
            central.extend_from_slice(&(e.data.len() as u32).to_le_bytes());
            central.extend_from_slice(&(e.name.len() as u16).to_le_bytes());
            central.extend_from_slice(&(central_extra.len() as u16).to_le_bytes());
            central.extend_from_slice(&0u16.to_le_bytes()); // comment
            central.extend_from_slice(&0u16.to_le_bytes()); // disk start
            central.extend_from_slice(&0u16.to_le_bytes()); // internal attrs
            central.extend_from_slice(&0u32.to_le_bytes()); // external attrs
            central.extend_from_slice(&local_offset.to_le_bytes());
            central.extend_from_slice(e.name.as_bytes());
            central.extend_from_slice(central_extra);
        }
        let cd_offset = out.len() as u32;
        out.extend_from_slice(&central);
        out.extend_from_slice(b"PK\x05\x06");
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&(entries.len() as u16).to_le_bytes());
        out.extend_from_slice(&(entries.len() as u16).to_le_bytes());
        out.extend_from_slice(&(central.len() as u32).to_le_bytes());
        out.extend_from_slice(&cd_offset.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out
    }
}

#[cfg(test)]
mod tests {
    use super::test_fixtures::{build_zip, FixtureEntry};
    use super::*;

    use foundation::text::unhex;

    // Known vectors generated 2026-12-16 with Info-ZIP
    // `zip -X -P crabby-test-password` (traditional
    // encryption, data-descriptor flag set), file mtime
    // 2024-01-02 03:04:06 UTC, and verified readable by
    // Python `zipfile` and `unzip -P` before being pinned
    // here as hex. Plaintexts are stated in each test.
    const INFOZIP_STORED_HEX: &str = "504b03040a0009000000831822585087c1ad280000001c0000000a00000073746f7265642e747874e3e457d16fee93e68b39ed0a0abdbdc572eb1f9f70955b15cffc08d5a7a3d295649bf7fd6bb4f66d504b07085087c1ad280000001c000000504b01021e030a0009000000831822585087c1ad280000001c0000000a0000000000000000000000b0810000000073746f7265642e747874504b0506000000000100010038000000600000000000";
    const INFOZIP_DEFLATED_HEX: &str = "504b030414000b00080083182258da660daf4a000000b9060000070000006269672e747874fa98eb150bd4e865ad06dc596c5ee893518b4c0e642ac5aa0d70f1f98da0dfc17b355ca333bd5dd0c5295442a7c81cd81c1511995f68d09c99d3eb681526b84f9286daa292a152fb9d64504b0708da660daf4a000000b9060000504b01021e0314000b00080083182258da660daf4a000000b9060000070000000000000001000000b081000000006269672e747874504b05060000000001000100350000007f0000000000";

    #[test]
    fn infozip_known_vectors_decrypt() {
        let stored = unhex(INFOZIP_STORED_HEX);
        assert_eq!(
            zip_entry_encryption(&stored, 0).unwrap(),
            ZipEncryption::Traditional
        );
        assert_eq!(
            decrypt_zip_entry(&stored, 0, b"crabby-test-password").unwrap(),
            b"stored entry contents 12345\n"
        );
        let deflated = unhex(INFOZIP_DEFLATED_HEX);
        assert_eq!(
            decrypt_zip_entry(&deflated, 0, b"crabby-test-password").unwrap(),
            ("CrabbyFiles archive decryption round trip. ".repeat(40) + "\n").into_bytes()
        );
        for zip in [&stored, &deflated] {
            let err = decrypt_zip_entry(zip, 0, b"wrong-password").unwrap_err();
            assert!(err.to_string().contains("wrong password"), "{err}");
        }
    }

    #[test]
    fn programmatic_round_trip_stored_and_deflated() {
        let big: Vec<u8> = (0..200_000u32).map(|i| (i % 251) as u8).collect();
        let text = b"deflate me, traditionally ".repeat(400);
        let zip = build_zip(&[
            FixtureEntry::encrypted("stored.bin", &big, b"hunter2"),
            FixtureEntry {
                compress: true,
                ..FixtureEntry::encrypted("text.txt", &text, b"hunter2")
            },
            FixtureEntry {
                compress: true,
                data_descriptor: true,
                ..FixtureEntry::encrypted("dd.txt", &text, b"other-password")
            },
            FixtureEntry::encrypted("empty.txt", b"", b"hunter2"),
        ]);
        assert_eq!(decrypt_zip_entry(&zip, 0, b"hunter2").unwrap(), big);
        assert_eq!(decrypt_zip_entry(&zip, 1, b"hunter2").unwrap(), text);
        assert_eq!(decrypt_zip_entry(&zip, 2, b"other-password").unwrap(), text);
        assert_eq!(decrypt_zip_entry(&zip, 3, b"hunter2").unwrap(), b"");
        // Per-entry passwords: the other entry's password fails.
        assert!(decrypt_zip_entry(&zip, 0, b"other-password").is_err());
        assert!(decrypt_zip_entry(&zip, 2, b"hunter2").is_err());
    }

    #[test]
    fn wrong_password_never_succeeds_even_past_check_byte() {
        // Find a wrong password whose check byte passes by
        // chance (expected ~1 in 256) using the raw key
        // schedule, then prove the full decryptor still
        // refuses it via size/CRC instead of returning garbage.
        let data = b"check byte false positives must not leak plaintext";
        let zip = build_zip(&[FixtureEntry::encrypted("a.txt", data, b"right")]);
        let entry = &central_entries(&zip).unwrap()[0];
        let payload_start = 30 + "a.txt".len();
        let payload = &zip[payload_start..payload_start + entry.compressed_size as usize];
        let mut false_positive = None;
        for i in 0..100_000u32 {
            let candidate = format!("wrong-{i}");
            let mut keys = Keys::new(candidate.as_bytes());
            let mut header = [0u8; 12];
            for (slot, &c) in header.iter_mut().zip(payload.iter()) {
                *slot = keys.decrypt_byte(c);
            }
            if header[11] == entry.check_byte() {
                false_positive = Some(candidate);
                break;
            }
        }
        let candidate = false_positive.expect("a check-byte false positive within 100k tries");
        let err = decrypt_zip_entry(&zip, 0, candidate.as_bytes()).unwrap_err();
        assert!(
            err.to_string().contains("wrong password or corrupt"),
            "{err}"
        );
    }

    #[test]
    fn raw_byte_and_empty_passwords() {
        let zip = build_zip(&[
            FixtureEntry::encrypted("a.bin", b"raw bytes", &[0xFF, 0x00, 0xFE, 0x80]),
            FixtureEntry::encrypted("b.bin", b"empty password", b""),
        ]);
        assert_eq!(
            decrypt_zip_entry(&zip, 0, &[0xFF, 0x00, 0xFE, 0x80]).unwrap(),
            b"raw bytes"
        );
        assert_eq!(decrypt_zip_entry(&zip, 1, b"").unwrap(), b"empty password");
        assert!(decrypt_zip_entry(&zip, 1, b"not-empty").is_err());
    }

    #[test]
    fn refusals_are_specific() {
        // Unencrypted entry: caller error, not a decryption.
        let plain = build_zip(&[FixtureEntry {
            password: None,
            ..FixtureEntry::encrypted("a.txt", b"plain", b"pw")
        }]);
        assert_eq!(
            zip_entry_encryption(&plain, 0).unwrap(),
            ZipEncryption::None
        );
        assert!(decrypt_zip_entry(&plain, 0, b"pw")
            .unwrap_err()
            .to_string()
            .contains("not encrypted"));

        // Method 99 without an AES extra field is malformed
        // WinZip AES (real AES entries decrypt; see the
        // known-vector tests), not a supported entry.
        let mut aes = build_zip(&[FixtureEntry::encrypted("a.txt", b"secret", b"pw")]);
        aes[8..10].copy_from_slice(&99u16.to_le_bytes());
        let cd = aes.windows(4).position(|w| w == b"PK\x01\x02").unwrap();
        aes[cd + 10..cd + 12].copy_from_slice(&99u16.to_le_bytes());
        assert_eq!(
            zip_entry_encryption(&aes, 0).unwrap(),
            ZipEncryption::WinZipAes
        );
        let err = decrypt_zip_entry(&aes, 0, b"pw").unwrap_err();
        assert!(err.to_string().contains("AES extra field"), "{err}");

        // Strong-encryption flag bit 6.
        let mut strong = build_zip(&[FixtureEntry::encrypted("a.txt", b"secret", b"pw")]);
        let cd = strong.windows(4).position(|w| w == b"PK\x01\x02").unwrap();
        strong[cd + 8] |= 0x40;
        assert_eq!(
            zip_entry_encryption(&strong, 0).unwrap(),
            ZipEncryption::Strong
        );
        assert!(decrypt_zip_entry(&strong, 0, b"pw")
            .unwrap_err()
            .to_string()
            .contains("strong-encryption"));

        // Encrypted bzip2-method entry: method refused.
        let mut bz = build_zip(&[FixtureEntry::encrypted("a.txt", b"secret", b"pw")]);
        let cd = bz.windows(4).position(|w| w == b"PK\x01\x02").unwrap();
        bz[cd + 10..cd + 12].copy_from_slice(&12u16.to_le_bytes());
        assert!(decrypt_zip_entry(&bz, 0, b"pw")
            .unwrap_err()
            .to_string()
            .contains("only stored/deflate"));

        // Truncated payload and bad index.
        let zip = build_zip(&[FixtureEntry::encrypted("a.txt", b"secret data here", b"pw")]);
        assert!(decrypt_zip_entry(&zip[..zip.len() - 30], 0, b"pw").is_err());
        assert!(decrypt_zip_entry(&zip, 7, b"pw").is_err());
        assert!(zip_entry_encryption(&zip, 7).is_err());
    }

    // Known vectors generated 2026-12-16 with pyzipper 0.4.0
    // (independent WinZip AES implementation over
    // pycryptodomex), password "crabby-test-password",
    // plaintext "WinZip AES interop contents 12345\n" x4.
    // pyzipper writes AE-2 (vendor version 2, zero CRC).
    const PYZIPPER_AE2_128_STORED_HEX: &str = "504b030414000100630070ad905d000000009c0000008800000007000b006165732e7478740199070002004145010000a758319b97d9563c09bdf1be0cbf73d52bf9aeea12c924e711dd755212847fde89128973ec40b4c81c423fa9f0de6ea51ef2fc831b9bb808ac80b70f7baa216c4d4b7957f4cebe319f014a7547de426dd02513615f98f66584ad10c64c827011e25f4f90c385ff7d52094e802f8ad2a66f2e5502436d2b1bd75b937ce7235213bc65bdfeac4802e0a41a2665c5ad1629d71981588aa21d430f21dde7504b0102140314000100630070ad905d000000009c0000008800000007000b0000000000000000008001000000006165732e7478740199070002004145010000504b0506000000000100010040000000cc0000000000";
    const PYZIPPER_AE2_192_DEFLATED_HEX: &str = "504b030414000100630070ad905d000000003e0000008800000007000b006165732e7478740199070002004145020800f3b999e268b07e24ea836ab0f2cf202b9f63c108d46c7a0196d829c18b24874bdd57b7b5b1a3b016fa65a642746cde2677a39d22cef6b3a5bb15c3fb2213504b0102140314000100630070ad905d000000003e0000008800000007000b0000000000000000008001000000006165732e7478740199070002004145020800504b05060000000001000100400000006e0000000000";
    const PYZIPPER_AE2_256_DEFLATED_HEX: &str = "504b030414000100630070ad905d00000000420000008800000007000b006165732e7478740199070002004145030800ac1ff948b27bbd725157ba719ec92136df6e6a214fabe3c60bef6d3d1269633dc5c6df6a8c614b07e597e6dea383668b300fe86d1c717a8cd16e38a2a8cac5b38ba3504b0102140314000100630070ad905d00000000420000008800000007000b0000000000000000008001000000006165732e7478740199070002004145030800504b0506000000000100010040000000720000000000";
    // AE-1 (vendor version 1, real CRC-32, AES-256, deflate)
    // constructed independently from the WinZip AES spec with
    // Python hashlib.pbkdf2_hmac + pycryptodomex AES-CTR
    // (fixed salt 00..0f), same password, plaintext
    // "AE-1 keeps a real CRC-32 in the header. " x6, and
    // verified readable by pyzipper before being pinned here.
    const AE1_256_DEFLATED_HEX: &str = "504b030433000100630000002100374c9e5e49000000f000000007000b006165312e7478740199070001004145030800000102030405060708090a0b0c0d0e0f0188315394366a0f9325aec20826532228e4305a21495b7446deb2a3072e9cff20a0778ab6997d3286b131a6c67e67fed27fabd4a4e545b1e7504b0102330033000100630000002100374c9e5e49000000f000000007000b0000000000000000000000000000006165312e7478740199070001004145030800504b0506000000000100010040000000790000000000";

    #[test]
    fn winzip_aes_known_vectors_decrypt() {
        let plain = b"WinZip AES interop contents 12345\n".repeat(4);
        for hex in [
            PYZIPPER_AE2_128_STORED_HEX,
            PYZIPPER_AE2_192_DEFLATED_HEX,
            PYZIPPER_AE2_256_DEFLATED_HEX,
        ] {
            let zip = unhex(hex);
            assert_eq!(
                zip_entry_encryption(&zip, 0).unwrap(),
                ZipEncryption::WinZipAes
            );
            assert_eq!(
                decrypt_zip_entry(&zip, 0, b"crabby-test-password").unwrap(),
                plain
            );
            let err = decrypt_zip_entry(&zip, 0, b"wrong-password").unwrap_err();
            assert!(err.to_string().contains("wrong password"), "{err}");
        }
        let ae1 = unhex(AE1_256_DEFLATED_HEX);
        assert_eq!(
            decrypt_zip_entry(&ae1, 0, b"crabby-test-password").unwrap(),
            b"AE-1 keeps a real CRC-32 in the header. ".repeat(6)
        );
        assert!(decrypt_zip_entry(&ae1, 0, b"wrong-password").is_err());
    }

    #[test]
    fn winzip_aes_tampering_fails_authentication() {
        use super::test_fixtures::{build_winzip_aes_zip, AesFixtureEntry};
        let zip = build_winzip_aes_zip(&[AesFixtureEntry::new(
            "a.txt",
            b"authenticated contents, do not tamper",
            b"pw",
        )]);
        assert_eq!(
            decrypt_zip_entry(&zip, 0, b"pw").unwrap(),
            b"authenticated contents, do not tamper"
        );
        // Payload layout: local header 30 + name 5 + extra 11,
        // then salt 16 + verification 2 + ciphertext + auth 10.
        let payload_start = 30 + 5 + 11;
        // Flip a ciphertext byte: HMAC must catch it before
        // any plaintext is returned.
        let mut tampered = zip.clone();
        tampered[payload_start + 16 + 2 + 3] ^= 0xFF;
        let err = decrypt_zip_entry(&tampered, 0, b"pw").unwrap_err();
        assert!(err.to_string().contains("authentication code"), "{err}");
        // Flip an authentication-code byte (last payload byte).
        let entry = &central_entries(&zip).unwrap()[0];
        let mut tampered = zip.clone();
        tampered[payload_start + entry.compressed_size as usize - 1] ^= 0xFF;
        let err = decrypt_zip_entry(&tampered, 0, b"pw").unwrap_err();
        assert!(err.to_string().contains("authentication code"), "{err}");
        // Flip a salt byte: key derivation changes, so the
        // password-verification value no longer matches.
        let mut tampered = zip;
        tampered[payload_start] ^= 0xFF;
        let err = decrypt_zip_entry(&tampered, 0, b"pw").unwrap_err();
        assert!(err.to_string().contains("wrong password"), "{err}");
    }

    #[test]
    fn winzip_aes_ae1_crc_checked_ae2_crc_ignored() {
        use super::test_fixtures::{build_winzip_aes_zip, AesFixtureEntry};
        // AE-1: corrupting the stored CRC-32 (local + central)
        // must fail even though the HMAC still verifies.
        let mut ae1 = build_winzip_aes_zip(&[AesFixtureEntry {
            vendor_version: 1,
            ..AesFixtureEntry::new("a.txt", b"crc protected", b"pw")
        }]);
        assert_eq!(decrypt_zip_entry(&ae1, 0, b"pw").unwrap(), b"crc protected");
        ae1[14] ^= 0xFF; // local CRC
        let cd = ae1.windows(4).position(|w| w == b"PK\x01\x02").unwrap();
        ae1[cd + 16] ^= 0xFF; // central CRC
        let err = decrypt_zip_entry(&ae1, 0, b"pw").unwrap_err();
        assert!(err.to_string().contains("CRC-32"), "{err}");

        // AE-2: CRC field is zero by spec and not consulted;
        // a nonzero value there does not block decryption
        // (the HMAC is the integrity check).
        let mut ae2 =
            build_winzip_aes_zip(&[AesFixtureEntry::new("a.txt", b"hmac protected", b"pw")]);
        let cd = ae2.windows(4).position(|w| w == b"PK\x01\x02").unwrap();
        ae2[cd + 16..cd + 20].copy_from_slice(&0xDEAD_BEEFu32.to_le_bytes());
        assert_eq!(
            decrypt_zip_entry(&ae2, 0, b"pw").unwrap(),
            b"hmac protected"
        );
    }

    #[test]
    fn winzip_aes_shape_variants_and_refusals() {
        use super::test_fixtures::{build_winzip_aes_zip, AesFixtureEntry};
        // All strengths, stored + deflated, empty entry,
        // extra field in only one header.
        let big: Vec<u8> = (0..50_000u32).map(|i| (i % 251) as u8).collect();
        let zip = build_winzip_aes_zip(&[
            AesFixtureEntry {
                strength: 1,
                actual_method: 0,
                salt: b"salty-8!",
                ..AesFixtureEntry::new("s128.bin", &big, b"pw")
            },
            AesFixtureEntry {
                strength: 2,
                salt: b"salty-12byte",
                extra_in_central: false,
                ..AesFixtureEntry::new("s192.txt", b"local extra only", b"pw")
            },
            AesFixtureEntry {
                extra_in_local: false,
                ..AesFixtureEntry::new("s256.txt", b"central extra only", b"other")
            },
            AesFixtureEntry::new("empty.txt", b"", b"pw"),
        ]);
        assert_eq!(decrypt_zip_entry(&zip, 0, b"pw").unwrap(), big);
        assert_eq!(
            decrypt_zip_entry(&zip, 1, b"pw").unwrap(),
            b"local extra only"
        );
        assert_eq!(
            decrypt_zip_entry(&zip, 2, b"other").unwrap(),
            b"central extra only"
        );
        assert_eq!(decrypt_zip_entry(&zip, 3, b"pw").unwrap(), b"");
        assert!(decrypt_zip_entry(&zip, 2, b"pw").is_err());

        // Actual method bzip2 (12): refused, not guessed.
        let bz = build_winzip_aes_zip(&[AesFixtureEntry {
            actual_method: 12,
            ..AesFixtureEntry::new("a.txt", b"secret", b"pw")
        }]);
        let err = decrypt_zip_entry(&bz, 0, b"pw").unwrap_err();
        assert!(matches!(err, ArchiveError::Unsupported(_)), "{err}");
        assert!(err.to_string().contains("only stored/deflate"), "{err}");

        // No AES extra field anywhere: malformed, Invalid.
        let no_extra = build_winzip_aes_zip(&[AesFixtureEntry {
            extra_in_local: false,
            extra_in_central: false,
            ..AesFixtureEntry::new("a.txt", b"secret", b"pw")
        }]);
        let err = decrypt_zip_entry(&no_extra, 0, b"pw").unwrap_err();
        assert!(
            err.to_string().contains("without an AES extra field"),
            "{err}"
        );

        // Unknown vendor version: Unsupported.
        let v3 = build_winzip_aes_zip(&[AesFixtureEntry {
            vendor_version: 3,
            ..AesFixtureEntry::new("a.txt", b"secret", b"pw")
        }]);
        let err = decrypt_zip_entry(&v3, 0, b"pw").unwrap_err();
        assert!(matches!(err, ArchiveError::Unsupported(_)), "{err}");
        assert!(err.to_string().contains("vendor version"), "{err}");

        // Local/central extras disagreeing (strength byte in
        // the central extra): Invalid, never a guess.
        let mut disagree = build_winzip_aes_zip(&[AesFixtureEntry::new("a.txt", b"secret", b"pw")]);
        let cd = disagree
            .windows(4)
            .position(|w| w == b"PK\x01\x02")
            .unwrap();
        // Central extra starts after 46-byte header + name;
        // strength is body byte 4 (after id/size/version/id).
        disagree[cd + 46 + 5 + 4 + 4] = 1;
        let err = decrypt_zip_entry(&disagree, 0, b"pw").unwrap_err();
        assert!(err.to_string().contains("disagree"), "{err}");
    }

    #[test]
    fn corrupt_ciphertext_fails_crc_not_succeeds() {
        let mut zip = build_zip(&[FixtureEntry::encrypted(
            "a.txt",
            b"integrity of decrypted bytes matters",
            b"pw",
        )]);
        // Flip a ciphertext byte past the encryption header.
        let pos = 30 + "a.txt".len() + 20;
        zip[pos] ^= 0xFF;
        let err = decrypt_zip_entry(&zip, 0, b"pw").unwrap_err();
        assert!(err.to_string().contains("corrupt"), "{err}");
    }

    #[test]
    fn chief0741_central_entries_lying_cd_size_still_parses() {
        // One physical central entry; EOCD declares a huge
        // cd_size. The reservation is bounded by the file
        // itself, and parsing is unchanged.
        let mut data = Vec::new();
        let mut central = vec![0u8; 46];
        central[0..4].copy_from_slice(b"PK\x01\x02");
        data.extend_from_slice(&central);
        let cd_offset = 0u32;
        let mut eocd = vec![0u8; 22];
        eocd[0..4].copy_from_slice(b"PK\x05\x06");
        eocd[8..10].copy_from_slice(&1u16.to_le_bytes());
        eocd[10..12].copy_from_slice(&1u16.to_le_bytes());
        eocd[12..16].copy_from_slice(&3_000_000u32.to_le_bytes());
        eocd[16..20].copy_from_slice(&cd_offset.to_le_bytes());
        data.extend_from_slice(&eocd);
        let entries = central_entries(&data).unwrap();
        assert_eq!(entries.len(), 1);
    }
}
