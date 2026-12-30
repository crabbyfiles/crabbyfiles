//! SHA-256 (FIPS 180-4) for file hashing: duplicate detection,
//! nearby-share file digests, update-manifest checks, xz checks.
//!
//! Delegates to [`foundation::crypto`] (RustCrypto `sha2` since the
//! ADR 0002 crypto migration); this module previously carried a
//! second hand-rolled copy, now removed so there is exactly one
//! production SHA-256 path. Our reference implementation remains
//! in `foundation::crypto::reference` for dual-run tests.

use std::io::{self, Read};
use std::path::Path;

/// Streaming SHA-256 hasher.
#[derive(Clone, Default)]
pub struct Sha256(foundation::crypto::Sha256);

impl Sha256 {
    pub fn new() -> Sha256 {
        Sha256(foundation::crypto::Sha256::new())
    }

    pub fn update(&mut self, data: &[u8]) {
        self.0.update(data);
    }

    pub fn finalize(self) -> [u8; 32] {
        self.0.finalize()
    }
}

pub fn sha256(data: &[u8]) -> [u8; 32] {
    foundation::crypto::sha256(data)
}

pub fn to_hex(bytes: &[u8]) -> String {
    foundation::text::hex_encode(bytes)
}

pub fn sha256_hex(data: &[u8]) -> String {
    to_hex(&sha256(data))
}

/// Hash a file by streaming it in 64 KiB chunks. The open is
/// single, non-blocking, and regular-only: a FIFO/device
/// swapped in after a caller's stat refuses promptly instead
/// of hanging the hash; a symlink to a regular file hashes.
pub fn hash_file(path: &Path) -> io::Result<[u8; 32]> {
    let mut file = foundation::fs::open_regular_nonblocking(path, true)?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hasher.finalize())
}

/// Hash a file streaming with progress + cancellation, for
/// worker-thread callers (dialogs) that must report bytes hashed
/// and stop promptly. `progress(done, total)` is called after
/// each 256 KiB chunk (`total` is the size at open, 0 when the
/// metadata is unavailable; a file that grows mid-hash simply
/// reports `done > total`). Returning `false` cancels: the result
/// is `Ok(None)` and no digest is produced, so a cancelled stamp
/// can never write a partial hash.
pub fn hash_file_progress(
    path: &Path,
    progress: &mut dyn FnMut(u64, u64) -> bool,
) -> io::Result<Option<[u8; 32]>> {
    let mut file = foundation::fs::open_regular_nonblocking(path, true)?;
    let total = file.metadata().map(|m| m.len()).unwrap_or(0);
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; 256 * 1024];
    let mut done: u64 = 0;
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
        done += n as u64;
        if !progress(done, total) {
            return Ok(None);
        }
    }
    // One terminal call so empty files still report 0/0 -> done.
    if !progress(done, total) {
        return Ok(None);
    }
    Ok(Some(hasher.finalize()))
}

/// Hash a file streaming, refusing once more than `cap` bytes
/// have been read (the file may grow between a size check and
/// the hash). Returns the digest and the exact byte count
/// hashed, or `None` when the cap was exceeded.
pub fn hash_file_capped(path: &Path, cap: u64) -> io::Result<Option<([u8; 32], u64)>> {
    let mut file = foundation::fs::open_regular_nonblocking(path, true)?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    let mut total: u64 = 0;
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        total = total.saturating_add(n as u64);
        if total > cap {
            return Ok(None);
        }
        hasher.update(&buf[..n]);
    }
    Ok(Some((hasher.finalize(), total)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::entry::testutil::TempDir;

    #[test]
    fn known_vectors() {
        assert_eq!(
            sha256_hex(b""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(
            sha256_hex(b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"),
            "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
        );
        // One million 'a' (FIPS example) — exercises multi-block streaming.
        let mut h = Sha256::new();
        for _ in 0..1000 {
            h.update(&[b'a'; 1000]);
        }
        assert_eq!(
            to_hex(&h.finalize()),
            "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0"
        );
    }

    #[test]
    fn chunked_updates_match_one_shot() {
        let data: Vec<u8> = (0..10_000u32).map(|i| (i % 251) as u8).collect();
        let one_shot = sha256(&data);
        for chunk in [1usize, 63, 64, 65, 1000] {
            let mut h = Sha256::new();
            for part in data.chunks(chunk) {
                h.update(part);
            }
            assert_eq!(h.finalize(), one_shot, "chunk size {chunk}");
        }
    }

    #[test]
    fn hash_file_matches_memory() {
        let dir = TempDir::new("hash");
        let path = dir.write("data.bin", b"hello crabby");
        assert_eq!(hash_file(&path).unwrap(), sha256(b"hello crabby"));
    }

    #[test]
    fn hash_file_progress_reports_and_cancels() {
        let dir = TempDir::new("hash-progress");
        let data = vec![7u8; 600 * 1024];
        let path = dir.write("big.bin", &data);
        let mut seen: Vec<(u64, u64)> = Vec::new();
        let digest = hash_file_progress(&path, &mut |done, total| {
            seen.push((done, total));
            true
        })
        .unwrap()
        .expect("not cancelled");
        assert_eq!(digest, sha256(&data));
        assert!(seen.len() >= 3, "chunked progress: {seen:?}");
        assert_eq!(
            *seen.last().unwrap(),
            (data.len() as u64, data.len() as u64)
        );
        assert!(seen.windows(2).all(|w| w[0].0 <= w[1].0), "monotonic");
        // Cancel on the first chunk: no digest, promptly.
        let mut calls = 0;
        let cancelled = hash_file_progress(&path, &mut |_, _| {
            calls += 1;
            false
        })
        .unwrap();
        assert_eq!(cancelled, None);
        assert_eq!(calls, 1);
        // Empty file still gets a terminal progress call.
        let empty = dir.write("empty.bin", b"");
        let mut seen = Vec::new();
        assert_eq!(
            hash_file_progress(&empty, &mut |d, t| {
                seen.push((d, t));
                true
            })
            .unwrap(),
            Some(sha256(b""))
        );
        assert_eq!(seen, [(0, 0)]);
    }

    #[test]
    fn dual_run_vs_reference() {
        // Crate-backed production path vs our reference SHA-256.
        for len in [0usize, 1, 55, 56, 64, 65, 1000, 65537] {
            let data: Vec<u8> = (0..len).map(|i| (i % 251) as u8).collect();
            assert_eq!(
                sha256(&data),
                foundation::crypto::reference::sha256(&data),
                "len {len}"
            );
        }
    }
}
