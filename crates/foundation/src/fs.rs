//! Shared filesystem open helpers.
//!
//! One owner for the regular-file open posture every loader
//! shares (Store, Office, core, agent, wm, search, TLS roots),
//! so the symlink/FIFO refusal cannot drift between per-crate
//! copies. The failure this closes: a loader stats a path,
//! sees a small regular file, then opens it with a blocking
//! `File::open` / `fs::read` — between check and open the path
//! can be swapped for a FIFO (the open hangs waiting for a
//! writer), a device, or a symlink to either. Checking
//! metadata first does not help; the inode checked is not the
//! inode read. These helpers make check and open one
//! operation: `O_NONBLOCK` on Unix, the regular-file check on
//! the opened handle, and optionally `O_NOFOLLOW`.

/// Open an existing file without following a final symlink and
/// without blocking on a FIFO/device swapped in after a loader's
/// metadata check. The regular-file check is on the opened
/// handle, so the inode checked is the inode read; loaders keep
/// their own `take(cap + 1)` bound and error vocabulary.
///
/// Hard links are deliberately *not* refused here (chief 0641
/// posture decision): a crash between the hard-link and
/// temp-unlink in an atomic no-replace write legitimately leaves
/// a recovery journal at link count 2, and refusing it would
/// block the recovery it exists for; user-named
/// artifacts/manifests may likewise be hardlinked from a
/// content-addressed cache and are trusted only after size +
/// SHA-256 / signature verification, never by path. Places
/// where a hard link is an escape from a contained tree refuse
/// it at that call site instead.
pub fn open_regular_nofollow(path: &std::path::Path) -> std::io::Result<std::fs::File> {
    #[cfg(not(unix))]
    match std::fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_symlink() || !meta.is_file() => {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "not a regular non-symlink file; refusing",
            ));
        }
        Ok(_) => {}
        Err(e) => return Err(e),
    }
    let mut options = std::fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        #[cfg(any(
            target_os = "macos",
            target_os = "freebsd",
            target_os = "netbsd",
            target_os = "openbsd",
            target_os = "dragonfly"
        ))]
        options.custom_flags(0x0100 | 0x0004); // O_NOFOLLOW | O_NONBLOCK (BSD)
        #[cfg(not(any(
            target_os = "macos",
            target_os = "freebsd",
            target_os = "netbsd",
            target_os = "openbsd",
            target_os = "dragonfly"
        )))]
        options.custom_flags(0o400_000 | 0o4_000); // O_NOFOLLOW | O_NONBLOCK (Linux)
    }
    let file = options.open(path)?;
    match file.metadata() {
        Ok(meta) if meta.is_file() => Ok(file),
        _ => Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "not a regular file (FIFO/device/directory refused)",
        )),
    }
}

/// Follow-symlinks twin of [`open_regular_nofollow`] for
/// paths where a link to a regular file is legitimate
/// (dotfile-style config, `/etc/ssl` bundle links, user-named
/// files): a symlink to a regular file loads, while a FIFO,
/// device, or symlink to either refuses promptly instead of
/// hanging the open. `follow_symlinks: false` is exactly
/// [`open_regular_nofollow`].
pub fn open_regular_nonblocking(
    path: &std::path::Path,
    follow_symlinks: bool,
) -> std::io::Result<std::fs::File> {
    if !follow_symlinks {
        return open_regular_nofollow(path);
    }
    let mut options = std::fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        #[cfg(any(
            target_os = "macos",
            target_os = "freebsd",
            target_os = "netbsd",
            target_os = "openbsd",
            target_os = "dragonfly"
        ))]
        options.custom_flags(0x0004); // O_NONBLOCK (BSD)
        #[cfg(not(any(
            target_os = "macos",
            target_os = "freebsd",
            target_os = "netbsd",
            target_os = "openbsd",
            target_os = "dragonfly"
        )))]
        options.custom_flags(0o4_000); // O_NONBLOCK (Linux)
    }
    let file = options.open(path)?;
    match file.metadata() {
        Ok(meta) if meta.is_file() => Ok(file),
        _ => Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "not a regular file (FIFO/device/directory refused)",
        )),
    }
}

/// Read at most `cap` bytes of the regular file at `path`
/// through [`open_regular_nonblocking`]. `Ok(None)` means the
/// file held more than `cap` bytes, refused from bytes
/// actually read (`take(cap + 1)`) so a file that grows past
/// its stat size is still caught and never slurped whole;
/// open/read failures propagate so callers keep their own
/// error vocabulary and missing-file handling.
pub fn read_bytes_bounded(
    path: &std::path::Path,
    cap: u64,
    follow_symlinks: bool,
) -> std::io::Result<Option<Vec<u8>>> {
    use std::io::Read;
    let mut file = open_regular_nonblocking(path, follow_symlinks)?;
    let mut buf = Vec::new();
    file.by_ref()
        .take(cap.saturating_add(1))
        .read_to_end(&mut buf)?;
    if buf.len() as u64 > cap {
        return Ok(None);
    }
    Ok(Some(buf))
}

/// Drain a pipe on a thread, keeping at most `cap` bytes and
/// reporting whether more arrived. Keeps draining past the cap
/// so a spewing child never blocks on a full pipe.
pub fn drain_capped<R: std::io::Read + Send + 'static>(
    mut pipe: R,
    cap: usize,
) -> std::sync::mpsc::Receiver<(Vec<u8>, bool)> {
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let mut kept = Vec::new();
        let mut truncated = false;
        let mut chunk = [0u8; 8192];
        loop {
            match pipe.read(&mut chunk) {
                Ok(0) => break,
                Ok(n) => {
                    let room = cap.saturating_sub(kept.len());
                    if room > 0 {
                        kept.extend_from_slice(&chunk[..n.min(room)]);
                    }
                    if n > room {
                        truncated = true;
                    }
                    // Keep draining past the cap: a spewing child
                    // must never block on a full pipe (deadlock /
                    // false timeout).
                }
                Err(_) => break,
            }
        }
        let _ = tx.send((kept, truncated));
    });
    rx
}

/// Effective uid on Unix (no libc crate; the symbol is in the
/// system C library every Unix target already links).
#[cfg(unix)]
pub fn effective_uid() -> u32 {
    extern "C" {
        fn geteuid() -> u32;
    }
    // SAFETY: geteuid takes no arguments and cannot fail.
    unsafe { geteuid() }
}

#[cfg(test)]
mod tests {
    use super::{
        drain_capped, open_regular_nofollow, open_regular_nonblocking, read_bytes_bounded,
    };
    use std::io::Read;

    fn scratch(name: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "crabby-foundation-fs-{}-{name}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn regular_file_opens_and_reads() {
        let dir = scratch("regular");
        let path = dir.join("book.bin");
        std::fs::write(&path, b"sidecar").unwrap();
        let mut file = open_regular_nofollow(&path).unwrap();
        let mut buf = String::new();
        file.read_to_string(&mut buf).unwrap();
        assert_eq!(buf, "sidecar");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn directory_and_missing_are_refused() {
        let dir = scratch("dir");
        assert!(open_regular_nofollow(&dir).is_err());
        assert!(open_regular_nofollow(&dir.join("absent")).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn symlink_is_refused() {
        let dir = scratch("symlink");
        let target = dir.join("target.bin");
        std::fs::write(&target, b"x").unwrap();
        let link = dir.join("link.bin");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        assert!(open_regular_nofollow(&link).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }
    #[test]
    fn bounded_read_caps_from_bytes_read() {
        let dir = scratch("bounded");
        let path = dir.join("state.bin");
        std::fs::write(&path, vec![b'x'; 4096]).unwrap();
        assert_eq!(
            read_bytes_bounded(&path, 4096, true)
                .unwrap()
                .map(|b| b.len()),
            Some(4096)
        );
        assert_eq!(read_bytes_bounded(&path, 4095, true).unwrap(), None);
        assert!(read_bytes_bounded(&dir, 16, true).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn follow_loads_regular_symlink_and_fifo_refuses_promptly() {
        let dir = scratch("follow");
        let target = dir.join("target.bin");
        std::fs::write(&target, b"secret").unwrap();
        let link = dir.join("link.bin");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        assert_eq!(
            read_bytes_bounded(&link, 16, true).unwrap(),
            Some(b"secret".to_vec())
        );
        assert!(open_regular_nonblocking(&link, false).is_err());

        let fifo = dir.join("fifo.bin");
        let made = std::process::Command::new("mkfifo").arg(&fifo).status();
        if matches!(made, Ok(status) if status.success()) {
            // Must refuse here, not hang waiting for a writer;
            // a symlink to the FIFO is refused even when
            // following links (the handle check judges the
            // opened inode).
            assert!(open_regular_nonblocking(&fifo, true).is_err());
            assert!(read_bytes_bounded(&fifo, 16, true).is_err());
            let fifo_link = dir.join("fifo-link.bin");
            std::os::unix::fs::symlink(&fifo, &fifo_link).unwrap();
            assert!(open_regular_nonblocking(&fifo_link, true).is_err());
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn drain_capped_keeps_cap_and_flags_truncation() {
        let (kept, truncated) = drain_capped(std::io::Cursor::new(b"abcdef".to_vec()), 4)
            .recv()
            .unwrap();
        assert_eq!(kept, b"abcd");
        assert!(truncated);
        let (kept, truncated) = drain_capped(std::io::Cursor::new(b"abc".to_vec()), 4)
            .recv()
            .unwrap();
        assert_eq!(kept, b"abc");
        assert!(!truncated);
        let (kept, truncated) = drain_capped(std::io::Cursor::new(b"abcd".to_vec()), 4)
            .recv()
            .unwrap();
        assert_eq!(kept, b"abcd");
        assert!(!truncated);
    }

    #[cfg(unix)]
    #[test]
    fn effective_uid_is_stable() {
        assert_eq!(super::effective_uid(), super::effective_uid());
    }
}
