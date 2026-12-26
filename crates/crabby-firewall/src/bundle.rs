//! Whole-vertical bundle completion: i18n, preferences + audit
//! persistence, firewall log parsing, accessibility semantics, and
//! read-only agent health/analysis/export helpers.
//!
//! Honesty: nothing here enforces anything. Log parsing only reads
//! text the caller supplies (or a file the caller names); persistence
//! only writes Crabby's own prefs/audit files; analysis is pure.

use crate::{Action, AuditEntry, Direction, Profile, Rule, Snapshot};
#[cfg(any(
    test,
    not(any(target_os = "linux", target_os = "android", target_os = "macos"))
))]
use std::io::Read;
#[cfg(not(any(target_os = "linux", target_os = "android", target_os = "macos")))]
use std::io::Write;
use std::path::{Path, PathBuf};

// ------------------------------------------------------------------ file IO
//
// Plan/file TOCTOU: a file validated by path and then used by path
// can be swapped in between (regular file -> symlink/FIFO/hardlink,
// parent component -> symlink), so the bytes read or the entry
// replaced are not the ones that were checked. On
// Linux/Android/macOS every operation below is fd-relative (the
// house pattern from crabby-lock prefs / core contained
// extraction): parent components are walked from `/` (or `.`)
// relative to a pinned parent fd with O_NOFOLLOW|O_DIRECTORY, the
// final file is opened with openat(O_NOFOLLOW|O_NONBLOCK), reads
// re-verify fstat identity after the read, and writes create the
// temp file and renameat inside the pinned directory after
// re-verifying the destination identity (and, for the audit log,
// its exact validated contents) immediately before the rename.
// A symlinked parent component is refused (macOS canonical
// /tmp|/var|/etc -> /private/* prefixes excepted), as are a
// symlinked/non-regular/hardlinked destination. Residual honest
// limit: a swap in the instant between the final recheck and
// renameat can still replace the directory entry being renamed
// over; rename never writes through a symlink or hardlink target,
// so the worst case is forking/clobbering that swapped-in entry,
// never mutating the file it points at. Other platforms keep a
// path-based fallback with the same symlink checks/rechecks
// (and, on Unix, the same mode/owner trust checks); the
// component-swap window there remains (no dirfd rename in std),
// and Windows has no ACL owner/mode check in std, so parent
// trust there is unchecked beyond reparse refusal.
// openat/mkdirat/renameat/unlinkat are libc (OS API) declarations;
// no new dependency.

/// 128-bit OS-CSPRNG nonce (foundation: /dev/urandom,
/// BCryptGenRandom on Windows) for import ids and temp names.
/// Time+pid was predictable and collides across pid namespaces;
/// the time/pid/counter mix below is a uniqueness-only fallback
/// for when the OS RNG is unavailable, never the primary source.
pub(crate) fn os_random_u128() -> u128 {
    let mut buf = [0u8; 16];
    if foundation::tls::fill_random(&mut buf).is_ok() {
        return u128::from_be_bytes(buf);
    }
    use std::sync::atomic::{AtomicU64, Ordering};
    static SEQ: AtomicU64 = AtomicU64::new(0);
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    nanos
        ^ (u128::from(std::process::id()) << 64)
        ^ u128::from(SEQ.fetch_add(1, Ordering::Relaxed))
        ^ 0x9e37_79b9_7f4a_7c15_9e37_79b9_7f4a_7c15
}

/// Parent-directory trust predicate, shared by fdio, the
/// fallback, and audit preflight: owned by us or root, and not
/// group/world-writable (0o022, matching lib.rs tool-dir
/// trust). A sticky directory is the one exception: only the
/// entry owner can rename/delete inside it, so a sticky /tmp
/// ancestor does not let another account swap our subdir.
/// An own-group-writable parent is NOT trusted: every group
/// member could swap/delete the audit/prefs entry.
#[cfg(unix)]
pub(crate) fn dir_trusted(mode: u32, uid: u32, euid: u32) -> bool {
    (uid == euid || uid == 0) && (mode & 0o022 == 0 || mode & 0o1000 != 0)
}

#[cfg(unix)]
pub(crate) fn euid() -> u32 {
    extern "C" {
        fn geteuid() -> u32;
    }
    // SAFETY: plain libc getter.
    unsafe { geteuid() }
}

fn split_parent_file(path: &Path) -> Option<(PathBuf, std::ffi::OsString)> {
    let file = path.file_name()?.to_os_string();
    let parent = match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p.to_path_buf(),
        _ => PathBuf::from("."),
    };
    Some((parent, file))
}

#[cfg(target_os = "macos")]
fn canonical_macos_parent(parent: &Path) -> PathBuf {
    for link in ["/tmp", "/var", "/etc"] {
        let link_path = Path::new(link);
        let is_canonical = std::fs::read_link(link_path)
            .map(|t| t.to_str() == Some(&format!("private{link}")))
            .unwrap_or(false);
        if is_canonical {
            if let Ok(rest) = parent.strip_prefix(link_path) {
                return Path::new("/private").join(&link[1..]).join(rest);
            }
        }
    }
    parent.to_path_buf()
}

/// Short temp-file name for atomic saves: the destination name
/// itself can approach NAME_MAX (255 bytes), so embedding it in
/// `.{name}.tmp-...` overflowed and made long-named prefs/audit
/// files unsaveable. A hashed fixed-length name stays far below
/// NAME_MAX regardless of the destination name.
fn short_temp_name(file_name: &str, nonce: u128, seq: u64, attempt: u32) -> String {
    // FNV-1a over the destination name: uniqueness only needs to
    // separate concurrent saves, and O_EXCL creation plus the
    // pid/nonce/seq/attempt suffixes do the rest.
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for b in file_name.bytes() {
        hash ^= b as u64;
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    format!(
        ".cfw-{hash:016x}-{}-{nonce:x}-{seq}-{attempt}.tmp",
        std::process::id()
    )
}

/// What a write expects to find at the destination, re-verified
/// in the pinned directory immediately before the rename so the
/// entry replaced is the entry that was validated.
#[derive(Clone, Copy)]
pub(crate) enum Expected<'a> {
    /// No expectation (last writer wins), identity still rechecked.
    Any,
    /// Destination must still not exist.
    Absent,
    /// Destination must still hold exactly these bytes.
    Contents(&'a [u8]),
}

#[cfg(any(target_os = "linux", target_os = "android", target_os = "macos"))]
mod fdio {
    #[cfg(target_os = "macos")]
    use super::canonical_macos_parent;
    use super::{short_temp_name, split_parent_file, Expected};
    use std::ffi::{CString, OsStr};
    use std::fs::File;
    use std::io::{self, Read, Write};
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::MetadataExt;
    use std::os::unix::io::{AsRawFd, FromRawFd};
    use std::path::{Component, Path};

    #[cfg(any(target_os = "linux", target_os = "android"))]
    mod flags {
        pub const O_RDONLY: i32 = 0;
        pub const O_WRONLY: i32 = 1;
        pub const O_CREAT: i32 = 0o100;
        pub const O_EXCL: i32 = 0o200;
        pub const O_NONBLOCK: i32 = 0o4000;
        pub const O_DIRECTORY: i32 = 0o200_000;
        pub const O_NOFOLLOW: i32 = 0o400_000;
        pub const O_CLOEXEC: i32 = 0o2_000_000;
    }
    #[cfg(target_os = "macos")]
    mod flags {
        pub const O_RDONLY: i32 = 0;
        pub const O_WRONLY: i32 = 1;
        pub const O_CREAT: i32 = 0x200;
        pub const O_EXCL: i32 = 0x800;
        pub const O_NONBLOCK: i32 = 0x4;
        pub const O_DIRECTORY: i32 = 0x10_0000;
        pub const O_NOFOLLOW: i32 = 0x100;
        pub const O_CLOEXEC: i32 = 0x100_0000;
    }
    use flags::*;

    extern "C" {
        fn openat(dirfd: i32, pathname: *const std::ffi::c_char, flags: i32, ...) -> i32;
        fn mkdirat(dirfd: i32, pathname: *const std::ffi::c_char, mode: u32) -> i32;
        fn renameat(
            olddirfd: i32,
            oldpath: *const std::ffi::c_char,
            newdirfd: i32,
            newpath: *const std::ffi::c_char,
        ) -> i32;
        fn unlinkat(dirfd: i32, pathname: *const std::ffi::c_char, flags: i32) -> i32;
    }

    fn c_name(name: &OsStr) -> io::Result<CString> {
        CString::new(name.as_bytes())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "path contains NUL"))
    }

    fn open_at(dir: &File, name: &OsStr, flags: i32, mode: u32) -> io::Result<File> {
        let cname = c_name(name)?;
        // SAFETY: cname is a valid NUL-terminated string for the
        // call; dir is a live directory fd. The mode argument is
        // consumed only with O_CREAT.
        let fd = unsafe { openat(dir.as_raw_fd(), cname.as_ptr(), flags, mode) };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: fd was just returned by openat and is owned by
        // nobody else.
        Ok(unsafe { File::from_raw_fd(fd) })
    }

    /// Pin `parent` by walking each component relative to the
    /// previous fd with O_NOFOLLOW, creating missing components
    /// 0700 first when `create` is set. A symlinked or
    /// non-directory component fails the walk at the moment of
    /// use, not at an earlier check.
    fn check_dir_trusted(dir: &File) -> io::Result<()> {
        let meta = dir.metadata()?;
        if !meta.is_dir() || !super::dir_trusted(meta.mode(), meta.uid(), super::euid()) {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "parent directory is group/world-writable or owned by another user; refusing to trust it",
            ));
        }
        Ok(())
    }

    fn open_parent(parent: &Path, create: bool) -> io::Result<File> {
        #[cfg(target_os = "macos")]
        let parent = canonical_macos_parent(parent);
        let mut cur = if parent.is_absolute() {
            File::open("/")?
        } else {
            File::open(".")?
        };
        // Every component, not just the final parent: a
        // group/world-writable or foreign-owned ancestor can
        // rename the final parent and plant a replacement.
        check_dir_trusted(&cur)?;
        for comp in parent.components() {
            let name = match comp {
                Component::RootDir | Component::CurDir => continue,
                Component::ParentDir => OsStr::new(".."),
                Component::Normal(name) => name,
                Component::Prefix(_) => {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "path has a platform prefix",
                    ))
                }
            };
            if create && name != ".." {
                let cname = c_name(name)?;
                // SAFETY: as open_at. EEXIST is fine: the
                // no-follow open below verifies what is there is
                // a real directory, not a planted link.
                let rc = unsafe { mkdirat(cur.as_raw_fd(), cname.as_ptr(), 0o700) };
                if rc != 0 {
                    let err = io::Error::last_os_error();
                    if err.raw_os_error() != Some(17) {
                        return Err(err);
                    }
                }
            }
            cur = open_at(
                &cur,
                name,
                O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC,
                0,
            )?;
            check_dir_trusted(&cur)?;
        }
        Ok(cur)
    }

    fn same_identity(a: &std::fs::Metadata, b: &std::fs::Metadata) -> bool {
        a.dev() == b.dev()
            && a.ino() == b.ino()
            && a.mode() == b.mode()
            && a.uid() == b.uid()
            && a.nlink() == b.nlink()
            && a.len() == b.len()
            && a.mtime() == b.mtime()
            && a.mtime_nsec() == b.mtime_nsec()
    }

    /// Open the final component no-follow/nonblocking in the
    /// pinned directory. `Ok(None)` = absent; a symlink fails
    /// with ELOOP and a FIFO opens but fails the regular check
    /// in callers.
    fn open_final(dir: &File, file: &OsStr) -> io::Result<Option<File>> {
        match open_at(dir, file, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC, 0) {
            Ok(f) => Ok(Some(f)),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e),
        }
    }

    pub fn read_bounded(path: &Path, cap: u64) -> Result<Vec<u8>, String> {
        let (parent, file) = split_parent_file(path)
            .ok_or_else(|| format!("{} has no file name", path.display()))?;
        let dir = open_parent(&parent, false).map_err(|e| {
            if e.kind() == io::ErrorKind::NotFound {
                format!("{}: not found", path.display())
            } else {
                format!("{}: {e}", path.display())
            }
        })?;
        // Same parent-trust rule as writes: a group/world-
        // writable parent means the entry could have been
        // swapped by another account; do not trust its bytes.
        {
            let meta = dir.metadata().map_err(|e| e.to_string())?;
            if !super::dir_trusted(meta.mode(), meta.uid(), super::euid()) {
                return Err(format!(
                    "{}: parent directory is group/world-writable or owned by another user; refusing to trust the file",
                    path.display()
                ));
            }
        }
        let handle = open_final(&dir, &file)
            .map_err(|e| {
                format!(
                    "{} is not a regular file (symlinks refused): {e}",
                    path.display()
                )
            })?
            .ok_or_else(|| format!("{}: not found", path.display()))?;
        let meta = handle.metadata().map_err(|e| e.to_string())?;
        if !meta.is_file() {
            return Err(format!("{} is not a regular file", path.display()));
        }
        // Group/world-writable or other-owned prefs/audit bytes
        // could have been planted by another account.
        if meta.mode() & 0o022 != 0 {
            return Err(format!(
                "{} is group/world-writable; refusing to trust it",
                path.display()
            ));
        }
        {
            extern "C" {
                fn geteuid() -> u32;
            }
            // SAFETY: plain libc getter.
            let euid = unsafe { geteuid() };
            if euid != 0 && meta.uid() != euid {
                return Err(format!(
                    "{} is owned by another user; refusing to trust it",
                    path.display()
                ));
            }
        }
        let mut buf = Vec::new();
        (&handle)
            .take(cap.saturating_add(1))
            .read_to_end(&mut buf)
            .map_err(|e| e.to_string())?;
        if buf.len() as u64 > cap {
            return Err(format!("{} exceeds {cap} byte limit", path.display()));
        }
        // The file must not have changed under the read: an
        // in-place rewrite racing the metadata check could
        // otherwise pair a regular-file verdict with contents
        // that were never validated as a whole.
        let after = handle.metadata().map_err(|e| e.to_string())?;
        if !same_identity(&meta, &after) || buf.len() as u64 != meta.len() {
            return Err(format!(
                "{} changed while being read; refusing a torn snapshot",
                path.display()
            ));
        }
        Ok(buf)
    }

    /// Identity of the current destination, refusing a
    /// symlinked/non-regular/hardlinked entry. `Ok(None)` =
    /// absent.
    fn destination_identity(
        dir: &File,
        file: &OsStr,
        path: &Path,
    ) -> Result<Option<(u64, u64)>, String> {
        let Some(handle) = open_final(dir, file).map_err(|e| {
            format!(
                "{} is not a regular file (symlinks refused); not overwritten: {e}",
                path.display()
            )
        })?
        else {
            return Ok(None);
        };
        let meta = handle.metadata().map_err(|e| e.to_string())?;
        if !meta.is_file() {
            return Err(format!(
                "{} is not a regular file (symlinks refused); not overwritten",
                path.display()
            ));
        }
        if meta.nlink() > 1 {
            return Err(format!(
                "{} is hardlinked; refusing to fork it by rename",
                path.display()
            ));
        }
        if meta.mode() & 0o077 != 0 {
            return Err(format!(
                "{} is group/world-accessible; refusing to overwrite it (expected 0600)",
                path.display()
            ));
        }
        {
            extern "C" {
                fn geteuid() -> u32;
            }
            // SAFETY: plain libc getter.
            let euid = unsafe { geteuid() };
            if euid != 0 && meta.uid() != euid {
                return Err(format!(
                    "{} is owned by another user; not overwritten",
                    path.display()
                ));
            }
        }
        Ok(Some((meta.dev(), meta.ino())))
    }

    pub fn write_atomic(
        path: &Path,
        bytes: &[u8],
        mode: u32,
        expected: Expected<'_>,
    ) -> Result<(), String> {
        let (parent, file) = split_parent_file(path)
            .ok_or_else(|| format!("{} has no file name", path.display()))?;
        let dir = open_parent(&parent, true).map_err(|e| e.to_string())?;
        // A pre-existing group/world-writable final parent lets
        // another account delete/replace the audit/prefs entry
        // between runs (rollback/fork the no-clobber logic cannot
        // see) and plant temp names: refuse to persist there.
        {
            let meta = dir.metadata().map_err(|e| e.to_string())?;
            if !super::dir_trusted(meta.mode(), meta.uid(), super::euid()) {
                return Err(format!(
                    "{}: parent directory is group/world-writable or owned by another user; refusing to save audit/preferences there",
                    path.display()
                ));
            }
        }
        let before = destination_identity(&dir, &file, path)?;
        let file_name = file.to_string_lossy().into_owned();
        use std::sync::atomic::{AtomicU64, Ordering};
        static SEQ: AtomicU64 = AtomicU64::new(0);
        let nonce = super::os_random_u128();
        for attempt in 0..16u32 {
            let tmp_name = short_temp_name(
                &file_name,
                nonce,
                SEQ.fetch_add(1, Ordering::Relaxed),
                attempt,
            );
            let tmp = OsStr::new(&tmp_name);
            let mut handle = match open_at(
                &dir,
                tmp,
                O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC,
                mode,
            ) {
                Ok(h) => h,
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(e) => return Err(e.to_string()),
            };
            let cleanup = |dir: &File, tmp: &OsStr| {
                if let Ok(c_tmp) = c_name(tmp) {
                    // SAFETY: c_tmp valid; unlinkat in the pinned
                    // directory only ever names our own temp.
                    unsafe { unlinkat(dir.as_raw_fd(), c_tmp.as_ptr(), 0) };
                }
            };
            // Exact mode regardless of umask (an extreme umask
            // otherwise leaves a 0000 file reported as saved).
            {
                use std::os::unix::fs::PermissionsExt as _;
                if let Err(e) = handle.set_permissions(std::fs::Permissions::from_mode(mode)) {
                    drop(handle);
                    cleanup(&dir, tmp);
                    return Err(e.to_string());
                }
            }
            if let Err(e) = handle.write_all(bytes).and_then(|()| handle.sync_all()) {
                drop(handle);
                cleanup(&dir, tmp);
                return Err(e.to_string());
            }
            drop(handle);
            // Re-verify the destination in the pinned directory
            // immediately before the rename: same entry that was
            // validated (identity, still regular/single-link),
            // and for the audit log the exact bytes that passed
            // no-clobber verification. A swap since validation
            // is refused, never renamed over.
            let recheck = destination_identity(&dir, &file, path).and_then(|now| {
                if now != before {
                    return Err(format!(
                        "{} changed since it was validated; not overwritten",
                        path.display()
                    ));
                }
                match expected {
                    Expected::Any => Ok(()),
                    Expected::Absent if now.is_none() => Ok(()),
                    Expected::Absent => Err(format!(
                        "{} appeared since it was validated; not overwritten",
                        path.display()
                    )),
                    Expected::Contents(want) => {
                        let handle = open_final(&dir, &file)
                            .map_err(|e| e.to_string())?
                            .ok_or_else(|| {
                                format!("{} vanished since validation", path.display())
                            })?;
                        let mut got = Vec::new();
                        (&handle)
                            .take(want.len() as u64 + 1)
                            .read_to_end(&mut got)
                            .map_err(|e| e.to_string())?;
                        if got != want {
                            return Err(format!(
                                "{} changed since it was validated; not overwritten",
                                path.display()
                            ));
                        }
                        Ok(())
                    }
                }
            });
            if let Err(e) = recheck {
                cleanup(&dir, tmp);
                return Err(e);
            }
            let c_tmp = c_name(tmp).map_err(|e| e.to_string())?;
            let c_file = c_name(&file).map_err(|e| e.to_string())?;
            // SAFETY: both names are valid NUL-terminated
            // strings; dir is the pinned parent fd for both.
            let rc = unsafe {
                renameat(
                    dir.as_raw_fd(),
                    c_tmp.as_ptr(),
                    dir.as_raw_fd(),
                    c_file.as_ptr(),
                )
            };
            if rc != 0 {
                let e = io::Error::last_os_error();
                cleanup(&dir, tmp);
                return Err(e.to_string());
            }
            // Fsync the directory so the rename itself is
            // durable; without it a crash can resurrect the old
            // audit/prefs file after a reported save.
            // Durability is part of the save claim: if the
            // directory cannot be synced, say so instead of
            // reporting a save a crash can resurrect away.
            dir.sync_all()
                .map_err(|e| format!("saved {} but directory sync failed: {e}", path.display()))?;
            return Ok(());
        }
        Err("could not create a unique temp file".into())
    }
}

/// Read a whole text file with a hard size cap (hostile/oversized
/// files are refused by name instead of being loaded unbounded).
/// Symlinked final components and parent components are refused
/// at open time (fd-relative where supported), never followed.
pub fn read_text_bounded(path: &Path, cap: u64) -> Result<String, String> {
    let buf = read_bytes_bounded(path, cap)?;
    String::from_utf8(buf).map_err(|_| format!("{} is not valid UTF-8", path.display()))
}

#[cfg(any(target_os = "linux", target_os = "android", target_os = "macos"))]
fn read_bytes_bounded(path: &Path, cap: u64) -> Result<Vec<u8>, String> {
    fdio::read_bounded(path, cap)
}

#[cfg(not(any(target_os = "linux", target_os = "android", target_os = "macos")))]
fn read_bytes_bounded(path: &Path, cap: u64) -> Result<Vec<u8>, String> {
    read_bytes_bounded_fallback(path, cap)
}

/// `FILE_ATTRIBUTE_REPARSE_POINT`: set on symlinks, junctions,
/// and every other Windows reparse point.
#[cfg(any(windows, test))]
fn windows_reparse_point(file_attributes: u32) -> bool {
    file_attributes & 0x0000_0400 != 0
}

/// Refuse symlinked/reparse parent components in the fallback
/// path too: only checking the final component let a planted
/// parent link redirect prefs/audit reads and writes into
/// another directory in steady state, not just in a swap window.
#[cfg(any(
    test,
    not(any(target_os = "linux", target_os = "android", target_os = "macos"))
))]
fn refuse_symlinked_parents(path: &Path) -> Result<(), String> {
    let mut cur = PathBuf::new();
    let comps: Vec<_> = path.components().collect();
    for (i, comp) in comps.iter().enumerate() {
        if i + 1 == comps.len() {
            break; // final component checked by callers
        }
        cur.push(comp.as_os_str());
        if let Ok(meta) = std::fs::symlink_metadata(&cur) {
            #[cfg(windows)]
            let reparse = {
                use std::os::windows::fs::MetadataExt as _;
                windows_reparse_point(meta.file_attributes())
            };
            #[cfg(not(windows))]
            let reparse = false;
            if meta.file_type().is_symlink() || reparse {
                return Err(format!(
                    "{}: parent component {} is a symlink/reparse point; refused",
                    path.display(),
                    cur.display()
                ));
            }
            // Same trust predicate as fdio on Unix: a
            // group/world-writable or foreign-owned ancestor
            // can swap the final parent. (Windows: no ACL
            // check in std; reparse refusal above only.)
            #[cfg(unix)]
            {
                use std::os::unix::fs::MetadataExt as _;
                if meta.is_dir() && !dir_trusted(meta.mode(), meta.uid(), euid()) {
                    return Err(format!(
                        "{}: parent component {} is group/world-writable or owned by another user; refused",
                        path.display(),
                        cur.display()
                    ));
                }
            }
        }
    }
    Ok(())
}

#[cfg(any(
    test,
    not(any(target_os = "linux", target_os = "android", target_os = "macos"))
))]
fn read_bytes_bounded_fallback(path: &Path, cap: u64) -> Result<Vec<u8>, String> {
    refuse_symlinked_parents(path)?;
    // Path-based fallback: refuse a symlinked/reparse final
    // component by metadata before opening (on Windows a plain
    // open follows it to the target, so a planted prefs/audit
    // symlink would be read through), then make the open itself
    // no-follow — O_NOFOLLOW on Unix, FILE_FLAG_OPEN_REPARSE_POINT
    // on Windows — so a swap between the metadata check and the
    // open still cannot redirect the read; the opened handle is
    // re-checked before any bytes are read.
    match std::fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_symlink() || !meta.is_file() => {
            return Err(format!(
                "{} is not a regular file (symlinks refused)",
                path.display()
            ));
        }
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Err(format!("{}: not found", path.display()));
        }
        Err(e) => return Err(e.to_string()),
    }
    let mut opts = std::fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        // O_NOFOLLOW|O_NONBLOCK, BSD values (Linux/Android/macOS
        // take the fd-relative path above).
        opts.custom_flags(0x0100 | 0x0004);
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt as _;
        // FILE_FLAG_OPEN_REPARSE_POINT: open the reparse point
        // itself instead of following it to its target.
        opts.custom_flags(0x0020_0000);
    }
    let handle = opts.open(path).map_err(|e| {
        if e.kind() == std::io::ErrorKind::NotFound {
            format!("{}: not found", path.display())
        } else {
            format!(
                "{} is not a regular file (symlinks refused): {e}",
                path.display()
            )
        }
    })?;
    let meta = handle.metadata().map_err(|e| e.to_string())?;
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt as _;
        if windows_reparse_point(meta.file_attributes()) {
            return Err(format!(
                "{} is not a regular file (symlinks refused)",
                path.display()
            ));
        }
    }
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(format!(
            "{} is not a regular file (symlinks refused)",
            path.display()
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;
        if meta.mode() & 0o022 != 0 || (euid() != 0 && meta.uid() != euid()) {
            return Err(format!(
                "{} is group/world-writable or owned by another user; refusing to trust it",
                path.display()
            ));
        }
    }
    let mut buf = Vec::new();
    (&handle)
        .take(cap.saturating_add(1))
        .read_to_end(&mut buf)
        .map_err(|e| e.to_string())?;
    if buf.len() as u64 > cap {
        return Err(format!("{} exceeds {cap} byte limit", path.display()));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;
        let after = handle.metadata().map_err(|e| e.to_string())?;
        if after.dev() != meta.dev()
            || after.ino() != meta.ino()
            || after.mode() != meta.mode()
            || after.nlink() != meta.nlink()
            || after.len() != meta.len()
            || after.mtime() != meta.mtime()
            || after.mtime_nsec() != meta.mtime_nsec()
            || buf.len() as u64 != meta.len()
        {
            return Err(format!(
                "{} changed while being read; refusing a torn snapshot",
                path.display()
            ));
        }
    }
    Ok(buf)
}

/// Atomic save: unique exclusively-created temp in the pinned
/// parent directory (never follows a planted symlink at a
/// predictable name), fsync, rename over, directory fsync.
/// Refuses to replace a symlink / non-regular file / hardlink,
/// and re-verifies the destination (identity, plus `expected`
/// contents) immediately before the rename.
pub(crate) fn write_bytes_atomic(
    path: &Path,
    bytes: &[u8],
    mode: u32,
    expected: Expected<'_>,
) -> Result<(), String> {
    #[cfg(any(target_os = "linux", target_os = "android", target_os = "macos"))]
    {
        fdio::write_atomic(path, bytes, mode, expected)
    }
    #[cfg(not(any(target_os = "linux", target_os = "android", target_os = "macos")))]
    {
        write_bytes_atomic_fallback(path, bytes, mode, expected)
    }
}

#[cfg(not(any(target_os = "linux", target_os = "android", target_os = "macos")))]
fn destination_check_fallback(path: &Path) -> Result<bool, String> {
    match std::fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_file() {
                return Err(format!(
                    "{} is not a regular file (symlinks refused); not overwritten",
                    path.display()
                ));
            }
            #[cfg(unix)]
            {
                use std::os::unix::fs::MetadataExt as _;
                if meta.nlink() > 1 {
                    return Err(format!(
                        "{} is hardlinked; refusing to fork it by rename",
                        path.display()
                    ));
                }
            }
            Ok(true)
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(e.to_string()),
    }
}

#[cfg(not(any(target_os = "linux", target_os = "android", target_os = "macos")))]
fn write_bytes_atomic_fallback(
    path: &Path,
    bytes: &[u8],
    mode: u32,
    expected: Expected<'_>,
) -> Result<(), String> {
    use std::sync::atomic::{AtomicU64, Ordering};
    static SEQ: AtomicU64 = AtomicU64::new(0);
    let _ = mode;
    refuse_symlinked_parents(path)?;
    let existed_before = destination_check_fallback(path)?;
    if let Some(dir) = path.parent() {
        if !dir.as_os_str().is_empty() {
            // Remember which components we create: under a
            // group-writable umask (002/007) they would fail
            // the strict parent-trust re-check below, so
            // tighten exactly the dirs we minted to 0700.
            #[cfg(unix)]
            let missing: Vec<std::path::PathBuf> = {
                let mut v = Vec::new();
                let mut cur = Some(dir);
                while let Some(d) = cur {
                    if d.as_os_str().is_empty() || d.exists() {
                        break;
                    }
                    v.push(d.to_path_buf());
                    cur = d.parent();
                }
                v
            };
            std::fs::create_dir_all(dir).map_err(|e| e.to_string())?;
            #[cfg(unix)]
            for d in &missing {
                use std::os::unix::fs::PermissionsExt as _;
                let _ = std::fs::set_permissions(d, std::fs::Permissions::from_mode(0o700));
            }
            // create_dir_all traverses planted links happily;
            // re-check what now stands before writing through it.
            refuse_symlinked_parents(path)?;
        }
    }
    let name = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "crabby-firewall".into());
    for attempt in 0..16u32 {
        let nonce = os_random_u128();
        let tmp = path.with_file_name(short_temp_name(
            &name,
            nonce,
            SEQ.fetch_add(1, Ordering::Relaxed),
            attempt,
        ));
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(mode);
        }
        match opts.open(&tmp) {
            Ok(mut f) => {
                let r = f.write_all(bytes).and_then(|_| f.sync_all());
                drop(f);
                let r = r.map_err(|e| e.to_string()).and_then(|()| {
                    // Recheck destination + expected contents
                    // immediately before the rename.
                    let exists_now = destination_check_fallback(path)?;
                    if exists_now != existed_before {
                        return Err(format!(
                            "{} changed since it was validated; not overwritten",
                            path.display()
                        ));
                    }
                    match expected {
                        Expected::Any => {}
                        Expected::Absent if !exists_now => {}
                        Expected::Absent => {
                            return Err(format!(
                                "{} appeared since it was validated; not overwritten",
                                path.display()
                            ))
                        }
                        Expected::Contents(want) => {
                            let got =
                                read_bytes_bounded(path, want.len() as u64).map_err(|_| {
                                    format!(
                                        "{} changed since it was validated; not overwritten",
                                        path.display()
                                    )
                                })?;
                            if got != want {
                                return Err(format!(
                                    "{} changed since it was validated; not overwritten",
                                    path.display()
                                ));
                            }
                        }
                    }
                    std::fs::rename(&tmp, path).map_err(|e| e.to_string())
                });
                if r.is_err() {
                    let _ = std::fs::remove_file(&tmp);
                    return r;
                }
                #[cfg(unix)]
                if let Some(dir) = path.parent().filter(|d| !d.as_os_str().is_empty()) {
                    if let Ok(d) = std::fs::File::open(dir) {
                        let _ = d.sync_all();
                    }
                }
                return Ok(());
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e.to_string()),
        }
    }
    Err("could not create a unique temp file".into())
}

fn write_atomic(path: &Path, text: &str) -> Result<(), String> {
    write_bytes_atomic(path, text.as_bytes(), 0o600, Expected::Any)
}

// ------------------------------------------------------------------ i18n
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Locale {
    En,
    Fr,
    De,
    Es,
}
impl Locale {
    pub fn parse(s: &str) -> Option<Locale> {
        // "en", "en-US", "en_US.UTF-8" are locales; "en-", "en-!!"
        // and other garbage are not.
        if s.len() > 32 {
            return None; // length first: never allocate over hostile input
        }
        let lower = s.to_ascii_lowercase();
        let mut parts = lower.split(['-', '_']);
        let lang = parts.next()?;
        if lang.len() != 2 || !lang.bytes().all(|b| b.is_ascii_alphabetic()) {
            return None;
        }
        for part in parts {
            // Each suffix part is alphanumerics with single internal
            // '.'/'@' separators: "en-US.", "en-@", "en-US..UTF-8"
            // are garbage suffixes, not locales.
            if part.is_empty()
                || !part
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'@'))
                || !part
                    .bytes()
                    .next()
                    .is_some_and(|b| b.is_ascii_alphanumeric())
                || !part
                    .bytes()
                    .last()
                    .is_some_and(|b| b.is_ascii_alphanumeric())
                || part.contains("..")
                || part.contains(".@")
                || part.contains("@.")
                || part.contains("@@")
            {
                return None;
            }
        }
        match lang {
            "en" => Some(Locale::En),
            "fr" => Some(Locale::Fr),
            "de" => Some(Locale::De),
            "es" => Some(Locale::Es),
            _ => None,
        }
    }
    pub fn code(self) -> &'static str {
        match self {
            Locale::En => "en",
            Locale::Fr => "fr",
            Locale::De => "de",
            Locale::Es => "es",
        }
    }
    pub fn from_env() -> Locale {
        for k in ["CRABBY_FW_LOCALE", "LANG"] {
            if let Ok(v) = std::env::var(k) {
                if let Some(l) = Locale::parse(&v) {
                    return l;
                }
            }
        }
        Locale::En
    }
}
/// Chrome/status strings. Rule/backend raw text stays untranslated.
pub fn t(locale: Locale, key: &str) -> &'static str {
    let (en, fr, de, es) = match key {
        "title" => ("Firewall", "Pare-feu", "Firewall", "Cortafuegos"),
        "refresh" => ("Refresh", "Actualiser", "Aktualisieren", "Actualizar"),
        "new_rule" => ("New rule", "Nouvelle règle", "Neue Regel", "Nueva regla"),
        "delete_rule" => (
            "Delete rule",
            "Supprimer la règle",
            "Regel löschen",
            "Eliminar regla",
        ),
        "search" => (
            "Search rules",
            "Rechercher des règles",
            "Regeln suchen",
            "Buscar reglas",
        ),
        "allow" => ("Allow", "Autoriser", "Zulassen", "Permitir"),
        "block" => ("Block", "Bloquer", "Blockieren", "Bloquear"),
        "inbound" => ("Inbound", "Entrant", "Eingehend", "Entrante"),
        "outbound" => ("Outbound", "Sortant", "Ausgehend", "Saliente"),
        "home" => ("Home", "Domicile", "Zuhause", "Hogar"),
        "public" => ("Public", "Public", "Öffentlich", "Público"),
        "all" => ("All", "Tous", "Alle", "Todos"),
        "on" => ("On", "Activé", "Ein", "Activado"),
        "off" => ("Off", "Désactivé", "Aus", "Desactivado"),
        "unavailable" => (
            "Firewall unavailable",
            "Pare-feu indisponible",
            "Firewall nicht verfügbar",
            "Cortafuegos no disponible",
        ),
        "no_rules" => (
            "No rules match",
            "Aucune règle",
            "Keine Regeln",
            "Sin reglas",
        ),
        "confirm" => ("Confirm", "Confirmer", "Bestätigen", "Confirmar"),
        "cancel" => ("Cancel", "Annuler", "Abbrechen", "Cancelar"),
        "demo" => (
            "Demo data — changes disabled",
            "Données démo — modifications désactivées",
            "Demodaten — Änderungen deaktiviert",
            "Datos de demostración — cambios desactivados",
        ),
        _ => return key_static(key),
    };
    match locale {
        Locale::En => en,
        Locale::Fr => fr,
        Locale::De => de,
        Locale::Es => es,
    }
}
fn key_static(k: &str) -> &'static str {
    match k {
        _ => "?",
    }
}
pub fn action_label(l: Locale, a: Action) -> &'static str {
    match a {
        Action::Allow => t(l, "allow"),
        Action::Block => t(l, "block"),
        _ => a.label(),
    }
}
pub fn direction_label(l: Locale, d: Direction) -> &'static str {
    match d {
        Direction::Inbound => t(l, "inbound"),
        Direction::Outbound => t(l, "outbound"),
        _ => d.label(),
    }
}
pub fn profile_label(l: Locale, p: Profile) -> &'static str {
    match p {
        Profile::All => t(l, "all"),
        Profile::Home => t(l, "home"),
        Profile::Public => t(l, "public"),
    }
}

// ------------------------------------------------------------ preferences
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Prefs {
    pub theme: String,
    pub profile: Profile,
    pub locale: Locale,
}
impl Default for Prefs {
    fn default() -> Self {
        Prefs {
            theme: "glass".into(),
            profile: Profile::All,
            locale: Locale::En,
        }
    }
}
impl Prefs {
    pub fn to_text(&self) -> String {
        // Only known theme tokens are ever written: a hostile theme
        // string must not inject extra prefs lines (e.g. a second
        // profile=/locale=) into the file.
        let theme = match self.theme.as_str() {
            "light" | "dark" | "glass" => self.theme.as_str(),
            _ => "glass",
        };
        format!(
            "theme={}\nprofile={}\nlocale={}\n",
            theme,
            match self.profile {
                Profile::All => "all",
                Profile::Home => "home",
                Profile::Public => "public",
            },
            self.locale.code()
        )
    }
    pub fn from_text(s: &str) -> Prefs {
        let mut p = Prefs::default();
        // First occurrence wins: a duplicated key later in the file
        // must not silently override the earlier value. Bounded
        // scan with a set: a Vec scan per line is quadratic on a
        // hostile prefs text full of junk keys.
        let mut seen: std::collections::HashSet<&str> = std::collections::HashSet::new();
        // Exact writer grammar (`key=value` LF lines): padded,
        // tabbed, NBSP or CRLF spellings are not repaired into
        // settings, and a non-canonical line does not claim the
        // key against a later canonical one.
        for line in s.split('\n').take(1024) {
            if let Some((k, v)) = line.split_once('=') {
                // Only a valid value claims the key: an invalid
                // first occurrence (`theme=evil`) must not block a
                // later valid one, while a valid first occurrence
                // still wins over later duplicates.
                let valid = matches!(
                    (k, v),
                    ("theme", "light" | "dark" | "glass")
                        | ("profile", "all" | "home" | "public")
                        | ("locale", "en" | "fr" | "de" | "es")
                );
                if !valid || !seen.insert(k) {
                    continue;
                }
                match (k, v) {
                    ("theme", v @ ("light" | "dark" | "glass")) => p.theme = v.into(),
                    ("profile", "home") => p.profile = Profile::Home,
                    ("profile", "public") => p.profile = Profile::Public,
                    ("profile", "all") => p.profile = Profile::All,
                    // Writer emits Locale::code() only; env
                    // leniency in Locale::parse (case/region/
                    // codeset) must not repair a persisted value.
                    ("locale", "en") => p.locale = Locale::En,
                    ("locale", "fr") => p.locale = Locale::Fr,
                    ("locale", "de") => p.locale = Locale::De,
                    ("locale", "es") => p.locale = Locale::Es,
                    _ => {}
                }
            }
        }
        p
    }
    pub fn path() -> Option<PathBuf> {
        config_file("CRABBY_FW_PREFS", "prefs.txt")
    }
    pub fn load() -> Prefs {
        Self::load_checked().unwrap_or_default()
    }
    /// Load distinguishing absent (defaults) from unreadable/
    /// oversized/symlinked (error the caller must surface and
    /// must not blindly overwrite).
    pub fn load_checked() -> Result<Prefs, String> {
        let Some(path) = Self::path() else {
            return Ok(Prefs::default());
        };
        match read_text_bounded(&path, 64 * 1024) {
            Ok(s) => Ok(Prefs::from_text(&s)),
            Err(e) if e.ends_with(": not found") => Ok(Prefs::default()),
            Err(e) => Err(e),
        }
    }
    /// Atomic save (unique tmp + fsync + rename, 0600 on Unix);
    /// never touches firewall state.
    pub fn save(&self) -> Result<PathBuf, String> {
        let path = Self::path().ok_or("no config directory")?;
        write_atomic(&path, &self.to_text())?;
        Ok(path)
    }
}

/// Config file path: explicit env override must be absolute, and
/// a relative XDG_CONFIG_HOME / HOME is refused (per XDG spec a
/// relative value is invalid and would write relative to cwd).
fn config_file(env_key: &str, name: &str) -> Option<PathBuf> {
    // An explicit override that is relative or non-UTF8 is an
    // error state (None: callers block/report), never a silent
    // fallthrough to a path the operator did not name.
    if let Some(p) = std::env::var_os(env_key) {
        let p = PathBuf::from(p);
        return p.is_absolute().then_some(p);
    }
    // Present-but-invalid XDG_CONFIG_HOME (relative/non-UTF8)
    // is an error state, never a silent HOME fallback.
    if let Some(xdg) = std::env::var_os("XDG_CONFIG_HOME") {
        let xdg = PathBuf::from(xdg);
        if !xdg.is_absolute() {
            return None;
        }
        return Some(xdg.join("crabby-firewall").join(name));
    }
    let base = std::env::var_os("HOME")
        .map(PathBuf::from)
        .filter(|p| p.is_absolute())
        .map(|h| h.join(".config"))?;
    Some(base.join("crabby-firewall").join(name))
}

/// Where the GUI persists its hash-chained audit log.
pub fn audit_path() -> Option<PathBuf> {
    config_file("CRABBY_FW_AUDIT", "audit.txt")
}

// ------------------------------------------------------- audit persistence
fn esc(s: &str) -> String {
    s.replace('\\', "\\\\")
        .replace('\t', "\\t")
        .replace('\n', "\\n")
        .replace('\r', "\\r")
}
/// Strict inverse of [`esc`]: only `\\`/`\t`/`\n`/`\r`
/// decode. A foreign escape (`\q`, trailing backslash) is
/// not an audit line this writer produced; preserving it
/// would let the hash chain verify over text that was
/// never the recorded field, so callers refuse the log.
fn unesc(s: &str) -> Option<String> {
    let mut out = String::new();
    let mut it = s.chars();
    while let Some(c) = it.next() {
        if c == '\\' {
            match it.next() {
                Some('t') => out.push('\t'),
                Some('n') => out.push('\n'),
                Some('r') => out.push('\r'),
                Some('\\') => out.push('\\'),
                _ => return None,
            }
        } else {
            out.push(c);
        }
    }
    Some(out)
}
/// Strict u64: digits only, no sign, no leading zeros.
fn parse_u64_strict(s: &str) -> Option<u64> {
    if s.is_empty()
        || s.len() > 20
        || !s.bytes().all(|b| b.is_ascii_digit())
        || (s.len() > 1 && s.starts_with('0'))
    {
        return None;
    }
    s.parse().ok()
}

pub fn audit_to_text(entries: &[AuditEntry]) -> String {
    entries
        .iter()
        .map(|e| {
            [
                e.seq.to_string(),
                e.unix.to_string(),
                esc(&e.actor),
                esc(&e.action),
                esc(&e.target),
                esc(&e.outcome),
                esc(&e.detail),
                // Hash fields are escaped too: a crafted hash with a
                // tab/newline must not inject extra audit lines.
                esc(&e.prev_hash),
                esc(&e.hash),
            ]
            .join("\t")
        })
        .collect::<Vec<_>>()
        .join("\n")
}
pub fn audit_from_text(s: &str) -> Result<Vec<AuditEntry>, String> {
    Ok(audit_from_text_checkpoint(s)?.0)
}

/// Checkpoint header line: `#checkpoint\t<dropped>\t<anchor_seq>\t<anchor_hash>`
/// recording entries dropped by the retention cap, so a capped log
/// still verifies from its anchor instead of "genesis".
pub fn audit_to_text_checkpoint(
    entries: &[AuditEntry],
    dropped: u64,
    anchor_seq: u64,
    anchor_hash: &str,
) -> String {
    let body = audit_to_text(entries);
    if dropped == 0 && anchor_seq == 0 {
        body
    } else if body.is_empty() {
        format!("#checkpoint\t{dropped}\t{anchor_seq}\t{}", esc(anchor_hash))
    } else {
        format!(
            "#checkpoint\t{dropped}\t{anchor_seq}\t{}\n{body}",
            esc(anchor_hash)
        )
    }
}

pub fn audit_from_text_checkpoint(s: &str) -> Result<(Vec<AuditEntry>, u64, u64, String), String> {
    let mut dropped = 0u64;
    let mut anchor_seq = 0u64;
    let mut anchor_hash = "genesis".to_string();
    let mut out = Vec::new();
    if s.is_empty() {
        return Ok((out, dropped, anchor_seq, anchor_hash));
    }
    // Exact writer grammar: LF-joined lines, no blank padding,
    // no trailing newline, no raw CR anywhere (esc() only ever
    // emits CR escaped). Anything else was not written here.
    for (i, line) in s.split('\n').enumerate() {
        if line.is_empty() || line.contains('\r') {
            return Err(format!("audit line {}: blank or CR line", i + 1));
        }
        if let Some(rest) = line.strip_prefix("#checkpoint\t") {
            if i != 0 {
                return Err("audit checkpoint must be the first line".into());
            }
            // Bounded split: a 16 MiB all-tabs line must not
            // amplify into a Vec of millions of slices first.
            let f: Vec<&str> = rest.splitn(4, '\t').collect();
            if f.len() != 3 {
                return Err("bad audit checkpoint line".into());
            }
            dropped = parse_u64_strict(f[0]).ok_or("bad checkpoint dropped")?;
            anchor_seq = parse_u64_strict(f[1]).ok_or("bad checkpoint anchor seq")?;
            // dropped counts exactly the entries before the anchor;
            // disagreement means the checkpoint was tampered with.
            if dropped != anchor_seq {
                return Err("audit checkpoint dropped/anchor mismatch".into());
            }
            anchor_hash = unesc(f[2]).ok_or("non-canonical escape in checkpoint anchor hash")?;
            if anchor_hash.is_empty() || anchor_hash.chars().count() > 128 {
                return Err("bad checkpoint anchor hash".into());
            }
            // A 0/0 checkpoint is genesis: an arbitrary anchor
            // there would re-root the chain at a forged prev_hash.
            if anchor_seq == 0 && anchor_hash != "genesis" {
                return Err("audit checkpoint genesis anchor mismatch".into());
            }
            // Conversely "genesis" is only the seq-0 anchor: a
            // checkpoint claiming dropped entries anchored at
            // genesis re-roots the chain at a forged prev_hash.
            if anchor_seq > 0 && anchor_hash == "genesis" {
                return Err("audit checkpoint genesis anchor mismatch".into());
            }
            // Writer alphabet only: genesis or 64 lowercase hex.
            // Tab/newline-bearing anchors escaped in-file but raw
            // in any UI that prints the field (forged lines).
            let anchor_ok = anchor_hash == "genesis"
                || (anchor_hash.len() == 64
                    && anchor_hash
                        .bytes()
                        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)));
            if !anchor_ok {
                return Err("bad checkpoint anchor hash".into());
            }
            continue;
        }
        let f: Vec<&str> = line.splitn(10, '\t').collect();
        if f.len() != 9 {
            return Err(format!("audit line {}: {} fields, want 9", i + 1, f.len()));
        }
        if out.len() >= crate::AUDIT_CAP {
            return Err("audit log exceeds entry cap".into());
        }
        // Oversized fields are refused, not silently truncated
        // (truncation would also break the hash chain confusingly).
        let field = |raw: &str| -> Result<String, String> {
            // Raw-length cap before unescaping allocates: an
            // escaped field is at most ~4x the decoded cap.
            if raw.len() > crate::AUDIT_FIELD_CAP * 4 + 16 {
                return Err("audit field exceeds cap".into());
            }
            let v = unesc(raw).ok_or("non-canonical escape in audit field")?;
            if v.chars().count() > crate::AUDIT_FIELD_CAP {
                return Err("audit field exceeds cap".into());
            }
            // esc() only ever emits tab/newline/CR controls (escaped);
            // raw ESC/other controls or identity-format chars are
            // not fields this writer produced.
            if v.chars()
                .any(|c| c.is_control() && !matches!(c, '\t' | '\n' | '\r'))
                || crate::has_identity_format_char(&v)
            {
                return Err("audit field contains control/format characters".into());
            }
            Ok(v)
        };
        let hash_field = |raw: &str| -> Result<String, String> {
            if raw.len() > 128 {
                return Err("bad audit hash field".into());
            }
            let v = unesc(raw).ok_or("non-canonical escape in audit hash field")?;
            // Writer alphabet exactly: "genesis" (prev of the
            // first entry) or 64 lowercase hex (SHA-256).
            let hash_ok = v == "genesis"
                || (v.len() == 64
                    && v.bytes()
                        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)));
            if !hash_ok {
                return Err(
                    "audit hash field contains characters outside the writer alphabet".into(),
                );
            }
            Ok(v)
        };
        out.push(AuditEntry {
            seq: parse_u64_strict(f[0]).ok_or("bad seq")?,
            unix: parse_u64_strict(f[1]).ok_or("bad unix")?,
            actor: field(f[2])?,
            action: field(f[3])?,
            target: field(f[4])?,
            outcome: field(f[5])?,
            detail: field(f[6])?,
            prev_hash: hash_field(f[7])?,
            hash: hash_field(f[8])?,
        });
    }
    // Checkpoint-only: save refuses it, load must too — a log
    // truncated to its header is not a verified empty history.
    if anchor_seq > 0 && out.is_empty() {
        return Err("audit checkpoint-only log (anchor with no entries); refusing".into());
    }
    Ok((out, dropped, anchor_seq, anchor_hash))
}
pub fn save_audit(path: &Path, entries: &[AuditEntry]) -> Result<(), String> {
    save_audit_checkpoint(path, entries, 0, 0, "genesis")
}
pub fn save_audit_checkpoint(
    path: &Path,
    entries: &[AuditEntry],
    dropped: u64,
    anchor_seq: u64,
    anchor_hash: &str,
) -> Result<(), String> {
    // Self-poison guard: the proposed log must survive the exact
    // serialize -> parse -> hash-verify round trip a later load
    // performs, before anything is written. A crafted entry with
    // ESC/bidi/control characters, an oversized field, a broken
    // seq/hash chain, a dropped/anchor mismatch, or an anchor the
    // writer would silently drop must be refused here instead of
    // persisting a log no future run can load (or, worse, one
    // that re-roots the chain). A checkpoint header with no
    // entries at all is likewise refused: it claims dropped
    // history nothing in the file can vouch for.
    if entries.is_empty() && anchor_seq > 0 {
        return Err("refusing to save a checkpoint-only audit log (anchor with no entries)".into());
    }
    // Bound before serializing: a huge in-memory list must be
    // refused without first allocating its full text form.
    if entries.len() > crate::AUDIT_CAP {
        return Err("proposed audit log exceeds the entry cap; not saved".into());
    }
    if entries.iter().any(|e| {
        [
            &e.actor,
            &e.action,
            &e.target,
            &e.outcome,
            &e.detail,
            &e.prev_hash,
            &e.hash,
        ]
        .iter()
        .any(|f| f.chars().count() > crate::AUDIT_FIELD_CAP.max(128))
    }) {
        return Err("proposed audit log has an over-cap field; not saved".into());
    }
    let proposed_text = audit_to_text_checkpoint(entries, dropped, anchor_seq, anchor_hash);
    if proposed_text.len() > 16 * 1024 * 1024 {
        return Err("proposed audit log exceeds the loadable size cap; not saved".into());
    }
    let (parsed, parsed_dropped, parsed_anchor_seq, parsed_anchor_hash) =
        verify_audit_text(&proposed_text)
            .map_err(|e| format!("proposed audit log failed verification; not saved: {e}"))?;
    if parsed != entries
        || parsed_dropped != dropped
        || parsed_anchor_seq != anchor_seq
        || parsed_anchor_hash != anchor_hash
    {
        return Err("proposed audit log does not round-trip exactly; not saved".into());
    }
    // No-clobber: never overwrite an existing log that is not an
    // ancestor of the one being saved — two GUI instances, or a
    // stale session, must not silently roll the audit trail back
    // or fork it, even with a longer divergent chain. A corrupt
    // existing log is evidence and is preserved, not replaced.
    // The exact bytes verified here are bound into the write:
    // they are re-read in the pinned directory immediately
    // before the rename, so a log swapped in after verification
    // is refused instead of clobbered (and a log appearing where
    // none existed likewise). Every refusal leaves the existing
    // file byte-for-byte unchanged.
    let existing_raw = match read_text_bounded(path, 16 * 1024 * 1024) {
        Ok(text) => Some(text),
        Err(e) if e.ends_with(": not found") => None,
        Err(e) => {
            return Err(format!(
                "existing audit log not overwritten (it failed verification: {e})"
            ))
        }
    };
    if let Some(raw) = &existing_raw {
        let (existing, _, existing_anchor_seq, existing_anchor_hash) = verify_audit_text(raw)
            .map_err(|e| {
                format!("existing audit log not overwritten (it failed verification: {e})")
            })?;
        // Ancestor check. Each side is an anchor (seq + hash of
        // the last dropped entry, genesis at 0) plus the entries
        // after it. The existing log is an ancestor of the
        // proposed one only when they agree everywhere both have
        // evidence: overlapping entries identical, and each
        // side's anchor hash matching the other side's hash at
        // that seq when the other side covers it.
        let existing_tip = existing
            .last()
            .map(|e| e.seq)
            .unwrap_or(existing_anchor_seq);
        let proposed_tip = entries.last().map(|e| e.seq).unwrap_or(anchor_seq);
        if proposed_tip < existing_tip {
            return Err(format!(
                "existing audit log is newer (seq {existing_tip} > {proposed_tip}); not overwritten"
            ));
        }
        if anchor_seq > existing_tip {
            // Checkpoint jump: the proposed anchor claims history
            // past everything the existing log can vouch for, so
            // accepting it would silently discard the existing
            // entries for an unverifiable anchor.
            return Err(format!(
                "proposed audit checkpoint (anchor seq {anchor_seq}) jumps past the existing log (tip seq {existing_tip}); not overwritten"
            ));
        }
        let hash_at = |entries: &[AuditEntry],
                       anchor_seq: u64,
                       anchor_hash: &str,
                       seq: u64|
         -> Option<String> {
            if seq == anchor_seq {
                Some(anchor_hash.to_string())
            } else if seq > anchor_seq {
                usize::try_from(seq - anchor_seq - 1)
                    .ok()
                    .and_then(|i| entries.get(i))
                    .filter(|e| e.seq == seq)
                    .map(|e| e.hash.clone())
            } else {
                None
            }
        };
        if let Some(h) = hash_at(entries, anchor_seq, anchor_hash, existing_anchor_seq) {
            if h != existing_anchor_hash {
                return Err(
                    "existing audit log diverges from the proposed log at its checkpoint; not overwritten"
                        .into(),
                );
            }
        }
        if let Some(h) = hash_at(
            &existing,
            existing_anchor_seq,
            &existing_anchor_hash,
            anchor_seq,
        ) {
            if h != anchor_hash {
                return Err(
                    "proposed audit checkpoint diverges from the existing log; not overwritten"
                        .into(),
                );
            }
        }
        // Overlapping entries must be identical, not merely end
        // at the same tip hash: a longer fork that rewrites an
        // earlier entry is refused even though its tip is newer.
        for e in &existing {
            if e.seq > anchor_seq {
                let proposed = usize::try_from(e.seq - anchor_seq - 1)
                    .ok()
                    .and_then(|i| entries.get(i));
                if let Some(proposed) = proposed {
                    if proposed.seq == e.seq && proposed != e {
                        return Err(format!(
                            "existing audit log diverges from the proposed log at seq {}; not overwritten",
                            e.seq
                        ));
                    }
                }
            }
        }
    }
    let expected = match &existing_raw {
        Some(raw) => Expected::Contents(raw.as_bytes()),
        None => Expected::Absent,
    };
    write_bytes_atomic(path, proposed_text.as_bytes(), 0o600, expected)
}
/// Load and verify the hash chain (seq from 1, prev-hash linkage,
/// recomputed entry hashes): a tampered, reordered, or mid-log-
/// truncated file is refused instead of silently trusted. Tail
/// truncation still needs an externally anchored head hash.
/// Preflight audit persistence BEFORE executing a mutation:
/// parent must exist-or-be-creatable under a trusted (not
/// group/world-writable, no symlinked component) chain, an
/// existing log must verify and be an ancestor of `entries`,
/// and the proposed log must round-trip. Mirrors save checks
/// without writing.
pub fn audit_preflight(
    path: &Path,
    entries: &[AuditEntry],
    dropped: u64,
    anchor_seq: u64,
    anchor_hash: &str,
) -> Result<(), String> {
    // Parent chain trust (path-based view; fdio re-checks at
    // save time in the pinned directory).
    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        let mut cur = PathBuf::new();
        for comp in parent.components() {
            cur.push(comp.as_os_str());
            if let Ok(meta) = std::fs::symlink_metadata(&cur) {
                if meta.file_type().is_symlink() {
                    // macOS canonical prefixes are the one exception
                    // fdio also allows.
                    #[cfg(target_os = "macos")]
                    if matches!(cur.to_str(), Some("/tmp" | "/var" | "/etc")) {
                        continue;
                    }
                    return Err(format!(
                        "audit parent component {} is a symlink; changes are disabled",
                        cur.display()
                    ));
                }
                #[cfg(unix)]
                {
                    use std::os::unix::fs::MetadataExt as _;
                    // Every ancestor, not just the final parent:
                    // a group/world-writable or foreign-owned
                    // ancestor can rename the final parent and
                    // plant a replacement (fdio enforces the
                    // same predicate at save time).
                    if meta.is_dir() && !dir_trusted(meta.mode(), meta.uid(), euid()) {
                        return Err(format!(
                            "audit parent {} is group/world-writable or owned by another user; changes are disabled",
                            cur.display()
                        ));
                    }
                }
            }
        }
        // Writability probe without creating the log: nearest
        // existing ancestor must be a directory.
        let mut probe = parent;
        loop {
            match std::fs::metadata(probe) {
                Ok(m) if m.is_dir() => {
                    #[cfg(unix)]
                    if probe != parent {
                        use std::os::unix::fs::MetadataExt as _;
                        let writable = if euid() == 0 {
                            true
                        } else if m.uid() == euid() {
                            m.mode() & 0o200 != 0
                        } else {
                            m.mode() & 0o002 != 0
                        };
                        if !writable {
                            return Err(format!(
                                "audit parent {} cannot be created under a read-only ancestor; changes are disabled",
                                parent.display()
                            ));
                        }
                    }
                    break;
                }
                Ok(_) => {
                    return Err(format!(
                        "audit parent {} is not a directory; changes are disabled",
                        probe.display()
                    ))
                }
                Err(_) => match probe.parent() {
                    Some(p) if !p.as_os_str().is_empty() => probe = p,
                    _ => break,
                },
            }
        }
    }
    // Proposed log round-trip (same guard as save).
    if entries.len() > crate::AUDIT_CAP {
        return Err("audit log exceeds the entry cap; changes are disabled".into());
    }
    if entries.is_empty() && anchor_seq > 0 {
        return Err("audit checkpoint-only log; changes are disabled".into());
    }
    let proposed = audit_to_text_checkpoint(entries, dropped, anchor_seq, anchor_hash);
    let (parsed, p_dropped, p_anchor_seq, p_anchor_hash) = verify_audit_text(&proposed)
        .map_err(|e| format!("audit log would not verify ({e}); changes are disabled"))?;
    if parsed != entries
        || p_dropped != dropped
        || p_anchor_seq != anchor_seq
        || p_anchor_hash != anchor_hash
    {
        return Err("audit log would not round-trip exactly; changes are disabled".into());
    }
    // Existing destination must pass save's identity checks
    // (hardlink / group-world access / foreign owner), or the
    // mutation would execute and only then fail to audit.
    #[cfg(unix)]
    if let Ok(meta) = std::fs::symlink_metadata(path) {
        use std::os::unix::fs::MetadataExt as _;
        if meta.is_file()
            && (meta.nlink() > 1
                || meta.mode() & 0o077 != 0
                || (euid() != 0 && meta.uid() != euid()))
        {
            return Err(
                "existing audit log is hardlinked, group/world-accessible, or owned by another user; changes are disabled"
                    .into(),
            );
        }
    }
    // Existing log must verify and not diverge/be newer.
    match read_text_bounded(path, 16 * 1024 * 1024) {
        Ok(raw) => {
            let (existing, _, e_anchor_seq, e_anchor_hash) =
                verify_audit_text(&raw).map_err(|e| {
                    format!("existing audit log does not verify ({e}); changes are disabled")
                })?;
            let existing_tip = existing.last().map(|e| e.seq).unwrap_or(e_anchor_seq);
            let proposed_tip = entries.last().map(|e| e.seq).unwrap_or(anchor_seq);
            if existing_tip != proposed_tip
                || e_anchor_seq != anchor_seq
                || e_anchor_hash != anchor_hash
                || existing != entries
            {
                return Err(
                    "audit log on disk diverges from this session (another instance wrote it); changes are disabled until restart"
                        .into(),
                );
            }
            Ok(())
        }
        Err(e) if e.ends_with(": not found") => {
            if entries.is_empty() && anchor_seq == 0 {
                Ok(())
            } else {
                Err("audit log vanished since startup; changes are disabled".into())
            }
        }
        Err(e) => Err(format!(
            "audit log cannot be read ({e}); changes are disabled"
        )),
    }
}

pub fn load_audit(path: &Path) -> Result<Vec<AuditEntry>, String> {
    Ok(load_audit_checkpoint(path)?.0)
}

/// Load + verify, returning (entries, dropped, anchor_seq, anchor_hash).
/// Verification starts from the checkpoint anchor, so a capped log
/// verifies without its dropped prefix.
pub fn load_audit_checkpoint(path: &Path) -> Result<(Vec<AuditEntry>, u64, u64, String), String> {
    verify_audit_text(&read_text_bounded(path, 16 * 1024 * 1024)?)
}

fn verify_audit_text(text: &str) -> Result<(Vec<AuditEntry>, u64, u64, String), String> {
    let (entries, dropped, anchor_seq, anchor_hash) = audit_from_text_checkpoint(text)?;
    let mut prev = anchor_hash.clone();
    for (i, e) in entries.iter().enumerate() {
        if Some(e.seq)
            != anchor_seq
                .checked_add(i as u64)
                .and_then(|v| v.checked_add(1))
        {
            return Err(format!("audit seq gap at entry {}", e.seq));
        }
        if e.prev_hash != prev {
            return Err(format!("audit chain broken at seq {}", e.seq));
        }
        if crate::audit_hash(e) != e.hash {
            return Err(format!("audit entry seq {} was modified", e.seq));
        }
        prev = e.hash.clone();
    }
    Ok((entries, dropped, anchor_seq, anchor_hash))
}

// ---------------------------------------------------------------- log view
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LogEvent {
    pub action: String,
    pub direction: String,
    pub src: Option<String>,
    pub dst: Option<String>,
    pub proto: Option<String>,
    pub spt: Option<u16>,
    pub dpt: Option<u16>,
    pub raw: String,
}
/// Parse ufw/kernel-style lines (`[UFW BLOCK] IN=... SRC=.. DST=..
/// PROTO=TCP SPT=.. DPT=..`) and plain `BLOCK IN ...` lines. Lines
/// that do not look like firewall log events are skipped, never
/// invented. This reads text only; it does not tail any system log.
pub const MAX_LOG_EVENTS: usize = 100_000;
pub fn parse_log(text: &str) -> Vec<LogEvent> {
    parse_log_detailed(text).0
}

/// Like [`parse_log`], but reports whether the scan was
/// truncated (64 MiB scan budget, event cap, or an over-long
/// line skipped): a truncated scan must not read as a
/// complete count.
pub fn parse_log_detailed(text: &str) -> (Vec<LogEvent>, bool) {
    let mut out = Vec::new();
    let mut truncated = false;
    // Total scan budget: event/line caps alone let unbounded
    // non-event text be scanned line by line forever.
    let mut scanned: usize = 0;
    for line in text.lines() {
        scanned = scanned.saturating_add(line.len() + 1);
        if scanned > 64 * 1024 * 1024 {
            truncated = true;
            break;
        }
        if out.len() >= MAX_LOG_EVENTS {
            truncated = true;
            break;
        }
        // One hostile line must not be uppercased/scanned whole.
        if line.len() > 16 * 1024 {
            truncated = true;
            continue;
        }
        // Kernel/ufw lines are ASCII-space separated. Tab or
        // Unicode-whitespace spellings are not repaired into
        // fields or verdicts; the line is not evidence.
        if line.chars().any(|c| c.is_whitespace() && c != ' ') {
            continue;
        }
        let up = line.to_ascii_uppercase();
        // A bracketed `[UFW X]` verdict is authoritative; a stray
        // action word elsewhere in the line must not outrank it.
        // Without a bracket, the first action word decides.
        // Earliest bracket in the line wins: array order would
        // let a later "[UFW BLOCK]" in a comment outrank the
        // real "[UFW ALLOW]" verdict (and vice versa).
        // The bracket verdict must be a whole token: a glued
        // `note[UFW BLOCK]` or `[UFW BLOCK]IN=...` is not a
        // verdict this parser may mint an event from.
        let bracket = ["BLOCK", "ALLOW", "DENY", "LIMIT", "LOG"]
            .iter()
            .filter_map(|a| {
                let needle = format!("[UFW {a}]");
                up.match_indices(&needle)
                    .find(|(pos, _)| {
                        (*pos == 0 || up.as_bytes()[pos - 1] == b' ')
                            && up
                                .as_bytes()
                                .get(pos + needle.len())
                                .is_none_or(|b| *b == b' ')
                    })
                    .map(|(pos, _)| (pos, a))
            })
            .min_by_key(|(pos, _)| *pos)
            .map(|(_, a)| a);
        let tokens: Vec<&str> = up.split(' ').filter(|w| !w.is_empty()).collect();
        // Plain shape is `ACTION IN|OUT ...` as whole tokens;
        // that structural pair is also the only prose-free
        // direction evidence a plain line carries. A bracketed
        // verdict gets its direction from IN=/OUT= interface
        // fields only: a stray " IN "/" OUT " in a comment must
        // never fabricate a direction for it.
        let plain = tokens.windows(2).find_map(|w| {
            (["BLOCK", "ALLOW", "DENY", "LIMIT", "LOG"].contains(&w[0])
                && matches!(w[1], "IN" | "OUT"))
            .then_some((w[0], w[1]))
        });
        let (action, plain_direction) = match bracket {
            Some(a) => (Some(*a), None),
            None => match plain {
                Some((a, d)) => (Some(a), Some(d)),
                None => (None, None),
            },
        };
        let Some(action) = action else { continue };
        let has_field_token = tokens.iter().any(|w| {
            w.get(..4)
                .is_some_and(|h| h.eq_ignore_ascii_case("SRC=") || h.eq_ignore_ascii_case("DPT="))
        });
        if bracket.is_none() && !has_field_token {
            continue;
        }
        // Duplicate fields with different values are conflicting
        // evidence: the field is unknown, never first-wins.
        // Field tokens are only the contiguous KEY=VALUE run
        // after the verdict: `note SRC=1.2.3.4` in a comment
        // must not supply direction/source.
        let field_tokens: Vec<&str> = {
            let toks: Vec<&str> = line.split(' ').filter(|w| !w.is_empty()).collect();
            let start = toks
                .iter()
                .position(|w| w.contains('=') && !w.starts_with('='))
                .unwrap_or(toks.len());
            let mut end = start;
            while end < toks.len()
                && toks[end].contains('=')
                && toks[end]
                    .split('=')
                    .next()
                    .is_some_and(|k| !k.is_empty() && k.bytes().all(|b| b.is_ascii_alphabetic()))
            {
                end += 1;
            }
            toks[start..end].to_vec()
        };
        let field = |k: &str| -> Option<String> {
            let mut found: Option<String> = None;
            for w in &field_tokens {
                let w = *w;
                // Field keys match case-insensitively (values keep
                // their original case); a lowercase src= must not
                // count as an event with unknown source.
                let v = w
                    .get(..k.len())
                    .filter(|head| head.eq_ignore_ascii_case(k))
                    .map(|_| &w[k.len()..]);
                if let Some(v) = v {
                    // Overlong fields are unknown, never silently
                    // truncated into a fabricated address/value.
                    if v.chars().count() > 128 {
                        return None;
                    }
                    let v: String = v.to_string();
                    match &found {
                        None => found = Some(v),
                        Some(prev) if *prev != v => return None,
                        _ => {}
                    }
                }
            }
            found
        };
        // ufw lines carry both IN= and OUT= (one empty): direction is
        // whichever interface field is non-empty. Both non-empty is
        // conflicting evidence, reported unknown.
        let nonempty = |k: &str| field(k).map(|v| !v.is_empty()).unwrap_or(false);
        let (in_nonempty, out_nonempty) = (nonempty("IN="), nonempty("OUT="));
        // Interface fields, when present at all, are authoritative:
        // a stray " IN " in a comment must not flip an outbound
        // (OUT=eth0) event to inbound.
        // Presence is tracked separately from a known value:
        // duplicate/overlong IN= makes field() unknown, but the
        // token was still there and plain-shape direction must
        // not be fabricated over conflicting interface evidence.
        let has_iface = field_tokens.iter().any(|w| {
            w.get(..3).is_some_and(|h| h.eq_ignore_ascii_case("IN="))
                || w.get(..4).is_some_and(|h| h.eq_ignore_ascii_case("OUT="))
        });
        let direction = if in_nonempty && out_nonempty {
            "unknown"
        } else if in_nonempty {
            "inbound"
        } else if out_nonempty {
            "outbound"
        } else if !has_iface && plain_direction == Some("IN") {
            "inbound"
        } else if !has_iface && plain_direction == Some("OUT") {
            "outbound"
        } else {
            "unknown"
        };
        // Raw is untrusted terminal-bound text: strip control
        // (incl. ESC) and bidi/format characters so a log line
        // cannot inject terminal escapes or disguise itself,
        // and cap it at 1024 bytes on a char boundary.
        let mut raw = String::new();
        let mut raw_truncated = false;
        for c in line.chars() {
            if c.is_control() || crate::is_identity_format_char(c) {
                continue;
            }
            if raw.len() + c.len_utf8() > 1000 {
                raw_truncated = true;
                break;
            }
            raw.push(c);
        }
        if raw_truncated {
            raw.push_str("…[truncated]");
        }
        // Address/proto fields are validated, not copied on
        // trust: a hostname/garbage/empty value is unknown.
        // Normalized spellings: mapped IPv6 collapses to IPv4
        // and proto is uppercased, so downstream string matching
        // cannot miss the same address/protocol in another form.
        let addr = |k: &str| {
            field(k).and_then(|v| {
                v.parse::<std::net::IpAddr>().ok().map(|ip| match ip {
                    std::net::IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
                        Some(v4) => std::net::IpAddr::V4(v4).to_string(),
                        None => ip.to_string(),
                    },
                    v4 => v4.to_string(),
                })
            })
        };
        let proto = field("PROTO=").map(|v| v.to_ascii_uppercase()).filter(|v| {
            matches!(
                v.as_str(),
                "TCP" | "UDP" | "ICMP" | "ICMPV6" | "IGMP" | "GRE" | "ESP" | "AH"
            )
        });
        out.push(LogEvent {
            action: action.to_string(),
            direction: direction.into(),
            src: addr("SRC="),
            dst: addr("DST="),
            proto,
            spt: field("SPT=").and_then(|v| parse_log_port(&v)),
            dpt: field("DPT=").and_then(|v| parse_log_port(&v)),
            raw,
        });
    }
    (out, truncated)
}
fn parse_log_port(v: &str) -> Option<u16> {
    if v.is_empty()
        || v.len() > 5
        || !v.bytes().all(|b| b.is_ascii_digit())
        || (v.len() > 1 && v.starts_with('0'))
    {
        return None;
    }
    // Port 0 is not a real port (same rule as strict_port).
    v.parse::<u16>().ok().filter(|p| *p > 0)
}

pub fn log_summary(events: &[LogEvent]) -> String {
    log_summary_detailed(events, false)
}

pub fn log_summary_detailed(events: &[LogEvent], truncated: bool) -> String {
    let blocked = events
        .iter()
        .filter(|e| e.action == "BLOCK" || e.action == "DENY")
        .count();
    if truncated || events.len() >= MAX_LOG_EVENTS {
        format!(
            "at least {} events (capped), {} blocked/denied in shown set",
            events.len(),
            blocked
        )
    } else {
        format!("{} events, {} blocked/denied", events.len(), blocked)
    }
}

// ------------------------------------------------------------- a11y model
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct A11yNode {
    pub role: &'static str,
    pub label: String,
    pub state: String,
}
/// Semantic tree a screen-reader bridge can consume; labels include
/// action/direction/target/profile so rows are not colour-only.
pub fn a11y_tree(snap: &Snapshot, locale: Locale, selected: Option<&str>) -> Vec<A11yNode> {
    let mut v = vec![
        A11yNode {
            role: "heading",
            label: t(locale, "title").into(),
            state: snap.status.headline(),
        },
        A11yNode {
            role: "button",
            label: t(locale, "refresh").into(),
            state: String::new(),
        },
        A11yNode {
            role: "searchbox",
            label: t(locale, "search").into(),
            state: String::new(),
        },
        A11yNode {
            role: "button",
            label: t(locale, "new_rule").into(),
            state: String::new(),
        },
        A11yNode {
            role: "button",
            label: t(locale, "delete_rule").into(),
            state: if selected.is_some()
                && snap.status.available
                && !snap.status.detail.starts_with("Demo data")
            {
                "enabled".into()
            } else {
                "disabled".into()
            },
        },
    ];
    if snap.status.detail.starts_with("Demo data")
        || snap.rules.iter().any(|r| r.id.starts_with("demo:"))
    {
        v.push(A11yNode {
            role: "alert",
            label: t(locale, "demo").into(),
            state: String::new(),
        });
    }
    for w in snap.warnings.iter().take(20) {
        v.push(A11yNode {
            role: "alert",
            label: clean_text(w, 300),
            state: "warning".into(),
        });
    }
    if snap.warnings.len() > 20 {
        v.push(A11yNode {
            role: "alert",
            label: format!("{} more warnings not shown", snap.warnings.len() - 20),
            state: "truncated".into(),
        });
    }
    if !snap.status.available {
        v.push(A11yNode {
            role: "alert",
            label: t(locale, "unavailable").into(),
            state: clean_text(&snap.status.detail, 300),
        });
    }
    for r in snap.rules.iter().take(crate::analysis::MAX_ANALYZE_RULES) {
        v.push(A11yNode {
            role: "row",
            label: rule_a11y_label(r, locale),
            state: format!(
                "{}{}",
                if Some(r.id.as_str()) == selected {
                    "selected, "
                } else {
                    ""
                },
                if r.enabled { "enabled" } else { "disabled" }
            ),
        });
    }
    if snap.rules.len() > crate::analysis::MAX_ANALYZE_RULES {
        v.push(A11yNode {
            role: "alert",
            label: format!(
                "showing {} of {} rules",
                crate::analysis::MAX_ANALYZE_RULES,
                snap.rules.len()
            ),
            state: "truncated".into(),
        });
    }
    v
}
pub fn rule_a11y_label(r: &Rule, locale: Locale) -> String {
    clean_text(
        &format!(
            "{}: {} {} {}, profile {}",
            r.name,
            action_label(locale, r.action),
            direction_label(locale, r.direction),
            r.target_label(),
            profile_label(locale, r.profile)
        ),
        512,
    )
}
pub fn announcement(snap: &Snapshot, locale: Locale) -> String {
    if !snap.status.available {
        return format!(
            "{}: {}",
            t(locale, "unavailable"),
            clean_text(&snap.status.detail, 300)
        );
    }
    format!("{}; {} rules", snap.status.headline(), snap.rules.len())
}

// ------------------------------------------------------ agent read helpers
/// Local JSON string escape (lib's is private): quotes,
/// backslash and controls can never break out of the string.
fn json_escape_local(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 || crate::is_identity_format_char(c) => {
                if (c as u32) <= 0xffff {
                    out.push_str(&format!("\\u{:04x}", c as u32))
                } else {
                    let v = c as u32 - 0x10000;
                    out.push_str(&format!(
                        "\\u{:04x}\\u{:04x}",
                        0xd800 + (v >> 10),
                        0xdc00 + (v & 0x3ff)
                    ))
                }
            }
            c => out.push(c),
        }
    }
    out
}
pub fn health_json(snap: &Snapshot) -> String {
    // Enabled counts only: a disabled Allow is not exposure, and
    // counting it as allow made partial/off rulesets read clean.
    // Warnings count and capture time ride along so staleness /
    // partial reads are visible to automation.
    let enabled = snap.rules.iter().filter(|r| r.enabled).count();
    let allow = snap
        .rules
        .iter()
        .filter(|r| r.enabled && r.action == Action::Allow)
        .count();
    let block = snap
        .rules
        .iter()
        .filter(|r| r.enabled && r.action == Action::Block)
        .count();
    let other = enabled - allow - block;
    let demo = snap.status.detail.starts_with("Demo data")
        || snap.rules.iter().any(|r| r.id.starts_with("demo:"));
    // Partial is not warnings-only: an unknown enabled state
    // or a rule list past the analysis cap is partial evidence
    // even with no warnings attached.
    let partial = !snap.warnings.is_empty()
        || snap.status.enabled.is_none()
        || snap.rules.len() > crate::analysis::MAX_ANALYZE_RULES;
    format!("{{\"backend\":\"{}\",\"available\":{},\"enabled\":{},\"demo\":{},\"partial\":{},\"rules\":{},\"enabled_rules\":{},\"allow\":{},\"block\":{},\"other\":{},\"warnings\":{},\"captured_at\":{},\"privileged\":{}}}",
        json_escape_local(snap.status.backend.label()), snap.status.available,
        snap.status.enabled.map(|b| b.to_string()).unwrap_or_else(|| "null".into()),
        demo, partial, snap.rules.len(), enabled, allow, block, other, snap.warnings.len(),
        snap.captured_at, snap.status.privileged)
}

/// Sanitize+cap untrusted text for analysis/a11y output (same
/// discipline as finding messages): newline/ESC/bidi in backend
/// text must not forge lines or terminal escapes.
fn clean_text(s: &str, max_chars: usize) -> String {
    crate::sanitize_untrusted(s, max_chars)
}
/// Exposure warnings across the whole set (pure analysis).
pub fn analyze(snap: &Snapshot) -> Vec<String> {
    let mut out = Vec::new();
    // Parser warnings and unknown enabled state are findings, not
    // a clean bill: a partial/conflicting ruleset must not analyse
    // as empty.
    for w in snap.warnings.iter().take(64) {
        out.push(clean_text(w, 300));
    }
    if snap.warnings.len() > 64 {
        out.push(format!(
            "…[truncated: showing 64 of {} warnings]",
            snap.warnings.len()
        ));
    }
    if snap.status.available && snap.status.enabled.is_none() {
        out.push("firewall enabled state is unknown; rules may not be enforced".into());
    }
    if snap.status.available && snap.status.enabled == Some(false) {
        if snap.rules.is_empty() {
            out.push("firewall is OFF and no rules are configured".into());
        } else {
            out.push("firewall is OFF while rules exist; rules are not being enforced".into());
        }
    }
    if !snap.status.available {
        out.push(format!(
            "backend unavailable: {}",
            clean_text(&snap.status.detail, 300)
        ));
    }
    let mut rule_warnings = 0usize;
    let mut rule_warnings_total = 0usize;
    for r in snap.rules.iter().take(crate::analysis::MAX_ANALYZE_RULES) {
        if !r.enabled {
            continue; // disabled rules expose nothing
        }
        for w in r.warnings() {
            rule_warnings_total += 1;
            if rule_warnings < 64 {
                rule_warnings += 1;
                out.push(format!(
                    "{}: {}",
                    clean_text(&r.name, 128),
                    clean_text(&w, 300)
                ));
            }
        }
    }
    if rule_warnings_total > rule_warnings {
        out.push(format!(
            "…[truncated: showing {rule_warnings} of {rule_warnings_total} rule warnings]"
        ));
    }
    // Duplicate/shadowed/conflicting rules are exposure-relevant:
    // analysis must not report a clean set while they exist.
    for f in crate::analysis::analyze_rules(&snap.rules) {
        out.push(format!(
            "{}: {}",
            f.kind.label(),
            clean_text(&f.message, 512)
        ));
    }
    if snap.rules.len() > crate::analysis::MAX_ANALYZE_RULES {
        out.push(format!(
            "only the first {} of {} rules were analysed for duplicates/conflicts",
            crate::analysis::MAX_ANALYZE_RULES,
            snap.rules.len()
        ));
    }
    out
}
pub fn export_rules_json(snap: &Snapshot) -> String {
    crate::snapshot_to_json(snap)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{demo_snapshot, Backend, Protocol};
    #[test]
    fn prefs_roundtrip_and_garbage() {
        let p = Prefs {
            theme: "dark".into(),
            profile: Profile::Public,
            locale: Locale::Fr,
        };
        assert_eq!(Prefs::from_text(&p.to_text()), p);
        assert_eq!(
            Prefs::from_text("junk\ntheme=evil\nlocale=xx"),
            Prefs::default()
        );
    }
    #[test]
    fn i18n_labels() {
        assert_eq!(t(Locale::Fr, "new_rule"), "Nouvelle règle");
        assert_eq!(Locale::parse("de-DE"), Some(Locale::De));
        assert_eq!(Locale::parse("xx"), None);
    }
    #[test]
    fn log_parse_ufw_and_skip_junk() {
        let ev = parse_log("Jan 1 host kernel: [UFW BLOCK] IN=eth0 OUT= SRC=1.2.3.4 DST=5.6.7.8 PROTO=TCP SPT=1111 DPT=22\nhello world\nrandom BLOCK party\n");
        assert_eq!(ev.len(), 1);
        assert_eq!(ev[0].dpt, Some(22));
        assert_eq!(ev[0].direction, "inbound");
        assert!(log_summary(&ev).contains("1 blocked"));
    }
    #[test]
    fn proof48_log_earliest_bracket_interface_and_port_zero() {
        // Earliest bracket verdict wins, not BLOCK-first array order.
        let ev =
            parse_log("[UFW ALLOW] IN=eth0 OUT= SRC=1.1.1.1 DST=2.2.2.2 DPT=22 note [UFW BLOCK]\n");
        assert_eq!(ev[0].action, "ALLOW");
        // Interface fields are authoritative over a stray " IN " word.
        let ev =
            parse_log("[UFW BLOCK] IN= OUT=eth0 SRC=1.1.1.1 DST=2.2.2.2 DPT=0 seen IN comment\n");
        assert_eq!(ev[0].direction, "outbound");
        assert_eq!(ev[0].dpt, None, "port 0 is not a real port");
        // Lowercase field keys still carry their values.
        let ev = parse_log("[UFW BLOCK] in=eth0 out= src=1.1.1.1 dst=2.2.2.2 dpt=443\n");
        assert_eq!(ev[0].src.as_deref(), Some("1.1.1.1"));
        assert_eq!(ev[0].dpt, Some(443));
        assert_eq!(ev[0].direction, "inbound");
    }

    #[test]
    fn a11y_and_health_demo() {
        let snap = demo_snapshot();
        let tree = a11y_tree(&snap, Locale::Es, snap.rules.first().map(|r| r.id.as_str()));
        assert!(tree
            .iter()
            .any(|n| n.role == "row" && n.state.starts_with("selected")));
        assert!(health_json(&snap).contains("\"rules\":"));
        assert!(export_rules_json(&snap).contains("rules"));
        let _ = analyze(&snap);
    }
    #[test]
    fn log_parse_outbound_and_caps() {
        // Real ufw outbound shape: IN= present but empty.
        let ev = parse_log(
            "[UFW BLOCK] IN= OUT=eth0 SRC=10.0.0.2 DST=8.8.8.8 PROTO=UDP SPT=5353 DPT=53\n",
        );
        assert_eq!(ev.len(), 1);
        assert_eq!(ev[0].direction, "outbound");
        let many =
            "[UFW BLOCK] IN=eth0 SRC=1.1.1.1 DST=2.2.2.2 DPT=22\n".repeat(MAX_LOG_EVENTS + 5);
        assert_eq!(parse_log(&many).len(), MAX_LOG_EVENTS);
        let long = format!("[UFW BLOCK] IN=eth0 SRC=1.1.1.1 {}", "x".repeat(5000));
        assert!(parse_log(&long)[0].raw.len() <= 1024);
    }
    #[test]
    fn audit_load_verifies_chain_and_atomic_write() {
        let dir = std::env::temp_dir().join(format!("crabby-fw-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        let path = dir.join("audit.txt");
        let mut e = AuditEntry {
            seq: 1,
            unix: 42,
            actor: "a".into(),
            action: "firewall.status".into(),
            target: "-".into(),
            outcome: "read".into(),
            detail: "x\ry".into(),
            prev_hash: "genesis".into(),
            hash: String::new(),
        };
        e.hash = crate::audit_hash(&e);
        save_audit(&path, &[e.clone()]).unwrap();
        assert_eq!(load_audit(&path).unwrap(), vec![e.clone()]);
        // Tamper with the detail: chain verification must refuse.
        let text = std::fs::read_to_string(&path)
            .unwrap()
            .replace("x\\ry", "forged");
        std::fs::write(&path, text).unwrap();
        assert!(load_audit(&path).unwrap_err().contains("modified"));
        // Bounded read refuses oversized files by name.
        assert!(read_text_bounded(&path, 4).unwrap_err().contains("exceeds"));
        let _ = std::fs::remove_dir_all(&dir);
    }
    #[test]
    fn audit_text_roundtrip() {
        let e = AuditEntry {
            seq: 1,
            unix: 42,
            actor: "a\tb".into(),
            action: "firewall.status".into(),
            target: "-".into(),
            outcome: "read".into(),
            detail: "x\ny".into(),
            prev_hash: "genesis".into(),
            hash: "a".repeat(64),
        };
        assert_eq!(
            audit_from_text(&audit_to_text(&[e.clone()])).unwrap(),
            vec![e]
        );
        assert!(audit_from_text("1\t2").is_err());
    }
    #[test]
    fn rule_label_not_colour_only() {
        let r = Rule::new_port(
            "ssh",
            Action::Allow,
            Direction::Inbound,
            Protocol::Tcp,
            (22, 22),
            Profile::Home,
            Backend::Ufw,
        );
        assert!(rule_a11y_label(&r, Locale::En).contains("Allow Inbound port 22"));
    }

    #[test]
    fn read_text_bounded_refuses_symlink_fifo_and_cap_overflow() {
        let dir = std::env::temp_dir().join(format!("crabby-fw-bounded-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        std::fs::write(dir.join("real.txt"), "hello").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(dir.join("real.txt"), std::fs::Permissions::from_mode(0o644))
                .unwrap();
        }
        assert_eq!(
            read_text_bounded(&dir.join("real.txt"), u64::MAX).unwrap(),
            "hello"
        );
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(dir.join("real.txt"), dir.join("link.txt")).unwrap();
            assert!(read_text_bounded(&dir.join("link.txt"), 1024).is_err());
            let fifo = dir.join("fifo");
            if std::process::Command::new("mkfifo")
                .arg(&fifo)
                .status()
                .map(|s| s.success())
                .unwrap_or(false)
            {
                assert!(read_text_bounded(&fifo, 1024).is_err());
            }
        }
        let _ = std::fs::remove_dir_all(&dir);
    }
    #[test]
    fn prefs_to_text_cannot_inject_lines() {
        let p = Prefs {
            theme: "glass\nprofile=public\nlocale=fr".into(),
            ..Prefs::default()
        };
        let text = p.to_text();
        assert_eq!(text.lines().count(), 3, "{text}");
        assert_eq!(Prefs::from_text(&text).profile, Profile::All);
    }
    #[test]
    fn audit_checkpoint_roundtrip_verifies_from_anchor() {
        let dir = std::env::temp_dir().join(format!("crabby-fw-ckpt-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        let path = dir.join("audit.txt");
        let anchor = "b".repeat(64);
        let mut e = AuditEntry {
            seq: 10,
            unix: 42,
            actor: "a".into(),
            action: "firewall.status".into(),
            target: "-".into(),
            outcome: "read".into(),
            detail: "x".into(),
            prev_hash: anchor.clone(),
            hash: String::new(),
        };
        e.hash = crate::audit_hash(&e);
        save_audit_checkpoint(&path, &[e.clone()], 9, 9, &anchor).unwrap();
        let (entries, dropped, anchor_seq, anchor_hash) = load_audit_checkpoint(&path).unwrap();
        assert_eq!(entries, vec![e]);
        assert_eq!(
            (dropped, anchor_seq, anchor_hash.as_str()),
            (9, 9, anchor.as_str())
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn hostile_audit_hash_injection_and_checkpoint() {
        let e = AuditEntry {
            seq: 1,
            unix: 42,
            actor: "a".into(),
            action: "x".into(),
            target: "-".into(),
            outcome: "read".into(),
            detail: "d".into(),
            prev_hash: "genesis\tx".into(),
            hash: "abc\n1\tforged".into(),
        };
        let text = audit_to_text(&[e.clone()]);
        assert_eq!(text.lines().count(), 1, "{text:?}");
        // Hash fields outside the writer alphabet are refused
        // on load even though esc() kept them on one line.
        assert!(audit_from_text(&text).is_err());
        let ck = audit_to_text_checkpoint(&[], 9, 9, "anchor\nforged");
        assert_eq!(ck.lines().count(), 1, "{ck:?}");
        assert!(audit_from_text_checkpoint(&ck).is_err());
        // dropped/anchor disagreement is tampering, not a valid checkpoint.
        assert!(audit_from_text_checkpoint("#checkpoint\t0\t9\tanchorhash").is_err());
        assert!(audit_from_text_checkpoint("#checkpoint\t9\t0\tanchorhash").is_err());
    }
    #[test]
    fn hostile_prefs_duplicates_locale_and_analyze_findings() {
        let p = Prefs::from_text("profile=public\nprofile=home\ntheme=dark\ntheme=light\n");
        assert_eq!(
            p.profile,
            Profile::Public,
            "duplicate prefs key silently overwrote"
        );
        assert_eq!(p.theme, "dark");
        assert_eq!(Locale::parse("en-"), None);
        assert_eq!(Locale::parse("en-!!"), None);
        assert_eq!(Locale::parse("en_US.UTF-8"), Some(Locale::En));
        let mut snap = demo_snapshot();
        let mut dup = snap.rules[1].clone();
        dup.id = "demo:dup".into();
        dup.name = "Web server copy".into();
        snap.rules.push(dup);
        assert!(
            analyze(&snap)
                .iter()
                .any(|w| w.to_ascii_lowercase().contains("duplicate")
                    || w.to_ascii_lowercase().contains("covered")),
            "{:?}",
            analyze(&snap)
        );
    }
    #[test]
    fn proof16_log_conflicts_and_prefs_scan_cap() {
        // Bracket verdict wins over a stray action word; duplicate
        // conflicting fields and both-directions are unknown.
        let ev = parse_log("[UFW ALLOW] IN=eth0 OUT=eth1 SRC=1.1.1.1 SRC=2.2.2.2 DST=3.3.3.3 PROTO=TCP DPT=22 DPT=443 BLOCK\n");
        assert_eq!(ev.len(), 1);
        assert_eq!(ev[0].action, "ALLOW", "{ev:?}");
        assert_eq!(ev[0].direction, "unknown");
        assert_eq!(ev[0].src, None);
        assert_eq!(ev[0].dpt, None);
        assert_eq!(ev[0].dst.as_deref(), Some("3.3.3.3"));
        // Prefs scan is bounded: keys after the cap are not applied.
        let mut text = String::new();
        for i in 0..2000 {
            text.push_str(&format!("junk{i}=x\n"));
        }
        text.push_str("theme=dark\nprofile=public\n");
        let p = Prefs::from_text(&text);
        assert_eq!(p.theme, "glass");
        assert_eq!(p.profile, Profile::All);
    }

    #[test]
    fn proof32_audit_noncanonical_escapes_refuse() {
        // \q / trailing backslash are not escapes esc() emits;
        // preserving them lets a foreign audit line verify
        // against a hash computed over rewritten text.
        for bad in [
            "1\t1\ta\\qctor\tact\ttgt\tok\tdet\tgenesis\th1",
            "1\t1\tactor\\\tact\ttgt\tok\tdet\tgenesis\th1",
            "#checkpoint\t0\t0\tgen\\qesis",
        ] {
            assert!(audit_from_text_checkpoint(bad).is_err(), "{bad:?}");
        }
    }
}

#[cfg(test)]
mod proof74_tests {
    use super::*;

    #[test]
    fn proof74_locale_garbage_suffix_refused() {
        for bad in ["en-US.", "en-.", "en-@", "en-US..UTF-8", "en-US@", "en-.US"] {
            assert_eq!(Locale::parse(bad), None, "{bad:?}");
        }
        assert_eq!(Locale::parse("en_US.UTF-8"), Some(Locale::En));
        assert_eq!(Locale::parse("de-DE"), Some(Locale::De));
    }

    #[test]
    fn proof74_audit_checkpoint_genesis_anchor_not_forgeable() {
        // A 0/0 checkpoint is genesis; an arbitrary anchor hash
        // there must not re-root the chain at a forged prev_hash.
        assert!(audit_from_text_checkpoint("#checkpoint\t0\t0\tforged").is_err());
        assert!(audit_from_text_checkpoint("#checkpoint\t0\t0\tgenesis").is_ok());
        // Raw control/format chars are not fields esc() produced.
        assert!(audit_from_text("1\t1\ta\u{1b}ctor\tact\ttgt\tok\tdet\tgenesis\th1").is_err());
        assert!(audit_from_text("1\t1\tactor\tact\ttgt\tok\tdet\u{202e}\tgenesis\th1").is_err());
    }

    #[test]
    fn proof74_log_fields_validated_not_truncated() {
        let ev = parse_log(
            "[UFW BLOCK] IN=eth0 OUT= SRC=999.1.1.1 DST=evil.example PROTO=BANANA SPT=1111 DPT=22\n",
        );
        assert_eq!(ev.len(), 1);
        assert_eq!(ev[0].src, None, "invalid src kept: {ev:?}");
        assert_eq!(ev[0].dst, None, "hostname dst kept: {ev:?}");
        assert_eq!(ev[0].proto, None, "garbage proto kept: {ev:?}");
        assert_eq!(ev[0].dpt, Some(22));
        // Empty and overlong fields are unknown, never Some("")
        // or a silently truncated fabricated address.
        let long = "1".repeat(200);
        let ev = parse_log(&format!(
            "[UFW BLOCK] IN=eth0 SRC= DST={long} PROTO=TCP DPT=22\n"
        ));
        assert_eq!(ev[0].src, None);
        assert_eq!(ev[0].dst, None);
        let ev = parse_log("[UFW BLOCK] IN=eth0 SRC=1.2.3.4 DST=5.6.7.8 PROTO=TCP DPT=22\n");
        assert_eq!(ev[0].src.as_deref(), Some("1.2.3.4"));
        assert_eq!(ev[0].proto.as_deref(), Some("TCP"));
    }
}

#[cfg(test)]
mod proof138_tests {
    use super::*;

    #[test]
    fn proof138_prefs_exact_writer_grammar() {
        // Writer emits exactly `key=value` LF lines; padded,
        // tabbed, NBSP or CRLF spellings are not repaired into
        // settings, and a non-canonical line does not claim the
        // key against a later canonical one.
        for bad in [
            "theme =dark\n",
            "theme= dark\n",
            "theme=dark \n",
            " theme=dark\n",
            "\ttheme=dark\n",
            "theme=\u{a0}dark\n",
            "theme=dark\r\n",
            "profile= public\n",
            "locale= fr\n",
        ] {
            assert_eq!(Prefs::from_text(bad), Prefs::default(), "{bad:?}");
        }
        let p = Prefs::from_text("theme =light\ntheme=dark\nprofile=public\nlocale=fr\n");
        assert_eq!(p.theme, "dark");
        assert_eq!(p.profile, Profile::Public);
        assert_eq!(p.locale, Locale::Fr);
        // Canonical duplicate still first-wins.
        assert_eq!(Prefs::from_text("theme=dark\ntheme=light\n").theme, "dark");
    }

    #[test]
    fn proof138_audit_exact_lines_and_hash_fields() {
        let good = format!(
            "1\t1\tactor\tact\ttgt\tok\tdet\tgenesis\t{}",
            "a".repeat(64)
        );
        assert!(audit_from_text(&good).is_ok());
        for bad in [
            format!("\n{good}"),
            format!("{good}\n"),
            format!("{good}\n\n"),
            format!("   \n{good}"),
            format!("\u{a0}\n{good}"),
            format!("{good}\r"),
            "1\t1\tactor\tact\ttgt\tok\tdet\rx\tgenesis\th1".to_string(),
            // Hash fields get the same control/format refusal as
            // every other field and the checkpoint anchor.
            "1\t1\tactor\tact\ttgt\tok\tdet\tgenesis\th\u{1b}1".to_string(),
            "1\t1\tactor\tact\ttgt\tok\tdet\tgen\u{202e}esis\th1".to_string(),
            "1\t1\tactor\tact\ttgt\tok\tdet\tgenesis\th\u{13430}".to_string(),
            format!("\n#checkpoint\t0\t0\tgenesis"),
        ] {
            assert!(audit_from_text_checkpoint(&bad).is_err(), "{bad:?}");
        }
        assert!(audit_from_text_checkpoint("").is_ok());
        assert!(audit_from_text_checkpoint("#checkpoint\t0\t0\tgenesis").is_ok());
    }

    #[test]
    fn proof138_log_token_boundaries_ascii_space_only() {
        // Bracket verdict must be a whole token, fields are
        // ASCII-space tokens: glued/Unicode-whitespace spellings
        // mint no event and no field values.
        for bad in [
            "note[UFW BLOCK] IN=eth0 SRC=1.1.1.1 DST=2.2.2.2 DPT=22\n",
            "[UFW BLOCK]IN=eth0 SRC=1.1.1.1 DST=2.2.2.2 DPT=22\n",
            "[UFW BLOCK]\tIN=eth0\tSRC=1.1.1.1\tDST=2.2.2.2\tDPT=22\n",
            "[UFW BLOCK] IN=eth0\u{a0}SRC=1.1.1.1 DST=2.2.2.2 DPT=22\n",
            "BLOCK\tIN SRC=1.1.1.1 DST=2.2.2.2 DPT=22\n",
            "random BLOCK party SRC=1.1.1.1\n",
        ] {
            assert!(parse_log(bad).is_empty(), "{bad:?} -> {:?}", parse_log(bad));
        }
        // Canonical ufw and plain shapes still parse.
        let ev = parse_log(
            "Jan  1 host kernel: [UFW BLOCK] IN=eth0 OUT= SRC=1.1.1.1 DST=2.2.2.2 PROTO=TCP DPT=22\n",
        );
        assert_eq!(ev.len(), 1);
        assert_eq!(ev[0].src.as_deref(), Some("1.1.1.1"));
        let ev = parse_log("BLOCK IN SRC=1.1.1.1 DST=2.2.2.2 DPT=22\n");
        assert_eq!(ev.len(), 1);
        assert_eq!(ev[0].direction, "inbound");
    }
}

#[cfg(test)]
mod proof158_tests {
    use super::*;

    #[test]
    fn proof158_prefs_locale_exact_writer_code_only() {
        // to_text emits Locale::code() only (en/fr/de/es);
        // Locale::parse env leniency (case, region, codeset)
        // must not repair a persisted prefs value.
        assert_eq!(Prefs::from_text("locale=fr\n").locale, Locale::Fr);
        for bad in [
            "locale=FR\n",
            "locale=fr-FR\n",
            "locale=fr_FR.UTF-8\n",
            "locale=fr@euro\n",
        ] {
            assert_eq!(Prefs::from_text(bad).locale, Locale::En, "{bad:?}");
        }
    }

    #[test]
    fn proof158_audit_checkpoint_genesis_anchor_only_at_zero() {
        // "genesis" is the seq-0 anchor; a checkpoint claiming
        // dropped entries anchored at genesis re-roots the
        // chain at a forged prev_hash for seq anchor+1.
        assert!(audit_from_text_checkpoint("#checkpoint\t0\t0\tgenesis").is_ok());
        assert!(audit_from_text_checkpoint("#checkpoint\t9\t9\tgenesis").is_err());
        // Checkpoint-only (anchor, no entries) is refused.
        assert!(audit_from_text_checkpoint("#checkpoint\t9\t9\tanchorhash").is_err());
    }

    #[test]
    fn resume1_audit_save_never_clobbers_newer_corrupt_or_symlink() {
        let dir = std::env::temp_dir().join(format!("crabby-fw-noclobber-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        let path = dir.join("audit.txt");
        let mk = |seq: u64, prev: &str| {
            let mut e = AuditEntry {
                seq,
                unix: 42,
                actor: "a".into(),
                action: "x".into(),
                target: "-".into(),
                outcome: "read".into(),
                detail: "d".into(),
                prev_hash: prev.into(),
                hash: String::new(),
            };
            e.hash = crate::audit_hash(&e);
            e
        };
        let e1 = mk(1, "genesis");
        let e2 = mk(2, &e1.hash);
        save_audit(&path, &[e1.clone(), e2.clone()]).unwrap();
        // Stale session saving only seq 1 must not roll back seq 2.
        assert!(save_audit(&path, &[e1.clone()]).is_err());
        assert_eq!(load_audit(&path).unwrap().len(), 2);
        // Divergent same-tip log refused.
        let mut fork = mk(2, &e1.hash);
        fork.detail = "fork".into();
        fork.hash = crate::audit_hash(&fork);
        assert!(save_audit(&path, &[e1.clone(), fork]).is_err());
        // Corrupt existing log is preserved, not replaced.
        std::fs::write(&path, "garbage").unwrap();
        assert!(save_audit(&path, &[e1.clone()]).is_err());
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "garbage");
        #[cfg(unix)]
        {
            // Symlink destination refused; target untouched.
            let victim = dir.join("victim.txt");
            std::fs::write(&victim, "keep").unwrap();
            let link = dir.join("link.txt");
            std::os::unix::fs::symlink(&victim, &link).unwrap();
            assert!(write_atomic(&link, "evil").is_err());
            assert_eq!(std::fs::read_to_string(&victim).unwrap(), "keep");
            assert!(link.symlink_metadata().unwrap().file_type().is_symlink());
            // Hardlinked destination refused (rename would fork it).
            let hard = dir.join("hard.txt");
            std::fs::hard_link(&victim, &hard).unwrap();
            assert!(write_atomic(&hard, "evil").is_err());
            assert_eq!(std::fs::read_to_string(&victim).unwrap(), "keep");
        }
        let _ = std::fs::remove_dir_all(&dir);
    }
}

#[cfg(test)]
mod firewall2_toctou_tests {
    use super::*;

    fn fixture(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("crabby-fw2-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        dir
    }

    #[cfg(unix)]
    #[test]
    fn symlinked_parent_refused_for_read_and_write_victim_intact() {
        let dir = fixture("parent");
        std::fs::create_dir_all(dir.join("real")).unwrap();
        std::fs::write(dir.join("real/prefs.txt"), "keep").unwrap();
        std::os::unix::fs::symlink(dir.join("real"), dir.join("linkdir")).unwrap();
        // A parent swapped (or planted) as a symlink must not
        // redirect a prefs/audit read or save into its target.
        assert!(read_text_bounded(&dir.join("linkdir/prefs.txt"), 1024).is_err());
        assert!(write_atomic(&dir.join("linkdir/prefs.txt"), "evil").is_err());
        assert!(write_atomic(&dir.join("linkdir/new.txt"), "evil").is_err());
        assert_eq!(
            std::fs::read_to_string(dir.join("real/prefs.txt")).unwrap(),
            "keep"
        );
        assert!(!dir.join("real/new.txt").exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn fallback_read_refuses_symlinked_prefs_and_audit() {
        // Glint #1240 follow-up: the non-fd-relative fallback
        // (Windows) opened by path and followed a planted
        // prefs/audit symlink to its target. The fallback must
        // refuse the link itself; the reparse attribute check
        // covers junctions/other reparse points too.
        assert!(windows_reparse_point(0x0000_0400));
        assert!(windows_reparse_point(0x0000_0420));
        assert!(!windows_reparse_point(0x0000_0020));
        assert!(!windows_reparse_point(0));
        let dir = fixture("fallback-link");
        let victim = dir.join("victim.txt");
        std::fs::write(&victim, "keep").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(&victim, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        assert_eq!(read_bytes_bounded_fallback(&victim, 1024).unwrap(), b"keep");
        #[cfg(unix)]
        for name in ["prefs.txt", "audit.txt"] {
            let link = dir.join(name);
            std::os::unix::fs::symlink(&victim, &link).unwrap();
            assert!(read_bytes_bounded_fallback(&link, 1024).is_err(), "{name}");
            assert!(read_text_bounded(&link, 1024).is_err(), "{name}");
        }
        assert_eq!(std::fs::read_to_string(&victim).unwrap(), "keep");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn expected_contents_and_absent_bind_the_rename() {
        let dir = fixture("expected");
        let path = dir.join("audit.txt");
        // Absent expectation: a file appearing after validation
        // is not clobbered.
        std::fs::write(&path, "appeared").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        assert!(write_bytes_atomic(&path, b"new", 0o600, Expected::Absent).is_err());
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "appeared");
        // Contents expectation: exact validated bytes may be
        // replaced; different bytes may not.
        assert!(write_bytes_atomic(&path, b"new", 0o600, Expected::Contents(b"other")).is_err());
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "appeared");
        write_bytes_atomic(&path, b"new", 0o600, Expected::Contents(b"appeared")).unwrap();
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "new");
        // Nested parents are created and the save round-trips.
        let nested = dir.join("a/b/prefs.txt");
        write_atomic(&nested, "theme=dark").unwrap();
        assert_eq!(read_text_bounded(&nested, 1024).unwrap(), "theme=dark");
        let _ = std::fs::remove_dir_all(&dir);
    }
}

#[cfg(test)]
mod resume2_bundle_tests {
    use super::*;

    fn entry(seq: u64, prev: &str, detail: &str) -> AuditEntry {
        let mut e = AuditEntry {
            seq,
            unix: 42,
            actor: "a".into(),
            action: "x".into(),
            target: "-".into(),
            outcome: "read".into(),
            detail: detail.into(),
            prev_hash: prev.into(),
            hash: String::new(),
        };
        e.hash = crate::audit_hash(&e);
        e
    }

    fn fixture(tag: &str) -> PathBuf {
        let dir =
            std::env::temp_dir().join(format!("crabby-fw-resume2-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        dir
    }

    #[test]
    fn audit_save_rejects_longer_fork_and_checkpoint_jump() {
        let dir = fixture("fork");
        let path = dir.join("audit.txt");
        let e1 = entry(1, "genesis", "d");
        let e2 = entry(2, &e1.hash, "d");
        save_audit(&path, &[e1.clone(), e2.clone()]).unwrap();
        let before = std::fs::read_to_string(&path).unwrap();
        // Longer fork: rewrites seq 2 and extends past the tip.
        // A tip-only comparison accepted this and discarded e2.
        let fork2 = entry(2, &e1.hash, "fork");
        let fork3 = entry(3, &fork2.hash, "d");
        assert!(save_audit(&path, &[e1.clone(), fork2, fork3]).is_err());
        assert_eq!(std::fs::read_to_string(&path).unwrap(), before);
        // Checkpoint jump: anchor claims history past the tip.
        let jumped = entry(100, "forgedanchor", "d");
        assert!(save_audit_checkpoint(&path, &[jumped], 99, 99, "forgedanchor").is_err());
        assert_eq!(std::fs::read_to_string(&path).unwrap(), before);
        // Checkpoint-only: no entries vouch for the anchor.
        assert!(save_audit_checkpoint(&path, &[], 2, 2, &e2.hash).is_err());
        assert_eq!(std::fs::read_to_string(&path).unwrap(), before);
        // Legitimate extension and retention-style compaction
        // (anchor at the existing tip, then a new entry) pass.
        let e3 = entry(3, &e2.hash, "d");
        save_audit(&path, &[e1.clone(), e2.clone(), e3.clone()]).unwrap();
        let e4 = entry(4, &e3.hash, "d");
        save_audit_checkpoint(&path, &[e4.clone()], 3, 3, &e3.hash).unwrap();
        assert_eq!(load_audit(&path).unwrap(), vec![e4]);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn audit_save_rejects_self_poisoning_entries() {
        let dir = fixture("poison");
        let path = dir.join("audit.txt");
        let e1 = entry(1, "genesis", "d");
        save_audit(&path, &[e1.clone()]).unwrap();
        let before = std::fs::read_to_string(&path).unwrap();
        // ESC in detail: hash is self-consistent, but no later
        // load would accept the field, so saving must refuse.
        let esc = entry(2, &e1.hash, "bad\u{1b}[31mred");
        assert!(save_audit(&path, &[e1.clone(), esc]).is_err());
        assert_eq!(std::fs::read_to_string(&path).unwrap(), before);
        // Bidi/format and oversized fields likewise.
        let bidi = entry(2, &e1.hash, "bad\u{202e}name");
        assert!(save_audit(&path, &[e1.clone(), bidi]).is_err());
        let big = entry(2, &e1.hash, &"x".repeat(crate::AUDIT_FIELD_CAP + 1));
        assert!(save_audit(&path, &[e1.clone(), big]).is_err());
        // Broken hash chain in the proposal itself.
        let mut broken = entry(2, &e1.hash, "d");
        broken.hash = "deadbeef".into();
        assert!(save_audit(&path, &[e1.clone(), broken]).is_err());
        assert_eq!(std::fs::read_to_string(&path).unwrap(), before);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn prefs_invalid_first_value_does_not_claim_key() {
        let p = Prefs::from_text(
            "theme=evil\ntheme=dark\nprofile=nope\nprofile=public\nlocale=xx\nlocale=fr\n",
        );
        assert_eq!(p.theme, "dark");
        assert_eq!(p.profile, Profile::Public);
        assert_eq!(p.locale, Locale::Fr);
        // A valid first value still wins over later duplicates.
        assert_eq!(Prefs::from_text("theme=dark\ntheme=light\n").theme, "dark");
    }

    #[test]
    fn log_direction_not_fabricated_from_prose_and_raw_sanitized() {
        // Bracket verdict with no interface fields: prose IN/OUT
        // is not direction evidence.
        let ev = parse_log("[UFW BLOCK] SRC=1.1.1.1 DST=2.2.2.2 DPT=22 seen IN comment\n");
        assert_eq!(ev.len(), 1);
        assert_eq!(ev[0].direction, "unknown");
        let ev = parse_log("[UFW ALLOW] SRC=1.1.1.1 DST=2.2.2.2 DPT=22 going OUT now\n");
        assert_eq!(ev[0].direction, "unknown");
        // Structural plain shape still carries its direction.
        let ev = parse_log("BLOCK OUT SRC=1.1.1.1 DST=2.2.2.2 DPT=22\n");
        assert_eq!(ev[0].direction, "outbound");
        // Raw strips ESC/bidi and stays capped.
        let line = format!(
            "[UFW BLOCK] IN=eth0 SRC=1.1.1.1 DST=2.2.2.2 DPT=22 \u{1b}[31m\u{202e}{}",
            "x".repeat(5000)
        );
        let ev = parse_log(&line);
        assert_eq!(ev.len(), 1);
        assert!(!ev[0].raw.contains('\u{1b}'), "{:?}", ev[0].raw);
        assert!(!ev[0].raw.contains('\u{202e}'), "{:?}", ev[0].raw);
        assert!(ev[0].raw.len() <= 1024);
    }

    #[test]
    fn temp_name_stays_short_for_long_destinations() {
        let long = "a".repeat(255);
        let tmp = short_temp_name(&long, u128::MAX, u64::MAX, 15);
        assert!(tmp.len() < 100, "{tmp}");
        assert_ne!(
            short_temp_name("prefs.txt", 1, 1, 0),
            short_temp_name("audit.txt", 1, 1, 0)
        );
    }
}

#[cfg(test)]
mod firewall4_bundle_tests {
    use super::*;
    use crate::{Backend, FirewallStatus};

    #[test]
    fn checkpoint_only_and_hash_alphabet_refused() {
        assert!(audit_from_text_checkpoint("#checkpoint\t9\t9\tanchorhash").is_err());
        assert!(audit_from_text_checkpoint("#checkpoint\t0\t0\tgenesis").is_ok());
    }

    #[test]
    fn log_direction_conflicting_iface_and_normalization() {
        let ev = parse_log("BLOCK IN IN=eth0 IN=eth1 SRC=::ffff:1.2.3.4 DPT=22 PROTO=tcp\n");
        assert_eq!(ev.len(), 1);
        assert_eq!(ev[0].direction, "unknown");
        assert_eq!(ev[0].src.as_deref(), Some("1.2.3.4"));
        assert_eq!(ev[0].proto.as_deref(), Some("TCP"));
    }

    #[test]
    fn health_counts_enabled_only_and_analyze_sanitizes() {
        let mut snap = Snapshot {
            captured_at: 123,
            status: FirewallStatus {
                backend: Backend::Ufw,
                available: true,
                enabled: Some(false),
                profile: Profile::All,
                default_inbound: None,
                default_outbound: None,
                detail: "off\u{1b}[31m\nforged".into(),
                privileged: false,
            },
            rules: vec![],
            warnings: vec!["warn\u{202e}ing\nline".into()],
        };
        let mut disabled = Rule::new_port(
            "web",
            Action::Allow,
            Direction::Inbound,
            crate::Protocol::Tcp,
            (80, 80),
            Profile::All,
            Backend::Ufw,
        );
        disabled.enabled = false;
        snap.rules.push(disabled);
        let health = health_json(&snap);
        assert!(health.contains("\"allow\":0"), "{health}");
        assert!(health.contains("\"warnings\":1"), "{health}");
        let out = analyze(&snap).join("\n");
        assert!(
            !out.contains('\u{1b}') && !out.contains('\u{202e}'),
            "{out:?}"
        );
        assert!(out.contains("firewall is OFF while rules exist"), "{out}");
    }

    #[test]
    fn locale_length_checked() {
        assert_eq!(Locale::parse(&"en-".repeat(100)), None);
    }
}

#[cfg(test)]
mod firewall6_tests {
    use super::*;

    #[cfg(unix)]
    #[test]
    fn dir_trusted_strict_group_write_and_owner() {
        // Own-group-writable parent is not trusted (0o022).
        assert!(!dir_trusted(0o770, 1000, 1000));
        assert!(!dir_trusted(0o775, 1000, 1000));
        assert!(!dir_trusted(0o777, 0, 1000));
        // Foreign-owned 0755 is not trusted.
        assert!(!dir_trusted(0o755, 1001, 1000));
        assert!(dir_trusted(0o755, 1000, 1000));
        assert!(dir_trusted(0o755, 0, 1000));
        // Sticky exception (/tmp ancestor).
        assert!(dir_trusted(0o1777, 0, 1000));
        // Root euid trusts only root-owned.
        assert!(!dir_trusted(0o755, 1000, 0));
    }

    #[test]
    fn parse_log_truncation_is_reported() {
        let long = format!(
            "{}\n[UFW BLOCK] IN=eth0 SRC=1.2.3.4 DST=5.6.7.8 PROTO=TCP DPT=22\n",
            "x".repeat(20_000)
        );
        let (events, truncated) = parse_log_detailed(&long);
        assert!(truncated);
        assert_eq!(events.len(), 1);
        assert!(log_summary_detailed(&events, truncated).contains("at least"));
        let (_, clean) =
            parse_log_detailed("[UFW BLOCK] IN=eth0 SRC=1.2.3.4 DST=5.6.7.8 PROTO=TCP DPT=22\n");
        assert!(!clean);
    }

    #[test]
    fn health_json_partial_on_unknown_enabled() {
        let mut snap = Snapshot::default();
        snap.status.enabled = None;
        assert!(health_json(&snap).contains("\"partial\":true"));
    }

    #[test]
    fn audit_hash_alphabet_is_strict() {
        // Non-hex hash refused by the bundle parser alone.
        let text = "1\t42\ta\tfirewall.status\t-\tread\td\tgenesis\tabc\n";
        assert!(audit_from_text(text).is_err());
    }
}

#[cfg(test)]
mod firewall7_bundle_tests {
    use super::*;

    #[test]
    fn preflight_mirrors_save_and_analyze_skips_disabled() {
        let dir = std::env::temp_dir().join(format!("cfw7-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        }
        let path = dir.join("audit.log");
        // Forged anchor, absent file: preflight must refuse.
        assert!(audit_preflight(&path, &[], 0, 0, "forged").is_err());
        audit_preflight(&path, &[], 0, 0, "genesis").unwrap();
        // Group/world-accessible existing log: save would refuse.
        save_audit(&path, &[]).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
            assert!(audit_preflight(&path, &[], 0, 0, "genesis").is_err());
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
            let link = dir.join("link.log");
            std::fs::hard_link(&path, &link).unwrap();
            assert!(audit_preflight(&path, &[], 0, 0, "genesis").is_err());
        }
        let _ = std::fs::remove_dir_all(&dir);
        // Disabled exposure is not present-tense analyze output.
        let mut snap = crate::demo_snapshot();
        snap.status.available = true;
        snap.status.enabled = Some(true);
        for r in &mut snap.rules {
            r.enabled = false;
        }
        let out = analyze(&snap);
        assert!(!out.iter().any(|l| l.contains("opens SSH")), "{out:?}");
    }
}
