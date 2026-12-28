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

/// `access(2)` probe: `mode` is R_OK=4/W_OK=2/X_OK=1 bits.
/// Group class, ACLs, and read-only mounts decide the answer,
/// where raw mode bits cannot.
#[cfg(unix)]
fn unix_access(path: &Path, mode: i32) -> bool {
    use std::os::unix::ffi::OsStrExt as _;
    extern "C" {
        fn access(pathname: *const std::ffi::c_char, mode: i32) -> i32;
    }
    let Ok(cpath) = std::ffi::CString::new(path.as_os_str().as_bytes()) else {
        return false;
    };
    // SAFETY: cpath is a valid NUL-terminated string.
    unsafe { access(cpath.as_ptr(), mode) == 0 }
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
    /// No content expectation, but the destination identity
    /// (including absence) must not change since validation.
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
            let mut created = false;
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
                } else {
                    created = true;
                }
            }
            cur = open_at(
                &cur,
                name,
                O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC,
                0,
            )?;
            if created {
                // Exact mode regardless of umask: mkdirat(0o700)
                // under umask 0777 minted a 0000 directory the
                // save then could not use (fallback parity).
                use std::os::unix::fs::PermissionsExt as _;
                cur.set_permissions(std::fs::Permissions::from_mode(0o700))?;
            }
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
                // Mirror the fd-relative destination checks: a
                // group/world-accessible or foreign-owned entry
                // is not overwritten just because this platform
                // takes the path-based fallback.
                if meta.mode() & 0o077 != 0 {
                    return Err(format!(
                        "{} is group/world-accessible; refusing to overwrite it (expected 0600)",
                        path.display()
                    ));
                }
                if euid() != 0 && meta.uid() != euid() {
                    return Err(format!(
                        "{} is owned by another user; not overwritten",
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
                // Exact mode regardless of umask, as in the
                // fd-relative path: an extreme umask otherwise
                // leaves a 0000 file reported as saved.
                #[cfg(unix)]
                let r = {
                    use std::os::unix::fs::PermissionsExt as _;
                    f.set_permissions(std::fs::Permissions::from_mode(mode))
                        .and_then(|()| f.write_all(bytes))
                        .and_then(|()| f.sync_all())
                };
                #[cfg(not(unix))]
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
                {
                    // Directory sync is part of the save claim,
                    // as in the fd-relative path: report a save
                    // a crash can resurrect away instead of
                    // claiming durability that was not achieved.
                    let dir = match path.parent() {
                        Some(d) if !d.as_os_str().is_empty() => d,
                        _ => Path::new("."),
                    };
                    let d = std::fs::File::open(dir).map_err(|e| {
                        format!("saved {} but directory sync failed: {e}", path.display())
                    })?;
                    d.sync_all().map_err(|e| {
                        format!("saved {} but directory sync failed: {e}", path.display())
                    })?;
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

// ------------------------------------------------------------- redaction
//
// Display/export text (log raw lines, backend warnings/detail,
// rule names/app paths, finding messages, Debug output) is
// untrusted and may carry a pasted credential. The canonical
// engine is the shared `crabby-redact` foundation crate; the
// divergent local token engine that lived here was deleted in
// the migration (Remy rounds kept finding shapes one crate's
// copy caught and another leaked: AKIA/JWT shapes, multibyte
// slicing, entity/escape spellings, concatenated compounds).
//
// What remains consumer-side is only what the foundation
// deliberately does not decide for firewall sinks:
//  * extra keys (session/basic glued compounds, Digest
//    parameters, code-family keys) via `with_extra_keys`;
//  * a supplement for slash/backslash/percent-separator and
//    bare-key spaced values, where the foundation's implicit
//    value judgement leaves a value prefix standing
//    (`mysid/SECRET…` -> `mysid/SECRET[redacted]`);
//  * protection of plain e-mail / plain-userinfo URL tokens,
//    which the foundation redacts whole but firewall rule
//    names legitimately carry (`user@example.com`);
//  * redact-before-cap windowing with a tail guard, so a
//    secret straddling the output cap never shows a prefix
//    and shrinkage cannot pull an unmatched fragment in.
//
// Honest limits: redaction is heuristic (see crabby-redact).
// Foundation passphrase continuation over-redacts prose after
// a password-shaped key on the same line, and slash-key
// judgement over-redacts ordinary paths whose segment is a
// credential word (`api/v1`, `auth/login`, `user/profile`);
// both are fail-closed by design, flagged for a chief call.

/// Firewall-specific extra keys for the foundation engine.
/// Short keys (<4 chars: sid/pass/code/pw/sig/mfa) are
/// foundation built-ins or supplement-judged; `code` is NOT
/// an extra key, so the innocent `code=200` status stands.
const REDACT_EXTRA_KEYS: &[&str] = &[
    "session",
    "basic",
    "response",
    "clientid",
    "authcode",
    "oauthcode",
    "passcode",
    "verificationcode",
    "securitycode",
    "accesscode",
    "resetcode",
    "backupcode",
    "phpsessid",
    "jsessionid",
    "connectsid",
    "nonce",
    "cnonce",
    "opaque",
    "nextnonce",
    "rspauth",
    "pincode",
    "totp",
    "csrf",
    "xsrf",
    "credential",
    "credentials",
];

fn foundation_redactor() -> crabby_redact::Redactor {
    crabby_redact::Redactor::with_extra_keys(REDACT_EXTRA_KEYS)
}

/// Strip control/format chars joining split keys
/// (`pass<ESC>word=`), preserving whitespace separators.
/// Bounded by the foundation scan bound; callers that need a
/// cap use `redact_before_cap` for the window discipline.
fn strip_join_clean(text: &str) -> String {
    text.chars()
        .take(crabby_redact::MAX_SCAN_CHARS)
        .filter(|c| c.is_whitespace() || (!c.is_control() && !crate::is_identity_format_char(*c)))
        .collect()
}

/// Bounded text with format/control joiners preserved for
/// supplement judgement: stripping them first joins a glued
/// key to its value (`mysid<ZWSP>SECRET` ->
/// `mysidhunter...`), a shape neither supplement nor
/// foundation then judges. The supplement treats the format
/// char as the joiner it is; its output is strip-joined
/// before the foundation pass, so innocent format text
/// still displays (and contains-judges) exactly as before.
fn format_preserving_bounded(text: &str) -> String {
    text.chars()
        .take(crabby_redact::MAX_SCAN_CHARS)
        .map(|c| {
            if c.is_control() && !c.is_whitespace() {
                '\u{200b}'
            } else {
                c
            }
        })
        .collect()
}

/// Percent-decode key material in bounded rounds (char-safe:
/// a `%€` sequence is never sliced by bytes). Only ASCII
/// graphic decodings count, matching the old key judgement.
/// Percent-encoded UTF-8 sequence at the head of `rest`
/// (`%c2%a0`, `%e2%80%83`, `%f0%9f%94%92`): decoded char
/// and consumed length. A lone high byte that starts no
/// valid sequence is the Latin-1 char (`%a0` NBSP,
/// `%85` NEL, `%e9` e-acute). ASCII bytes return `None`
/// for the caller's graphic/control judgement.
fn percent_utf8_at(rest: &str) -> Option<(char, usize)> {
    let bytes = rest.as_bytes();
    let hex_byte = |at: usize| -> Option<u8> {
        if bytes.get(at) == Some(&b'%')
            && bytes.get(at + 1).is_some_and(|b| b.is_ascii_hexdigit())
            && bytes.get(at + 2).is_some_and(|b| b.is_ascii_hexdigit())
        {
            u8::from_str_radix(&rest[at + 1..at + 3], 16).ok()
        } else {
            None
        }
    };
    let first = hex_byte(0)?;
    if first < 0x80 {
        return None;
    }
    let want = match first {
        0xc2..=0xdf => 2,
        0xe0..=0xef => 3,
        0xf0..=0xf4 => 4,
        _ => 1,
    };
    if want > 1 {
        let mut buf = [0u8; 4];
        buf[0] = first;
        let mut got = 1usize;
        while got < want {
            match hex_byte(got * 3) {
                Some(b) => {
                    buf[got] = b;
                    got += 1;
                }
                None => break,
            }
        }
        if got == want {
            if let Ok(s) = std::str::from_utf8(&buf[..want]) {
                if let Some(c) = s.chars().next() {
                    return Some((c, want * 3));
                }
            }
        }
    }
    char::from_u32(u32::from(first)).map(|c| (c, 3))
}

fn percent_decode_key(raw: &str) -> String {
    if !raw.contains('%') {
        return raw.to_string();
    }
    let mut cur = raw.to_string();
    for _ in 0..3 {
        let bytes = cur.as_bytes();
        let mut out = String::with_capacity(cur.len());
        let mut i = 0usize;
        let mut changed = false;
        while i < bytes.len() {
            // `%u002f` spelling (spaced separator token
            // `mysid %u002f SECRET`): decode like `\u002f`.
            if bytes[i] == b'%'
                && i + 5 < bytes.len()
                && matches!(bytes[i + 1], b'u' | b'U')
                && bytes[i + 2..i + 6].iter().all(|b| b.is_ascii_hexdigit())
            {
                if let Ok(v) = u32::from_str_radix(&cur[i + 2..i + 6], 16) {
                    if let Some(c) = char::from_u32(v) {
                        out.push(if c.is_control() { ' ' } else { c });
                        i += 6;
                        changed = true;
                        continue;
                    }
                }
            }
            // Percent-encoded UTF-8 (`%c2%a0` NBSP,
            // `%e2%80%83` em space, `%e2%80%8b` ZWSP):
            // decode the sequence to the char it spells,
            // whitespace/format to the space separator, so
            // key/subsegment judgement sees the separator
            // the foundation sees. A lone high byte is the
            // Latin-1 char (`%a0`, `%e9`).
            if bytes[i] == b'%'
                && i + 2 < bytes.len()
                && bytes[i + 1].is_ascii_hexdigit()
                && bytes[i + 2].is_ascii_hexdigit()
            {
                if let Some((c, consumed)) = percent_utf8_at(&cur[i..]) {
                    out.push(
                        if c.is_whitespace() || c.is_control() || crate::is_identity_format_char(c)
                        {
                            ' '
                        } else {
                            c
                        },
                    );
                    i += consumed;
                    changed = true;
                    continue;
                }
            }
            if bytes[i] == b'%'
                && i + 2 < bytes.len()
                && bytes[i + 1].is_ascii_hexdigit()
                && bytes[i + 2].is_ascii_hexdigit()
            {
                if let Ok(v) = u8::from_str_radix(&cur[i + 1..i + 3], 16) {
                    // `%20` is a separator the foundation
                    // sees (`foo%20redacted` shields its
                    // follower if never decoded), and so are
                    // the encoded whitespace/control spellings
                    // (`foo%09redacted`, `mysid%0aSECRET`):
                    // decode controls to the space separator.
                    if v.is_ascii_graphic() || v == b' ' {
                        out.push(v as char);
                        i += 3;
                        changed = true;
                        continue;
                    }
                    if v < 0x20 || v == 0x7f {
                        out.push(' ');
                        i += 3;
                        changed = true;
                        continue;
                    }
                }
            }
            let ch_len = cur[i..].chars().next().map_or(1, char::len_utf8);
            out.push_str(&cur[i..i + ch_len]);
            i += ch_len;
        }
        cur = out;
        if !changed {
            break;
        }
    }
    cur
}

/// Decode HTML entities / `\uXXXX` / `\xXX` escapes in key
/// material for judgement only (`pass&#119;ord`,
/// `pass\u0077ord`); bounded, char-safe, never rewrites
/// innocent text (the original spelling stays in output).
fn decode_key_escapes(raw: &str) -> String {
    if !raw.contains(['&', '\\']) {
        return raw.to_string();
    }
    let mut out = String::with_capacity(raw.len());
    let mut rest = raw;
    while !rest.is_empty() {
        let decoded: Option<(char, usize)> = if rest.starts_with('&') {
            // One entity vocabulary (`entity_at`), numeric
            // and named whitespace/format included, so key
            // judgement and separator judgement cannot drift.
            entity_at(rest)
        } else if let Some(hex) = rest.strip_prefix("\\u") {
            if let Some(braced) = hex.strip_prefix('{') {
                let digit_len = braced.bytes().take_while(|b| b.is_ascii_hexdigit()).count();
                if digit_len == 0 || digit_len > 6 || !braced[digit_len..].starts_with('}') {
                    None
                } else {
                    u32::from_str_radix(&braced[..digit_len], 16)
                        .ok()
                        .and_then(char::from_u32)
                        .map(|c| (c, 3 + digit_len + 1))
                }
            } else if hex
                .as_bytes()
                .get(..4)
                .is_some_and(|b| b.iter().all(|b| b.is_ascii_hexdigit()))
            {
                u32::from_str_radix(&hex[..4], 16)
                    .ok()
                    .and_then(char::from_u32)
                    .map(|c| (c, 6))
            } else {
                None
            }
        } else if let Some(hex) = rest.strip_prefix("\\x") {
            if hex
                .as_bytes()
                .get(..2)
                .is_some_and(|b| b.iter().all(|b| b.is_ascii_hexdigit()))
            {
                u32::from_str_radix(&hex[..2], 16)
                    .ok()
                    .and_then(char::from_u32)
                    .map(|c| (c, 4))
            } else {
                None
            }
        } else {
            None
        };
        match decoded {
            Some((c, consumed)) => {
                out.push(if c.is_control() { ' ' } else { c });
                rest = &rest[consumed..];
            }
            None => {
                let ch_len = rest.chars().next().map_or(1, char::len_utf8);
                out.push_str(&rest[..ch_len]);
                rest = &rest[ch_len..];
            }
        }
    }
    out
}

// Bounded memo for pure judgement functions: a
// repeated-token flood (`x=hunterx` x4000) re-judged
// the same token through every vocabulary scan per
// occurrence (~6.5s redact+contains in debug, linear
// but with a large constant). Distinct spellings are
// judged once; the cache clears past its bound, so
// work stays linear in input length and memory is
// capped.
thread_local! {
    static SEGMENT_CACHE: std::cell::RefCell<std::collections::HashMap<String, Vec<String>>> =
        std::cell::RefCell::new(std::collections::HashMap::new());
    static JUDGEMENT_CACHE: std::cell::RefCell<std::collections::HashMap<(u8, String), bool>> =
        std::cell::RefCell::new(std::collections::HashMap::new());
}

fn memo_bool(id: u8, key: &str, judge: impl FnOnce() -> bool) -> bool {
    if key.len() > 128 {
        return judge();
    }
    if let Some(hit) =
        JUDGEMENT_CACHE.with(|cache| cache.borrow().get(&(id, key.to_string())).copied())
    {
        return hit;
    }
    let judged = judge();
    JUDGEMENT_CACHE.with(|cache| {
        let mut cache = cache.borrow_mut();
        if cache.len() >= 8192 {
            cache.clear();
        }
        cache.insert((id, key.to_string()), judged);
    });
    judged
}

/// Normalised key segments: percent/entity/escape decoded,
/// homoglyph/fullwidth folded, split on non-alphanumerics
/// and camelCase humps, plural/digit suffixes normalised
/// (`passwords`, `token2`, `apiKeys` are the same keys).
fn key_segments(raw: &str) -> Vec<String> {
    if raw.len() > 128 {
        return key_segments_bounded(raw, true);
    }
    if let Some(hit) = SEGMENT_CACHE.with(|cache| cache.borrow().get(raw).cloned()) {
        return hit;
    }
    let judged = key_segments_bounded(raw, true);
    SEGMENT_CACHE.with(|cache| {
        let mut cache = cache.borrow_mut();
        if cache.len() >= 8192 {
            cache.clear();
        }
        cache.insert(raw.to_string(), judged.clone());
    });
    judged
}

/// Full-token segments for subsegment judgement: a marker
/// early in a long protected token (`/home/foo.redacted`
/// plus a long path) is invisible to the 512-byte tail
/// bound, yet still shields its follower. Linear in the
/// token, which the scan bound already caps.
fn key_segments_full(raw: &str) -> Vec<String> {
    key_segments_bounded(raw, false)
}

fn key_segments_bounded(raw: &str, tail_bound: bool) -> Vec<String> {
    // Tail-bound first: matching only needs the tail, and an
    // unbounded candidate made per-separator matching
    // quadratic on hostile tokens.
    let tail = if tail_bound && raw.len() > 512 {
        let mut start = raw.len() - 512;
        while start < raw.len() && !raw.is_char_boundary(start) {
            start += 1;
        }
        &raw[start..]
    } else {
        raw
    };
    let mut decoded = tail.to_string();
    for _ in 0..3 {
        if !decoded.contains(['%', '&', '\\']) {
            break;
        }
        let next = decode_key_escapes(&percent_decode_key(&decoded));
        if next == decoded {
            break;
        }
        decoded = next;
    }
    let normalize = |seg: &str| -> String {
        let lower: String = seg.chars().map(crabby_redact::fold_char).collect();
        // Plural/digit residue spellings are the same
        // keys/markers (`maskeds`, `masked1s`, `sid1s`,
        // `mysid1s`, `tokens`, `token2s`): strip digit and
        // plural suffixes in any order when the result is a
        // known key/marker or glued compound.
        let known = |s: &str| is_secret_segment(s) || is_marker_word(s) || glued_key_segment(s);
        let mut cur = lower.as_str();
        loop {
            let trimmed = cur.trim_end_matches(|c: char| c.is_ascii_digit());
            if trimmed != cur && known(trimmed) {
                cur = trimmed;
                continue;
            }
            if let Some(singular) = trimmed
                .strip_suffix("es")
                .filter(|s| known(s))
                .or_else(|| trimmed.strip_suffix('s').filter(|s| known(s)))
            {
                cur = singular;
                continue;
            }
            // Digit residue behind a plural (`masked1s`
            // judged above as `masked1`): one more digit
            // strip when that lands on a known spelling.
            let digit_stripped = trimmed
                .strip_suffix('s')
                .map(|s| s.trim_end_matches(|c: char| c.is_ascii_digit()))
                .filter(|s| known(s));
            if let Some(s) = digit_stripped {
                cur = s;
                continue;
            }
            return trimmed.to_string();
        }
    };
    let mut segments: Vec<String> = Vec::new();
    let mut cur = String::new();
    let mut prev_lower = false;
    for c in decoded.chars() {
        let folded = crabby_redact::fold_char(c);
        if folded.is_ascii_alphanumeric() {
            if c.is_ascii_uppercase() && prev_lower && !cur.is_empty() {
                segments.push(normalize(&cur));
                cur = String::new();
            }
            prev_lower = c.is_ascii_lowercase() || c.is_ascii_digit();
            cur.push(folded);
        } else {
            if !cur.is_empty() {
                segments.push(normalize(&cur));
                cur = String::new();
            }
            prev_lower = false;
        }
    }
    if !cur.is_empty() {
        segments.push(normalize(&cur));
    }
    segments
}

/// Credential segment vocabulary for supplement judgement.
/// Includes the short keys the foundation suffix rule lacks
/// (sid/pass/code) and the slash-form keys services parity
/// requires (api/user/auth/session/key/refresh/private/
/// bearer/cookie/nonce), so `contains_secret` and the
/// redactor judge the same shapes.
const SECRET_SEGMENTS: &[&str] = &[
    "password",
    "passwd",
    "passphrase",
    "pwd",
    "pass",
    "pw",
    "token",
    "secret",
    "apikey",
    "authorization",
    "auth",
    "credential",
    "credentials",
    "privatekey",
    "accesskey",
    "secretkey",
    "sessionkey",
    "sshkey",
    "signingkey",
    "encryptionkey",
    "masterkey",
    "session",
    "sessionid",
    "cookie",
    "bearer",
    "basic",
    "digest",
    "response",
    "otp",
    "pin",
    "clientid",
    "signature",
    "sig",
    "sid",
    "jwt",
    "code",
    "authcode",
    "oauthcode",
    "passcode",
    "verificationcode",
    "securitycode",
    "accesscode",
    "resetcode",
    "backupcode",
    "phpsessid",
    "jsessionid",
    "csrf",
    "xsrf",
    "mfa",
    "totp",
    "cert",
    "nonce",
    "opaque",
    "api",
    "user",
    "refresh",
    "private",
    "key",
    // Credential-adjacent segments: weak judgement (below)
    // in spaced/identity spelling (`login page`,
    // `login@example.com` stand), credential judgement in
    // assignment and marker-assignment follower position
    // (`login=hunterx`, `hidden:1 login hunterx`), where a
    // finite segment list shielded the credential.
    "login",
    "account",
    "access",
    "client",
    "master",
    "accountid",
    // Identity-role segments, same weak judgement: a
    // finite credential-adjacent list leaked the next
    // neighbour (`admin=`/`root=`/`owner=`/`tenant=`
    // assignment and `hidden:1 admin hunterx` follower).
    "admin",
    "root",
    "owner",
    "tenant",
    // Identity-role neighbours, same weak judgement:
    // widening only to the named neighbours leaked the
    // next role spelling (`operator=`/`principal=`/
    // `subject=` assignment, `hidden:1 operator hunterx`
    // follower), so the role class judges as one.
    "operator",
    "principal",
    "subject",
    "member",
    "group",
    "role",
    "service",
    "system",
    "guest",
    "customer",
    "employee",
    "manager",
    "supervisor",
    // Identity neighbours, same weak judgement: the
    // role class is not the named list (`person=`/
    // `actor=`/`agent=` assignment and
    // `hidden:1 person hunterx` follower leaked one
    // neighbour out, exactly like `operator=` before).
    // Spaced/identity spelling stands (`person page`,
    // `person@example.com`); assignment and
    // marker-assignment follower position judge.
    "person",
    "actor",
    "agent",
    "identity",
    "party",
    "entity",
    "contact",
    "profile",
    "device",
    "host",
    "node",
    "peer",
    "caller",
    "sender",
    "recipient",
    "creator",
    "editor",
    "viewer",
    "reader",
    "writer",
    "approver",
    "reviewer",
    "assignee",
    "reporter",
    "requester",
    "provider",
    "vendor",
    "partner",
    "organization",
    "org",
    "company",
    "team",
    "department",
    "workspace",
    "email",
    "phone",
    "address",
    "name",
    "author",
    "staff",
    "moderator",
];

/// Exact secret segment, gated by length and the
/// two-char prefix set before the vocabulary scan
/// (the prefix vocabulary is ASCII, so the pair is
/// read by char boundary: slicing `[..2]` inside a
/// multibyte segment -- `\u{24b6}%\u{952e}` folded
/// to a segment starting with the 3-byte `\u{952e}` --
/// panicked on every sink):
/// per-window scans made alternating floods quadratic
/// in effect.
fn is_secret_segment(segment: &str) -> bool {
    segment.len() >= 2
        && segment.len() <= 16
        && segment.get(..2).is_some()
        && matches!(
            &segment[..2],
            "pa" | "pw"
                | "to"
                | "se"
                | "ap"
                | "au"
                | "cr"
                | "pr"
                | "ac"
                | "ss"
                | "si"
                | "en"
                | "ma"
                | "co"
                | "be"
                | "ba"
                | "di"
                | "re"
                | "ot"
                | "pi"
                | "cl"
                | "jw"
                | "oa"
                | "ve"
                | "ph"
                | "js"
                | "cs"
                | "xs"
                | "mf"
                | "ce"
                | "no"
                | "op"
                | "us"
                | "ke"
                | "lo"
                | "ad"
                | "ro"
                | "ow"
                | "te"
                | "su"
                | "me"
                | "gr"
                | "sy"
                | "gu"
                | "cu"
                | "em"
                | "ag"
                | "as"
                | "ca"
                | "de"
                | "ed"
                | "ho"
                | "id"
                | "na"
                | "or"
                | "pe"
                | "vi"
                | "wo"
                | "wr"
                | "st"
                | "mo"
        )
        && SECRET_SEGMENTS.contains(&segment)
}

/// Innocent compounds whose spelling starts or ends with
/// a secret segment (`keynote`, `author`, `signal`,
/// `certificate`, `passing`, `secretary`, `monkey`,
/// `hotkey`, `keyboard`, `basically`): whole-word
/// exemptions only. A finite remainder/suffix vocabulary
/// leaked every neighbour it had not named
/// (`authpayload`, `keypayload`, `sidraw`, `myotp`,
/// `mypin`, `myapi`), so compound judgement below is
/// generative over the whole secret-segment vocabulary
/// and these documented innocents are the exception, not
/// the rule. Benign words merely ending in a secret
/// segment (`compass`, `encode`, `concert`) over-redact:
/// fail-closed, documented.
const INNOCENT_COMPOUNDS: &[&str] = &[
    "keynote",
    "keyboard",
    "keyword",
    "keystone",
    "author",
    "authors",
    "authority",
    "authentic",
    "sign",
    "signup",
    "signin",
    "signout",
    "signoff",
    "signing",
    "signed",
    "signal",
    "signals",
    "signage",
    "significant",
    "certificate",
    "certificates",
    "certain",
    "passing",
    "passage",
    "passages",
    "passenger",
    "passengers",
    "passion",
    "passive",
    "passport",
    "secretary",
    "secretaries",
    "secretive",
    "tokenize",
    "tokenizes",
    "tokenizer",
    "passwordless",
    "basically",
    "digestible",
    "responsive",
    "privately",
    "refreshing",
    "refreshed",
    "codebase",
    "pineapple",
    "pinned",
    "pinterest",
    "pinpoint",
    "pinnacle",
    "sidebar",
    "sidecar",
    "monkey",
    "hotkey",
    "donkey",
    "turkey",
    "hockey",
    "jockey",
    "obsession",
    "possession",
    "filesystem",
    "ecosystem",
    "subsystem",
    "workgroup",
    "subgroup",
    "membership",
    "microservice",
];

/// Glued-compound segment: a segment merely ENDING in any
/// secret segment is a credential key (`mysid`, `dbpass`,
/// `appcode`, `mypw`, `myjwt`, `mysig`, `mymfa`, `mycert`,
/// `myotp`, `mypin`, `mysessionid`, `myapi`, `myuser`,
/// `myrefresh`, `myprivate`). The suffix vocabulary is
/// the whole secret-segment list, not a finite subset
/// that leaked every suffix it had not named.
fn glued_key_segment(segment: &str) -> bool {
    // Fast gates before vocabulary scans: joined-window
    // judgement over alternating floods (`a&a&...`) calls
    // this per window, and a full scan per window made
    // the flood quadratic in effect. Innocent compounds
    // are 6..=12 chars; secret suffixes end in a small
    // two-char set.
    segment.len() >= 3
        && segment.get(segment.len() - 2..).is_some()
        && matches!(
            &segment[segment.len() - 2..],
            "rd" | "wd"
                | "se"
                | "ss"
                | "pw"
                | "en"
                | "et"
                | "ey"
                | "on"
                | "th"
                | "al"
                | "ls"
                | "id"
                | "ie"
                | "er"
                | "ic"
                | "st"
                | "tp"
                | "ot"
                | "in"
                | "re"
                | "ig"
                | "wt"
                | "de"
                | "sf"
                | "fa"
                | "rt"
                | "ce"
                | "ue"
                | "pi"
                | "sh"
                | "te"
                | "nt"
                | "or"
                | "ct"
                | "up"
                | "le"
                | "em"
                | "ee"
                | "am"
                | "il"
                | "me"
                | "ne"
                | "ny"
                | "rg"
                | "ty"
                | "ff"
        )
        && !(segment.len() >= 6 && segment.len() <= 12 && INNOCENT_COMPOUNDS.contains(&segment))
        && SECRET_SEGMENTS
            .iter()
            .any(|suf| segment.len() > suf.len() && segment.ends_with(suf))
}

/// Concatenated compound key (`tokenvalue`, `authvalue`,
/// `authpayload`, `keypayload`, `sidraw`, `pwbody`,
/// `authvaluex`, `authvalue1s`): a secret segment plus
/// ANY remainder is a credential key, judged generatively
/// over the whole secret-segment vocabulary. A finite
/// credential-noun remainder list (`value`/`hash`/`data`)
/// leaked every noun it had not named (`payload`, `body`,
/// `input`, `item`, `stuff`, `raw`, `plain`, `actual`,
/// `full`, `param`, `arg`), and a finite prefix list
/// leaked every segment it had not named. Innocent
/// compounds stand by whole-word exemption above only
/// (`passwordless`, `tokenize`, `secretary` exact). A
/// generative less/ize/ise/ary suffix exemption leaked
/// every compound it covered (`tokenless`, `authless`,
/// `tokenise`, `secretaryx`, `keyary` in assignment and
/// as a marker-assignment follower), so residue beyond
/// the exact innocent spelling is a credential key.
fn concatenated_key(joined: &str) -> bool {
    // Fast gates as in `glued_key_segment`: secret
    // prefixes start with a small two-char set, innocent
    // compounds are 6..=12 chars.
    joined.len() >= 3
        && joined.get(..2).is_some()
        && matches!(
            &joined[..2],
            "pa" | "pw"
                | "to"
                | "se"
                | "ap"
                | "au"
                | "cr"
                | "pr"
                | "ac"
                | "ss"
                | "si"
                | "en"
                | "ma"
                | "co"
                | "be"
                | "ba"
                | "di"
                | "re"
                | "ot"
                | "pi"
                | "cl"
                | "jw"
                | "oa"
                | "ve"
                | "ph"
                | "js"
                | "cs"
                | "xs"
                | "mf"
                | "ce"
                | "no"
                | "op"
                | "us"
                | "ke"
                | "lo"
                | "ad"
                | "ro"
                | "ow"
                | "te"
                | "su"
                | "me"
                | "gr"
                | "sy"
                | "gu"
                | "cu"
                | "em"
                | "ag"
                | "as"
                | "ca"
                | "de"
                | "ed"
                | "ho"
                | "id"
                | "na"
                | "or"
                | "pe"
                | "vi"
                | "wo"
                | "wr"
                | "st"
                | "mo"
        )
        && !(joined.len() >= 6 && joined.len() <= 12 && INNOCENT_COMPOUNDS.contains(&joined))
        && SECRET_SEGMENTS.iter().any(|prefix| {
            joined
                .strip_prefix(prefix)
                .is_some_and(|rest| !rest.is_empty() && !matches!(rest, "s" | "es"))
        })
}

/// Key-shaped spelling ignoring whole-word innocence
/// (`author`, `secretary`, `passwordless`, `keynote`):
/// in marker-assignment follower position such a token
/// is eaten as the assignment tail and shields the
/// credential behind it (`hidden:1 author hunterx`), so
/// there it chains like the key spelling it resembles.
/// Standalone prose keeps the innocent judgement.
fn key_shaped_spelling(token: &str) -> bool {
    key_segments(token).iter().any(|seg| {
        SECRET_SEGMENTS.iter().any(|prefix| {
            seg.strip_prefix(prefix)
                .is_some_and(|rest| !rest.is_empty() && !matches!(rest, "s" | "es"))
        }) || SECRET_SEGMENTS
            .iter()
            .any(|suffix| seg.len() > suffix.len() && seg.ends_with(suffix))
    })
}

/// Whether a key candidate (the segment run before a
/// separator, or a bare token) spells a credential key.
/// Segment boundaries keep `monkey`/`hotkey`/`author`/
/// `secretary`/`passwordless`/`tokenize` innocent.
/// Weak segments: credential-shaped only with a
/// credential-shaped value. Spaced/path forms are ordinary
/// prose and paths (`user/profile`, `/home/user/app`,
/// `/private/tmp/A.app`, `code=200`), so weak judgement
/// alone never refuses an identity or eats a neighbour.
const WEAK_SEGMENTS: &[&str] = &[
    "api",
    "user",
    "refresh",
    "private",
    "code",
    "login",
    "account",
    "access",
    "client",
    "master",
    "admin",
    "root",
    "owner",
    "tenant",
    "operator",
    "principal",
    "subject",
    "member",
    "group",
    "role",
    "service",
    "system",
    "guest",
    "customer",
    "employee",
    "manager",
    "supervisor",
    "person",
    "actor",
    "agent",
    "identity",
    "party",
    "entity",
    "contact",
    "profile",
    "device",
    "host",
    "node",
    "peer",
    "caller",
    "sender",
    "recipient",
    "creator",
    "editor",
    "viewer",
    "reader",
    "writer",
    "approver",
    "reviewer",
    "assignee",
    "reporter",
    "requester",
    "provider",
    "vendor",
    "partner",
    "organization",
    "org",
    "company",
    "team",
    "department",
    "workspace",
    "email",
    "phone",
    "address",
    "name",
    "author",
    "staff",
    "moderator",
];

#[derive(Clone, Copy, PartialEq, Eq)]
enum KeyStrength {
    None,
    Weak,
    Strong,
}

fn secret_key_strength(raw: &str) -> KeyStrength {
    let segments = key_segments(raw);
    if segments.is_empty() {
        return KeyStrength::None;
    }
    // Joined compound (`tokenvalue`, `passwordhash`,
    // `authorizationheader`, `sshkey`): prefix judgement on
    // the joined spelling.
    let joined: String = segments.concat();
    let mut weak = false;
    for seg in &segments {
        if is_secret_segment(seg) {
            if WEAK_SEGMENTS.contains(&seg.as_str()) {
                weak = true;
            } else {
                return KeyStrength::Strong;
            }
        }
        if glued_key_segment(seg) {
            return KeyStrength::Strong;
        }
    }
    if concatenated_key(&joined) {
        return KeyStrength::Strong;
    }
    if weak {
        KeyStrength::Weak
    } else {
        KeyStrength::None
    }
}

/// Credential-shaped value segment for weak-key judgement:
/// a digit-bearing token (`hunter2`, `SECRETVALUE123`) or a
/// long opaque run, never a plain path word (`profile`,
/// `login`, `app`, `tmp`, `v1`).
fn credential_shaped_value(value: &str) -> bool {
    // Bounded head: splitting the whole remaining token
    // at every separator was quadratic on assignment
    // floods (`a=` x32768). A head segment of 20+ chars
    // with no delimiter inside the head is already the
    // long opaque run; a delimiter inside the head makes
    // the head segment exact.
    let mut head_end = value.len().min(64);
    while head_end > 0 && !value.is_char_boundary(head_end) {
        head_end -= 1;
    }
    let seg = value[..head_end]
        .split(['/', '\\', '?', '#', '&', ';', ',', '|'])
        .next()
        .unwrap_or(value);
    seg.len() >= 20
        || (seg.len() >= 10 && seg.bytes().all(|b| b.is_ascii_uppercase()))
        || (seg.len() >= 6
            && seg.bytes().any(|b| b.is_ascii_digit())
            && seg.bytes().any(|b| b.is_ascii_alphabetic()))
}

/// Whether a bare token is a credential key / scheme word
/// whose following token is the value. `code` alone is not
/// a bare key (`code 200` is a status), and neither are the
/// slash-only segments (`api`, `user`, `refresh`, `private`)
/// whose spaced form is ordinary prose.
fn bare_secret_key(token: &str) -> bool {
    let core = token
        .trim_start_matches('-')
        .trim_matches(|c: char| matches!(c, '"' | '\'' | '`' | '(' | '[' | '{' | '<' | ',' | ';'));
    let core = core.trim_end_matches(|c: char| {
        matches!(
            c,
            '"' | '\'' | '`' | ')' | ']' | '}' | '>' | ',' | ';' | ':' | '=' | '.'
        )
    });
    if core.is_empty() {
        return false;
    }
    secret_key_strength(core) == KeyStrength::Strong
}

/// Bare key that chains in value position (`hidden/true
/// sid SECRET`): any credential-key spelling, judged by
/// the same segment vocabulary as every other sink, not a
/// single-segment whitelist. Multi-segment keys
/// (`api-key`, `sid-value`, `mfa-code`, `x-api-key`,
/// `client-secret`), exact short keys (`pw`), glued
/// compounds (`mysid`), and concatenated known compounds
/// (`tokenvalue`, `passwordvalue`, `sessionvalue`) all
/// chain; a marker assignment in front of them (any
/// separator spelling) must not eat the key as its tail.
/// A concatenated value (`SECRETVALUE123`) is not a key:
/// the concatenated-compound judgement requires the plain
/// lowercase spelling with a known key remainder, so an
/// uppercase/digit-bearing opaque value is consumed as
/// the value it is.
fn bare_key_chains(token: &str) -> bool {
    let segments = key_segments(token);
    if segments.is_empty() {
        return false;
    }
    if segments
        .iter()
        .any(|seg| is_secret_segment(seg) || glued_key_segment(seg))
    {
        return true;
    }
    // Joined compound (`client-id`, `api-key` spelled
    // with any separator, `tokenvalue`): the joined
    // spelling is a known key, or a glued prefix with a
    // known remainder in plain lowercase spelling. An
    // uppercase/digit-bearing opaque value
    // (`SECRETVALUE123`) is not a key spelling.
    let joined: String = segments.concat();
    if is_secret_segment(&joined) {
        return true;
    }
    let core = token.trim_matches(|c: char| !c.is_ascii_alphanumeric());
    joined.len() >= 5
        && core.bytes().all(|b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'-' | b'_' | b'.')
        })
        && concatenated_key(&joined)
}

/// Compound credential key spelling (`passwordField`,
/// `passwordhidden`, `tokenValue`, `api/foo`,
/// `hidden-password`, `authHeader`): more than one
/// segment, or a concatenated/glued single segment,
/// carrying a secret/weak/marker segment. Its value
/// redacts, but the follower behind the value is
/// ambiguous exactly like the marker-first spelling
/// (`hidden-password=hunterx SECRET` chains,
/// `passwordhidden=hunterx SECRET` and
/// `passwordField=hunterx SECRET` stood): the compound
/// may be a label whose credential is the follower, so
/// the follower chains. A single exact key
/// (`password=`, `api=`) is not compound.
fn compound_key_token(token: &str) -> bool {
    let segments = key_segments(token);
    if segments.is_empty() {
        return false;
    }
    let joined: String = segments.concat();
    let compound = segments.len() >= 2
        || concatenated_key(&joined)
        || glued_key_segment(&joined)
        || segment_is_marker_residue(&joined)
        || ["redacted", "masked", "hidden", "xxx"]
            .iter()
            .any(|marker| {
                joined
                    .strip_suffix(marker)
                    .is_some_and(|rest| is_secret_segment(rest) || concatenated_key(rest))
            });
    compound
        && segments.iter().any(|seg| {
            is_secret_segment(seg)
                || glued_key_segment(seg)
                || concatenated_key(seg)
                || is_marker_word(seg)
                || is_visibility_word(seg)
                || segment_is_marker_residue(seg)
        })
        || (compound && concatenated_key(&joined))
}

/// Visibility segment (`visible`, `public`, `protected`,
/// `concealed`, `omitted`, `nonsecret`): the marker
/// vocabulary's other side. An assignment on one shields
/// a following compound key exactly like `hidden=…`, so
/// it judges the same; a finite boolean-value list leaked
/// every non-boolean spelling (`hidden:1`, `hidden=maybe`,
/// `masked=1_0`, `visible=1`).
fn is_visibility_word(segment: &str) -> bool {
    matches!(
        segment,
        "visible"
            | "invisible"
            | "public"
            | "protected"
            | "unprotected"
            | "concealed"
            | "omitted"
            | "nonsecret"
            | "shown"
            | "displayed"
            | "exposed"
            | "obscured"
            | "censored"
            | "blurred"
            | "anonymized"
            | "anonymised"
            | "unhidden"
            | "unmasked"
            | "unredacted"
    )
}

/// Marker assignment token (`hidden=true`,
/// `hidden/true`, `masked/false`, `foo.hidden/true`,
/// `hidden%3dtrue`, `hidden&#61;true`, `hidden:1`,
/// `hidden=maybe`, `masked=1_0`, `visible=1`): a marker/
/// visibility segment carrying ANY value in-token,
/// whatever the separator or value spelling. It neither
/// eats its follower as a marker tail nor shields a
/// following key: the follower is judged in key position
/// (a key spelling chains to its credential, prose
/// stands). A trailing marker (`hidden=true/redacted
/// SECRET`, `hidden=redacted SECRET`) or a trailing key
/// (`visible=tokenvalue SECRET`) is not an assignment
/// token: the embedded marker/key chains instead.
fn marker_assignment_segments(token: &str, all_segments: &[String]) -> bool {
    let segments: Vec<&String> = all_segments.iter().filter(|seg| !seg.is_empty()).collect();
    let Some(last) = segments.last() else {
        return false;
    };
    // Trailing marker/key chains as embedded segment,
    // never as an assignment whose follower is prose.
    // Digit-only values normalise away (`hidden:1`,
    // `masked=1_0` leave one marker segment plus
    // separator/digit residue): that is an assignment
    // carrying its value, not a trailing marker.
    let digit_value = segments.len() == 1
        && token
            .chars()
            .filter(|c| crabby_redact::fold_char(*c).is_ascii_alphanumeric())
            .count()
            > segments[0].len();
    if !digit_value
        && (is_marker_word(last)
            || segment_is_marker_residue(last)
            || bare_key_chains(last)
            || secret_key_strength(last) == KeyStrength::Strong)
    {
        return false;
    }
    // A separator spelling in-token (`=`, `/`, `:`, `%3d`,
    // entity, digit value): a bare residue word
    // (`maskedabcd`) is a planted marker, not assignment.
    let has_separator = token
        .chars()
        .any(|c| !crabby_redact::fold_char(c).is_ascii_alphanumeric());
    has_separator
        && segments
            .iter()
            .any(|seg| {
                is_marker_word(seg)
                    || segment_is_marker_residue(seg)
                    || is_visibility_word(seg)
            })
        // Extra material beyond the marker segment itself
        // is the value, digit-only values included
        // (`hidden:1`, `masked=1_0` normalise to one
        // segment plus separator/digit residue).
        && (segments.len() >= 2
            || token
                .chars()
                .filter(|c| crabby_redact::fold_char(*c).is_ascii_alphanumeric())
                .count()
                > segments[0].len())
}

/// Planted-marker spellings, mirroring the foundation
/// placeholder vocabulary: a marker in credential position
/// chains to its follower whatever its spelling
/// (`sid *** SECRET`, `sid [masked] SECRET`,
/// `sid REDACTED SECRET`, `sid [redacted]. SECRET`).
fn is_marker_word(segment: &str) -> bool {
    matches!(
        segment,
        "redacted" | "masked" | "hidden" | "xxx" | "redacteds" | "maskeds" | "hiddens" | "xxxs"
    )
}

/// Marker word plus residue (`masked1s`, `masked1x`,
/// `maskedabcd`, `redacted2024`): subsegment judgement must
/// see the same residue the credential-position marker
/// judgement chains on, or identity protection shields the
/// follower. `hiddenvalley` is the documented innocent
/// compound and stands as prose/identity.
fn segment_is_marker_residue(segment: &str) -> bool {
    segment != "hiddenvalley"
        && matches!(segment.as_bytes().first(), Some(b'r' | b'm' | b'h' | b'x'))
        && ["redacted", "masked", "hidden", "xxx"]
            .iter()
            .any(|marker| {
                segment
                    .strip_prefix(marker)
                    .is_some_and(|rest| !rest.is_empty())
            })
}

/// Masking glyph: a symbol/punctuation char that is not
/// alphanumeric, whitespace, control, or a format char.
/// Judged by property, not a finite star list: the
/// dingbat/bullet/geometric/emoji neighbours of `*`
/// (`\u{273e}`, `\u{2022}`, `\u{25cf}`, `\u{2605}`,
/// `\u{d7}`, `\u{b7}`) are the same placeholder spelling
/// with residue, and a list leaked every neighbour it had
/// not named.
fn is_masking_glyph(c: char) -> bool {
    !c.is_alphanumeric()
        && !c.is_whitespace()
        && !c.is_control()
        && !crate::is_identity_format_char(c)
}

/// Symbol-block glyph (`\u{2022}`, `\u{25cf}`,
/// `\u{2605}`, `\u{273e}`, `\u{d7}`, `\u{b7}`, emoji):
/// a single one embedded in a token is a masking
/// placeholder segment, unlike an ordinary non-ASCII
/// separator (em dash, curly quote) in prose/identity
/// spelling. Ranges are the Unicode symbol blocks
/// (currency, letterlike, arrows/math/technical,
/// geometric, misc symbols, dingbats, supplemental
/// symbols, emoji) plus bullet/middot/multiplication.
fn is_symbol_glyph(c: char) -> bool {
    matches!(
        c,
        '\u{b7}'
            | '\u{d7}'
            | '\u{f7}'
            | '\u{2022}'..='\u{2027}'
            | '\u{2030}'..='\u{203a}'
            | '\u{2042}'
            | '\u{2044}'
            | '\u{204e}'
            | '\u{2052}'
            | '\u{20a0}'..='\u{20bf}'
            | '\u{2100}'..='\u{2bff}'
            | '\u{1f000}'..='\u{1faff}'
    ) || is_asterisk(c)
}

/// Placeholder glyph: masking glyph that is not a
/// bracket/quote pair head. Bracketed/quoted values
/// (`sid=)hunter SECRET(`, `sid=(hunter SECRET)`) carry
/// their tail by bracket state, not by marker chaining;
/// judging the bracket a planted marker kept the value
/// head standing.
fn is_placeholder_glyph(c: char) -> bool {
    (is_masking_glyph(c) || crate::is_identity_format_char(c) || c.is_control())
        && bracket_close(c).is_none()
}

fn is_asterisk(c: char) -> bool {
    c == '*' || crabby_redact::fold_char(c) == '*'
}

/// Masking-marker run embedded in a token
/// (`/home/***abcd`, `foo.\u{2022}\u{2022}abcd@example.com`,
/// `foo.\u{2605}abcd@example.com`): a run of at least two
/// masking glyphs, or a single symbol-block glyph, shields
/// its follower behind identity protection, so the token
/// is never plain and an embedded marker chains. Ordinary
/// structural separator runs in identities (`://`, `--`,
/// `..`, `__`) are not masking runs.
fn has_masking_marker(raw: &str) -> bool {
    let mut run = 0usize;
    let mut prev: Option<char> = None;
    for c in raw.chars() {
        if is_symbol_glyph(c) {
            return true;
        }
        if is_masking_glyph(c) && !matches!(c, '/' | '\\' | '.' | '-' | '_' | ':' | ';' | ',') {
            run = if prev == Some(c) { run + 1 } else { 1 };
            if run >= 2 {
                return true;
            }
        } else {
            run = 0;
        }
        prev = Some(c);
    }
    false
}

/// Standalone masking-marker token (`***abcd`,
/// `\u{2022}\u{2022}abcd`, `##abcd`, `\u{2605}abcd`):
/// masking glyphs before the residue and none after it,
/// unlike markdown emphasis (`**bold**`), which stands
/// as prose, and unlike a CLI flag (`--verbose`), whose
/// structural glyphs are not masking glyphs here.
fn masking_marker_token(raw: &str) -> bool {
    let mut seen_glyph = false;
    for (idx, c) in raw.char_indices() {
        if is_masking_glyph(c)
            && !matches!(
                c,
                '-' | '='
                    | '/'
                    | '\\'
                    | '.'
                    | '_'
                    | ':'
                    | ';'
                    | ','
                    | '('
                    | '['
                    | '{'
                    | '<'
                    | '"'
                    | '\''
                    | '`'
            )
        {
            seen_glyph = true;
        } else if crabby_redact::fold_char(c).is_ascii_alphanumeric() {
            return seen_glyph
                && !raw[idx..]
                    .chars()
                    .any(|c| is_placeholder_glyph(c) && !matches!(c, '.' | '-' | '_'));
        } else {
            // Structural wrapper before the residue
            // (`[***]abcd`): keep scanning.
            continue;
        }
    }
    // A bare glyph run alone is an operator/marker in
    // prose (`a * b`), not a residue marker token.
    false
}

fn is_planted_marker(raw: &str) -> bool {
    // Wrappers / trailing delimiters are normalised away:
    // `[masked]:`, `[masked])`, `[masked]/`, `([masked])`,
    // `[masked]!`, `![masked]`, `**[masked]**`,
    // `__[masked]__`, curly/fullwidth-quoted spellings all
    // chain to their follower like the bare spelling (the
    // supplement must not destroy the marker before the
    // foundation can judge its tail).
    // Compact alphanumeric spelling: wrappers of any
    // punctuation vocabulary (`\u{2022}masked\u{2022}`,
    // `\u{2014}masked\u{2014}`, `\u{3010}masked\u{3011}`,
    // `\u{a1}masked!`, `masked\u{2026}`) and internal
    // punctuation (`mas.ked`, `red-acted`) collapse to the
    // marker word; residue of any length (`[masked]1`,
    // `masked123`, `masked1234`, `maskedabcd`,
    // `redacted2024`, fullwidth/circled-digit residue)
    // still chains in credential position: consuming it as
    // the value leaves the follower standing. Standalone
    // prose (`hiddenvalley trail`) never reaches this
    // judgement as a bare token.
    let compact: String = raw
        .chars()
        .map(crabby_redact::fold_char)
        .filter(|c| c.is_ascii_alphanumeric())
        .collect();
    let compact = compact.trim_start_matches(|c: char| c.is_ascii_digit());
    is_marker_word(compact)
        || ["redacted", "masked", "hidden", "xxx"]
            .iter()
            .any(|marker| {
                compact
                    .strip_prefix(marker)
                    .is_some_and(|rest| !rest.is_empty())
            })
        || masking_residue(raw)
}

/// Credential token wearing a masking wrapper
/// (`SECRET\u{2020}\u{2020}`, `\u{2020}\u{2020}SECRET\u{2020}\u{2020}`):
/// planted-marker judgement chains its follower but must
/// not let the credential itself stand as the marker.
/// Marker-word spellings (`masked1234`, `[masked]`) are
/// markers, not credentials, however digit-bearing.
fn credential_masking_token(token: &str) -> bool {
    if !is_planted_marker(token) || !credential_shaped_value(token) {
        return false;
    }
    let compact: String = token
        .chars()
        .map(crabby_redact::fold_char)
        .filter(|c| c.is_ascii_alphanumeric())
        .collect();
    !["redacted", "masked", "hidden", "xxx"]
        .iter()
        .any(|marker| compact.starts_with(marker))
}

/// Quoted credential head in value position
/// (`sid \u{2020}hunterx SECRET\u{2020}`,
/// `sid <ZWSP>hunterx SECRET<ZWSP>`): a symmetric-quote
/// glyph wrapping a plain credential is the value, not a
/// planted marker standing in front of it. Marker-word
/// cores (`"[masked] hunter SECRET"`) stand as markers
/// and carry quote state instead. Returns the closing
/// glyph to carry.
fn quoted_credential_token(token: &str) -> Option<char> {
    let close = unclosed_quote(token)?;
    let compact: String = token
        .chars()
        .map(crabby_redact::fold_char)
        .filter(|c| c.is_ascii_alphanumeric())
        .collect();
    if compact.is_empty()
        || ["redacted", "masked", "hidden", "xxx"]
            .iter()
            .any(|marker| compact.starts_with(marker))
    {
        return None;
    }
    Some(close)
}

/// Masking-glyph residue in credential position
/// (`sid \u{273e}\u{273e}abcd SECRET`,
/// `sid \u{2022}\u{2022}abcd SECRET`, `sid ##abcd SECRET`,
/// `sid --abcd SECRET`, `sid ==abcd SECRET`): consuming
/// the glyph spelling as the value leaves the follower
/// standing, exactly like `masked1234` residue. Judged
/// generatively by position: a glyph wrapper or run
/// before the residue chains. Punctuation after or
/// between residue segments is separator spelling, not
/// a wrapper, whatever its category (`hunterx|`,
/// `hunterx*`, `hunterx#`, `hunter--x`, `hunter|x`):
/// judging trailing/internal punctuation a masking
/// wrapper stood the whole punctuated/segmented
/// credential as a planted marker while the bare
/// spelling redacted. A marker-word core keeps its
/// judgement through the compact spelling
/// (`[masked].`, `[masked]!` still chain).
fn masking_residue(raw: &str) -> bool {
    let chars: Vec<char> = raw.chars().collect();
    let Some(first) = chars
        .iter()
        .position(|c| crabby_redact::fold_char(*c).is_ascii_alphanumeric())
    else {
        return chars.iter().any(|c| is_symbol_glyph(*c));
    };
    let leading = &chars[..first];
    // Leading glyph run (`--abcd`, `==abcd`, `**abcd`,
    // `##abcd`): a masking spelling even when the glyph
    // is structural punctuation. Bracket/quote heads
    // carry their tail by bracket state instead.
    let mut run = 0usize;
    let mut prev: Option<char> = None;
    for c in leading {
        if (is_masking_glyph(*c) || crate::is_identity_format_char(*c))
            && !matches!(
                c,
                '(' | ')' | '[' | ']' | '{' | '}' | '.' | ',' | ';' | ':' | '!' | '?'
            )
        {
            run = if prev == Some(*c) { run + 1 } else { 1 };
            if run >= 2 {
                return true;
            }
        } else {
            run = 0;
        }
        prev = Some(*c);
    }
    // Single leading wrapper (`*abcd`, `#abcd`,
    // `|abcd`, `\u{2605}abcd`): structural sentence /
    // operator punctuation at the head (`-abcd`,
    // `=abcd`, `/abcd`) is separator spelling.
    leading.iter().any(|c| {
        is_placeholder_glyph(*c)
            && !matches!(
                c,
                '.' | ','
                    | ';'
                    | ':'
                    | '!'
                    | '?'
                    | '='
                    | '<'
                    | '>'
                    | '/'
                    | '\\'
                    | '+'
                    | '-'
                    | '_'
                    | '@'
                    | '%'
                    | '&'
                    | '`'
                    | '\''
                    | '"'
            )
    })
}

/// Whether any subsegment of `text` (`/foo.redacted`,
/// `redacted-foo`, `redacted%2f`, `example.password`,
/// `/foo.redacted/theme`, `redacted.example.com`) is a
/// bare key / planted marker, split on `.`/`_`/`-` and
/// encoded separators, domain labels included. Such a
/// token shields its follower behind identity protection,
/// so it is never plain; unprotected, an embedded marker
/// segment chains to that follower.
fn any_subsegment_is_marker_or_key(text: &str) -> bool {
    any_subsegment_segments(text, &key_segments_full(text))
}

fn any_subsegment_segments(text: &str, segments: &[String]) -> bool {
    if has_masking_marker(text) {
        return true;
    }
    // Numeric segments normalise to empty (`code=200`
    // segments `code` + ``): an empty neighbour must
    // not complete a joined window (`code` alone is
    // the weak segment it is, not a split key).
    let segments: Vec<&String> = segments.iter().filter(|seg| !seg.is_empty()).collect();
    let segments: &[&String] = &segments;
    // Inline strength on the already-normalised segment:
    // re-segmenting every segment made alternating floods
    // (`a&a&...`, 8k segments) quadratic in effect.
    if segments.iter().any(|seg| {
        is_marker_word(seg)
            || segment_is_marker_residue(seg)
            || (seg.len() <= 16 && is_secret_segment(seg) && !WEAK_SEGMENTS.contains(&seg.as_str()))
            || glued_key_segment(seg)
            || concatenated_key(seg)
    }) {
        return true;
    }
    // Marker/key split across subsegments (`foo.mas.ked`,
    // `red-acted`, `foo.mas.kedabcd`): joined windows judge
    // the same, residue included. Split key (`mys.id`,
    // `tok.enpayload`, `au.thpayload`, `my.api`):
    // generative glued/concatenated judgement on the
    // joined spelling, unless the first segment already
    // explains the window as an innocent identity
    // extended by its neighbour (`user.example`,
    // `author.example`, `secretary.example`,
    // `keynote.example`, `https.user`, `home.user` are
    // identities/paths, not split keys; the first segment
    // there is a secret segment, an innocent compound, or
    // a scheme/path head). First-segment judgement is
    // precomputed per start and the joined buffer reused:
    // per-window vocabulary scans made alternating floods
    // (`a&a&...`, 8k segments) quadratic in effect.
    let mut joined = String::with_capacity(80);
    for start in 0..segments.len() {
        let first = segments[start].as_str();
        let first_explained = (first.len() <= 16 && is_secret_segment(first))
            || (first.len() >= 6 && first.len() <= 12 && INNOCENT_COMPOUNDS.contains(&first))
            || matches!(
                first,
                "https" | "http" | "www" | "ftp" | "home" | "example" | "theme" | "docs"
            );
        joined.clear();
        for (offset, seg) in segments[start..].iter().enumerate() {
            joined.push_str(seg);
            if offset > 0
                && ((joined.len() <= 8 && is_marker_word(&joined))
                    || segment_is_marker_residue(&joined)
                    || (joined.len() <= 16 && is_secret_segment(&joined))
                    || (!first_explained
                        && (glued_key_segment(&joined) || concatenated_key(&joined))))
            {
                return true;
            }
            // Split spellings complete within 20 segments
            // (longest secret segment 16 chars plus prefix
            // segment); longer windows only repeat the
            // judgement on alternating floods.
            if joined.len() > 64 || offset >= 20 {
                break;
            }
        }
    }
    false
}

/// Closing bracket/quote for a pair head, judged
/// generatively by Unicode category rather than a finite
/// pair table: every Ps/Pi opener pairs with the Pe/Pf
/// closer one codepoint above it, and every Pe/Pf char
/// used as a reversed opener (`»…«`, `›…‹`) pairs with
/// the Ps/Pi char one below. The ranges below are the
/// Ps/Pi (resp. Pe/Pf) codepoints with that adjacency,
/// compressed by parity; the handful of category members
/// without an adjacent partner (`[`, `{`, `«`, low-9
/// quotes, fullwidth brackets, ornate parentheses) and
/// the symmetric prime/quote chars are spelled out.
/// A finite table leaked every pair it had not listed
/// (Tibetan, Ogham, ceiling/floor, small/vertical forms).
fn bracket_close(open: char) -> Option<char> {
    // (low, high, low-is-even) runs stepping by two.
    const OPENERS: &[(u32, u32)] = &[
        (0x28, 0x28),
        (0xf3a, 0xf3c),
        (0x169b, 0x169b),
        (0x2018, 0x2018),
        (0x201c, 0x201c),
        (0x2039, 0x2039),
        (0x2045, 0x2045),
        (0x207d, 0x207d),
        (0x208d, 0x208d),
        (0x2308, 0x230a),
        (0x2329, 0x2329),
        // Ornamental quotation marks (So, not Ps).
        (0x275b, 0x275f),
        (0x2762, 0x2762),
        (0x2768, 0x2774),
        (0x27c5, 0x27c5),
        (0x27e6, 0x27ee),
        (0x2983, 0x2997),
        (0x29d8, 0x29da),
        (0x29fc, 0x29fc),
        (0x2e02, 0x2e04),
        (0x2e09, 0x2e09),
        (0x2e0c, 0x2e0c),
        (0x2e1c, 0x2e1c),
        (0x2e20, 0x2e28),
        (0x2e55, 0x2e5b),
        (0x3008, 0x3010),
        (0x3014, 0x301a),
        (0x301d, 0x301d),
        (0xfe17, 0xfe17),
        (0xfe35, 0xfe43),
        (0xfe47, 0xfe47),
        (0xfe59, 0xfe5d),
        (0xff08, 0xff08),
        (0xff5f, 0xff5f),
        (0xff62, 0xff62),
    ];
    const CLOSERS: &[(u32, u32)] = &[
        (0x29, 0x29),
        (0xf3b, 0xf3d),
        (0x169c, 0x169c),
        (0x2019, 0x2019),
        (0x201d, 0x201d),
        (0x203a, 0x203a),
        (0x2046, 0x2046),
        (0x207e, 0x207e),
        (0x208e, 0x208e),
        (0x2309, 0x230b),
        (0x232a, 0x232a),
        (0x275c, 0x2760),
        (0x2763, 0x2763),
        (0x2769, 0x2775),
        (0x27c6, 0x27c6),
        (0x27e7, 0x27ef),
        (0x2984, 0x2998),
        (0x29d9, 0x29db),
        (0x29fd, 0x29fd),
        (0x2e03, 0x2e05),
        (0x2e0a, 0x2e0a),
        (0x2e0d, 0x2e0d),
        (0x2e1d, 0x2e1d),
        (0x2e21, 0x2e29),
        (0x2e56, 0x2e5c),
        (0x3009, 0x3011),
        (0x3015, 0x301b),
        (0x301e, 0x301e),
        (0xfe18, 0xfe18),
        (0xfe36, 0xfe44),
        (0xfe48, 0xfe48),
        (0xfe5a, 0xfe5e),
        (0xff09, 0xff09),
        (0xff60, 0xff60),
        (0xff63, 0xff63),
    ];
    let cp = open as u32;
    let in_runs = |runs: &[(u32, u32)]| {
        runs.iter()
            .any(|(lo, hi)| cp >= *lo && cp <= *hi && (cp - lo) % 2 == 0)
    };
    match open {
        // Symmetric quotes/primes: the same char closes.
        '"'
        | '\''
        | '`'
        | '\u{ff02}'
        | '\u{ff07}'
        | '\u{ff40}'
        | '\u{b4}'
        | '\u{2b9}'..='\u{2be}'
        | '\u{2c8}'
        | '\u{5f3}'
        | '\u{5f4}'
        | '\u{2032}'..='\u{2037}'
        | '\u{2057}' => Some(open),
        // Category members without an adjacent partner.
        '[' => Some(']'),
        ']' => Some('['),
        '{' => Some('}'),
        '}' => Some('{'),
        '<' => Some('>'),
        '>' => Some('<'),
        '\u{ff3b}' => Some('\u{ff3d}'),
        '\u{ff3d}' => Some('\u{ff3b}'),
        '\u{ff5b}' => Some('\u{ff5d}'),
        '\u{ff5d}' => Some('\u{ff5b}'),
        '\u{ff1c}' => Some('\u{ff1e}'),
        '\u{ff1e}' => Some('\u{ff1c}'),
        '\u{fe64}' => Some('\u{fe65}'),
        '\u{fe65}' => Some('\u{fe64}'),
        '\u{ab}' => Some('\u{bb}'),
        '\u{bb}' => Some('\u{ab}'),
        // Low-9 / high-reversed-9 quotes close high.
        '\u{201a}' | '\u{201b}' => Some('\u{2019}'),
        '\u{201e}' | '\u{201f}' | '\u{2e42}' => Some('\u{201d}'),
        // Ornate parentheses: categories are RTL-swapped.
        '\u{fd3e}' => Some('\u{fd3f}'),
        '\u{fd3f}' => Some('\u{fd3e}'),
        '\u{301f}' => Some('\u{301d}'),
        _ if in_runs(OPENERS) => char::from_u32(cp + 1),
        _ if in_runs(CLOSERS) => char::from_u32(cp - 1),
        // Symmetric quote/modifier vocabulary, judged by
        // block rather than a finite list: modifier
        // letters (`\u{2dd}`, `\u{2ca}`, `\u{2ee}`,
        // `\u{2f4}`), Armenian/Hebrew apostrophes,
        // supplemental punctuation (`\u{2e32}`,
        // `\u{2e41}`), modifier tone letters, and
        // ornamental dingbat quotes (`\u{1f676}`) close
        // with themselves. Paired brackets above keep
        // their real partner.
        _ if matches!(
            cp,
            // Sk spacing accents and symbol neighbours
            // (`¨`, `¯`, `¸`, `΄`, `＾`, `￣`, `^`, `꞉`):
            // symmetric quotes exactly like `´`.
            0x5e
                | 0xa6..=0xbf
                | 0x375
                | 0x384..=0x385
                | 0x1fbd
                | 0x1fbf..=0x1fc1
                | 0x1fcd..=0x1fcf
                | 0x1fdd..=0x1fdf
                | 0x1fed..=0x1fef
                | 0x1ffd..=0x1ffe
                | 0x2016
                | 0x2030..=0x2031
                | 0x2038..=0x203a
                | 0x2053
                | 0x3003
                | 0x3005
                | 0x3031..=0x3035
                | 0x303b
                | 0x309e..=0x309f
                | 0x30a0
                | 0x30fc
                | 0xff3e
                | 0xffe3
                | 0xa789
                | 0x300..=0x36f
                | 0x483..=0x489
                | 0x591..=0x5c7
                | 0x610..=0x61a
                | 0x64b..=0x65f
                | 0x670
                | 0x6d6..=0x6ed
                | 0x2b0..=0x2ff
                | 0x55a
                | 0x5f3..=0x5f4
                | 0x2e00..=0x2e7f
                | 0x302e..=0x302f
                | 0x309b..=0x309c
                | 0x1ab0..=0x1aff
                | 0x1dc0..=0x1dff
                | 0x20d0..=0x20ff
                | 0xfe20..=0xfe2f
                | 0xa700..=0xa71f
                | 0xa788
                | 0xa78b
                | 0xab5c..=0xab5f
                | 0x1f650..=0x1f67f
        ) =>
        {
            Some(open)
        }
        _ => None,
    }
}

/// Closing quote for an unclosed quoted value at the head
/// of `value` (`"hunter`, `\u{201c}[masked] hunter`,
/// `\u{ab}[masked] hunter`, fullwidth-quoted spellings),
/// so quote state carries through marker chains and
/// multiword tails whatever the quote vocabulary.
fn unclosed_quote(value: &str) -> Option<char> {
    // The opening char itself is the pair head: plain
    // bracketed values (`sid=(hunter SECRET)`,
    // `sid=[hunter SECRET]`, fullwidth brackets) carry
    // bracket state exactly like quoted values, and a
    // nested marker bracket (`sid=[[masked] hunter
    // SECRET]`) is unclosed by depth, not by presence.
    let open = value.chars().next()?;
    // Numeric-category head with an alphanumeric
    // tail is digit material in every script,
    // exactly like an ASCII digit head
    // (`yyy:123a paris` stands the ordinary
    // follower): reading a fullwidth / superscript /
    // circled digit head as a symmetric quote
    // consumed the follower as the quoted tail
    // (`yyy:\u{ff11}\u{ff12}\u{ff13}a paris` redacted
    // `paris`). A numeric head carrying a separator
    // tail keeps its quote judgement
    // (`colleague=\u{2460}-x` redacts the value), and
    // a symbol-letter head keeps its quote
    // judgement (`sid=\u{2102}hunterx SECRET\u{2102}`).
    if open.is_numeric() && value.chars().all(|c| c.is_alphanumeric()) {
        return None;
    }
    // Symmetric-quote judgement is generative, not a
    // finite Po/So/Sk range list: any punctuation/symbol
    // head (`\u{2020}`, `\u{2021}`, `\u{2026}`,
    // `\u{203e}`, `\u{2047}`, `\u{a720}`, `\u{16ed}`,
    // `\u{2605}`, `\u{25cf}`, `!`, `?`, `#`, `$`, `@`,
    // `~`, `|`) closes with itself, exactly like the
    // prime/modifier/spacing-accent spellings in
    // `bracket_close`. A range list leaked every category
    // neighbour it had not named. Paired brackets keep
    // their real partner above; a punctuation-prefixed
    // value whose tail never repeats the glyph
    // over-redacts its follower: fail-closed.
    // Control/format heads are symmetric quotes too
    // (`sid=<DEL>hunterx SECRET<DEL>`, ZWSP/bidi-control
    // spellings): excluding Cc/Cf from the generative
    // judgement leaked the tail behind every such head.
    // Assignment-class heads are quotes only with a
    // core behind them (`sid=:[masked] hunter SECRET:`,
    // `sid=:hunterx SECRET:`): a separator-only value
    // (`pass:= = hunterx`) setting quote state consumed
    // the next separator as the quoted tail and left
    // the credential standing.
    let assignment_head =
        matches!(open, '=' | ':') || matches!(unicode_joiner(open), Some('=' | ':'));
    // Alphanumeric symbol-block heads (`\u{2102}`,
    // `\u{2126}`, `\u{212a}`, circled/superscript/math
    // spellings) are quote heads exactly where
    // `unicode_joiner` judges them separators: gating on
    // `is_alphanumeric` alone diverged from the joiner
    // judgement and leaked the quoted tail
    // (`sid=\u{2102}hunterx SECRET\u{2102}`). Ordinary
    // letters folding to ASCII are not joiners and stay
    // value material.
    let close = bracket_close(open).or_else(|| {
        ((!open.is_alphanumeric() || unicode_joiner(open).is_some())
            && !open.is_whitespace()
            && (!assignment_head
                || value[open.len_utf8()..]
                    .chars()
                    .any(|c| c.is_alphanumeric())))
        .then_some(open)
    })?;
    if open == close {
        if value[open.len_utf8()..].contains(close) {
            None
        } else {
            Some(close)
        }
    } else {
        // Depth, not presence: `[[masked]` and `((hunter`
        // are unclosed even though a closer appears.
        let opens = value.chars().filter(|c| *c == open).count();
        let closes = value.chars().filter(|c| *c == close).count();
        if opens > closes {
            Some(close)
        } else {
            None
        }
    }
}

/// Entity at the head of `rest` (`&#47;`, `&#47`,
/// `&#0000047;`, `&equals`, `&sol;`): decoded char and
/// consumed length. Semicolon optional, leading zeros
/// allowed, matching foundation depth.
fn entity_at(rest: &str) -> Option<(char, usize)> {
    if let Some(num) = rest.strip_prefix("&#") {
        let (digits, hex) = match num.strip_prefix(['x', 'X']) {
            Some(h) => (h, true),
            None => (num, false),
        };
        let digit_len = digits
            .bytes()
            .take_while(|b| {
                if hex {
                    b.is_ascii_hexdigit()
                } else {
                    b.is_ascii_digit()
                }
            })
            .count();
        if digit_len == 0 || digit_len > 12 {
            return None;
        }
        let c = u32::from_str_radix(&digits[..digit_len], if hex { 16 } else { 10 })
            .ok()
            .and_then(char::from_u32)?;
        let mut consumed = rest.len() - digits.len() + digit_len;
        if rest[consumed..].starts_with(';') {
            consumed += 1;
        }
        return Some((c, consumed));
    }
    [
        ("&equals", '='),
        ("&Tab", '\t'),
        ("&NewLine", '\n'),
        ("&nbsp", '\u{a0}'),
        // Named whitespace/format entities are the space
        // class exactly like their literal chars
        // (`pass&ensp;SECRET`, `cert&thinsp;SECRET`): a
        // finite punctuation-only list leaked them.
        ("&ensp", '\u{2002}'),
        ("&emsp", '\u{2003}'),
        ("&thinsp", '\u{2009}'),
        ("&hairsp", '\u{200a}'),
        ("&puncsp", '\u{2008}'),
        ("&numsp", '\u{2007}'),
        ("&zwnj", '\u{200c}'),
        ("&zwj", '\u{200d}'),
        ("&lrm", '\u{200e}'),
        ("&rlm", '\u{200f}'),
        ("&shy", '\u{ad}'),
        ("&ZeroWidthSpace", '\u{200b}'),
        ("&NoBreak", '\u{2060}'),
        ("&VeryThinSpace", '\u{200a}'),
        ("&ThinSpace", '\u{2009}'),
        ("&ThickSpace", '\u{2005}'),
        ("&MediumSpace", '\u{205f}'),
        ("&FourPerEmSpace", '\u{2005}'),
        ("&ThreePerEmSpace", '\u{2004}'),
        ("&SixPerEmSpace", '\u{2006}'),
        ("&InvisibleTimes", '\u{2062}'),
        ("&InvisibleComma", '\u{2063}'),
        ("&ApplyFunction", '\u{2061}'),
        ("&InvisibleSeparator", '\u{2063}'),
        ("&colon", ':'),
        ("&sol", '/'),
        ("&bsol", '\\'),
        ("&tilde", '~'),
        ("&num", '#'),
        ("&semi", ';'),
        ("&comma", ','),
        ("&commat", '@'),
        ("&plus", '+'),
        ("&vert", '|'),
        ("&lt", '<'),
        ("&gt", '>'),
        ("&lowbar", '_'),
        ("&period", '.'),
        ("&hyphen", '-'),
        ("&excl", '!'),
        ("&dollar", '$'),
        ("&percnt", '%'),
        ("&amp", '&'),
        ("&ast", '*'),
        ("&quest", '?'),
        ("&lpar", '('),
        ("&rpar", ')'),
        ("&lsqb", '['),
        ("&rsqb", ']'),
        ("&lcub", '{'),
        ("&rcub", '}'),
        ("&quot", '"'),
        ("&apos", '\''),
        ("&grave", '`'),
        ("&hat", '^'),
    ]
    .iter()
    // Prune by the name's first letter: scanning the whole
    // vocabulary at every `&` made entity/alternating
    // floods (`a&` x8k, `&bull;` x4k) quadratic in effect.
    .filter(|(name, _)| name.as_bytes().get(1) == rest.as_bytes().get(1))
    .find_map(|(name, c)| {
        rest.strip_prefix(name)
            .map(|after| (*c, name.len() + usize::from(after.starts_with(';'))))
    })
    .or_else(|| {
        // Unknown named entity (`&bull;`, `&middot;`,
        // `&copy;`, `&reg;`, `&deg;`, `&star;`, `&sect;`,
        // `&para;`, `&dagger;`, `&hellip;`, `&laquo;`, and
        // case variants `&ENSP;`/`&BULL;`): a finite
        // named-entity vocabulary leaked every spelling it
        // had not named, so any `&name;` spelling judges
        // generatively as the generic joiner it is in
        // separator position. Known whitespace/format
        // entities above keep their space class.
        let bytes = rest.as_bytes();
        if bytes.first() != Some(&b'&') || !bytes.get(1).is_some_and(|b| b.is_ascii_alphabetic()) {
            return None;
        }
        let name_len = rest[1..]
            .bytes()
            .take_while(|b| b.is_ascii_alphanumeric())
            .count();
        if name_len >= 2 && rest[1 + name_len..].starts_with(';') {
            Some(('~', name_len + 2))
        } else {
            None
        }
    })
}

/// Separator at byte `scan` in `token`: literal punctuation,
/// percent-encoded joiners at any encoding depth
/// (`%7E`, `%25252F`), entities (`&#47`, `&equals`), and
/// `\uXXXX` / `\xXX` escapes, all judged by their decoded
/// char. Returns (consumed length, decoded separator).
/// Encoded letters (`%69`, `&#105;`) are not separators.
/// Unicode joiner judgement: the foundation treats
/// essentially any non-alphanumeric as a separator, so a
/// glued key behind an em dash / bullet / ideographic
/// comma / small-form / modifier letter (`mysid\u{2014}SECRET`,
/// `mysid\u{2022}SECRET`, `mysid\u{3001}SECRET`) must judge
/// the same. Ordinary letters folding to ASCII (`\u{e9}`,
/// homoglyphs) are key material, not joiners; but circled /
/// superscript / mathematical / fullwidth alphanumerics
/// (`mysid\u{24b6}SECRET`, `mysid\u{2460}SECRET`,
/// `mysid\u{b9}SECRET`, `mysid\u{1d400}SECRET`,
/// `mysid\u{ff21}SECRET`) fold to ASCII alphanumeric in
/// the foundation, so treating them as key material here
/// extends the glued segment past its suffix and leaks.
/// In separator position they are joiners. Format chars
/// (`mysid<ZWSP>SECRET`) likewise join key to value.
/// Returns the ASCII separator spelling to judge by:
/// slash/colon/equals/backslash lookalikes keep their
/// class, whitespace/format joiners are the space class
/// (`' '`: spaced bare-key judgement, so an exact short
/// key behind encoded whitespace — `sid%20SECRET` —
/// judges like `sid SECRET`, not like a punctuation
/// joiner that only glued keys survive), everything
/// else is a generic joiner (`~`).
/// Modifier-letter category (Lm): tone/modifier
/// spellings (`\u{a4fd}` Lisu tone, `\u{30fc}`
/// prolonged sound, `\u{0640}` tatweel) are joiner
/// material in separator position, not script key
/// material. Judging only the spacing-modifier
/// blocks leaked the joined spelling one block out
/// (`colleague\u{a4fd}hunterx` stood whole while
/// `colleague\u{2f8}hunterx` redacted); the
/// category, not a block list, is the judgement.
/// Ordinary script letters (Ll/Lo/Lu) stay key
/// material below.
fn is_modifier_letter(c: char) -> bool {
    matches!(
        c,
        '\u{0374}' | '\u{037a}' | '\u{0559}' | '\u{0640}'
            | '\u{06e5}'..='\u{06e6}' | '\u{07f4}'..='\u{07f5}' | '\u{07fa}'
            | '\u{081a}' | '\u{0824}' | '\u{0828}' | '\u{08c9}' | '\u{0971}'
            | '\u{0e46}' | '\u{0ec6}' | '\u{10fc}' | '\u{17d7}' | '\u{1843}'
            | '\u{1aa7}' | '\u{1c78}'..='\u{1c7d}' | '\u{1d78}'
            | '\u{1d9b}'..='\u{1dbf}' | '\u{2071}' | '\u{207f}'
            | '\u{2090}'..='\u{209c}' | '\u{2c7c}'..='\u{2c7d}' | '\u{2d6f}'
            | '\u{2e2f}' | '\u{3005}' | '\u{3031}'..='\u{3035}' | '\u{303b}'
            | '\u{309d}'..='\u{309e}' | '\u{30fc}'..='\u{30fe}' | '\u{a015}'
            | '\u{a4f8}'..='\u{a4fd}' | '\u{a60c}' | '\u{a67f}'
            | '\u{a69c}'..='\u{a69d}' | '\u{a770}' | '\u{a788}'
            | '\u{a7f2}'..='\u{a7f4}' | '\u{a7f8}'..='\u{a7f9}' | '\u{a9cf}'
            | '\u{a9e6}' | '\u{aa70}' | '\u{aadd}' | '\u{aaf3}'..='\u{aaf4}'
            | '\u{ab5c}'..='\u{ab5f}' | '\u{ab69}' | '\u{ff70}'
            | '\u{ff9e}'..='\u{ff9f}' | '\u{16b40}'..='\u{16b43}'
            | '\u{16f93}'..='\u{16f9f}' | '\u{16fe0}'..='\u{16fe1}'
            | '\u{16fe3}' | '\u{1aff0}'..='\u{1affe}'
            | '\u{1e030}'..='\u{1e06d}' | '\u{1e137}'..='\u{1e13d}'
            | '\u{1e4eb}' | '\u{1e94b}'
    )
}

fn unicode_joiner(c: char) -> Option<char> {
    if crate::is_identity_format_char(c) || c.is_whitespace() || c.is_control() {
        return Some(' ');
    }
    let folded = crabby_redact::fold_char(c);
    if folded == '+' {
        // Fullwidth/small plus is the form-space class
        // exactly like ASCII `+` (`pass＋SECRET`).
        return Some(' ');
    }
    if folded.is_ascii_punctuation() {
        return Some(folded);
    }
    // Colon-like spellings inside modifier blocks
    // are the colon class, not generic modifier
    // joiners: the block range below returned `~`
    // for them, so a leading colon-like label
    // (`\u{2f8}y`) read as a symbol segment while
    // the ASCII colon label stood.
    if matches!(c, '\u{2236}' | '\u{02f8}' | '\u{a789}' | '\u{fe55}') {
        return Some(':');
    }
    if matches!(
        c,
        '\u{00aa}' | '\u{00ba}' | '\u{00b9}' | '\u{00b2}' | '\u{00b3}'
            | '\u{00bc}'..='\u{00be}'
            | '\u{2070}'..='\u{209f}'
            | '\u{2100}'..='\u{214f}'
            | '\u{2150}'..='\u{218f}'
            | '\u{2460}'..='\u{24ff}'
            | '\u{2776}'..='\u{2793}'
            | '\u{3200}'..='\u{33ff}'
            | '\u{ff10}'..='\u{ff19}'
            | '\u{ff21}'..='\u{ff3a}'
            | '\u{ff41}'..='\u{ff5a}'
            | '\u{1d400}'..='\u{1d7ff}'
            | '\u{1f100}'..='\u{1f2ff}'
            // Modifier/combining letter blocks are
            // joiner/quote spellings (`mysid\u{2c9}SECRET`),
            // not key material in a script.
            | '\u{0300}'..='\u{036f}'
            | '\u{02b0}'..='\u{02ff}'
            | '\u{1ab0}'..='\u{1aff}'
            | '\u{1d2c}'..='\u{1d6a}'
            | '\u{1dc0}'..='\u{1dff}'
            | '\u{20d0}'..='\u{20ff}'
            | '\u{a700}'..='\u{a71f}'
            | '\u{fe20}'..='\u{fe2f}'
            | '\u{10780}'..='\u{107ba}'
            | '\u{1df00}'..='\u{1dfff}'
    ) || is_modifier_letter(c)
    {
        return Some('~');
    }
    if folded.is_ascii_alphanumeric() || c.is_alphanumeric() {
        // Alphabetic/numeric material in any script
        // (`ключ`, `键值`, `éclair`) is key material,
        // never a separator spelling: judging Cyrillic
        // letters joiners split the key before its
        // assignment separator and leaked the value
        // behind segmented spellings (`ключ=hun+terx`).
        // Symbol-block letter/digit glyphs above keep
        // their quote-head judgement.
        return None;
    }
    Some(match c {
        '\u{2044}' | '\u{2215}' | '\u{29f8}' | '\u{2571}' => '/',
        '\u{29f5}' => '\\',
        '\u{2236}' | '\u{02f8}' | '\u{a789}' | '\u{fe55}' => ':',
        // Assignment/relation and arrow glyphs judge by
        // block, not a finite lookalike list: math
        // operators (`\u{2254}`, `\u{2255}`, `\u{2261}`,
        // `\u{2a74}`, `\u{2a75}`) are the assignment class
        // and arrows (`\u{2192}`, `\u{21d2}`) the arrow
        // class, exactly like `=`/`->` in separator
        // position and as a spaced separator token
        // (`api \u{2254} hunterx`).
        '\u{2200}'..='\u{22ff}' | '\u{2a00}'..='\u{2aff}' => '=',
        '\u{2190}'..='\u{21ff}'
        | '\u{27f0}'..='\u{27ff}'
        | '\u{2900}'..='\u{297f}'
        | '\u{2b00}'..='\u{2bff}' => '>',
        _ => '~',
    })
}

/// Judge a decoded separator char: form `+` is the space
/// class (`pass+SECRET` is `pass SECRET` form-encoded,
/// like `sid%20SECRET`; `code+200` / `user+profile` stay
/// weak-key prose), whitespace/control/format is the
/// space class, ASCII punctuation keeps its class, other
/// unicode joiners judge by `unicode_joiner`, and a
/// decoded letter is key material (`None`: skip the whole
/// spelling, never re-judge its tail as a separator).
fn judge_decoded_separator(c: char) -> Option<char> {
    if c == '+' || c.is_whitespace() || c.is_control() || crate::is_identity_format_char(c) {
        Some(' ')
    } else if c.is_ascii_punctuation() {
        Some(c)
    } else {
        unicode_joiner(c)
    }
}

/// Percent-encoded byte at the head of `rest`, at any
/// encoding depth, mixed layers included (`%a0`,
/// `%25a0`, `%2525a0` all spell byte `a0`): each layer
/// replaces `%` with `%25`, so peeling a `%25` head and
/// re-judging the remainder as a percent unit is the
/// whole judgement. A bare `%25` with no unit behind it
/// is the literal percent byte. Returns (byte, consumed).
fn parse_percent_byte(rest: &str) -> Option<(u8, usize)> {
    fn inner(rest: &str, depth: usize) -> Option<(u8, usize)> {
        let bytes = rest.as_bytes();
        if bytes.len() < 3
            || bytes[0] != b'%'
            || !bytes[1].is_ascii_hexdigit()
            || !bytes[2].is_ascii_hexdigit()
        {
            return None;
        }
        let value = u8::from_str_radix(&rest[1..3], 16).ok()?;
        if value == b'%' && depth < 8 {
            let virtual_unit = format!("%{}", &rest[3..]);
            if let Some((byte, consumed)) = inner(&virtual_unit, depth + 1) {
                return Some((byte, consumed + 2));
            }
        }
        Some((value, 3))
    }
    inner(rest, 0)
}

fn separator_at(token: &str, scan: usize) -> Option<(usize, Option<char>)> {
    // Byte scan may sit inside a multibyte char: only
    // punctuation can start a separator, never slice first.
    // Fullwidth/curly punctuation folds to its ASCII
    // spelling (`mysid\u{ff0f}SECRET`, `mysid\u{ff0c}SECRET`)
    // like the foundation judgement. `None` separator with
    // a consumed length is decoded key material to skip.
    let byte = *token.as_bytes().get(scan)?;
    if !byte.is_ascii() {
        if !token.is_char_boundary(scan) {
            return None;
        }
        let c = token[scan..].chars().next()?;
        if matches!(c, '\u{ab}' | '\u{bb}' | '\u{2039}' | '\u{203a}') {
            return Some((c.len_utf8(), Some('"')));
        }
        if c.is_alphabetic()
            && token[..scan]
                .chars()
                .last()
                .is_some_and(|prev| prev.is_alphanumeric())
            && token[scan + c.len_utf8()..]
                .chars()
                .next()
                .is_some_and(|next| next.is_ascii_alphanumeric())
        {
            // Script letter at an ASCII boundary
            // (`colleague\u{2d4d}hunter-x`,
            // `ключ\u{2d4d}hunter-x`, homoglyph
            // `colleague\u{43a}hunterx`): a colon-like
            // joiner spelling, not script key
            // material. A script word run keeps its
            // letters before a separator spelling
            // (`ключ\u{2f8}hunter-x` judges at the
            // colon-like separator, `éclair` at its
            // assignment), and an ordinary value
            // behind the joiner stands
            // (`name\u{2d4d}alice-smith`).
            return Some((c.len_utf8(), Some('~')));
        }
        return unicode_joiner(c).map(|sep| (c.len_utf8(), Some(sep)));
    }
    if byte.is_ascii_control() {
        // Literal control joiner (`mysid<0x01>SECRET`):
        // whitespace class, like its encoded spellings.
        return Some((1, Some(' ')));
    }
    if !byte.is_ascii_punctuation() {
        return None;
    }
    let rest = &token[scan..];
    match byte {
        b'&' => match entity_at(rest) {
            Some((c, len)) => Some((len, judge_decoded_separator(c))),
            None => Some((1, Some('&'))),
        },
        b'%' => {
            // `%uXXXX` spelling (`sid%u0020SECRET`,
            // `mysid%u002fSECRET`): judge the decoded char
            // like an entity/escape spelling.
            if rest.len() >= 6
                && matches!(rest.as_bytes()[1], b'u' | b'U')
                && rest.as_bytes()[2..6].iter().all(|b| b.is_ascii_hexdigit())
            {
                if let Some(c) = u32::from_str_radix(&rest[2..6], 16)
                    .ok()
                    .and_then(char::from_u32)
                {
                    return Some((6, judge_decoded_separator(c)));
                }
            }
            // Percent-encoded UTF-8 whitespace/symbol
            // (`mysid%c2%a0SECRET`, `pass%a0SECRET`,
            // `cert%e2%80%83SECRET`, mixed layers
            // `pass%2525c2%2525a0SECRET`,
            // `mysid%c2%25a0SECRET`): decode the byte
            // sequence at any layer depth and judge the
            // char it spells; a lone high byte is Latin-1.
            let Some((value, len)) = parse_percent_byte(rest) else {
                // Bare `%` joiner (`mysid%SECRET`).
                return Some((1, Some('%')));
            };
            if value >= 0x80 {
                // Layer-encoded UTF-8 (`%25c2%25a0`): the
                // peeled byte starts a sequence whose
                // continuation bytes are percent units
                // (`%a0` or layer-encoded `%25a0`).
                let want = match value {
                    0xc2..=0xdf => 2,
                    0xe0..=0xef => 3,
                    0xf0..=0xf4 => 4,
                    _ => 1,
                };
                let mut buf = [0u8; 4];
                buf[0] = value;
                let mut got = 1usize;
                let mut consumed = len;
                while got < want {
                    let tail = &rest[consumed..];
                    // Continuation unit at any mixed
                    // layer depth (`%a0`, `%25a0`,
                    // `%2525a0` behind `%2525c2`).
                    let unit = parse_percent_byte(tail);
                    match unit {
                        Some((b, unit_len)) => {
                            buf[got] = b;
                            got += 1;
                            consumed += unit_len;
                        }
                        None => break,
                    }
                }
                if got == want && want > 1 {
                    if let Ok(s) = std::str::from_utf8(&buf[..want]) {
                        if let Some(c) = s.chars().next() {
                            return Some((consumed, judge_decoded_separator(c)));
                        }
                    }
                }
                let c = char::from_u32(u32::from(value)).unwrap_or('\u{fffd}');
                return Some((len, judge_decoded_separator(c)));
            }
            let c = value as char;
            Some((len, judge_decoded_separator(c)))
        }
        b'\\' => {
            // `\u002f` / `\x2f` escape separators; an escape
            // spelling a letter is key material, not a
            // separator; a bare backslash separates.
            let head_len = rest.len().min(10);
            let mut head_end = head_len;
            while head_end > 0 && !rest.is_char_boundary(head_end) {
                head_end -= 1;
            }
            let head = &rest[..head_end];
            let decoded = decode_key_escapes(head);
            if decoded != head {
                // Escape consumed some prefix; recover its
                // length from the spelling.
                let esc_len = if rest.starts_with("\\u{") {
                    rest.find('}').map(|i| i + 1)
                } else if rest.starts_with("\\u") {
                    Some(6)
                } else if rest.starts_with("\\x") {
                    Some(4)
                } else {
                    None
                };
                if let Some(esc_len) = esc_len {
                    if esc_len <= rest.len() {
                        let c = decoded.chars().next()?;
                        return Some((esc_len, judge_decoded_separator(c)));
                    }
                }
            }
            Some((1, Some('\\')))
        }
        _ if byte.is_ascii_punctuation() => Some((1, judge_decoded_separator(byte as char))),
        _ => None,
    }
}

/// Last key segment before a separator, judged on decoded
/// segments so encoded key letters (`mys%69d`, `mys&#105;d`)
/// and benign-shielded prefixes (`theme=dark,mysid`) judge
/// by the segment that actually precedes the separator.
/// Returns (strength, is-glued, is-exact-short-key,
/// is-weak-assignment-key, is-exact-strong-key).
fn last_segment_strength(before: &str) -> (KeyStrength, bool, bool, bool, bool) {
    // Only the last segment judges, so extract its raw
    // spelling by scanning backwards over segment material
    // (folded alphanumerics plus encoded-spelling chars:
    // `mys%69d`, `mys&#105;d`, `pass\u0077ord`) instead
    // of segmenting the whole 512-byte window at every
    // separator: a separator flood (`@`/`/` runs) then
    // costs O(1) per separator, not a window segmentation
    // with allocations. Camel humps inside the raw segment
    // (`apiKey`) still split in `key_segments`.
    // Cap the raw segment spelling: only the last decoded
    // segment judges, and re-segmenting a 512-byte window
    // at every separator made separator/entity/percent
    // floods (`&`/`%`/`#`/`;` runs, `a&`/`a%` alternating)
    // quadratic. The supplement caches this judgement by
    // the bounded before-window on long tokens.
    // Slash/hyphen/dot/underscore compound material is
    // part of the key candidate (`api/foo=`, `admin/panel=`,
    // `login/page=`): extracting only the last segment
    // (`foo`) judged it ordinary and leaked the assignment
    // value, while the camel spelling (`apiFoo=`) judged
    // every segment. One compound judgement for both.
    let raw_start = before
        .char_indices()
        .rev()
        .take_while(|(_, c)| {
            crabby_redact::fold_char(*c).is_ascii_alphanumeric()
                || matches!(
                    c,
                    '%' | '&' | '\\' | ';' | '{' | '}' | '#' | '/' | '-' | '.' | '_'
                )
        })
        .take(160)
        .last()
        .map(|(idx, _)| idx)
        .unwrap_or(before.len());
    let raw = &before[raw_start..];
    if raw.is_empty() {
        return (KeyStrength::None, false, false, false, false);
    }
    // Segment longer than the raw cap: its head spelling
    // still judges as a concatenated/glued compound
    // (`auth` + long remainder), judged on a bounded head
    // decode instead of the whole segment.
    let head_key = raw_start > 0
        && before[..raw_start].chars().last().is_some_and(|c| {
            crabby_redact::fold_char(c).is_ascii_alphanumeric()
                || matches!(c, '%' | '&' | '\\' | ';' | '{' | '}' | '#')
        })
        && {
            let seg_start = before[..raw_start]
                .char_indices()
                .rev()
                .take_while(|(_, c)| {
                    crabby_redact::fold_char(*c).is_ascii_alphanumeric()
                        || matches!(c, '%' | '&' | '\\' | ';' | '{' | '}' | '#')
                })
                .last()
                .map(|(idx, _)| idx)
                .unwrap_or(raw_start);
            let mut head_end = (seg_start + 64).min(before.len());
            while head_end > seg_start && !before.is_char_boundary(head_end) {
                head_end -= 1;
            }
            key_segments(&before[seg_start..head_end])
                .first()
                .is_some_and(|seg| {
                    is_secret_segment(seg) || glued_key_segment(seg) || concatenated_key(seg)
                })
        };
    let segments = key_segments(raw);
    let Some(last) = segments.last() else {
        return if head_key {
            (KeyStrength::Strong, false, false, false, false)
        } else {
            (KeyStrength::None, false, false, false, false)
        };
    };
    let glued = glued_key_segment(last);
    if glued {
        return (KeyStrength::Strong, true, false, false, false);
    }
    if is_secret_segment(last) {
        return if WEAK_SEGMENTS.contains(&last.as_str()) {
            (
                KeyStrength::Weak,
                false,
                false,
                // Identity-role assignment keys judge plain
                // values (`operator=hunterx`); a weak+weak
                // camel compound (`rootUser=`) is assignment
                // context too, not spaced prose.
                segments.len() >= 2
                    || matches!(
                        last.as_str(),
                        "api"
                            | "refresh"
                            | "private"
                            | "login"
                            | "account"
                            | "access"
                            | "client"
                            | "master"
                            | "admin"
                            | "root"
                            | "owner"
                            | "tenant"
                            | "operator"
                            | "principal"
                            | "subject"
                            | "member"
                            | "group"
                            | "role"
                            | "service"
                            | "system"
                            | "guest"
                            | "customer"
                            | "employee"
                            | "manager"
                            | "supervisor"
                            | "person"
                            | "actor"
                            | "agent"
                            | "identity"
                            | "party"
                            | "entity"
                            | "contact"
                            | "profile"
                            | "device"
                            | "host"
                            | "node"
                            | "peer"
                            | "caller"
                            | "sender"
                            | "recipient"
                            | "creator"
                            | "editor"
                            | "viewer"
                            | "reader"
                            | "writer"
                            | "approver"
                            | "reviewer"
                            | "assignee"
                            | "reporter"
                            | "requester"
                            | "provider"
                            | "vendor"
                            | "partner"
                            | "organization"
                            | "org"
                            | "company"
                            | "team"
                            | "department"
                            | "workspace"
                            | "email"
                            | "phone"
                            | "address"
                            | "name"
                            | "author"
                            | "staff"
                            | "moderator"
                    ),
                false,
            )
        } else {
            (
                KeyStrength::Strong,
                false,
                matches!(
                    last.as_str(),
                    "pass"
                        | "cert"
                        | "sid"
                        | "pw"
                        | "auth"
                        | "key"
                        | "sig"
                        | "mfa"
                        | "jwt"
                        | "otp"
                        | "pin"
                ),
                false,
                true,
            )
        };
    }
    // Concatenated compound (`tokenvalue`, `authvalue`,
    // `passwordhash`): generative over secret segments.
    if concatenated_key(last) || head_key {
        return (KeyStrength::Strong, false, false, false, false);
    }
    // Secret-first camelCase compound (`passwordField=`,
    // `tokenValue=`, `secretData=`, `authHeader=`,
    // `privateData=`, `passwordFIELD=`): camel humps split
    // the raw segment, and judging only the last segment
    // (`field`/`value`/`data`) leaked the common
    // JSON/config spelling in assignment position while
    // the lowercase concatenated, secret-last camel, and
    // spaced spellings all redacted. Judge every segment
    // and the joined compound, exactly like the other
    // sinks; a weak first segment in a compound
    // (`userProfile=`, `codeReview=`) is assignment
    // context, not spaced prose.
    if segments.len() >= 2 {
        let joined: String = segments.concat();
        if segments[..segments.len() - 1].iter().any(|seg| {
            (is_secret_segment(seg) && !WEAK_SEGMENTS.contains(&seg.as_str()))
                || glued_key_segment(seg)
                || concatenated_key(seg)
        }) {
            return (KeyStrength::Strong, false, false, false, true);
        }
        // Weak first segment (`api/foo=`, `host/theme`,
        // `System/Volumes`): weak compound judgement,
        // not strong via the joined spelling
        // (`apifoo`/`hosttheme` concatenated) -- that
        // redacted ordinary path tails
        // (`https://host/theme/dark`,
        // `/System/Volumes/Data/...`) whole.
        if segments[..segments.len() - 1]
            .iter()
            .any(|seg| WEAK_SEGMENTS.contains(&seg.as_str()))
        {
            return (KeyStrength::Weak, false, false, true, false);
        }
        if concatenated_key(&joined) {
            return (KeyStrength::Strong, false, false, false, true);
        }
    }
    (KeyStrength::None, false, false, false, false)
}

/// Separator spelled as its own token (`=`, `:=`, `=>`,
/// `==`, `/`, `%3A`, `&equals;`): pure punctuation after
/// decoding, never the credential value itself. Returns
/// (is-separator-only, is-assignment-spelling).
fn separator_only_token(token: &str) -> (bool, bool) {
    let mut decoded = token.to_string();
    for _ in 0..3 {
        if !decoded.contains(['%', '&', '\\']) {
            break;
        }
        let next = decode_key_escapes(&percent_decode_key(&decoded));
        if next == decoded {
            break;
        }
        decoded = next;
    }
    // Generative category judgement: any punctuation /
    // symbol / control / format spelling is a separator
    // token, not only the ASCII/fullwidth fold set. A
    // finite vocabulary leaked the weak-key neighbours
    // (`api \u{2e34} hunterx`, `api \u{279c} hunterx`,
    // `api &rarr; hunterx`, `api %2f hunterx`).
    // Alphabetic characters are key material in any
    // script (`ключ`, `键值`, fullwidth `ｘ`), never a
    // separator token, even where the joiner judgement
    // folds symbol-letter blocks.
    let sep_only = !decoded.is_empty()
        && decoded.chars().all(|c| {
            !c.is_whitespace()
                && (!c.is_alphabetic()
                    || is_modifier_letter(c)
                    || matches!(
                        c,
                        '\u{0300}'..='\u{036f}'
                            | '\u{02b0}'..='\u{02ff}'
                            | '\u{1ab0}'..='\u{1aff}'
                            | '\u{1d2c}'..='\u{1d6a}'
                            | '\u{1dc0}'..='\u{1dff}'
                            | '\u{20d0}'..='\u{20ff}'
                            | '\u{a700}'..='\u{a71f}'
                            | '\u{fe20}'..='\u{fe2f}'
                            | '\u{10780}'..='\u{107ba}'
                            | '\u{1df00}'..='\u{1dfff}'
                    ))
                && (!c.is_alphanumeric() || unicode_joiner(c).is_some())
        });
    let assignment = sep_only
        && decoded.chars().any(|c| {
            matches!(crabby_redact::fold_char(c), '=' | ':' | '>')
                || matches!(unicode_joiner(c), Some('=' | ':' | '>'))
                || matches!(c, '\u{2190}'..='\u{21ff}' | '\u{2200}'..='\u{22ff}' | '\u{2a00}'..='\u{2aff}' | '\u{27f0}'..='\u{27ff}' | '\u{2900}'..='\u{297f}' | '\u{2b00}'..='\u{2bff}')
        });
    (sep_only, assignment)
}

/// Separator material around a label core, judged
/// by category: punctuation / symbol / control /
/// format / modifier spelling in any script, not a
/// finite separator list. Alphabetic script material
/// is core material (`µ`, `ß`, `键`, fullwidth
/// `ｋ`), never separator material, even where the
/// joiner judgement folds symbol-letter blocks.
fn label_separator_material(c: char) -> bool {
    !c.is_alphanumeric()
        || is_modifier_letter(c)
        || (unicode_joiner(c).is_some() && !crabby_redact::fold_char(c).is_ascii_alphanumeric())
}

/// Assignment label core in any separator placement
/// or encoding (`:y`, `::y`, `=y`, `==y`, `:y:`,
/// `y:`, `~y`, `-y`, `/y`, `@y`, `~~y`, `%7ey`,
/// `%3ay%3a`, `&#58;y&#58;`, modifier-colon,
/// fullwidth and Unicode separator spellings):
/// separator material around a generic label core
/// is the same inner label whatever class or side
/// it sits on, exactly like the trailing spelling
/// (`y:`). Judging only the `:`/`=` classes
/// re-protected the colon value behind every other
/// leading separator (`colleague: x: ~y alice:bb`,
/// `x: -y`, `x: /y`, `x: %7ey` stood whole while
/// `x: :y` and `x: ~y hunterx` judged), and the
/// encoded spelling diverged by sink. A mixed
/// assignment run is the equals-run value spelling,
/// not a label (`=:x`, `:=x` judge as values), a
/// trailing non-assignment separator alone is
/// sentence punctuation (`paris,` stands prose),
/// and a numeric core is a port/status tail
/// (`:8080`, `=200`), not a label.
fn assignment_label_core(token: &str) -> Option<String> {
    if token.is_empty() || token.len() > 256 {
        return None;
    }
    let mut decoded = token.to_string();
    for _ in 0..3 {
        if !decoded.contains(['%', '&', '\\']) {
            break;
        }
        let next = decode_key_escapes(&percent_decode_key(&decoded));
        if next == decoded {
            break;
        }
        decoded = next;
    }
    let class = |c: char| match crabby_redact::fold_char(c) {
        ':' => Some(':'),
        '=' => Some('='),
        _ => match unicode_joiner(c) {
            Some(':') => Some(':'),
            Some('=') => Some('='),
            _ => None,
        },
    };
    // Separator-joined label segments (`~y~z`,
    // `/y/z`, `@y@z`, `-y~z`, `y~z`, `~yy~zz`,
    // `~alice~bb`, `%7ey%7ez`, fullwidth and
    // modifier-colon spellings): ordinary cores
    // joined by separator material are the same
    // nested label as the spaced spelling
    // (`~y ~z`), standing while its follower
    // judges. Judging only the single-core
    // spelling shielded the colon follower behind
    // every joined spelling (`colleague: x: ~y~z
    // alice:bb` stood whole while `~y ~z alice:bb`
    // and `~y~z hunterx` judged), and longer
    // joined spellings diverged by sink
    // (`~yy~zz alice:bb` redacted the inner token
    // but left `alice:bb` in display/capped). A
    // plain assignment spelling is its own value,
    // not a nested label (`alice:bb`, `y:z`,
    // `alice=smith` stand with a standalone
    // follower), a mixed assignment run is the
    // equals-run value (`~y:=z`), a numeric core
    // is a port tail (`example.com:8080`), a
    // symbol-letter core is the segmented value
    // itself, and a plain identity / host
    // spelling keeps its standalone judgement
    // (`user@example.com`, `example.com`). A
    // slash is a separator class like any other
    // (`/y/z`, `theme/dark`): exempting the path
    // spelling shielded the follower behind
    // exactly the joined label Remy pinned.
    let cores: Vec<&str> = decoded
        .split(label_separator_material)
        .filter(|core| !core.is_empty())
        .collect();
    if cores.len() >= 2 {
        let leading = decoded.chars().next().is_some_and(label_separator_material);
        let separators: Vec<char> = decoded
            .chars()
            .filter(|c| label_separator_material(*c))
            .collect();
        let mut assignment_class: Option<char> = None;
        let mut mixed_assignment = false;
        for c in &separators {
            if let Some(sep) = class(*c) {
                match assignment_class {
                    None => assignment_class = Some(sep),
                    Some(first) if first != sep => mixed_assignment = true,
                    _ => {}
                }
            }
        }
        // An assignment separator with no leading
        // separator material is the assignment
        // spelling itself, whatever other separator
        // material joins it (`alice:bb@`,
        // `colleague~alice:bb`, `y~z:` keep their
        // value judgement); a leading separator
        // makes the nested-label spelling
        // (`~y:z`, `:y:z`).
        let plain_assignment = !leading && separators.iter().any(|c| class(*c).is_some());
        let dotted_host = separators.iter().all(|c| *c == '.');
        // A joined spelling that itself judges as
        // the credential value (`~alice~bb`,
        // `~yy~zz`, `colleague~alice:bb\u{b5}`,
        // `alice~bb` behind a key) is not a label
        // standing whole: it judges as the value
        // with its follower, through the
        // joined-segmented scan. Only a joined
        // spelling whose whole judgement is
        // ordinary (`~y~z`, `y~z`, `/y/z`,
        // `sign-up`) stands as the nested label.
        if !mixed_assignment
            && !plain_assignment
            && !dotted_host
            && !generic_assignment_value(&decoded)
            // A percent-hex segmented value
            // (`hunter%a1b2`, entity and `%u`
            // spellings) is the credential, not a
            // joined label whose decoded separator
            // stands it whole behind a generic
            // label; an encoded separator spelling
            // (`%7ey%7ez`) is not percent-hex value
            // material and keeps label judgement.
            && !percent_hex_segmented_value(token)
            && !percent_hex_raw_value(token)
            && !plain_email(&decoded)
            && !plain_userinfo_url(&decoded)
            && !plain_labelled_hash(&decoded)
            && cores.iter().all(|core| {
                core.len() <= 128
                    && core.chars().any(|c| c.is_alphabetic())
                    && core
                        .chars()
                        .all(|c| c.is_alphanumeric() || matches!(c, '_' | '-' | '.'))
                    && !core.chars().any(|c| symbol_letter_fold(c).is_some())
                    && ordinary_value_shape(core)
                    && !generic_assignment_value(core)
            })
        {
            return Some(cores[0].to_string());
        }
        // A joined spelling that is not a nested
        // label keeps its own judgement below only
        // where a single label core spells it
        // (`colleague=x:` is the joined-label tail,
        // judged by `joined_label_core`).
    }
    let chars: Vec<char> = decoded.chars().collect();
    let mut start = 0usize;
    while start < chars.len() && label_separator_material(chars[start]) {
        start += 1;
    }
    let mut end = chars.len();
    while end > start && label_separator_material(chars[end - 1]) {
        end -= 1;
    }
    if start == 0 && end == chars.len() {
        return None;
    }
    // Trailing separator material alone must carry
    // an assignment spelling (`y:`, `y=`): a plain
    // word with sentence punctuation (`paris,`,
    // `paris.`) is prose, not an inner label. A
    // leading separator makes the label spelling
    // whatever trails it (`~y`, `~y~`, `~y,`).
    if start == 0 && !chars[end..].iter().any(|c| class(*c).is_some()) {
        return None;
    }
    // Mixed assignment material around the core is
    // the equals-run value (`=:x`, `:=x`, `~=:x`),
    // never a label, whatever other separator
    // material joins the run.
    let mut assignment_class: Option<char> = None;
    for c in chars[..start].iter().chain(chars[end..].iter()) {
        if let Some(sep) = class(*c) {
            match assignment_class {
                None => assignment_class = Some(sep),
                Some(first) if first != sep => return None,
                _ => {}
            }
        }
    }
    let label: String = chars[start..end].iter().collect();
    if label.is_empty()
        || label.len() > 128
        || !label.chars().any(|c| c.is_alphabetic())
        || !label
            .chars()
            .all(|c| c.is_alphanumeric() || matches!(c, '_' | '-' | '.'))
        || !generic_assignment_key(&label)
    {
        return None;
    }
    Some(label)
}

/// Nested assignment label token (`:y`, `::y`,
/// `=y`, `~y`, `-y`, `/y`, `%7ey`, `%3ay%3a`
/// behind an outer label): an ordinary label core
/// in any separator placement, class or encoding
/// stands while its follower judges, exactly like
/// the trailing spelling (`y:`). A non-ordinary
/// core is the assignment-run value itself
/// (`:hunterx`, `~hunterx`, `%3ahunterx%3a`
/// judge).
fn nested_assignment_label_token(token: &str) -> bool {
    // Only the leading-separator / encoded spelling
    // needs this judgement: a plain trailing label
    // (`api_key:` behind `colleague:`) keeps its
    // bare-key chaining judgement, and guarding it
    // here stood it for the foundation to redact
    // whole instead of chaining its follower.
    let leading = token.chars().next().is_some_and(label_separator_material);
    // A symbol segment spelling is the value
    // itself, not an inner label whose ordinary
    // tail core stands it whole (squared /
    // letterlike / ordinal segment heads behind a
    // label judge exactly like the ASCII segmented
    // spelling, separator-prefixed and encoded
    // spellings included). A colon-like separator
    // spelling (`\u{2f8}y`) is assignment syntax,
    // not a symbol segment, and keeps label
    // judgement.
    let mut decoded = token.to_string();
    for _ in 0..3 {
        if !decoded.contains(['%', '&', '\\']) {
            break;
        }
        let next = decode_key_escapes(&percent_decode_key(&decoded));
        if next == decoded {
            break;
        }
        decoded = next;
    }
    let chars: Vec<char> = decoded.chars().collect();
    let mut start = 0usize;
    while start < chars.len() && label_separator_material(chars[start]) {
        start += 1;
    }
    let mut end = chars.len();
    while end > start && label_separator_material(chars[end - 1]) {
        end -= 1;
    }
    let assignment_glyph = |c: char| {
        matches!(unicode_joiner(c), Some(':' | '='))
            || matches!(crabby_redact::fold_char(c), ':' | '=')
            // Alphabetic separator spellings with no
            // letter fold are colon-like assignment
            // syntax (`\u{2f8}y`, `\u{a4fd}y`), not
            // symbol-letter identity (`\u{2b0}y` folds
            // to a letter and keeps segment judgement).
            || (c.is_alphabetic()
                && !c.is_lowercase()
                && !c.is_uppercase()
                && label_separator_material(c)
                && !crabby_redact::fold_char(c).is_ascii_alphabetic())
    };
    let identity_glyph = chars[..start].iter().chain(chars[end..].iter()).any(|c| {
        !assignment_glyph(*c)
            && (symbol_letter_fold(*c).is_some()
                || (c.is_alphanumeric()
                    && unicode_joiner(*c).is_some()
                    && !crabby_redact::fold_char(*c).is_ascii_punctuation()))
    });
    // Separator-syntax leading run: assignment /
    // punctuation spelling (`\u{2f8}y`, `\u{2044}y`,
    // `\u{29f5}y`, `\u{3001}y`, fullwidth and
    // ASCII separators) is label syntax whatever
    // symbol-block range it sits in, while a
    // masking/symbol spelling (`\u{2022}y`,
    // `\u{2605}y`, `\u{a9}y`) is the symbol
    // segment value itself.
    let separator_syntax = start > 0
        && chars[..start].iter().all(|c| {
            assignment_glyph(*c)
                || crabby_redact::fold_char(*c).is_ascii_punctuation()
                || unicode_joiner(*c)
                    .is_some_and(|j| j.is_ascii_punctuation() && !matches!(j, '~' | '>'))
                || matches!(
                    *c,
                    '\u{2000}'..='\u{206f}'
                        | '\u{2e00}'..='\u{2e7f}'
                        | '\u{3001}'..='\u{303f}'
                        | '\u{fe50}'..='\u{fe6f}'
                ) && !matches!(*c, '\u{2022}' | '\u{b7}')
        });
    // A separator-joined label spelling (`y~z`,
    // `alice~bb`, `sign-up`) is the nested label
    // exactly like the leading-separator spelling,
    // whatever side the separator material sits
    // on; a plain assignment spelling
    // (`alice:bb`) never reaches here, as
    // `assignment_label_core` refuses it.
    let joined = decoded
        .split(label_separator_material)
        .filter(|core| !core.is_empty())
        .count()
        >= 2;
    (leading || joined || token.contains(['%', '&', '\\']))
        && assignment_label_core(token).is_some_and(|label| !generic_assignment_value(&label))
        && !identity_glyph
        && (separator_syntax || (!symbol_segment_value(token) && !symbol_segment_value(&decoded)))
}

/// Label core at the tail of a joined assignment
/// token (`colleague=x:`, `colleague~x:`,
/// `colleague=alice` before a nested label,
/// `colleague%3dx%3a`): the last alphanumeric core
/// is an inner label exactly like the spaced
/// spelling (`colleague: x:`), so whitespace after
/// the outer separator must not decide whether the
/// nested label behind it re-protects its value
/// (`colleague=x: :y alice:bb` stood whole while
/// `colleague= x: :y alice:bb` judged). A trailing
/// separator spelling is the label shape itself; a
/// bare joined value (`colleague=alice`,
/// `sealed:unknown`) is a label only where a nested
/// label follower spells the nesting, and a numeric
/// tail is a port/status spelling
/// (`example.com:8080`), never a label.
fn joined_label_core(token: &str, next_is_nested_label: bool) -> Option<String> {
    if token.is_empty() || token.len() > 256 {
        return None;
    }
    let mut decoded = token.to_string();
    for _ in 0..3 {
        if !decoded.contains(['%', '&', '\\']) {
            break;
        }
        let next = decode_key_escapes(&percent_decode_key(&decoded));
        if next == decoded {
            break;
        }
        decoded = next;
    }
    let trailing_separator = decoded.chars().last().is_some_and(label_separator_material);
    if !trailing_separator && !next_is_nested_label {
        return None;
    }
    let cores: Vec<&str> = decoded
        .split(label_separator_material)
        .filter(|core| !core.is_empty())
        .collect();
    if cores.len() < 2 {
        return None;
    }
    let label = cores[cores.len() - 1];
    if label.len() > 128
        || !label.chars().any(|c| c.is_alphabetic())
        || !generic_assignment_key(label)
    {
        return None;
    }
    Some(label.to_string())
}

/// Assignment run glued to its value in one token
/// (`=hunterx`, `:=hunterx`, `=>hunterx` after a spaced
/// key): (run prefix, value core). The run is a separator
/// spelling, not a masking wrapper: judging the whole
/// token a planted marker kept the value standing
/// (`pass= =hunterx`).
fn assignment_run_split(token: &str) -> Option<(&str, &str)> {
    // Literal and encoded spellings (`=hunterx`,
    // `:=hunterx`, `&#61;hunterx`, `&equals;hunterx`,
    // `%3dhunterx`) judge by their decoded separator.
    // Compound assigns and arrows are the same run
    // (`+=hunterx`, `-=hunterx`, `/=hunterx`,
    // `->hunterx`, `-->hunterx`): a separator run that
    // contains an assignment/arrow spelling, whatever
    // operator glyphs precede it. A run with no
    // assignment spelling (`--hunterx`, `**hunterx`) is
    // a masking spelling, not an assignment run.
    let mut pos = 0usize;
    let mut assignment = false;
    while pos < token.len() {
        match separator_at(token, pos) {
            Some((len, Some(sep))) if sep != '"' => {
                assignment |= matches!(sep, '=' | ':' | '>');
                pos += len;
            }
            _ => break,
        }
    }
    if assignment && pos > 0 && pos < token.len() {
        Some(token.split_at(pos))
    } else {
        None
    }
}

/// Separator spellings in an assignment run prefix: a
/// run of two or more (`==abcd`, `:=abcd`) is also a
/// masking spelling whose follower chains, exactly like
/// `sid ==abcd SECRET`.
fn assignment_run_count(prefix: &str) -> usize {
    let mut pos = 0usize;
    let mut count = 0usize;
    while pos < prefix.len() {
        match separator_at(prefix, pos) {
            Some((len, Some(_))) => {
                pos += len;
                count += 1;
            }
            _ => break,
        }
    }
    count
}

/// Separator run glued to its value in one token,
/// any spelling (`...hunterx`, `///hunterx`,
/// `---hunterx`, `___hunterx`, `+++hunterx`,
/// `%2fhunterx`, `%5chunterx`, `&rarr;hunterx` after a
/// spaced weak key): (run prefix, value core). The
/// assignment-only run judgement leaked weak keys
/// behind every other separator spelling, and the
/// masking-marker judgement stood the core as residue.
fn separator_run_split(token: &str) -> Option<(&str, &str)> {
    let mut pos = 0usize;
    while pos < token.len() {
        match separator_at(token, pos) {
            Some((len, Some(sep))) if sep != '"' => pos += len,
            _ => break,
        }
    }
    if pos > 0 && pos < token.len() {
        Some(token.split_at(pos))
    } else {
        None
    }
}

/// Marker/visibility tail carrying its own assignment
/// value (`password-hidden=hunterx`,
/// `password.hidden=hunterx`, `token-hidden=hunterx`,
/// `sid=hidden=hunterx`, `api-hidden=hunterx`): the
/// compact planted-marker judgement read the whole
/// `hidden=hunterx` spelling as marker residue, stood
/// it, and chained the follower, so the in-token
/// credential leaked while `password-masked=` /
/// `password-visible=` redacted. Returns the offset of
/// the value core inside `value` when a marker segment
/// is followed by a separator run and a non-ordinary
/// core; an ordinary marker value (`hidden=true`,
/// `[masked]1`) is the marker assignment it spells and
/// stands.
fn marker_tail_assignment(value: &str) -> Option<usize> {
    // Bounded head scan: the marker/visibility head
    // segment spells within the first window, and
    // re-segmenting the head at every separator in the
    // remaining token was quadratic on generic
    // assignment floods (`a=` x32768, `colleague=`
    // x6000: the replaced branch judged the whole
    // flood tail as a possible marker tail).
    let mut pos = 0usize;
    while pos < value.len() && pos <= 512 {
        let Some((sep_len, Some(sep))) = separator_at(value, pos) else {
            pos += value[pos..].chars().next().map_or(1, char::len_utf8);
            continue;
        };
        if sep == '"' {
            pos += sep_len;
            continue;
        }
        let head_segments = key_segments(&value[..pos]);
        if head_segments.len() == 1
            && (is_marker_word(&head_segments[0]) || is_visibility_word(&head_segments[0]))
        {
            let mut core_pos = pos;
            while core_pos < value.len() {
                match separator_at(value, core_pos) {
                    Some((len, Some(sep))) if sep != '"' => core_pos += len,
                    _ => break,
                }
            }
            let core = &value[core_pos..];
            if !core.is_empty() && !weak_ordinary_value(core) && !is_planted_marker(core) {
                return Some(core_pos);
            }
            return None;
        }
        pos += sep_len;
    }
    None
}

/// Ordinary natural-word segment (`paris`, `alice`,
/// `localhost`, `important`, `username`,
/// `administrator`): judged by word shape, not by a
/// value vocabulary. A finite ordinary-value list
/// over-redacted the next config neighbour
/// (`city=paris`, `owner=alice`, `host=localhost`,
/// `format=json`, `label=important` changed while
/// `theme=dark` stood), exactly as a finite key list
/// leaked the next key neighbour. The structural
/// judgement is the mirror image: a plain
/// natural-word value behind a generic/weak key is
/// ordinary config, and a non-word value
/// (`hunterx`, `SECRETVALUE`, `hunter2secretvalue`,
/// `secretvalue`) is the credential. A strong
/// secret key still judges any plain value
/// (`password=purple` redacts, `colleague=purple`
/// and `api=purple` stand): the key, not the value
/// spelling, is the credential context there.
/// Strong secret/marker label segments fail closed
/// as values (`type=password`, `colleague=secret`
/// redact; `overflow=hidden` stands as the planted
/// marker it spells and chains its follower), as
/// do long word+digit spellings (`windows11`,
/// `python3`): short acronym+digit shapes stand
/// (`sha256`, `base64`, `utf8`, `eth0`).
fn ordinary_word_segment(segment: &str) -> bool {
    if segment.is_empty() {
        return true;
    }
    if segment.len() > 24 || !segment.bytes().all(|b| b.is_ascii_alphabetic()) {
        return false;
    }
    if is_marker_word(segment) || segment_is_marker_residue(segment) {
        return false;
    }
    if is_secret_segment(segment) && !WEAK_SEGMENTS.contains(&segment) {
        return false;
    }
    // Innocent compounds and their plurals (`author`,
    // `secretary`, `passports`, `authorities`) are
    // ordinary words however they segment.
    let singular = segment
        .strip_suffix("ies")
        .map(|stem| format!("{stem}y"))
        .or_else(|| segment.strip_suffix("es").map(str::to_string))
        .or_else(|| segment.strip_suffix('s').map(str::to_string));
    let innocent = INNOCENT_COMPOUNDS.contains(&segment)
        || singular
            .as_deref()
            .is_some_and(|s| INNOCENT_COMPOUNDS.contains(&s));
    if !innocent {
        // Strong secret prefix/suffix compound
        // (`secretvalue`, `tokenvalue`, `mysid`,
        // `dbpass`, `authentication`) is a credential
        // label, not an ordinary word. Weak
        // prefix/suffix compounds (`username`,
        // `localhost`, `administrator`, `appcode`)
        // are ordinary config words.
        for secret in SECRET_SEGMENTS {
            if WEAK_SEGMENTS.contains(secret) {
                continue;
            }
            if segment.len() > secret.len()
                && (segment.starts_with(secret) || segment.ends_with(secret))
            {
                return false;
            }
        }
    }
    let bytes = segment.as_bytes();
    if bytes.windows(3).any(|w| w[0] == w[1] && w[1] == w[2]) {
        return false;
    }
    let vowel = |b: u8| matches!(b, b'a' | b'e' | b'i' | b'o' | b'u');
    // `y` is the vowel in `rhythm`/`system`/`gypsy`.
    let has_vowel = bytes.iter().any(|b| vowel(*b) || *b == b'y');
    if segment.len() > 5 && !has_vowel {
        return false;
    }
    // Consonant/vowel cluster bounds: natural words
    // (`strengths`, `schwartz`, `queueing`) stay
    // inside them; invented residue does not.
    let mut cluster = 0usize;
    let mut vowel_cluster = 0usize;
    for b in bytes {
        if vowel(*b) || *b == b'y' {
            cluster = 0;
            vowel_cluster += 1;
            if vowel_cluster > 5 {
                return false;
            }
        } else {
            vowel_cluster = 0;
            cluster += 1;
            if cluster > 5 {
                return false;
            }
        }
    }
    // `q` without a following vowel/`w` (`zzqx`) and
    // a final consonant+`x` cluster (`hunterx`, vs
    // `index`/`complex`/`lynx`/`calx`) are not
    // natural-word spellings.
    for (idx, b) in bytes.iter().enumerate() {
        if *b == b'q' {
            if let Some(next) = bytes.get(idx + 1) {
                if !matches!(next, b'u' | b'a' | b'i' | b'o' | b'w') {
                    return false;
                }
            }
        }
    }
    if bytes.last() == Some(&b'x') && bytes.len() > 1 {
        let prev = bytes[bytes.len() - 2];
        if !vowel(prev) && !matches!(prev, b'y' | b'n' | b'l') {
            return false;
        }
    }
    true
}

/// Natural-word shape only (`keygen`,
/// `authentication`, `secretly`, `certified`):
/// cluster/vowel/`q`/`x` spelling judgement without
/// the strong-compound label judgement.
fn ordinary_word_shape(segment: &str) -> bool {
    if segment.is_empty() {
        return true;
    }
    if segment.len() > 24 || !segment.bytes().all(|b| b.is_ascii_alphabetic()) {
        return false;
    }
    let bytes = segment.as_bytes();
    if bytes.windows(3).any(|w| w[0] == w[1] && w[1] == w[2]) {
        return false;
    }
    let vowel = |b: u8| matches!(b, b'a' | b'e' | b'i' | b'o' | b'u');
    let has_vowel = bytes.iter().any(|b| vowel(*b) || *b == b'y');
    if segment.len() > 5 && !has_vowel {
        return false;
    }
    let mut cluster = 0usize;
    let mut vowel_cluster = 0usize;
    for b in bytes {
        if vowel(*b) || *b == b'y' {
            cluster = 0;
            vowel_cluster += 1;
            if vowel_cluster > 5 {
                return false;
            }
        } else {
            vowel_cluster = 0;
            cluster += 1;
            if cluster > 5 {
                return false;
            }
        }
    }
    for (idx, b) in bytes.iter().enumerate() {
        if *b == b'q' {
            if let Some(next) = bytes.get(idx + 1) {
                if !matches!(next, b'u' | b'a' | b'i' | b'o' | b'w') {
                    return false;
                }
            }
        }
    }
    if bytes.last() == Some(&b'x') && bytes.len() > 1 {
        let prev = bytes[bytes.len() - 2];
        if !vowel(prev) && !matches!(prev, b'y' | b'n' | b'l') {
            return false;
        }
    }
    true
}

/// Ordinary head segment behind a generic joined
/// separator (`colleague-paris`, `well-known`,
/// `sshd-keygen-wrapper`, `colleague-password`,
/// `colleague-authentication`): a natural word or
/// exact label segment stands in-token and chains
/// its follower as an embedded segment where the
/// trailing judgement requires it. A credential
/// compound head (`colleague-secretvalue`,
/// `colleague-tokenvalue`, `colleague-mysid`,
/// `colleague-dbpass`) is the value and redacts.
fn ordinary_joined_head_segment(segment: &str) -> bool {
    if ordinary_word_segment(segment)
        || is_secret_segment(segment)
        || is_marker_word(segment)
        || is_visibility_word(segment)
        || weak_ordinary_value(segment)
    {
        return true;
    }
    if !ordinary_word_shape(segment) {
        return false;
    }
    // Credential compound remainder (`secretvalue`,
    // `passwordhash`, `authpayload`, `passkey`) or
    // glued strong suffix (`mysid`, `dbpass`) is a
    // credential label value, not an ordinary
    // compound word (`keygen`, `authentication`,
    // `secretly`, `certified` stand).
    for secret in SECRET_SEGMENTS {
        if WEAK_SEGMENTS.contains(secret) {
            continue;
        }
        if let Some(rest) = segment.strip_prefix(secret) {
            if matches!(
                rest,
                "value"
                    | "hash"
                    | "data"
                    | "field"
                    | "id"
                    | "key"
                    | "token"
                    | "secret"
                    | "password"
                    | "auth"
                    | "session"
                    | "cookie"
                    | "bearer"
                    | "basic"
                    | "digest"
                    | "credential"
                    | "sid"
                    | "pass"
                    | "cert"
                    | "pin"
                    | "otp"
                    | "jwt"
                    | "mfa"
                    | "sig"
                    | "nonce"
                    | "opaque"
                    | "csrf"
                    | "xsrf"
                    | "totp"
                    | "signature"
                    | "clientid"
                    | "sessionid"
                    | "apikey"
                    | "privatekey"
                    | "accesskey"
                    | "secretkey"
                    | "sessionkey"
                    | "sshkey"
                    | "signingkey"
                    | "encryptionkey"
                    | "masterkey"
                    | "authcode"
                    | "oauthcode"
                    | "passcode"
                    | "verificationcode"
                    | "securitycode"
                    | "accesscode"
                    | "resetcode"
                    | "backupcode"
                    | "phpsessid"
                    | "jsessionid"
                    | "payload"
                    | "body"
                    | "input"
                    | "item"
                    | "stuff"
                    | "raw"
                    | "plain"
                    | "actual"
                    | "full"
                    | "param"
                    | "arg"
                    | "header"
                    | "code"
            ) {
                return false;
            }
        }
        if segment.len() > secret.len()
            && segment.ends_with(secret)
            && segment.len() - secret.len() <= 3
        {
            return false;
        }
    }
    true
}

/// Ordinary digit-bearing run (`sha256`, `base64`,
/// `utf8`, `eth0`, `v2`, `2fa`, `1st`): a short
/// acronym/interface spelling, not a word+digit
/// credential (`hunter2`, `secret123` judge).
fn ordinary_digit_run(run: &str) -> bool {
    if run.bytes().all(|b| b.is_ascii_digit()) {
        return true;
    }
    let letters = run.bytes().take_while(|b| b.is_ascii_alphabetic()).count();
    if letters > 0 {
        let digits = &run[letters..];
        return letters <= 5
            && !digits.is_empty()
            && digits.len() <= 5
            && digits.bytes().all(|b| b.is_ascii_digit());
    }
    let digits = run.bytes().take_while(|b| b.is_ascii_digit()).count();
    let letters = &run[digits..];
    digits <= 3
        && !letters.is_empty()
        && letters.len() <= 3
        && letters.bytes().all(|b| b.is_ascii_alphabetic())
}

/// Digit/unit config segment (`14px`, `100m`,
/// `1rem`, `256color` in `xterm-256color`): a digit
/// prefix carrying a short unit, or an ordinary word
/// behind a digit prefix in a multi-segment value.
/// A digit prefix carrying a plain word alone
/// (`123hunter`) is the credential shape it spells.
fn digit_config_segment(seg: &str, seg_count: usize) -> bool {
    let digits = seg.bytes().take_while(|b| b.is_ascii_digit()).count();
    if digits == 0 || digits == seg.len() || !seg.bytes().all(|b| b.is_ascii_alphanumeric()) {
        return false;
    }
    let suffix = &seg[digits..];
    suffix.bytes().all(|b| b.is_ascii_alphabetic())
        && ((suffix.len() <= 2 && digits <= 5)
            || (digits <= 2 && suffix.len() <= 3)
            || (seg_count >= 2 && ordinary_word_segment(suffix)))
}

/// Ordinary value shape, whole value judged
/// (`paris`, `new-york`, `feature/login`,
/// `us-east-1`, `/tmp/foo`, `application/json`,
/// `example.com`, `dark-blue`): every segment is a
/// natural word / weak label / numeric / short
/// acronym shape. A non-ordinary tail behind an
/// ordinary head (`endpoint-hunterx`,
/// `paris-hunterx`) is the credential.
fn ordinary_value_shape(value: &str) -> bool {
    memo_bool(1, value, || ordinary_value_shape_uncached(value))
}

fn ordinary_value_shape_uncached(value: &str) -> bool {
    let value = value.trim_matches(|c: char| {
        matches!(
            c,
            '"' | '\'' | '`' | '(' | ')' | '[' | ']' | '{' | '}' | '<' | '>' | ',' | ';'
        )
    });
    if value.is_empty() || value.len() > 256 {
        return false;
    }
    // Segmented label / non-ASCII segment value
    // (`hunter-password`, `hunter-ключ`,
    // `охотник-x`) is never ordinary shape: its
    // ASCII segments read ordinary alone and its
    // non-ASCII segment is invisible to ASCII
    // segmentation, so shape judgement stood it
    // whole behind generic labels.
    if segmented_label_credential_value(value) {
        return false;
    }
    let mut decoded = value.to_string();
    for _ in 0..3 {
        if !decoded.contains(['%', '&', '\\']) {
            break;
        }
        let next = decode_key_escapes(&percent_decode_key(&decoded));
        if next == decoded {
            break;
        }
        decoded = next;
    }
    let segments = key_segments(&decoded);
    let seg_count = segments.iter().filter(|seg| !seg.is_empty()).count();
    if seg_count > 32 {
        return false;
    }
    if !segments
        .iter()
        .all(|seg| ordinary_word_segment(seg) || digit_config_segment(seg, seg_count))
    {
        return false;
    }
    // Segmented credential spelling (`hunter-x`,
    // `hunter_x`, `hunter.x`, `hunter/x`, `paris-x`):
    // every segment reads ordinary alone (`hunter` +
    // `x`), but the joined spelling is the non-ordinary
    // word the bare value judges (`hunterx`). Ordinary
    // compounds join to ordinary words (`new-york`,
    // `dark-blue`, `feature/login`, `mother-in-law`,
    // `us-central1-a`).
    let alpha_segments: Vec<&String> = segments
        .iter()
        .filter(|seg| !seg.is_empty() && seg.bytes().all(|b| b.is_ascii_alphabetic()))
        .collect();
    if alpha_segments.len() >= 2 && alpha_segments.len() == seg_count {
        let joined: String = alpha_segments.iter().map(|seg| seg.as_str()).collect();
        if joined.len() <= 24 && !ordinary_word_segment(&joined) {
            return false;
        }
    }
    // Segmented word+digit credential (`hunter-2`,
    // `endpoint-2`): one alphabetic segment carrying a
    // digit tail segment joins to the word+digit
    // spelling that judges bare (`hunter2`); a short
    // acronym/unit spelling (`paris-2`, `model-2`) and
    // a multi-segment region name (`us-east-1`) stand.
    if alpha_segments.len() == 1 {
        let runs: Vec<String> = decoded
            .split(|c: char| !c.is_ascii_alphanumeric())
            .filter(|run| !run.is_empty())
            .map(|run| run.to_ascii_lowercase())
            .collect();
        if runs.len() == 2
            && runs[0].bytes().all(|b| b.is_ascii_alphabetic())
            && runs[1].bytes().all(|b| b.is_ascii_digit())
            && !ordinary_digit_run(&format!("{}{}", runs[0], runs[1]))
        {
            return false;
        }
    }
    // Digit-bearing runs judge on the raw spelling:
    // segmentation strips digit suffixes, so
    // `hunter2` would otherwise read as the word
    // `hunter`. Config digit shapes stand structurally:
    // digit/unit (`14px`, `100m`), digit+word in a
    // multi-segment value (`xterm-256color`), and a
    // word+digit index segment in the middle of a
    // multi-segment name (`us-central1-a`,
    // `eu-west2-b`); a lone word+digit value
    // (`hunter2`, `secret123`) still judges.
    let mut runs: Vec<String> = Vec::new();
    let mut run = String::new();
    for c in decoded.chars().chain(std::iter::once(' ')) {
        if c.is_ascii_alphanumeric() {
            run.push(c.to_ascii_lowercase());
        } else if !run.is_empty() {
            runs.push(std::mem::take(&mut run));
        }
    }
    for (idx, run) in runs.iter().enumerate() {
        if !run.bytes().any(|b| b.is_ascii_digit()) || ordinary_digit_run(run) {
            continue;
        }
        let digit_prefix = run.bytes().take_while(|b| b.is_ascii_digit()).count();
        let config = if digit_prefix > 0 {
            digit_config_segment(run, seg_count)
        } else {
            let letters = run.bytes().take_while(|b| b.is_ascii_alphabetic()).count();
            letters > 0
                && ordinary_word_segment(&run[..letters])
                && run[letters..].len() <= 2
                && run[letters..].bytes().all(|b| b.is_ascii_digit())
                && seg_count >= 3
                && idx + 1 < runs.len()
        };
        if !config {
            return false;
        }
    }
    if segments.iter().all(|seg| seg.is_empty()) {
        // Numeric/IP/date/version spelling, or a
        // non-ASCII word value (`colleague=ключ`):
        // ordinary material with no ASCII segment.
        return decoded.chars().any(|c| c.is_alphanumeric())
            && decoded.chars().all(|c| {
                c.is_alphanumeric()
                    || matches!(
                        c,
                        '-' | '.'
                            | '_'
                            | '/'
                            | '+'
                            | ':'
                            | '@'
                            | '%'
                            | '&'
                            | '='
                            | ','
                            | ';'
                            | '|'
                            | '#'
                            | '~'
                            | ' '
                    )
            });
    }
    true
}

/// Ordinary weak/generic-assignment value: the
/// structural shape above, plus the documented
/// config/status spellings (`api=endpoint`,
/// `api=true`, `code=200`, `theme=dark`) even where
/// a spelling is not a natural word (`https`).
/// A tail behind an ordinary head
/// (`api=endpoint-hunterx`) is the credential.
fn weak_ordinary_value(value: &str) -> bool {
    memo_bool(2, value, || weak_ordinary_value_uncached(value))
}

fn weak_ordinary_value_uncached(value: &str) -> bool {
    if ordinary_value_shape(value) {
        return true;
    }
    let segments = key_segments(value);
    segments.len() == 1
        && matches!(
            segments[0].as_str(),
            "true"
                | "false"
                | "yes"
                | "no"
                | "on"
                | "off"
                | "enabled"
                | "disabled"
                | "public"
                | "private"
                | "profile"
                | "endpoint"
                | "home"
                | "login"
                | "logout"
                | "index"
                | "main"
                | "default"
                | "none"
                | "null"
                | "auto"
                | "manual"
                | "denied"
                | "granted"
                | "allowed"
                | "failed"
                | "success"
                | "locked"
                | "unlocked"
                | "connected"
                | "disconnected"
                | "active"
                | "inactive"
                | "pending"
                | "ready"
                | "complete"
                | "completed"
                | "error"
                | "ok"
                | "unknown"
                | "available"
                | "unavailable"
                | "page"
                | "settings"
                | "name"
                | "branch"
                | "review"
                | "field"
                | "value"
                | "data"
                | "list"
                | "view"
                | "info"
                | "status"
                | "type"
                | "mode"
                | "kind"
                | "dark"
                | "light"
                | "banana"
                | "all"
                | "allow"
                | "drop"
                | "deny"
                | "reject"
                | "accept"
                | "any"
                | "tcp"
                | "udp"
                | "icmp"
                | "http"
                | "https"
                | "input"
                | "output"
                | "inbound"
                | "outbound"
                | "internal"
                | "external"
                | "local"
                | "remote"
                | "running"
                | "stopped"
                | "started"
                | "boot"
        )
}

/// Structural key candidate: any alphanumeric
/// material in key position, whatever the spelling
/// class (`colleague`, `chief`, `flibberty`, `x`,
/// `a1`, `k9`, `a_b`, `a-b`, `a.b`, `1colleague`,
/// `colleague2value`, `ключ`, `键值`, `%78`,
/// `&#120;`, `\u0078`), judged by position, not by
/// a credential/identity vocabulary or a word
/// spelling class. Widening a role list one
/// neighbour ring per refresh leaked the next ring
/// (`operator=` then `person=` then `colleague=`
/// then `x=`); assignment/separator position itself
/// is the credential context, exactly as a listed
/// weak key already judged. Marker/visibility keys
/// judge the same (`hidden=hunterx` redacts,
/// `hidden=true`/`hidden=maybe` stand as the
/// ordinary status values they spell). A
/// punctuation-only candidate (`@@@`, `===`) is a
/// separator run, not a key.
fn generic_assignment_key(before: &str) -> bool {
    // Bounded tail candidate: scanning a long
    // before-window at every separator was quadratic
    // on assignment floods.
    before.chars().rev().take(64).any(|c| c.is_alphanumeric())
}

/// Token in marker/status-assignment follower
/// position (`hidden:1 colleague hunterx`,
/// `sealed:1 x hunterx`, `hidden:1 a_b hunterx`,
/// `hidden:1 ключ hunterx`), or a bare token that
/// may spell a structural key before a separator
/// (`colleague ... hunterx`, `x = hunterx`): judged
/// in key position whatever spelling class it
/// carries, not only listed/word key spellings. A
/// protected identity placeholder is not a key, and
/// an assignment token itself (`colleague=hunterx`
/// in follower position) judges on its own scan.
fn generic_follower_key(token: &str, placeholder: &str) -> bool {
    let base = placeholder.strip_suffix("marker").unwrap_or(placeholder);
    if token.starts_with(base) {
        return false;
    }
    let core = token.trim_matches(|c: char| {
        matches!(
            c,
            '"' | '\'' | '`' | '(' | ')' | '[' | ']' | '{' | '}' | '<' | '>' | ',' | ';'
        )
    });
    // Any punctuation/symbol/modifier spelling in
    // the token is segmented key material, judged
    // by category: a finite punctuation list leaked
    // the bracket/quote/comma/semicolon segmented
    // value (`sealed a;b hunterx`, `sealed a(b
    // hunterx`) and the colon-like label
    // (`colleague\u{589} hunterx`,
    // `colleague\u{205a} hunterx`) whole, while the
    // hyphen/underscore/slash spellings chained.
    // An assignment spelling (`a=b`, `a:b`) judges
    // on its own scan, never as a bare key label.
    !core.is_empty()
        && core.len() <= 128
        && core.chars().any(|c| c.is_alphanumeric())
        && !core.contains(['=', ':'])
}

/// Compound generic key spelling (`foo-bar=`,
/// `a_b=`, `colleagueId=`, `colleague-foo=`, `a1=`,
/// `1colleague=`, `colleague2value=`,
/// `colleaguevalue=`, `colleaguehidden=`): its
/// value redacts and the plain follower behind the
/// value chains, exactly like the secret compound
/// spelling (`passwordField=`, `code-foo=`). A
/// single-word/single-letter key (`colleague=`,
/// `x=`, `ключ=`) chains only a credential-shaped
/// follower (`colleague=hunterx trail` is prose).
fn generic_compound_key(compound: &str) -> bool {
    let segments = key_segments(compound);
    if segments.iter().filter(|seg| !seg.is_empty()).count() >= 2 {
        return true;
    }
    let core = compound.trim_matches(|c: char| !c.is_alphanumeric());
    if core.chars().any(|c| c.is_ascii_digit()) && core.chars().any(|c| c.is_alphabetic()) {
        return true;
    }
    let Some(segment) = segments.first() else {
        return false;
    };
    // Compound-noun / marker remainder in one
    // segment (`colleaguevalue`, `colleaguefield`,
    // `colleaguehidden`, `valuecolleague`): the
    // remainder class, not a named key list.
    [
        "value",
        "field",
        "data",
        "hash",
        "id",
        "header",
        "payload",
        "body",
        "input",
        "item",
        "stuff",
        "raw",
        "plain",
        "actual",
        "full",
        "param",
        "arg",
        "hidden",
        "masked",
        "redacted",
        "visible",
        "concealed",
        "omitted",
        "protected",
        "exposed",
        "obscured",
    ]
    .iter()
    .any(|part| {
        segment
            .strip_prefix(part)
            .is_some_and(|rest| rest.len() >= 2)
            || segment
                .strip_suffix(part)
                .is_some_and(|rest| rest.len() >= 2)
    })
}

/// Generic key-label token in marker/status follower
/// position (`hidden:1 1colleague hunterx`,
/// `sealed:1 colleague2value hunterx`,
/// `hidden:1 abc123 hunterx`, `hidden:1 foo-bar
/// hunterx`): a digit/separator/camel compound whose
/// letter runs are ordinary words is the key label,
/// even where its digit-bearing spelling is also
/// credential-shaped. A credential compound/value
/// spelling (`SECRETVALUE`, `hunter2`,
/// `hunter2secretvalue`, `secretvalue`) is the value
/// itself and is eaten in that position.
fn generic_key_label_token(token: &str) -> bool {
    let core = token.trim_matches(|c: char| {
        matches!(
            c,
            '"' | '\'' | '`' | '(' | ')' | '[' | ']' | '{' | '}' | '<' | '>' | ',' | ';'
        )
    });
    if core.is_empty() || core.len() > 128 {
        return false;
    }
    let compound = core.chars().any(|c| c.is_ascii_digit())
        || core.chars().any(|c| {
            matches!(
                c,
                '-' | '.' | '_' | '/' | '\\' | '~' | '|' | ';' | ',' | '#' | '@' | '%'
            )
        })
        || key_segments(core)
            .iter()
            .filter(|seg| !seg.is_empty())
            .count()
            >= 2;
    if !compound {
        return false;
    }
    // Letter runs judge ordinary; digit runs judge
    // by the short acronym/interface shape, a digit
    // prefix (`1colleague`), or a digit infix between
    // ordinary runs (`colleague2value`, `x9y`). A
    // long word+digit run (`hunter2`, `secret123`)
    // is a credential value, not a key label.
    let mut run = String::new();
    let mut run_digit: Option<bool> = None;
    let mut letter_runs = 0usize;
    let mut long_word_digit_suffix = false;
    let check_run = |run: &str, digit: bool, letter_runs: &mut usize| -> bool {
        if run.is_empty() {
            return true;
        }
        if digit {
            return run.len() <= 5;
        }
        *letter_runs += 1;
        let segments = key_segments(run);
        segments
            .iter()
            .all(|seg| seg.is_empty() || ordinary_joined_head_segment(seg) || seg.len() <= 3)
            && (run.chars().all(|c| c.is_ascii_alphabetic())
                || run.chars().all(|c| c.is_alphabetic()))
    };
    for c in core.chars().chain(std::iter::once(' ')) {
        let digit = c.is_ascii_digit();
        let alpha = c.is_alphabetic();
        if !digit && !alpha {
            if !check_run(&run, run_digit.unwrap_or(false), &mut letter_runs) {
                return false;
            }
            run.clear();
            run_digit = None;
            continue;
        }
        if run_digit.is_some_and(|d| d != digit) {
            // Digit suffix behind a long word run is a
            // credential shape, not a key label; a digit
            // infix between ordinary runs
            // (`colleague2value`) is a key label.
            if digit && run.len() > 5 {
                long_word_digit_suffix = true;
            }
            if !digit {
                long_word_digit_suffix = false;
            }
            if !check_run(&run, run_digit.unwrap_or(false), &mut letter_runs) {
                return false;
            }
            run.clear();
        }
        run_digit = Some(digit);
        run.push(c);
    }
    !long_word_digit_suffix && (letter_runs > 0 || core.chars().all(|c| c.is_ascii_digit()))
}

/// Status value spelling (`1`, `0`, `200`, `1_0`,
/// `true`, `false`, `yes`, `no`, `on`, `off`,
/// `enabled`, `disabled`, `maybe`, `unknown`,
/// `partial`, `pending`, `ready`, `active`,
/// `available`, `complete`, `valid`, `expired`,
/// `granted`, `denied`, `open`, `closed`,
/// `locked`): the boolean/numeric/flag-adjective
/// class. An assignment carrying one is a status
/// assignment whatever word spells the key
/// (`sealed:1`, `covered:true`, `flibberty:1`,
/// `x=true`, `sealed:unknown`, `status=partial`);
/// its follower is judged in key position exactly
/// like `hidden:1`. Ordinary config values
/// (`city=paris`, `theme=dark`) are not status
/// values; they chain only through the structural
/// ordinary-assignment judgement below when the
/// follower itself spells a key and credential.
fn status_value(value: &str) -> bool {
    let core = value.trim_matches(|c: char| {
        matches!(
            c,
            '"' | '\'' | '`' | '(' | ')' | '[' | ']' | '{' | '}' | '<' | '>' | ',' | ';'
        )
    });
    if core.is_empty() {
        return false;
    }
    if core.chars().any(|c| c.is_ascii_digit())
        && core
            .chars()
            .all(|c| c.is_ascii_digit() || matches!(c, '_' | '.'))
    {
        return true;
    }
    let segments = key_segments(core);
    segments.len() == 1
        && matches!(
            segments[0].as_str(),
            "true"
                | "false"
                | "yes"
                | "no"
                | "on"
                | "off"
                | "enabled"
                | "disabled"
                | "maybe"
                | "unknown"
                | "partial"
                | "pending"
                | "ready"
                | "active"
                | "inactive"
                | "available"
                | "unavailable"
                | "complete"
                | "incomplete"
                | "valid"
                | "invalid"
                | "expired"
                | "revoked"
                | "granted"
                | "denied"
                | "allowed"
                | "failed"
                | "success"
                | "error"
                | "ok"
                | "open"
                | "closed"
                | "locked"
                | "unlocked"
                | "present"
                | "absent"
                | "missing"
                | "none"
                | "null"
                | "auto"
                | "manual"
                | "y"
                | "n"
                | "t"
                | "f"
        )
}

/// Status assignment token (`hidden=true`,
/// `sealed:1`, `covered:true`, `flibberty=1`,
/// `x=true`, `ключ:1`, `sealed/1`, `sealed-true`,
/// `password-hidden=true`, `colleague-foo=1`,
/// `visible=paris`): any key spelling carrying a
/// status value, or a marker/visibility segment
/// carrying an ordinary value. It neither eats its
/// follower as a tail nor shields a following key:
/// the follower is judged in key position (a key
/// spelling chains to its credential, prose stands
/// as the key label). A finite status-word list
/// (`hidden`/`masked` only) leaked every neighbour
/// (`sealed:1 colleague hunterx` stood whole); the
/// judgement is the assignment shape, not the
/// status vocabulary.

/// Colon-like segment separator inside the value
/// (`hunter\u{ff1a}x`, `colleague\u{2f8}hunter\u{ff1a}x`): the
/// whole token is the segmented credential spelling
/// the equals form judges, not an ordinary/status
/// assignment with a short ordinary tail.
/// Protecting it as ordinary config, or standing it
/// as a status assignment, stood the value whole
/// behind every generic form. A metadata/weak/
/// strong key keeps its ordinary judgement
/// (`key:value`, `name:alice` stand), and an
/// ordinary compound tail stands
/// (`alice\u{ff1a}smith`, `city:paris`).
fn colon_segmented_credential_token(before: &str, sep: char, value: &str, token: &str) -> bool {
    let value_core = value.trim_matches(|c: char| matches!(c, '"' | '\'' | '`'));
    sep == ':'
        && secret_key_strength(before) == KeyStrength::None
        && value_core.chars().count() <= 3
        && value_core.chars().all(|c| c.is_alphanumeric())
        && segmented_credential_value(token)
}

fn status_assignment_token(token: &str) -> bool {
    memo_bool(3, token, || status_assignment_token_uncached(token))
}

fn status_assignment_token_uncached(token: &str) -> bool {
    // A symbol-segmented credential spelling is not
    // a status assignment whatever tail it carries
    // (`colleague\u{2f8}hunter\u{2200}12345678` split at
    // the symbol as an assignment separator carrying
    // a numeric status tail and stood whole; the
    // equals spelling judged the value).
    if symbol_segmented_credential_token(token) {
        return false;
    }
    // A colon-segmented credential value is not a
    // status assignment whatever ordinary tail it
    // carries (`alice:bb` read as key `alice`
    // carrying ordinary `bb`, `\u{de}\u{fe}:x` as a
    // flag carrying `x`, and stood whole behind
    // colon-space / whitespace generic labels while
    // the equals spelling judged it). The metadata
    // display badge keeps status judgement
    // (`name=\u{b5}:smith` stands), and a plain
    // colon assignment stands (`sealed:unknown`,
    // `alice:smith`).
    if colon_segmented_credential_value(token) && !metadata_display_assignment_token(token) {
        return false;
    }
    // Prefer the assignment separator (`colleague-foo=1`
    // judges on `=`, not on the compound hyphen);
    // otherwise the first separator spelling
    // (`sealed-1`, `sealed/true`, `sealed~1`).
    let mut first: Option<(usize, usize, char)> = None;
    let mut scan = 0usize;
    while scan < token.len() {
        match separator_at(token, scan) {
            Some((sep_len, Some(sep))) if sep != '"' => {
                if matches!(sep, '=' | ':') {
                    first = Some((scan, sep_len, sep));
                    break;
                }
                if first.is_none() {
                    first = Some((scan, sep_len, sep));
                }
                scan += sep_len;
            }
            _ => {
                scan += token[scan..].chars().next().map_or(1, char::len_utf8);
            }
        }
    }
    let Some((at, sep_len, sep_char)) = first else {
        return false;
    };
    let before = &token[..at];
    if !generic_assignment_key(before) {
        return false;
    }
    let mut pos = at;
    while pos < token.len() {
        match separator_at(token, pos) {
            Some((len, Some(sep))) if sep != '"' => pos += len,
            _ => break,
        }
    }
    let _ = sep_len;
    let value = &token[pos..];
    if status_value(value) {
        return true;
    }
    // Marker/visibility key carrying an ordinary
    // value (`hidden=paris`, `visible=dark-blue`,
    // `password-hidden=paris`): status assignment
    // whatever the ordinary value spells. A
    // non-ordinary tail (`hidden=true,password=…`)
    // is not a status token; its own scan judges.
    if key_segments(before)
        .iter()
        .any(|seg| is_marker_word(seg) || segment_is_marker_residue(seg) || is_visibility_word(seg))
        && ordinary_value_shape(value)
    {
        return true;
    }
    // Structural flag judgement: any non-strong key
    // carrying an ordinary value behind an assignment
    // separator (`sealed:flibberty`, `city=paris`,
    // `api=endpoint`, `flibberty:purple`) is a status
    // assignment for follower judgement, whatever the
    // flag value spells. A status-word x flag-word
    // list leaked the next spelling
    // (`sealed:unknown`, `status=partial` stood whole
    // with their follower). Ordinary config tokens are
    // protected before the supplement and reach here
    // only when the follower spells a key and
    // credential, so prose followers still stand
    // (`city=paris trail file`). An exact/compound
    // strong key is credential context, not a flag
    // (`password=purple`, `session=gnome` judge in
    // the scan), and a slash/hyphen compound is a
    // path/label, not an assignment (`theme/dark`).
    matches!(sep_char, '=' | ':')
        && ordinary_value_shape(value)
        && secret_key_strength(before) != KeyStrength::Strong
        && !colon_segmented_credential_token(before, sep_char, value, token)
        // A math/symbol segment separator inside the
        // value (`hunter\u{2200}x`,
        // `colleague\u{2f8}hunter\u{2200}x`) is not an
        // assignment spelling carrying an ordinary
        // flag tail: the segmented credential
        // spelling judges like the equals form.
        && !symbol_segmented_credential_token(token)
}

/// Structural assignment value judgement: a
/// non-ordinary plain value behind any assignment
/// key is the credential (`colleague=hunterx`,
/// `x=hunterx`, `ключ=hunterx`,
/// `chief=SECRETVALUE`). Ordinary natural-word /
/// config / status / numeric / acronym / interface
/// values stand whatever word spells the key
/// (`city=paris`, `owner=alice`, `theme=dark`,
/// `name=all`, `IN=eth0`, `PROTO=TCP`,
/// `SRC=1.2.3.4`, `locale=fr-FR`); a tail behind
/// an ordinary head (`colleague=endpoint-hunterx`)
/// judges like the weak spelling.
/// URL userinfo value shape (`hunter2@example.com/x`
/// behind `user:`): the foundation judges the
/// password and preserves the host; supplement
/// assignment judgement must not consume the
/// authority whole.
fn url_userinfo_value(value: &str) -> bool {
    let Some((_, host)) = value.split_once('@') else {
        return false;
    };
    let host = host.split('/').next().unwrap_or(host);
    host.contains('.')
        && host.split('.').all(|label| {
            !label.is_empty() && label.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
        })
}

/// Segmented credential spelling (`hunter-x`,
/// `hunter_x`, `hunter.x`, `hunter/x`, `paris-x`,
/// `hunter-2`, `endpoint-2`): every segment reads
/// ordinary alone, but the joined spelling is the
/// non-ordinary word / word+digit credential the
/// bare value judges (`hunterx`, `hunter2`).
/// Ordinary compounds join ordinary (`new-york`,
/// `dark-blue`, `us-east-1`, `paris-2`).
fn segmented_credential_value(value: &str) -> bool {
    let segments = key_segments(value);
    let alpha_segments: Vec<&String> = segments
        .iter()
        .filter(|seg| !seg.is_empty() && seg.bytes().all(|b| b.is_ascii_alphabetic()))
        .collect();
    if alpha_segments.len() >= 2 {
        let joined: String = alpha_segments.iter().map(|seg| seg.as_str()).collect();
        return joined.len() <= 24 && !ordinary_word_segment(&joined);
    }
    if alpha_segments.len() == 1 {
        let runs: Vec<String> = value
            .split(|c: char| !c.is_ascii_alphanumeric())
            .filter(|run| !run.is_empty())
            .map(|run| run.to_ascii_lowercase())
            .collect();
        return runs.len() == 2
            && runs[0].bytes().all(|b| b.is_ascii_alphabetic())
            && runs[1].bytes().all(|b| b.is_ascii_digit())
            && !ordinary_digit_run(&format!("{}{}", runs[0], runs[1]));
    }
    false
}

/// Pure segmented credential spelling behind a joined
/// separator (`colleague\u{2f8}hunter-x`,
/// `colleague~hunter_x`, `api/hunter.x`,
/// `colleague\u{589}hunter-2`): every segment reads
/// ordinary alone, but the joined spelling is the
/// non-ordinary word / word+digit credential the
/// assignment spelling judges (`colleague=hunter-x`,
/// `colleague: hunter-x`, `colleague hunter-x`
/// redact). Judging only the ordinary head segment
/// at a generic joiner stood the whole value, while
/// the plain spelling behind the same joiner
/// (`colleague\u{2f8}hunterx`) redacted. Ordinary
/// compounds join ordinary and stand
/// (`name\u{2f8}alice-smith`, `city\u{2f8}new-york`,
/// `colleague~dark-blue`, `theme/dark-blue`,
/// `colleague\u{2f8}mother-in-law`,
/// `colleague\u{2f8}feature/login`,
/// `colleague\u{2f8}paris-2`); a label head is not
/// pure (`password-reset`, `secret-data`,
/// `hidden-value` keep label judgement), and an
/// assignment/e-mail tail judges on its own scan
/// (`password-field=hunterx`,
/// `hunter-x@example.com`).
fn segmented_joined_credential_value(value: &str) -> bool {
    memo_bool(8, value, || {
        segmented_joined_credential_value_uncached(value)
    })
}

fn segmented_joined_credential_value_uncached(value: &str) -> bool {
    if value.is_empty() || value.len() > 256 || value.contains(['=', '@']) {
        return false;
    }
    // Encoded segment joins judge by their decoded
    // spelling (`hunter%2dx`, `hunter&#45;x`), like
    // the ordinary-shape judgement.
    let mut decoded = value.to_string();
    for _ in 0..3 {
        if !decoded.contains(['%', '&', '\\']) {
            break;
        }
        let next = decode_key_escapes(&percent_decode_key(&decoded));
        if next == decoded {
            break;
        }
        decoded = next;
    }
    // Colon-like/modifier segment separators inside
    // the value (`hunter\u{a4fd}x`, `hunter\u{ff1a}x`,
    // `hunter\u{2d4d}x`) are segment separators, not
    // script material: refusing every non-ASCII
    // alphanumeric stood those spellings whole behind
    // joined generic forms while the equals spelling
    // judged them. A script word run (`\u{952e}\u{503c}-x`,
    // `\u{43e}\u{445}\u{43e}\u{442}\u{43d}\u{438}\u{43a}-x`) keeps
    // segmented-label judgement.
    let decoded_chars: Vec<char> = decoded.chars().collect();
    let script_material = decoded_chars.iter().enumerate().any(|(idx, c)| {
        c.is_alphanumeric()
            && !c.is_ascii()
            && !is_modifier_letter(*c)
            && unicode_joiner(*c).is_none()
            && !crabby_redact::fold_char(*c).is_ascii_alphanumeric()
            && !(idx > 0
                && decoded_chars[idx - 1].is_ascii_alphanumeric()
                && decoded_chars
                    .get(idx + 1)
                    .is_some_and(|next| next.is_ascii_alphanumeric()))
    });
    if decoded.contains(['=', '@']) || script_material {
        return false;
    }
    let segments = key_segments(&decoded);
    let seg_count = segments.iter().filter(|seg| !seg.is_empty()).count();
    let alpha_segments: Vec<&String> = segments
        .iter()
        .filter(|seg| !seg.is_empty() && seg.bytes().all(|b| b.is_ascii_alphabetic()))
        .collect();
    if alpha_segments.len() >= 2 && alpha_segments.len() == seg_count {
        let joined: String = alpha_segments.iter().map(|seg| seg.as_str()).collect();
        return joined.len() <= 24
            && alpha_segments.iter().all(|seg| ordinary_word_segment(seg))
            && !ordinary_word_segment(&joined);
    }
    // Word+digit spelling (`hunter-2`): one ordinary
    // alphabetic run carrying a digit tail run, the
    // joined spelling judging bare; ordinary index
    // spellings stand (`paris-2`, `model-2`).
    if alpha_segments.len() == 1 && ordinary_word_segment(alpha_segments[0]) {
        let runs: Vec<String> = decoded
            .split(|c: char| !c.is_ascii_alphanumeric())
            .filter(|run| !run.is_empty())
            .map(|run| run.to_ascii_lowercase())
            .collect();
        return runs.len() == 2
            && runs[0].bytes().all(|b| b.is_ascii_alphabetic())
            && runs[1].bytes().all(|b| b.is_ascii_digit())
            && !ordinary_digit_run(&format!("{}{}", runs[0], runs[1]));
    }
    false
}

/// Script class of an alphabetic char, by block:
/// segment judgement is script-generative, never a
/// per-script spelling list. Latin (ASCII and
/// accented) is one class; every other block is its
/// own, so a mixed-script segmented spelling
/// (`hunter-ключ`, `охотник-x`) is non-ordinary by
/// construction while a same-script ordinary
/// compound (`алиса-смирнова`, `нью-йорк`) stands
/// exactly like `alice-smith`.
fn script_class(c: char) -> u32 {
    match c {
        'a'..='z' | 'A'..='Z' | '\u{c0}'..='\u{24f}' | '\u{1e00}'..='\u{1eff}' => 1,
        '\u{400}'..='\u{52f}' => 2,
        '\u{370}'..='\u{3ff}' => 3,
        '\u{530}'..='\u{58f}' => 4,
        '\u{10a0}'..='\u{10ff}' => 5,
        '\u{590}'..='\u{5ff}' => 6,
        '\u{600}'..='\u{6ff}' => 7,
        '\u{900}'..='\u{97f}' => 8,
        '\u{e00}'..='\u{e7f}' => 9,
        '\u{3040}'..='\u{309f}' => 10,
        '\u{30a0}'..='\u{30ff}' => 11,
        '\u{3400}'..='\u{4dbf}' | '\u{4e00}'..='\u{9fff}' => 12,
        '\u{ac00}'..='\u{d7af}' => 13,
        // Scripts wider than one 128-codepoint block,
        // or sharing one with a neighbour script, keep
        // one class across their whole range so a
        // same-script ordinary compound stands
        // (`name: აბგ-აბგდ`, Ethiopic/Mongolian/
        // Myanmar/Khmer compounds) while the
        // Tifinagh separator spelling (`ⵍ`, U+2D4D)
        // is never the same script as the segment it
        // separates.
        '\u{1200}'..='\u{137f}' => 14,
        '\u{1800}'..='\u{18af}' => 15,
        '\u{1000}'..='\u{109f}' => 16,
        '\u{1780}'..='\u{17ff}' => 17,
        '\u{1700}'..='\u{171f}' => 18,
        '\u{1720}'..='\u{173f}' => 19,
        '\u{1740}'..='\u{175f}' => 20,
        '\u{1760}'..='\u{177f}' => 21,
        '\u{2d30}'..='\u{2d7f}' => 22,
        '\u{2d00}'..='\u{2d2f}' => 23,
        // Block-generative default: every other
        // 128-codepoint block is its own class. A
        // shared default conflated Tifinagh with
        // every unlisted script (Ethiopic, Mongolian,
        // Tagalog, Myanmar segments behind a
        // Tifinagh separator stood whole in every
        // form, and the script-boundary judgement
        // saw a same-script run); the next unlisted
        // script must not leak by construction.
        _ => 1000 + ((c as u32) >> 7),
    }
}

/// Ordinary word shape in any script (`охотник`,
/// `ключ`, `алиса`, `élan`): one script class, no
/// tripled letter, and a vowel where the script
/// writes vowels. Abjad/logographic scripts judge
/// by shape alone. A non-word segment
/// (`зззз`) is not ordinary in its script either.
fn ordinary_script_word(run: &str) -> bool {
    let chars: Vec<char> = run.chars().collect();
    if chars.is_empty() || chars.len() > 16 || !chars.iter().all(|c| c.is_alphabetic()) {
        return false;
    }
    let folded: String = chars
        .iter()
        .map(|c| crabby_redact::fold_char(*c).to_ascii_lowercase())
        .collect();
    if folded.bytes().all(|b| b.is_ascii_alphabetic()) {
        return ordinary_word_segment(&folded);
    }
    let class = script_class(chars[0]);
    if chars.iter().any(|c| script_class(*c) != class) {
        return false;
    }
    let lower: Vec<char> = chars.iter().flat_map(|c| c.to_lowercase()).collect();
    if lower.windows(3).any(|w| w[0] == w[1] && w[1] == w[2]) {
        return false;
    }
    let vowels: &[char] = match class {
        2 => &[
            'а', 'е', 'ё', 'и', 'о', 'у', 'ы', 'э', 'ю', 'я', 'є', 'і', 'ї', 'ґ',
        ],
        3 => &['α', 'ε', 'η', 'ι', 'ο', 'υ', 'ω'],
        4 => &['ա', 'ե', 'է', 'ը', 'ի', 'ո', 'ւ', 'օ'],
        5 => &['ა', 'ე', 'ი', 'ო', 'უ'],
        _ => &[],
    };
    if !vowels.is_empty() && lower.len() > 2 && !lower.iter().any(|c| vowels.contains(c)) {
        return false;
    }
    // Latin segment spelled with letters the fold
    // does not reach (`\u{fe}\u{fe}\u{fe}`,
    // `\u{14b}\u{14b}\u{14b}`, uppercase accented
    // spellings): the Latin class writes vowels
    // exactly like the scripts above, so a
    // vowel-less run is a non-word segment, not an
    // ordinary word. Judging only the folded
    // spelling exempted every non-folding Latin
    // segment whole (`\u{de}-x` stood while every
    // other Latin-1 head judged); a Latin word
    // carrying its vowels keeps word judgement
    // (`\u{100}lice`, `\u{fe}ing`, `élan`).
    if class == 1
        && lower.len() > 2
        && !lower.iter().any(|c| {
            matches!(
                crabby_redact::fold_char(*c).to_ascii_lowercase(),
                'a' | 'e' | 'i' | 'o' | 'u' | 'y'
            )
        })
    {
        return false;
    }
    let mut cluster = 0usize;
    for c in &lower {
        if vowels.contains(c) {
            cluster = 0;
        } else {
            cluster += 1;
            if !vowels.is_empty() && cluster > 5 {
                return false;
            }
        }
    }
    true
}

/// Segmented value carrying a label segment
/// (`hunter-password`, `password-hunter`,
/// `my-secret-password`, `hunter-token`,
/// `hunter-hidden`, and the plural/camelCase/
/// concatenated spellings `hunter-passwords`,
/// `hunterPassword`, `hunterpassword`,
/// `myPasswords`) or a non-ASCII segment
/// (`охотник-x`, `hunter-ключ`, `hunter˸x` behind
/// a generic label): the equals spelling judges it
/// (`colleague=hunter-password` redacts), so every
/// generic label spelling judges it too — colon
/// label, whitespace pair, and joined generic
/// separator included. Judging only ordinary
/// segments stood it whole in those spellings: the
/// label segment exempted the value, and the bare
/// key it spells ate the value position. A weak
/// segment is ordinary (`hunter-login`,
/// `code-review`, `user-friendly` stand like the
/// equals spelling), a same-script ordinary
/// compound stands (`alice-smith`,
/// `алиса-смирнова`), and a label compound alone
/// keeps label judgement (`password-reset`
/// standalone / in a path stands; behind a generic
/// label it judges like `colleague=password-reset`).
fn segmented_label_credential_value(value: &str) -> bool {
    memo_bool(9, value, || {
        segmented_label_credential_value_uncached(value)
    })
}

/// Strong label segment, plural spelling included
/// (`passwords`, `tokens`, `secrets`, `sessions`,
/// `cookies`, `certs`, `keys` are the same label
/// segment as the singular): judging only the exact
/// singular stood the plural value whole behind
/// generic labels while the equals spelling judged
/// it (`colleague: hunter-passwords` stood,
/// `colleague=hunter-passwords` redacted). Weak
/// segments stay ordinary (`hunter-login`,
/// `code-review` stand).
fn label_segment_normalized(segment: &str) -> Option<String> {
    let strong = |seg: &str| {
        (is_secret_segment(seg) && !WEAK_SEGMENTS.contains(&seg))
            || is_marker_word(seg)
            || is_visibility_word(seg)
    };
    if strong(segment) {
        return Some(segment.to_string());
    }
    for singular in [
        segment.strip_suffix("ies").map(|stem| format!("{stem}y")),
        segment.strip_suffix("es").map(str::to_string),
        segment.strip_suffix('s').map(str::to_string),
    ]
    .into_iter()
    .flatten()
    {
        if strong(&singular) {
            return Some(singular);
        }
    }
    None
}

/// Expand one alphabetic run into its label/ordinary
/// segments, whatever spelling joins them: separator
/// (`hunter-password`), plural (`hunter-passwords`),
/// camelCase (`hunterPassword`, `passwordHunter`,
/// `myPasswords`), concatenated (`hunterpassword`,
/// `mysecretpassword`), and digit residue
/// (`hunter2password`) are one judgement. Judging
/// only the separator spelling leaked every other
/// form behind generic labels while the equals
/// spelling judged it. Innocent compounds keep
/// whole-word judgement (`secretary`, `passwordless`,
/// `author`, `monkey`, `keynote`, `authentication`
/// stand: a derivational remainder behind a label
/// prefix is a word, not a segmented value), and a
/// non-ordinary segment with no label/ordinary
/// expansion (`hunterx`) is generic judgement's,
/// not this one's.
fn expand_label_value_segment(run: &str) -> Option<Vec<String>> {
    let lower: String = run
        .chars()
        .map(|c| crabby_redact::fold_char(c).to_ascii_lowercase())
        .collect();
    if lower.is_empty() || lower.len() > 32 || !lower.bytes().all(|b| b.is_ascii_alphanumeric()) {
        return None;
    }
    // Digit residue splits like a separator
    // (`hunter2password`, `password2hunter`); a
    // trailing digit run is residue (`password2`).
    if lower.bytes().any(|b| b.is_ascii_digit()) {
        let parts: Vec<&str> = lower
            .split(|b: char| b.is_ascii_digit())
            .filter(|part| !part.is_empty())
            .collect();
        if parts.len() >= 2 {
            let mut expanded = Vec::new();
            for part in parts {
                expanded.extend(expand_label_value_segment(part)?);
            }
            return Some(expanded);
        }
        // Digit prefix/suffix residue (`14px`,
        // `password2`, `2password`): the alphabetic
        // part is the segment.
        let Some(part) = parts.first() else {
            return None;
        };
        return expand_label_value_segment(part);
    }
    let innocent = lower == "hiddenvalley"
        || INNOCENT_COMPOUNDS.contains(&lower.as_str())
        || lower
            .strip_suffix("ies")
            .map(|stem| format!("{stem}y"))
            .or_else(|| lower.strip_suffix("es").map(str::to_string))
            .or_else(|| lower.strip_suffix('s').map(str::to_string))
            .is_some_and(|singular| INNOCENT_COMPOUNDS.contains(&singular.as_str()));
    if innocent {
        return Some(vec![lower]);
    }
    // Camel humps split like separators
    // (`hunterPassword`, `myPasswords`,
    // `HUNTERPassword`).
    let chars: Vec<char> = run.chars().collect();
    let mut parts: Vec<String> = Vec::new();
    let mut cur = String::new();
    for (idx, c) in chars.iter().enumerate() {
        let boundary = idx > 0
            && c.is_ascii_uppercase()
            && (chars[idx - 1].is_ascii_lowercase()
                || (chars[idx - 1].is_ascii_uppercase()
                    && chars
                        .get(idx + 1)
                        .is_some_and(|next| next.is_ascii_lowercase())));
        if boundary && !cur.is_empty() {
            parts.push(std::mem::take(&mut cur));
        }
        cur.push(*c);
    }
    if !cur.is_empty() {
        parts.push(cur);
    }
    if parts.len() >= 2 {
        let mut expanded = Vec::new();
        for part in &parts {
            expanded.extend(expand_label_value_segment(part)?);
        }
        return Some(expanded);
    }
    if let Some(label) = label_segment_normalized(&lower) {
        return Some(vec![label]);
    }
    // Concatenated ordinary+label / label+ordinary
    // (`hunterpassword`, `passwordhunter`,
    // `mysecretpassword`, `alicepassword`): split
    // where both sides expand to label/ordinary
    // segments and at least one side carries the
    // label. A derivational remainder behind a
    // label prefix (`authentication`,
    // `tokenization`) is an ordinary word spelling,
    // not a segmented value.
    for split in 1..lower.len() {
        let (left, right) = lower.split_at(split);
        // Only a label-boundary split can expand to a
        // label+ordinary compound (`hunterhidden`,
        // `passwordhunter`, `mysecretpassword`); an
        // ordinary word with no label boundary
        // (`administrator`, `colleague`) is one
        // segment, judged below.
        if label_segment_normalized(left).is_none() && label_segment_normalized(right).is_none() {
            continue;
        }
        let Some(left_expanded) = expand_label_value_segment(left) else {
            continue;
        };
        let Some(right_expanded) = expand_label_value_segment(right) else {
            continue;
        };
        let expanded: Vec<String> = left_expanded.into_iter().chain(right_expanded).collect();
        if expanded.len() < 2 || expanded.len() > 4 {
            continue;
        }
        let has_label = expanded
            .iter()
            .any(|seg| label_segment_normalized(seg).is_some());
        let has_ordinary = expanded
            .iter()
            .any(|seg| label_segment_normalized(seg).is_none());
        if !has_label || !has_ordinary {
            continue;
        }
        let derivational = label_segment_normalized(left).is_some()
            && (right.len() <= 3
                || right.len() > 8
                || [
                    "tion", "sion", "ness", "ment", "ity", "ary", "ery", "ory", "less", "ful",
                    "ous", "ive", "able", "ible", "ist", "ism", "ize", "ise", "ify", "ance",
                    "ence", "age", "ate", "ied", "ified", "ication", "isation", "ization",
                ]
                .iter()
                .any(|suffix| right.ends_with(suffix)));
        if derivational {
            continue;
        }
        return Some(expanded);
    }
    if ordinary_word_segment(&lower) {
        return Some(vec![lower]);
    }
    None
}

/// Percent-hex segment spelling (`hunter%a1b2`,
/// `hunter%abc123`, `hunter%deadbeef`,
/// `hunter%25a1b2`): decoding first ate the hex
/// tail as a Latin-1 byte (`%a1` -> `\u{a1}`,
/// `%ab` -> `\u{ab}`, `%de` -> `\u{de}`) and the
/// remaining tail read ordinary, so the equals /
/// colon-like / colon-label spellings stood whole
/// while the whitespace spelling judged. Judge the
/// raw segmentation too: a percent spelling behind
/// an alphabetic head carrying a hex run of four
/// or more is a credential tail segment, exactly
/// like the symbol-separator spelling
/// (`hunter\u{2200}a1b2`). A non-hex percent
/// spelling is the ordinary percent it reads
/// (`discount=50%off`, `hunter%off` stand: `o` is
/// not a hex digit), and a digit head is a percent
/// quantity, not a segmented value. The boundary
/// spellings judge the same way: short/split hex
/// tail (`hunter%a1b`, `hunter%a1-b2`), digit-adjacent
/// head (`hunter2%a1b2`, `hunter-2%a1b2`), encoded or
/// entity percent (`hunter%25%25a1b2`, `hunter%%a1b2`,
/// `hunter&#37;a1b2`), and a percent-encoded segment
/// tail (`hunter%41%42%43`).
fn percent_hex_segmented_value(value: &str) -> bool {
    if percent_hex_raw_value(value) {
        return true;
    }
    // Encoded/entity percent spellings judge like the
    // raw spelling (`hunter&#37;a1`, `hunter&#x25;41`,
    // `hunter%2525a1`): decode one layer at a time and
    // judge each spelling before decoding eats the hex
    // tail. A percent quantity decodes to a digit head
    // and stands (`coverage=99%2525`).
    let mut decoded = value.to_string();
    for _ in 0..3 {
        if !decoded.contains(['%', '&', '\\']) {
            break;
        }
        let next = decode_key_escapes(&percent_decode_key(&decoded));
        if next == decoded {
            break;
        }
        decoded = next;
        if percent_hex_raw_value(&decoded) {
            return true;
        }
    }
    false
}

/// Alphabetic head segment before a percent spelling:
/// digit residue and segment separators between the
/// head and the percent do not exempt it
/// (`hunter2%a1b2`, `hunter-2%a1b2` judge like
/// `hunter%a1b2` in every form), and a digit-only head
/// is a percent quantity (`50%off`, `99%25` stand).
fn percent_head_alpha(head: &str) -> Option<String> {
    let mut run = String::new();
    let mut last_alpha: Option<String> = None;
    for c in head.chars() {
        if c.is_alphabetic() {
            run.push(c);
        } else {
            if !run.is_empty() {
                last_alpha = Some(std::mem::take(&mut run));
            }
        }
    }
    if !run.is_empty() {
        last_alpha = Some(run);
    }
    last_alpha
}

/// Segment behind a percent separator spelling,
/// judged by shape: an ordinary word / numeric
/// status segment stands (`hello%20world`,
/// `file%2Etxt`, `code%20200`, `hunter%smith`), a
/// short / alternating / repeated / label /
/// non-word segment is the credential tail the
/// plain separator spelling judges (`hunter-x`,
/// `hunter-a1b2`, `hunter-password`).
fn percent_tail_segment_judges(segment: &str, head_len: usize) -> bool {
    if segment.is_empty() || segment.len() > 64 {
        return false;
    }
    let lower = segment.to_ascii_lowercase();
    if label_segment_normalized(&lower).is_some() {
        return true;
    }
    if lower.bytes().all(|b| b.is_ascii_digit()) {
        // Numeric status/index segment stands; a long
        // digit tail behind a word head is the
        // word+digit credential spelling
        // (`hunter%2012345678` like `hunter∀12345678`),
        // and a single digit behind a long head is
        // the digit tail (`hunter%31` like `hunter-1`,
        // while `paris%32` stands like `paris-2`).
        return lower.len() >= 6 || (lower.len() == 1 && head_len > 5);
    }
    if lower.bytes().all(|b| b.is_ascii_alphabetic()) {
        // Short camel segment (`hunter%41x` the
        // segment `Ax`) is the encoded short segment
        // it spells, judged like the whitespace form;
        // an ordinary word segment stands
        // (`hello%77orld`, `hunter%73mith`).
        let camel_short = segment.len() <= 3
            && segment
                .bytes()
                .zip(segment.bytes().skip(1))
                .any(|(a, b)| a.is_ascii_uppercase() && b.is_ascii_lowercase());
        return lower.len() == 1
            || camel_short
            || lower.bytes().all(|b| b == lower.as_bytes()[0])
            || !ordinary_word_segment(&lower);
    }
    if !lower.bytes().all(|b| b.is_ascii_alphanumeric()) {
        // Accented/non-ASCII segment material: an
        // ordinary script word stands, anything else
        // is non-ordinary tail material.
        return !ordinary_script_word(segment);
    }
    let transitions = lower
        .bytes()
        .zip(lower.bytes().skip(1))
        .filter(|(a, b)| a.is_ascii_alphabetic() != b.is_ascii_alphabetic())
        .count();
    if transitions >= 2 {
        return true;
    }
    // Single-transition segment: a short alternating
    // spelling (`a1`, `1a`, `ab1`) judges like the
    // joined tail; an ordinary config spelling
    // (`abc123`, `sha256`, `14px`) stands.
    lower.len() <= 3
}

/// Ordinary word segment following a short percent
/// tail across a segment separator
/// (`hunter%a1-smith`, `hunter%41-smith`,
/// `hunter%c3%a9-smith`): the ordinary compound it
/// reads, exactly like `hunter-a-smith`. A long /
/// alternating percent tail carries no exemption
/// (`hunter%a1b2-smith`, `hunter%deadbeef-smith`
/// judge), and a label segment judges behind every
/// spelling.
fn percent_following_ordinary_segment(rest: &str) -> bool {
    let mut chars = rest.chars();
    let Some(sep) = chars.next() else {
        return false;
    };
    if sep.is_alphanumeric() {
        return false;
    }
    let segment: String = chars.take_while(|c| c.is_ascii_alphanumeric()).collect();
    segment.len() >= 3
        && segment.bytes().all(|b| b.is_ascii_alphabetic())
        && ordinary_word_segment(&segment.to_ascii_lowercase())
        && label_segment_normalized(&segment.to_ascii_lowercase()).is_none()
}

fn percent_hex_raw_value(value: &str) -> bool {
    let bytes = value.as_bytes();
    let mut idx = 0usize;
    while idx < bytes.len() {
        if bytes[idx] != b'%' {
            idx += 1;
            continue;
        }
        let Some(head) = percent_head_alpha(&value[..idx]) else {
            idx += 1;
            continue;
        };
        let head_len = head.chars().count();
        let tail = &value[idx + 1..];
        if tail.is_empty() {
            idx += 1;
            continue;
        }
        // Legacy `%uXXXX` spelling (`hunter%u0025a1b2`
        // is `hunter%a1b2`, `hunter%u0041` is the
        // encoded segment `A`, `hunter%u002fsmith` the
        // path spelling): judge the decoded spelling,
        // not the literal `u` tail. Decoding the whole
        // token first ate the hex tail behind the
        // decoded percent (`%u0025a1` -> `%a1` -> the
        // Latin-1 byte), so the equals/colon-label
        // spellings stood while whitespace judged.
        if tail.len() >= 5
            && matches!(tail.as_bytes()[0], b'u' | b'U')
            && tail.as_bytes()[1..5].iter().all(|b| b.is_ascii_hexdigit())
        {
            let decoded = u32::from_str_radix(&tail[1..5], 16)
                .ok()
                .and_then(char::from_u32);
            let rest = &tail[5..];
            match decoded {
                Some('%') => {
                    if percent_hex_raw_value(&format!("{}%{}", &value[..idx], rest)) {
                        return true;
                    }
                }
                Some(c) if c.is_alphanumeric() => {
                    let segment: String = std::iter::once(c)
                        .chain(rest.chars().take_while(|c| c.is_alphanumeric()))
                        .collect();
                    if percent_tail_segment_judges(&segment, head_len)
                        && !percent_following_ordinary_segment(
                            &rest[rest
                                .find(|c: char| !c.is_alphanumeric())
                                .unwrap_or(rest.len())..],
                        )
                    {
                        return true;
                    }
                }
                Some(c) if c.is_whitespace() || c.is_ascii_punctuation() => {
                    let segment: String =
                        rest.chars().take_while(|c| c.is_alphanumeric()).collect();
                    if percent_tail_segment_judges(&segment, head_len) {
                        return true;
                    }
                }
                Some(_) => {
                    if !percent_following_ordinary_segment(rest) {
                        return true;
                    }
                }
                None => {}
            }
            idx += 6;
            continue;
        }
        // Percent-escape spelling: judge the decoded
        // tail generatively (decoded length/content),
        // not by a minimum-spelling list. A short hex
        // tail (`hunter%a1`, `hunter%1a`), a single
        // encoded character (`hunter%41`), a UTF-8
        // tail carrying material (`hunter%c3%a9x1`),
        // and a non-UTF-8 byte tail (`hunter%ff%fe`)
        // are the credential tail the whitespace
        // spelling judges; an ordinary decoded
        // continuation stands (`hello%20world`,
        // `caf%C3%A9`, `file%2Etxt`, `hunter%a1-smith`).
        if tail.len() >= 2
            && tail.as_bytes()[0].is_ascii_hexdigit()
            && tail.as_bytes()[1].is_ascii_hexdigit()
        {
            // Raw hex tail, split spelling included
            // (`hunter%a1b`, `hunter%a1-b2`,
            // `hunter%a1∀b2`): hex segments behind the
            // percent accumulate across segment
            // separators. Four or more hex characters
            // is the encoded/hex segment it spells
            // (`%abc123`, `%deadbeef`, `%cafe`); a
            // short alternating hex tail (`%a1`, `%1a`,
            // `%a1b`) is the alternating tail the
            // joined spelling judges, below the old
            // length threshold it stood whole.
            let mut total = 0usize;
            let mut hex_tail: Vec<bool> = Vec::new();
            let mut pos = idx + 1;
            loop {
                let start = pos;
                while pos < bytes.len() && bytes[pos].is_ascii_hexdigit() {
                    hex_tail.push(bytes[pos].is_ascii_alphabetic());
                    pos += 1;
                }
                if pos == start {
                    break;
                }
                total += pos - start;
                if total > 64 {
                    break;
                }
                if pos < bytes.len()
                    && !bytes[pos].is_ascii_alphanumeric()
                    && bytes[pos] != b'%'
                    && pos + 1 < bytes.len()
                    && bytes[pos + 1].is_ascii_hexdigit()
                {
                    let seg_start = pos + 1;
                    let mut seg_end = seg_start;
                    while seg_end < bytes.len() && bytes[seg_end].is_ascii_alphanumeric() {
                        seg_end += 1;
                    }
                    if bytes[seg_start..seg_end]
                        .iter()
                        .all(|b| b.is_ascii_hexdigit())
                    {
                        pos += 1;
                        continue;
                    }
                }
                break;
            }
            let hex_alternating =
                hex_tail.iter().any(|letter| *letter) && hex_tail.iter().any(|letter| !*letter);
            // Escape run and its decoded bytes.
            let mut escapes = 0usize;
            let mut epos = idx;
            let mut decoded_bytes: Vec<u8> = Vec::new();
            while epos + 2 < bytes.len()
                && bytes[epos] == b'%'
                && bytes[epos + 1].is_ascii_hexdigit()
                && bytes[epos + 2].is_ascii_hexdigit()
            {
                decoded_bytes.push(u8::from_str_radix(&value[epos + 1..epos + 3], 16).unwrap_or(0));
                escapes += 1;
                epos += 3;
            }
            let remainder = &value[epos..];
            // Ordinary compound behind a short percent
            // tail stands (`hunter%a1-smith`); the
            // following segment is read from wherever
            // the short tail ends (raw hex end or
            // escape-run end, whichever is later).
            let following = &value[pos.max(epos)..];
            if total <= 3 && escapes <= 2 && percent_following_ordinary_segment(following) {
                idx = epos;
                continue;
            }
            match std::str::from_utf8(&decoded_bytes) {
                Ok(decoded) if decoded.chars().all(|c| c.is_ascii_alphanumeric()) => {
                    if escapes >= 2 {
                        // Encoded segment tail
                        // (`hunter%41%42%43`): the encoded
                        // segment it spells, judged like
                        // the plain segmented spelling.
                        return true;
                    }
                    // Single encoded character carrying
                    // its segment (`hunter%41` is the
                    // short segment `A`, `hunter%41x`
                    // the segment `Ax`); a single escape
                    // completing an ordinary word stands
                    // (`hello%77orld`, `hunter%73mith`).
                    let segment: String = decoded
                        .chars()
                        .chain(remainder.chars().take_while(|c| c.is_alphanumeric()))
                        .collect();
                    if percent_tail_segment_judges(&segment, head_len) {
                        return true;
                    }
                }
                Ok(decoded)
                    if decoded.chars().count() == 1
                        && decoded.chars().all(|c| c.is_alphabetic() && !c.is_ascii()) =>
                {
                    // Accented letter completing the head
                    // word (`caf%C3%A9`, `hunter%c3%a9`)
                    // stands; material behind it judges
                    // (`hunter%c3%a9x1`).
                    let segment: String = remainder
                        .chars()
                        .take_while(|c| c.is_alphanumeric())
                        .collect();
                    if !segment.is_empty() && percent_tail_segment_judges(&segment, head_len) {
                        return true;
                    }
                    if segment.is_empty()
                        && !remainder.is_empty()
                        && !percent_following_ordinary_segment(remainder)
                    {
                        return true;
                    }
                }
                Ok(decoded)
                    if decoded
                        .chars()
                        .all(|c| c.is_whitespace() || c.is_ascii_punctuation()) =>
                {
                    // Decoded separator spelling
                    // (`hello%20world`, `file%2Etxt`,
                    // `api%2fhunterx`, `hunter%25a1b2`):
                    // the following segment judges by
                    // shape, ordinary/numeric standing.
                    let segment: String = remainder
                        .chars()
                        .take_while(|c| c.is_alphanumeric())
                        .collect();
                    if percent_tail_segment_judges(&segment, head_len) {
                        return true;
                    }
                }
                Ok(decoded) if decoded.chars().all(|c| !c.is_alphanumeric()) => {
                    // Decoded symbol/control tail
                    // (`hunter%a1` the Latin-1 byte,
                    // `hunter%1a` the control byte,
                    // `hunter%e2%88%80x` the symbol
                    // separator carrying a short tail):
                    // non-ordinary material behind the
                    // head, judged like the plain symbol
                    // spelling; an ordinary following
                    // segment already stood above.
                    let segment: String = remainder
                        .chars()
                        .take_while(|c| c.is_alphanumeric())
                        .collect();
                    if segment.is_empty()
                        || percent_tail_segment_judges(&segment, head_len)
                        || total >= 4
                        || (total >= 2 && hex_alternating)
                    {
                        return true;
                    }
                }
                _ => {
                    // Non-UTF-8 byte tail (`hunter%ff`,
                    // `hunter%ff%fe`) or a mixed decoded
                    // spelling: non-ordinary material,
                    // judged generatively by decoded
                    // content, not by byte list.
                    return true;
                }
            }
            // The escape run is one spelling: its
            // later escapes are not separate percent
            // tails (`caf%C3%A9` is one accented
            // letter, not a `%A9` byte tail).
            idx = epos;
            continue;
        }
        // Plain percent separator spelling
        // (`hunter%off`, `hunter%smith` ordinary word
        // segment stands; `hunter%x`, `hunter%g1h2`,
        // `hunter%password` judge by segment shape,
        // exactly like the plain separator spelling).
        let segment: String = tail.chars().take_while(|c| c.is_alphanumeric()).collect();
        if percent_tail_segment_judges(&segment, head_len) {
            return true;
        }
        idx += 1;
    }
    false
}

/// Metadata/identity label key (`name`, `city`,
/// `host`, `owner`, ...): the display-field labels
/// whose ordinary value stands behind every
/// separator spelling. Shared by the colon-label
/// segmented display judgement and the percent-hex
/// display value (`name=alice%a1b2` stands like
/// `name=alice-smith`; the same value behind a
/// generic label judges, `colleague=alice%a1b2`).
fn metadata_label_key(key: &str) -> bool {
    let key_segments = key_segments_full(key);
    let key_segs: Vec<&String> = key_segments.iter().filter(|seg| !seg.is_empty()).collect();
    key_segs.len() == 1
        && matches!(
            key_segs[0].as_str(),
            "admin"
                | "root"
                | "owner"
                | "tenant"
                | "operator"
                | "principal"
                | "subject"
                | "member"
                | "group"
                | "role"
                | "service"
                | "system"
                | "guest"
                | "customer"
                | "employee"
                | "manager"
                | "supervisor"
                | "person"
                | "actor"
                | "agent"
                | "identity"
                | "party"
                | "entity"
                | "contact"
                | "profile"
                | "device"
                | "host"
                | "node"
                | "peer"
                | "caller"
                | "sender"
                | "recipient"
                | "creator"
                | "editor"
                | "viewer"
                | "reader"
                | "writer"
                | "approver"
                | "reviewer"
                | "assignee"
                | "reporter"
                | "requester"
                | "provider"
                | "vendor"
                | "partner"
                | "organization"
                | "org"
                | "company"
                | "team"
                | "department"
                | "workspace"
                | "email"
                | "phone"
                | "address"
                | "name"
                | "author"
                | "staff"
                | "moderator"
                | "title"
                | "label"
                | "city"
                | "region"
                | "country"
                | "language"
                | "locale"
                | "type"
                | "mode"
                | "kind"
                | "class"
                | "category"
                | "format"
                | "text"
                | "content"
                | "item"
                | "entry"
                | "record"
                | "field"
        )
}

/// Metadata display value in percent-hex spelling
/// (`name=alice%a1b2`, `name: alice%a1b2`): an
/// ordinary head segment behind a metadata label
/// is the display value it spells, percent tail
/// included, exactly like `name=alice-smith`. The
/// generic-label spelling judges
/// (`colleague=alice%a1b2`, `colleague=hunter%a1b2`),
/// and a non-ordinary head judges behind every
/// label (`name=zzqx%a1b2`).
fn metadata_percent_hex_value(key: &str, value: &str) -> bool {
    if !metadata_label_key(key) || !percent_hex_segmented_value(value) {
        return false;
    }
    // Head segment in every percent spelling
    // (`alice%a1b2`, `alice2%a1b2`, `alice&#37;a1b2`,
    // `alice%41%42%43`): the first alphabetic segment
    // is the display head, digit residue included.
    let head_run: String = value
        .chars()
        .skip_while(|c| !c.is_alphabetic())
        .take_while(|c| c.is_alphabetic())
        .collect();
    head_run.chars().count() >= 3 && ordinary_word_segment(&head_run.to_ascii_lowercase())
}

/// Combining-mark material (`a\u{301}1\u{301}b`,
/// `a\u{20d0}1\u{20d0}b`, and the mark neighbours in
/// every script block): a non-ASCII char that is
/// neither alphanumeric material, whitespace/format,
/// a symbol glyph, nor a folded punctuation/letter
/// spelling is mark material attaching to its
/// segment, judged by category context rather than
/// a mark-block list. A symbol separator
/// (`alice\u{2200}a_1_b`) is not a mark.
fn combining_mark_like(c: char) -> bool {
    !c.is_ascii()
        && !c.is_alphanumeric()
        && !c.is_whitespace()
        && !c.is_control()
        && !crate::is_identity_format_char(c)
        && !is_symbol_glyph(c)
        && symbol_letter_fold(c).is_none()
        && !crabby_redact::fold_char(c).is_ascii_alphanumeric()
        && !crabby_redact::fold_char(c).is_ascii_punctuation()
}

/// Metadata display value in enclosed-head or
/// combining-split spelling (`name=\u{1f18e}-smith`,
/// `name: \u{1f201}-smith`,
/// `name=alice\u{2200}a\u{301}1\u{301}b`): the display
/// field spelling stands behind a metadata label
/// exactly like the percent-hex display value
/// (`name=alice%a1b2`), while the same value behind
/// a generic label judges (`colleague=\u{1f18e}-x`,
/// `colleague=hunter\u{2200}a\u{301}1\u{301}b`). An
/// enclosed segment carrying a short tail is not a
/// display value (`name=\u{1f18e}-x` judges), an
/// ordinary head carrying an enclosed tail is not
/// either (`name=alice-\u{24b6}\u{24b7}` judges), and
/// a label segment judges behind every label
/// (`name=alice-password`).
fn metadata_display_segmented_value(key: &str, value: &str) -> bool {
    // Trailer spelling of the display badge
    // (`name=\u{b5}:smith\u{e9}` stands like
    // `name=\u{b5}:smith#`): the appended trailer
    // material does not change the badge judgement
    // in either direction (`name=\u{b5}:x\u{e9}`
    // still judges).
    let trimmed = value.trim_end_matches(|c: char| {
        !c.is_ascii_alphanumeric()
            && (c.is_alphanumeric()
                || symbol_segment_glyph(c)
                || is_modifier_letter(c)
                || combining_mark_like(c))
    });
    if trimmed.len() < value.len()
        && !trimmed.is_empty()
        && metadata_display_segmented_value(key, trimmed)
    {
        return true;
    }
    if !metadata_label_key(key)
        || value.is_empty()
        || value.len() > 64
        || !segmented_label_credential_value(value)
        || key_segments(value)
            .iter()
            .any(|seg| label_segment_normalized(seg).is_some())
    {
        return false;
    }
    // Enclosed/symbol-head display badge carrying
    // an ordinary word segment (`name=\u{1f18e}-smith`,
    // `name=\u{2100}-smith`, `name=\u{2776}-smith`):
    // the badge spelling stands behind a metadata
    // label exactly like the enclosed-head value,
    // while the same value behind a generic label
    // judges and a short tail is not a display
    // value (`name=\u{2100}-x` judges). A script
    // word head is not a badge.
    let runs: Vec<String> = value
        .split(|c: char| !c.is_alphanumeric() && !symbol_segment_glyph(c))
        .filter(|run| !run.is_empty())
        .map(str::to_string)
        .collect();
    let enclosed_head = runs.first().is_some_and(|run| {
        let symbols: Vec<char> = run.chars().filter(|c| symbol_segment_glyph(*c)).collect();
        (!symbols.is_empty()
            && run
                .chars()
                .all(|c| symbol_segment_glyph(c) || c.is_ascii_digit())
            && symbol_segment_run(&symbols))
            // Single non-ASCII segment head carrying
            // an ordinary word segment
            // (`name=\u{b5}:smith`, `name=\u{3b2}-smith`,
            // `name=\u{952e}:smith`, `name=\u{de}-smith`):
            // the display-initial badge spelling,
            // judged like the symbol-head badge in
            // every separator spelling (colon and
            // dash alike). The same value behind a
            // generic label judges
            // (`colleague=\u{b5}:smith`), and a short
            // tail is not a display value
            // (`name=\u{b5}:x` judges).
            || (run.chars().count() == 1
                && run
                    .chars()
                    .next()
                    .is_some_and(|c| !c.is_ascii() && c.is_alphabetic()))
    }) && runs.iter().skip(1).any(|run| {
        run.len() >= 3
            && run.bytes().all(|b| b.is_ascii_alphabetic())
            && ordinary_word_segment(&run.to_ascii_lowercase())
    });
    if enclosed_head {
        return true;
    }
    // Combining-split display value behind an
    // ordinary head segment.
    // Mark/modifier material as a run between split
    // segments, doubled/mixed runs included
    // (`alice\u{2200}a\u{2b0}\u{2b0}1\u{2b0}\u{2b0}b`,
    // `alice\u{2200}a\u{2b0}\u{2c2}1\u{2c2}\u{2b0}b`):
    // judging single-char isolation only read the
    // doubled run's same-script neighbours inside
    // the run and stood the metadata display value
    // judged, while the single spelling stood. A
    // maximal mark/modifier run flanked by
    // alphanumeric material, with no same-script
    // flank, is the display spelling; a script word
    // carrying its marks has same-script flanks or
    // no alphanumeric flank.
    let chars: Vec<char> = value.chars().collect();
    let mark_candidate = |c: char| {
        combining_mark_like(c)
            || (!c.is_ascii()
                && c.is_alphabetic()
                && !crabby_redact::fold_char(c).is_ascii_alphanumeric())
    };
    let mut mark_present = false;
    let mut idx = 0usize;
    while idx < chars.len() {
        if !mark_candidate(chars[idx]) {
            idx += 1;
            continue;
        }
        let start = idx;
        while idx < chars.len() && mark_candidate(chars[idx]) {
            idx += 1;
        }
        let flanked = start > 0
            && chars[start - 1].is_alphanumeric()
            && !mark_candidate(chars[start - 1])
            && idx < chars.len()
            && chars[idx].is_alphanumeric()
            && !mark_candidate(chars[idx]);
        let same_script_flank = [start.checked_sub(1), Some(idx)]
            .into_iter()
            .flatten()
            .filter_map(|at| chars.get(at))
            .any(|flank| {
                flank.is_alphabetic()
                    && !flank.is_ascii()
                    && chars[start..idx]
                        .iter()
                        .any(|c| script_class(*c) == script_class(*flank))
            });
        if flanked && !same_script_flank {
            mark_present = true;
        }
    }
    let head_run: String = value
        .chars()
        .skip_while(|c| !c.is_alphabetic())
        .take_while(|c| c.is_ascii_alphabetic())
        .collect();
    mark_present
        && head_run.len() >= 3
        && ordinary_word_segment(&head_run.to_ascii_lowercase())
        && split_alternating_tail(value)
}

/// Metadata display assignment token
/// (`name=\u{b5}:smith`, `name:\u{b5}:smith`,
/// `name\u{2f8}\u{b5}:smith`, `name=alice%a1b2`):
/// the display badge spelling behind a metadata
/// label, whatever separator joins label and
/// value. It keeps plain/status judgement exactly
/// like the spaced spelling (`name: \u{b5}:smith`
/// stands), while the same value behind a generic
/// label judges (`colleague=\u{b5}:smith`).
fn metadata_display_assignment_token(token: &str) -> bool {
    let mut scan = 0usize;
    while scan < token.len() {
        match separator_at(token, scan) {
            Some((sep_len, Some(sep))) if !matches!(sep, '/' | '\\' | ' ' | '+' | '@' | '"') => {
                let before = &token[..scan];
                let mut pos = scan + sep_len;
                while pos < token.len() {
                    match separator_at(token, pos) {
                        Some((len, Some(sep))) if matches!(sep, '=' | ':') => pos += len,
                        _ => break,
                    }
                }
                let value = &token[pos..];
                return (metadata_display_segmented_value(before, value)
                    || metadata_percent_hex_value(before, value))
                    && !status_value(value);
            }
            Some((sep_len, _)) => scan += sep_len,
            None => scan += token[scan..].chars().next().map_or(1, char::len_utf8),
        }
    }
    false
}

/// Separator-split alternating tail
/// (`hunter\u{2200}a_1_b_2`, `hunter-a-1-b-2`,
/// `hunter\u{2200}a1_b2`, `hunter\u{2200}ab_12_cd_34`,
/// combining `hunter\u{2200}a\u{308}1b\u{308}2`,
/// modifier `hunter\u{2200}\u{1d43}1\u{1d47}2`): the
/// alternating letter/digit tail shape does not
/// become ordinary by spelling its transitions
/// across segment separators. Fold the tail runs
/// behind the head segment (combining marks are
/// segment separators, modifier letters are letters)
/// and count letter/digit transitions: three or
/// more is the credential tail the joined spelling
/// judges (`hunter\u{2200}a1b2`), and a letter-first
/// two-transition split tail is the same shape
/// (`hunter\u{2200}a_1_b`, `hunter-a-1-b`,
/// `hunter\u{2200}ab_1_c` judge like `a1b`/`ab1c`).
/// A digit-first indexed tail is the ordinary
/// compound it reads (`alice_1_b_2`, `us_1_east_2`,
/// `alice-smith-1`, `us-east-1`, `hunter-abc123`
/// stand in every form), an ordinary word segment
/// in the tail keeps compound judgement
/// (`us-central1-a`, `team-alpha-1-beta` stand), and
/// a standalone alternating spelling keeps generic
/// judgement (`colleague=a1b2` stands).
///
/// Modifier material between split segments
/// (`hunter\u{2200}a\u{2b0}1\u{2b0}b`,
/// `hunter\u{2200}a\u{2c2}1\u{2c2}b`) is judged in
/// both readings: as segment letters (the
/// `hunter\u{2200}\u{1d43}1\u{1d47}2` spelling,
/// where the modifier letters are the tail
/// segments) and as segment separators (the
/// combining-mark spelling
/// `hunter\u{2200}a\u{301}1\u{301}b`, where the
/// material between segments splits them).
/// Reading modifier material only as letters made
/// `a\u{2b0}1\u{2b0}b` one tail run with two
/// transitions, exempting the whole value in
/// every form while `a_1_b` judged; enumerating
/// modifier blocks leaked the next block
/// (spacing modifiers, phonetic supplements,
/// modifier tone/extensions, Latin Extended-G
/// all stood). The separator reading is
/// contextual: non-ASCII material isolated
/// between alphanumeric neighbours, with no
/// same-script alphabetic neighbour, is
/// separator material whatever block spells it,
/// while a script word carrying its letters and
/// marks keeps its segment.
fn split_alternating_tail(decoded: &str) -> bool {
    split_alternating_tail_reading(decoded, false) || split_alternating_tail_reading(decoded, true)
}

fn split_alternating_tail_reading(decoded: &str, modifier_separator: bool) -> bool {
    let chars: Vec<char> = decoded.chars().collect();
    // Doubled/mixed modifier run between split
    // segments (`a\u{2b0}\u{2b0}1\u{2b0}\u{2b0}b`,
    // `a\u{2b0}\u{2c2}1\u{2c2}\u{2b0}b`): the
    // single-char isolation reading required an
    // alphanumeric neighbour, so a modifier run of
    // length two or more was neither separator nor
    // segment letters and stood whole in every form
    // while the single spelling and the doubled
    // combining spelling judged. Judge the run
    // generatively: a maximal modifier/mark run
    // flanked by alphanumeric material, with no
    // same-script flank, is separator material
    // whatever its length or mixing; an ordinary
    // script word run keeps its segment.
    let modifier_material = |c: char| {
        is_modifier_letter(c)
            || matches!(
                c,
                '\u{2b0}'..='\u{2ff}'
                    | '\u{1d00}'..='\u{1dff}'
                    | '\u{a700}'..='\u{a71f}'
                    | '\u{10780}'..='\u{107ff}'
                    | '\u{16fe0}'..='\u{16fff}'
                    | '\u{1e030}'..='\u{1e08f}'
                    | '\u{1df00}'..='\u{1dfff}'
            )
    };
    let separator_candidate = |c: char| {
        !c.is_ascii() && (modifier_material(c) || c.is_alphabetic() || combining_mark_like(c))
    };
    let mut isolated_run = vec![false; chars.len()];
    if modifier_separator {
        let mut idx = 0usize;
        while idx < chars.len() {
            if !separator_candidate(chars[idx]) {
                idx += 1;
                continue;
            }
            let start = idx;
            while idx < chars.len() && separator_candidate(chars[idx]) {
                idx += 1;
            }
            let run_text: String = chars[start..idx].iter().collect();
            let flanked = start > 0
                && chars[start - 1].is_alphanumeric()
                && !separator_candidate(chars[start - 1])
                && idx < chars.len()
                && chars[idx].is_alphanumeric()
                && !separator_candidate(chars[idx]);
            let same_script_flank = [start.checked_sub(1), Some(idx)]
                .into_iter()
                .flatten()
                .filter_map(|at| chars.get(at))
                .any(|flank| {
                    flank.is_alphabetic()
                        && !flank.is_ascii()
                        && chars[start..idx]
                            .iter()
                            .any(|c| script_class(*c) == script_class(*flank))
                });
            let ordinary_word_run = idx - start >= 3 && ordinary_script_word(&run_text);
            if flanked && !same_script_flank && !ordinary_word_run {
                for slot in &mut isolated_run[start..idx] {
                    *slot = true;
                }
            }
        }
    }
    let mut runs: Vec<(Vec<bool>, String)> = Vec::new();
    let mut cur: Vec<bool> = Vec::new();
    let mut cur_text = String::new();
    for (idx, c) in chars.iter().enumerate() {
        let modifier = is_modifier_letter(*c)
            || matches!(
                *c,
                '\u{2b0}'..='\u{2ff}'
                    | '\u{1d00}'..='\u{1dff}'
                    | '\u{a700}'..='\u{a71f}'
                    | '\u{10780}'..='\u{107ff}'
                    | '\u{16fe0}'..='\u{16fff}'
                    | '\u{1e030}'..='\u{1e08f}'
                    | '\u{1df00}'..='\u{1dfff}'
            );
        let script_boundary = !modifier
            && c.is_alphabetic()
            && !crabby_redact::fold_char(*c).is_ascii_alphanumeric()
            && idx > 0
            && chars[idx - 1].is_alphanumeric()
            && (chars[idx - 1].is_ascii_alphanumeric()
                || script_class(chars[idx - 1]) != script_class(*c))
            && chars
                .get(idx + 1)
                .is_some_and(|next| crabby_redact::fold_char(*next).is_ascii_alphanumeric());
        // Combining mark between split segments
        // (`a\u{301}1\u{301}b`, `a\u{20d0}1\u{20d0}b`):
        // a mark is segment-separator material in
        // the alternating tail, exactly like the
        // underscore/colon split spelling, not a
        // letter attaching the segments into one
        // run (`a1b` single-run stood whole in
        // every form while `a_1_b` judged). Judged
        // contextually, not by a mark-block list: a
        // non-ASCII alphabetic char with no
        // same-script alphabetic neighbour is mark /
        // boundary material, while a script word
        // (`\u{43e}\u{445}\u{43e}\u{442}\u{43d}\u{438}\u{43a}`,
        // `\u{952e}\u{503c}`, a pointed Hebrew /
        // Devanagari word carrying its marks) keeps
        // its letters as one segment.
        let same_script_neighbour = [idx.checked_sub(1), idx.checked_add(1)]
            .into_iter()
            .flatten()
            .filter_map(|at| chars.get(at))
            .any(|next| {
                next.is_alphabetic() && !next.is_ascii() && script_class(*next) == script_class(*c)
            });
        let mark_like = !modifier
            && !c.is_ascii()
            && c.is_alphabetic()
            && !crabby_redact::fold_char(*c).is_ascii_alphanumeric()
            && !same_script_neighbour;
        // Separator reading: modifier material, and
        // any non-ASCII material isolated between
        // alphanumeric neighbours with no
        // same-script neighbour, splits the
        // segments it sits between
        // (`a\u{2b0}1\u{2b0}b`, `a\u{2c2}1\u{2c2}b`,
        // `a\u{1d43}1\u{1d47}b` judge like
        // `a_1_b`); the letter reading above keeps
        // the modifier-as-segment spelling
        // (`\u{1d43}1\u{1d47}2`) judged.
        let isolated = isolated_run[idx]
            || (modifier_separator
                && !c.is_ascii()
                && (modifier || c.is_alphabetic())
                && !same_script_neighbour
                && idx > 0
                && chars[idx - 1].is_alphanumeric()
                && chars
                    .get(idx + 1)
                    .is_some_and(|next| next.is_alphanumeric()));
        let material =
            (c.is_alphanumeric() || modifier) && !script_boundary && !mark_like && !isolated;
        if !material {
            if !cur.is_empty() {
                runs.push((std::mem::take(&mut cur), std::mem::take(&mut cur_text)));
            }
            continue;
        }
        let folded = crabby_redact::fold_char(*c);
        let is_letter = if folded.is_ascii_alphabetic() {
            true
        } else if folded.is_ascii_digit() {
            false
        } else {
            c.is_alphabetic() || modifier
        };
        cur.push(is_letter);
        cur_text.push(folded.to_ascii_lowercase());
    }
    if !cur.is_empty() {
        runs.push((cur, cur_text));
    }
    if runs.len() < 2 {
        return false;
    }
    let tail: Vec<bool> = runs[1..]
        .iter()
        .flat_map(|(run, _text)| run.iter().copied())
        .collect();
    let transitions = tail.windows(2).filter(|pair| pair[0] != pair[1]).count();
    if transitions >= 3 {
        return true;
    }
    // Letter-first two-transition split tail
    // (`a_1_b`, `a1_b`, `ab_1_c` behind the head):
    // the split spelling of the joined alternating
    // tail (`a1b`, `ab1c`). A digit-first tail is an
    // indexed compound (`alice_1_b_2`), a single-run
    // tail keeps segment judgement, and an ordinary
    // word segment in the tail keeps compound
    // judgement (`us-central1-a`).
    transitions == 2
        && tail.first() == Some(&true)
        && runs.len() >= 3
        && !runs[1..].iter().any(|(_run, text)| {
            let alpha: String = text.chars().filter(|c| c.is_ascii_alphabetic()).collect();
            alpha.len() >= 4 && ordinary_word_segment(&alpha)
        })
}

/// Wholly folded symbol-letter segment
/// (`\u{24b6}\u{24b7}\u{24b8}\u{2d4d}x`,
/// `hunter-\u{24b6}\u{24b7}`,
/// `hunter\u{2200}\u{24b6}\u{24b7}\u{24b8}`, squared /
/// negative / parenthesized / regional spellings
/// alike, single letter included): a segment spelled
/// entirely in symbol-block letters folding to
/// ASCII is a non-ordinary segment, not the
/// ordinary word its folding reads (`ABC`), so the
/// segmented value judges whole in every form
/// exactly like the ASCII spelling
/// (`colleague=ABC\u{2d4d}x`). Reading the symbol
/// letters as joiners split the value into an
/// ordinary head and tail and stood it behind
/// equals/whitespace while colon-label judged. A
/// mixed segment keeps ordinary word judgement
/// (`\u{24b6}lice-smith` stands), and a standalone
/// symbol spelling keeps generic judgement.
/// Symbol-block letter folding to ASCII, block
/// generatively: circled/fullwidth/math spellings
/// fold in the foundation; the enclosed blocks it
/// does not fold (parenthesized, squared, negative
/// circled, negative squared, regional indicator)
/// are the same symbol-letter class, not ordinary
/// material (`\u{1f130}\u{1f131}-x` judges like
/// `\u{24b6}\u{24b7}-x`).
fn symbol_letter_fold(c: char) -> Option<char> {
    if !c.is_ascii() {
        let folded = crabby_redact::fold_char(c);
        if folded.is_ascii_alphabetic() {
            return Some(folded);
        }
    }
    let cp = c as u32;
    let (base, letter) = match cp {
        0x249c..=0x24b5 => (0x249c, 'a'),
        0x1f110..=0x1f129 => (0x1f110, 'A'),
        0x1f130..=0x1f149 => (0x1f130, 'A'),
        0x1f150..=0x1f169 => (0x1f150, 'A'),
        0x1f170..=0x1f189 => (0x1f170, 'A'),
        0x1f1e6..=0x1f1ff => (0x1f1e6, 'A'),
        // Enclosed blocks generatively: enclosed
        // alphanumerics, enclosed CJK letters/months,
        // CJK compatibility squared abbreviations,
        // enclosed alphanumeric supplement (squared
        // abbreviations `\u{1f18e}`/`\u{1f191}`,
        // raised/circled-italic spellings), and
        // enclosed ideographic supplement
        // (`\u{1f201}`, `\u{1f210}`, `\u{3297}`) are
        // the same symbol-letter class as circled /
        // squared letters, not ordinary material.
        // Enumerating only the letter subranges stood
        // every abbreviation/ideograph neighbour
        // whole in every form. The fold value is a
        // sentinel: callers judge presence, and an
        // abbreviation/ideograph segment is
        // non-ordinary whatever it spells.
        0x2460..=0x24ff | 0x3200..=0x33ff | 0x1f100..=0x1f2ff => return Some('A'),
        _ => return None,
    };
    char::from_u32(letter as u32 + (cp - base))
}

fn folded_symbol_segment(runs: &[String]) -> bool {
    // A single symbol letter, digit residue included
    // (`\u{24b6}-x`, `\u{24b6}1-x`), is the same
    // non-ordinary segment as the multi-letter
    // spelling; a mixed segment keeps ordinary word
    // judgement (`\u{24b6}lice-smith` stands).
    if runs.len() >= 2
        && runs.iter().any(|run| {
            run.chars().any(|c| symbol_letter_fold(c).is_some())
                && run
                    .chars()
                    .all(|c| symbol_letter_fold(c).is_some() || c.is_ascii_digit())
        })
    {
        return true;
    }
    // Symbol letter carrying an alternating tail in
    // one run (`\u{1f130}a1b2`, `\u{24b6}a1b2`,
    // `\u{1f18e}x1y2`): the whitespace spelling stood
    // whole while equals/colon/joined judged, because
    // the single run counted as one segment. The
    // folded spelling (`Aa1b2`) is the alternating
    // credential tail it reads; a symbol letter
    // carrying an ordinary word segment keeps word
    // judgement (`\u{24b6}lice`, `\u{1f130}smith`).
    runs.iter().any(|run| {
        if !run.chars().any(|c| symbol_letter_fold(c).is_some())
            || !run.chars().any(|c| c.is_ascii_alphanumeric())
        {
            return false;
        }
        let folded: Vec<bool> = run
            .chars()
            .filter_map(|c| {
                if symbol_letter_fold(c).is_some() {
                    Some(true)
                } else if c.is_ascii_alphabetic() {
                    Some(true)
                } else if c.is_ascii_digit() {
                    Some(false)
                } else {
                    None
                }
            })
            .collect();
        folded.windows(2).filter(|pair| pair[0] != pair[1]).count() >= 2
    })
}

/// Symbol-segment glyph: a non-ASCII symbol that
/// carries a segment identity of its own --
/// letterlike symbols (`\u{2100}`, `\u{2102}`,
/// `\u{2103}`), dingbat enclosed digits
/// (`\u{2776}`..`\u{277f}`), enclosed/squared
/// spellings, pictographs (`\u{1f520}`), currency
/// and dingbat/geometric symbols, and the
/// Latin-1 symbol spellings (`\u{a9}`, `\u{ae}`,
/// `\u{b0}`, `\u{b6}`, `\u{a7}`, `\u{2020}`) --
/// judged by property, not by adding the
/// letterlike and dingbat blocks to the enclosed
/// range list: enumerating enclosed blocks stood
/// every letterlike/dingbat neighbour whole in
/// every form while the circled spelling judged.
/// Ordinary punctuation lookalikes folding to
/// ASCII punctuation (`\u{2014}`, `\u{2018}`,
/// `\u{ab}`) are separator/prose material, not
/// symbol segments, and script letters are word
/// material (see `symbol_segment_run`).
fn symbol_segment_glyph(c: char) -> bool {
    !c.is_ascii()
        && !c.is_whitespace()
        && !c.is_control()
        && !crate::is_identity_format_char(c)
        && (is_symbol_glyph(c)
            || symbol_letter_fold(c).is_some()
            // Non-ASCII alphanumeric symbol / modifier /
            // math spelling (`\u{aa}`, `\u{bc}`,
            // `\u{2071}`, `\u{2080}`, `\u{2b0}`,
            // `\u{1d2c}`, `\u{1d6a8}`, `\u{16fe0}`):
            // the joiner property already classifies
            // these as symbol spellings, not script
            // material, so segment identity is judged
            // by position for them exactly like the
            // non-alphanumeric glyphs. Gating on
            // `!is_alphanumeric` stood every ordinal /
            // fraction / superscript / subscript /
            // modifier / math-letter head whole in
            // every form (`\u{aa}-x`, `hunter-\u{aa}`,
            // whitespace `\u{aa}a1b2`) while the
            // letterlike spelling judged. Ordinary
            // script letters are not joiner spellings
            // and keep script-word judgement.
            || (c.is_alphanumeric() && unicode_joiner(c).is_some())
            || (!c.is_alphanumeric()
                && !c.is_alphabetic()
                && !crabby_redact::fold_char(c).is_ascii_alphanumeric()
                && !crabby_redact::fold_char(c).is_ascii_punctuation()))
}

/// Symbol run carrying a segment identity: a run
/// of symbol glyphs is a non-ordinary segment,
/// unless it is an ordinary script word spelled
/// in a script whose block sits inside the symbol
/// ranges (Coptic/Glagolitic words): a word-length
/// alphabetic run whose letters carry case pairs
/// is script word material, while letterlike
/// spellings (`\u{2102}\u{210d}\u{2115}`) have no
/// case pair and are symbol segments however
/// they spell.
fn symbol_segment_run(run: &[char]) -> bool {
    if run.is_empty() || !run.iter().all(|c| symbol_segment_glyph(*c)) {
        return false;
    }
    let script_word = run.len() >= 3
        && run.iter().all(|c| c.is_alphabetic())
        && run.iter().any(|c| {
            c.to_lowercase().next().is_some_and(|lower| lower != *c)
                || c.to_uppercase().next().is_some_and(|upper| upper != *c)
        })
        && run.iter().all(|c| unicode_joiner(*c).is_none())
        && ordinary_script_word(&run.iter().collect::<String>());
    !script_word
}

/// Segmented value carrying a symbol segment
/// (`\u{2100}-x`, `\u{2776}-x`, `hunter-\u{2776}`,
/// `hunter-\u{2100}`, `\u{2776}a1b2`,
/// `\u{2100}a1b2`): the symbol spelling is a
/// segment of the value, judged by segment
/// position generatively -- a symbol run bounded
/// by a separator at the head or tail, digit
/// residue included (`\u{2100}1-x`), or a symbol
/// head carrying a short/alternating tail --
/// exactly like the enclosed spelling
/// (`\u{24b6}-x`, `hunter-\u{24b6}`) and the
/// ASCII spelling (`ABC-x`). Reading the symbol
/// as a separator split the value into an
/// ordinary core and stood it whole in every
/// form, whitespace included. A symbol prefix
/// carrying an ordinary word or a quantity is
/// the ordinary spelling it reads
/// (`\u{2713}done`, `\u{1f600}happy`,
/// `\u{20ac}100`, `\u{2116}5` stand), a symbol
/// separator between segments keeps separator
/// judgement (`hunter\u{2200}x`, `alice\u{2200}smith`),
/// and a standalone symbol spelling keeps generic
/// judgement.
fn symbol_segment_value(decoded: &str) -> bool {
    let chars: Vec<char> = decoded.chars().collect();
    if chars.len() < 2 || chars.len() > 64 {
        return false;
    }
    let separator = |c: char| {
        !c.is_alphanumeric()
            && !symbol_segment_glyph(c)
            && !c.is_whitespace()
            && !c.is_control()
            && !crate::is_identity_format_char(c)
    };
    // Head symbol segment.
    let head_len = chars
        .iter()
        .take_while(|c| symbol_segment_glyph(**c))
        .count();
    if head_len > 0 && symbol_segment_run(&chars[..head_len]) {
        let rest = &chars[head_len..];
        if !rest.is_empty() {
            if separator(rest[0])
                && rest[1..]
                    .iter()
                    .any(|c| c.is_alphanumeric() || symbol_segment_glyph(*c))
            {
                return true;
            }
            let tail_len = rest
                .iter()
                .take_while(|c| c.is_ascii_alphanumeric())
                .count();
            if tail_len > 0 {
                let tail = &rest[..tail_len];
                let after = &rest[tail_len..];
                if tail.iter().all(|c| c.is_ascii_digit()) {
                    // Digit residue bounded by a
                    // separator (`\u{2100}1-x`) is a
                    // segment; a quantity
                    // (`\u{20ac}100`) stands.
                    if after.first().is_some_and(|c| separator(*c))
                        && after[1..]
                            .iter()
                            .any(|c| c.is_alphanumeric() || symbol_segment_glyph(*c))
                    {
                        return true;
                    }
                } else {
                    let transitions = tail
                        .windows(2)
                        .filter(|pair| {
                            pair[0].is_ascii_alphabetic() != pair[1].is_ascii_alphabetic()
                        })
                        .count();
                    if transitions >= 2 || tail_len <= 2 {
                        return true;
                    }
                }
            }
        }
    }
    // Tail symbol segment, digit residue included
    // (`hunter-\u{2776}`, `hunter-\u{2100}1`,
    // `hunter-1\u{2100}`).
    let mut end = chars.len();
    while end > 0 && chars[end - 1].is_ascii_digit() {
        end -= 1;
    }
    let mut start = end;
    while start > 0 && symbol_segment_glyph(chars[start - 1]) {
        start -= 1;
    }
    if start < end && symbol_segment_run(&chars[start..end]) {
        let mut before = start;
        while before > 0 && chars[before - 1].is_ascii_digit() {
            before -= 1;
        }
        if before > 0
            && separator(chars[before - 1])
            && chars[..before - 1]
                .iter()
                .any(|c| c.is_alphanumeric() || symbol_segment_glyph(*c))
        {
            return true;
        }
    }
    false
}

/// Segmented credential value token, assignment-run
/// prefix included (`\u{24b6}\u{24b7}\u{24b8}-x`,
/// `=\u{24b6}\u{24b7}\u{24b8}-x`): separator-run
/// judgement read the symbol letters as the run and
/// the trailing segment as an ordinary core, so the
/// value stood behind spaced/weak/generic keys
/// while the equals spelling judged it whole.
fn segmented_value_token(token: &str) -> bool {
    // Encoded / leading-separator inner label
    // (`%3ay%3a`, `:y:` behind `colleague: x`): the
    // label spelling stands while its follower
    // judges, exactly like the literal trailing
    // label (`y:`); decoding it to a colon value
    // redacted the label itself while the value
    // behind it stood. A non-ordinary core is the
    // assignment-run value (`%3ahunterx%3a`,
    // `:hunterx` judge).
    if nested_assignment_label_token(token) {
        return false;
    }
    colon_segmented_credential_value(token)
        || segmented_label_credential_value(token)
        || segmented_label_credential_value(
            token.trim_start_matches(|c: char| matches!(c, '=' | ':' | '>' | '<' | '+' | '-')),
        )
}

/// Colon-split alternating tail
/// (`hunter\u{2200}a:1:b:2`, `hunter:a:1:b`): the
/// colon spelling of the separator-split alternating
/// tail. A plain colon assignment is a key label, not
/// a segmented value (`api_key:`, `sealed:unknown`,
/// `example.com:8080` stand), so only the short pure
/// letter/digit segment sequence behind the head
/// judges here; the alternating judgement itself is
/// `split_alternating_tail`'s.
fn colon_split_alternating_value(value: &str) -> bool {
    if !value.contains(':') || value.contains(['=', '@']) {
        return false;
    }
    let runs: Vec<&str> = value
        .split(|c: char| !c.is_alphanumeric())
        .filter(|run| !run.is_empty())
        .collect();
    runs.len() >= 4
        && runs[1..].iter().all(|run| {
            run.chars().count() <= 2
                && (run.chars().all(|c| c.is_alphabetic())
                    || run.chars().all(|c| c.is_ascii_digit()))
        })
        && split_alternating_tail(value)
}

/// Segment behind an ASCII colon separator
/// (`\u{b5}:x`, `\u{3b2}:x`, `\u{952e}:x`,
/// `hunter:\u{b5}`, `\u{2100}:x`) and behind a
/// colon-equals separator run (`\u{2100}:=x`,
/// `\u{2100}=:x`, `\u{b5}:=x`): the colon spelling
/// of the segmented value, judged generatively
/// like the dash spelling (`\u{b5}-x`,
/// `\u{3b2}-smith`, `hunter-\u{b5}`) by normalizing
/// the colon/equals separator run to the dash
/// segment separator and judging that spelling.
/// Judging only the symbol segment behind the
/// colon stood every script/IPA/Latin head whole
/// in every form while the dash spelling judged,
/// and the `=` in the separator run rejected the
/// value before segment judgement at all. A plain
/// colon assignment keeps assignment judgement
/// (`sealed:unknown`, `example.com:8080`,
/// `alice:smith`, `12:30` normalize to ordinary
/// compounds and stand), a trailing colon label
/// is not a segmented value (`api_key:` stands
/// and chains its follower), and the metadata
/// badge stands behind a metadata label
/// (`name=\u{b5}:smith`, `name=\u{2100}:=smith`).
fn colon_segmented_value(value: &str) -> bool {
    if !value.contains(':') || value.contains('@') {
        return false;
    }
    let chars: Vec<char> = value.chars().collect();
    let segment_material = |c: char| c.is_alphanumeric() || symbol_segment_glyph(c);
    let flanked_run = chars.iter().enumerate().any(|(idx, c)| {
        matches!(c, ':' | '=')
            && chars[..idx].iter().any(|prev| segment_material(*prev))
            && chars[idx + 1..].iter().any(|next| segment_material(*next))
    });
    if !flanked_run {
        return false;
    }
    // Plain colon assignment carrying an ordinary
    // value (`city:\u{43f}\u{430}\u{440}\u{438}\u{436}`,
    // `name:\u{430}\u{43b}\u{438}\u{441}\u{430}-\u{441}\u{43c}\u{438}\u{440}\u{43d}\u{43e}\u{432}\u{430}`,
    // `sealed:unknown`, `alice:smith`): an ordinary
    // ASCII label head carrying ordinary word /
    // script-word segments is the assignment it
    // spells, not a segmented credential value.
    // Normalizing it to the dash spelling read the
    // label as one more segment and judged the
    // mixed-script compound whole. A non-ASCII /
    // symbol / short / repeated / label segment on
    // either side is not this shape
    // (`\u{b5}:smith`, `hunter:\u{b5}`,
    // `alice:bb`, `hunter:password` judge).
    let run_start = value.find([':', '=']).unwrap_or(value.len());
    let head = &value[..run_start];
    let tail = value[run_start..].trim_start_matches([':', '=']);
    let plain_assignment = head.len() >= 3
        && head.bytes().all(|b| b.is_ascii_alphabetic())
        && ordinary_word_segment(&head.to_ascii_lowercase())
        && label_segment_normalized(&head.to_ascii_lowercase()).is_none()
        && secret_key_strength(head) != KeyStrength::Strong
        && {
            let runs: Vec<&str> = tail
                .split(|c: char| !c.is_alphanumeric() && !symbol_segment_glyph(c))
                .filter(|run| !run.is_empty())
                .collect();
            !runs.is_empty()
                && runs.iter().all(|run| {
                    let core = run.trim_end_matches(|c: char| c.is_ascii_digit());
                    !core.is_empty()
                        && core.chars().count() >= 3
                        && label_segment_normalized(&core.to_ascii_lowercase()).is_none()
                        && ((core.bytes().all(|b| b.is_ascii_alphabetic())
                            && ordinary_word_segment(&core.to_ascii_lowercase()))
                            || (!core.is_ascii()
                                && core.chars().all(|c| c.is_alphabetic())
                                && ordinary_script_word(core)))
                })
        };
    if plain_assignment {
        return symbol_segment_value(value) || colon_split_alternating_value(value);
    }
    let dashed: String = value
        .chars()
        .map(|c| if matches!(c, ':' | '=') { '-' } else { c })
        .collect();
    segmented_label_credential_value(&dashed)
        // Short-head / equals-run colon spelling
        // (`ab:x`, `hunter=:x`, `hunter==:x`): the
        // dashed spelling is the segmented credential
        // (`ab-x`, `hunter--x` join to the non-ordinary
        // word the bare value judges), exactly like
        // the equals form (`colleague=ab:x` redacts).
        // Judging only label/non-ASCII segments stood
        // the multi-char head whole behind every
        // non-equals generic form. An ordinary
        // compound joins ordinary and stands
        // (`alice:smith`, `ab:smith`, `alice:dark`).
        || segmented_credential_value(&dashed)
        || symbol_segment_value(value)
        || colon_split_alternating_value(value)
}

/// Equals-run colon value (`=:x`, `:=x`, `=:xx`,
/// `=:bbb`, `=:hunterx`): a separator run carrying
/// both assignment spellings and a short /
/// non-ordinary tail segment is the credential
/// value behind a generic label, exactly like the
/// label-head spelling (`hunter=:x`). Judging only
/// the run core (`x`, ordinary alone) stood it
/// whole behind colon-space, whitespace, and
/// joined generic forms while the equals-run
/// spelling judged the repeated/non-ordinary
/// tails. An ordinary word tail is the assignment
/// it spells (`=:smith`, `=:dark`, `=:ab`, `=:aa`
/// stand in every form), and a standalone run
/// spelling keeps assignment judgement (`=:x`
/// alone stands; only value position judges).
fn equals_run_colon_value(value: &str) -> bool {
    let core = value.trim_matches(|c: char| {
        matches!(
            c,
            '"' | '\'' | '`' | '(' | ')' | '[' | ']' | '{' | '}' | '<' | '>' | ',' | ';'
        )
    });
    let run_len = core
        .chars()
        .take_while(|c| matches!(c, '=' | ':'))
        .map(char::len_utf8)
        .sum::<usize>();
    if run_len == 0 || run_len == core.len() {
        return false;
    }
    let run = &core[..run_len];
    // A colon in the run is the segmented spelling
    // (`=:x`, `:=x`, and the value spelling behind
    // an equals label `:xxx` in `colleague=:xxx`);
    // a plain equals run keeps assignment judgement
    // (`=smith` behind a label stands ordinary).
    if !run.contains(':') {
        return false;
    }
    // Trailing sentence punctuation is not value
    // material (`=:x.`, `=:x!`, `=:xx.` judge like
    // `=:x`, `=:xx`); a repeated tail segment is
    // the credential tail at any length past the
    // ordinary pair (`=:xxx`/`=:bbb` judge,
    // `=:aa`/`=:smith` stand).
    // Trailer material is judged by category, not
    // a sentence-punctuation list: a non-ASCII /
    // symbol / modifier letter appended to the tail
    // (`=:x\u{e9}`, `=:x\u{2b0}`, `=:x\u{24b6}`,
    // `=:x\u{b2}`) is the same trailer as `=:x.`,
    // while an ordinary tail carrying it stands
    // (`=:smith\u{e9}`).
    let tail = core[run_len..].trim_end_matches(|c: char| !c.is_ascii_alphanumeric());
    if tail.is_empty() {
        return false;
    }
    let tail_chars: Vec<char> = tail.chars().collect();
    tail_chars.len() == 1
        || (tail_chars.len() >= 3 && tail_chars.iter().all(|c| *c == tail_chars[0]))
        || (tail.chars().all(|c| c.is_alphanumeric()) && !ordinary_value_shape(tail))
}

/// Colon-segmented credential value in value
/// position (`\u{de}\u{fe}:x`, `alice:bb`, `ab:x`,
/// `hunter=:x`, `=:x`, `\u{b5}\u{b5}:smith`,
/// `key:value`): the colon spelling the equals
/// form judges (`colleague=alice:bb` redacts), so
/// every generic form judges it too — colon
/// label, whitespace pair, modifier-colon joiner,
/// and JSON included. Judging the token as a
/// plain/status assignment in its own right
/// (`alice:bb` reads as key `alice` carrying
/// ordinary `bb`) protected it whole behind those
/// forms, while the single-char head spelling
/// (`\u{b5}:x`, symbol-segmented) already judged.
/// A plain colon assignment carrying an ordinary
/// value stands in every form (`alice:smith`,
/// `sealed:unknown`, `city:paris`,
/// `example.com:8080`, `alice:dark`, `alice:ab`,
/// `lang:en`, `12:30`), a trailing colon label
/// stands (`api_key:`), and the standalone
/// assignment spelling stands (`alice:bb` alone
/// is the assignment it spells; only value
/// position judges). A short tail segment is the
/// credential tail whatever head spells it
/// (`alice:b`, `a:x`, `aa:x`, `a1:x`, `1a:x`,
/// `alice:bb`/`bbb`/`bbbb` judge in every form;
/// judging only the head spelling stood the
/// multi-char head whole behind non-equals forms
/// while the single-char symbol head judged).
fn colon_segmented_credential_value(value: &str) -> bool {
    let core = value.trim_matches(|c: char| {
        matches!(
            c,
            '"' | '\'' | '`' | '(' | ')' | '[' | ']' | '{' | '}' | '<' | '>' | ',' | ';'
        )
    });
    if core.is_empty() {
        return false;
    }
    // Length is not judgement: a head segment that
    // fills a bounded window (`β`x127 + `:x` at
    // 256 bytes, `β`x128 + `:x`, `a`x255 + `:x`
    // behind whitespace/joined forms) is the same
    // segmented value as the short spelling. Judge
    // a bounded head+tail candidate generatively
    // instead of standing the whole value past a
    // byte cap, so floods stay bounded and the
    // secret does not stand because its head was
    // long. The candidate keeps the head spelling,
    // the separator run, and the tail spelling.
    if core.len() > 256 {
        let mut head_end = 96usize.min(core.len());
        while head_end > 0 && !core.is_char_boundary(head_end) {
            head_end -= 1;
        }
        let mut tail_start = core.len().saturating_sub(96);
        while tail_start < core.len() && !core.is_char_boundary(tail_start) {
            tail_start += 1;
        }
        if tail_start <= head_end {
            return false;
        }
        let candidate = format!("{}{}", &core[..head_end], &core[tail_start..]);
        return colon_segmented_credential_value(&candidate);
    }
    // Encoded spelling judges like the literal
    // spelling in every form, decoded generatively
    // before any judgement: encoded equals-run
    // (`%3d%3ax`, `%3a%3dx`, `%253d%253ax`, entity
    // `&#61;&#58;x`) stood behind equals/joined
    // forms while the colon-space spelling judged,
    // because only the literal run was judged and
    // the decoded colon value was then read as an
    // ordinary assignment. An ordinary encoded
    // tail stands (`%3d%3asmith`).
    let mut decoded: std::borrow::Cow<'_, str> = std::borrow::Cow::Borrowed(core);
    for _ in 0..3 {
        if !decoded.contains(['%', '&', '\\']) {
            break;
        }
        let next = decode_key_escapes(&percent_decode_key(&decoded));
        if next == *decoded {
            break;
        }
        decoded = std::borrow::Cow::Owned(next);
    }
    // Trailing punctuation / separator material is
    // not part of the value segment, judged by
    // category in the shared judgement, not by a
    // finite trim list: the listed sentence
    // spellings (`=:x.`, `=:x!`, `alice:bb.`) judged
    // while every unlisted neighbour (`=:x#`,
    // `=:x$`, `=:x@`, `=:x\u{2026}`,
    // `=:x\u{3002}`, `alice:bb@`,
    // `hunter=:x@`) stood whole in every form. A
    // trailing alphanumeric-category trailer is the
    // same material (`alice:bb\u{e9}`,
    // `alice:bb\u{24b6}`, `alice:bb\u{b2}`,
    // `alice:bb\u{ff21}`, `=:x\u{e9}`,
    // `hunter=:x\u{24b6}` stood whole while the
    // ASCII trailer `alice:bbx` judged): the tail
    // judgement behind it was ASCII-shaped, so a
    // non-ASCII / symbol / modifier letter appended
    // to the tail exempted the whole value. Judge
    // the trailer-trimmed spelling alongside the
    // original: trimming alone would eat a trailing
    // symbol segment (`hunter:\u{2605}` keeps its
    // segment judgement below), and an ordinary
    // trimmed spelling stands (`=:smith#`,
    // `alice:smith#`, `alice:smith\u{e9}`).
    let trimmed = decoded.trim_end_matches(|c: char| !c.is_ascii_alphanumeric());
    if trimmed.len() < decoded.len()
        && !trimmed.is_empty()
        && colon_segmented_credential_value(trimmed)
    {
        return true;
    }
    let decoded: &str = &decoded;
    if decoded.is_empty() {
        return false;
    }
    if equals_run_colon_value(&decoded) {
        return true;
    }
    // `@`-bearing colon value (`alice@host:x`,
    // `Þþ@host:x`, `hunter@host=:x`, `a@b:bb`):
    // the identity spelling does not exempt the
    // colon segment behind it. Judge the head and
    // tail segments generatively like the plain
    // colon spelling (`alice:x`, `Þþ:smith`,
    // `hunter=:x`, `a:bb`); an ordinary identity
    // tail stands (`alice@host:smith`), and a
    // dotted host carrying a numeric port keeps
    // authority judgement (`alice@example.com:8080`).
    if let Some(at) = decoded.rfind('@') {
        let head = &decoded[..at];
        let rest = &decoded[at + 1..];
        if let Some(run_start) = rest.find([':', '=']) {
            let host = &rest[..run_start];
            let run_end = rest[run_start..]
                .find(|c: char| !matches!(c, ':' | '='))
                .map_or(rest.len(), |pos| run_start + pos);
            let run = &rest[run_start..run_end];
            let tail = &rest[run_end..];
            if host.contains('.') && !tail.is_empty() && tail.bytes().all(|b| b.is_ascii_digit()) {
                return false;
            }
            if !head.is_empty() && !tail.is_empty() {
                let candidate = format!("{head}{run}{tail}");
                if colon_segmented_credential_value(&candidate) {
                    return true;
                }
            }
        }
    }
    if decoded.contains(':')
        && colon_segmented_value(&decoded)
        && generic_assignment_value(&decoded)
    {
        return true;
    }
    // Short-tail colon segment (`alice:b`, `a:x`,
    // `aa:x`, `a1:x`, `1a:x`, `alice:bb`/`bbb`):
    // a one-char or repeated tail segment behind a
    // colon separator is the credential tail in
    // value position, whatever head segment spells
    // it — multi-char, digit-bearing, and ordinary
    // heads included. An ordinary tail segment
    // stands (`alice:dark`, `alice:ab`, `ab:cd`,
    // `lang:en`, `12:30`, `example.com:8080`), and
    // an alternating letter/digit head and tail
    // (`a1:b2`, `x1:y2`) is the same segmented
    // credential spelling.
    if let Some(run_start) = decoded.find([':', '=']) {
        let head = &decoded[..run_start];
        let tail = decoded[run_start..].trim_start_matches([':', '=']);
        // A labelled hash keeps hash judgement
        // (`sha256:<64 hex>`), repeated hex tail
        // included.
        if plain_labelled_hash(decoded) {
            return false;
        }
        let segment = |text: &str| {
            !text.is_empty()
                && text.chars().all(|c| {
                    c.is_alphanumeric() || symbol_segment_glyph(c) || matches!(c, '_' | '@' | '.')
                })
        };
        if segment(head) && segment(tail) {
            let tail_chars: Vec<char> = tail.chars().collect();
            // Short alternating segments only: a
            // labelled hash (`sha256:<hex>`) keeps
            // hash judgement.
            let alternating = |text: &str| {
                text.chars().count() <= 4
                    && text.chars().any(|c| c.is_alphabetic())
                    && text.chars().any(|c| c.is_ascii_digit())
            };
            if tail_chars.len() == 1
                || (tail_chars.len() >= 2 && tail_chars.iter().all(|c| *c == tail_chars[0]))
                || (alternating(head) && alternating(tail))
            {
                return true;
            }
        }
    }
    // Joined generic label carrying the colon
    // value (`colleague==:x`, `colleague~alice:bb`,
    // `colleague\u{2f8}hunter=:x`, and the quote /
    // backslash / slash / `@` spellings
    // `colleague"alice:bb`, `colleague\alice:bb`,
    // `colleague/alice:bb`, `colleague@alice:bb`):
    // the suffix behind the first separator is the
    // credential value, judged generatively over
    // separator spellings, exactly like the plain
    // value behind the same separators
    // (`colleague"hunterx` redacts). The form-space
    // `+` spelling keeps the documented
    // joined-identifier design
    // (`colleague+alice:bb` stands), host/path
    // structure keeps label judgement
    // (`example.com/alice:bb`, `/home/alice:bb`),
    // and an authority suffix keeps URL judgement
    // (`https://example.com:8080`).
    let mut scan = 0usize;
    while scan < decoded.len() {
        match separator_at(&decoded, scan) {
            Some((sep_len, Some(sep))) if !matches!(sep, ' ' | '+') => {
                let before = &decoded[..scan];
                let suffix = &decoded[scan + sep_len..];
                let path_context = matches!(sep, '/' | '\\')
                    && (before.is_empty() || before.contains(['.', '/', '\\', '@']));
                return !path_context
                    && !suffix.starts_with('/')
                    && suffix.contains([':', '%', '&', '\\'])
                    && generic_assignment_key(before)
                    && colon_segmented_credential_value(suffix);
            }
            Some((sep_len, _)) => scan += sep_len,
            None => scan += decoded[scan..].chars().next().map_or(1, char::len_utf8),
        }
    }
    false
}

fn segmented_label_credential_value_uncached(value: &str) -> bool {
    // Trailing alphanumeric-category trailer
    // (`alice:bb\u{e9}`, `=:x\u{24b6}`): judge the
    // trailer-trimmed spelling alongside the
    // original, exactly like the shared colon
    // judgement, so a non-ASCII / symbol / modifier
    // letter appended to the tail does not exempt
    // the segmented value in the paths that judge
    // this spelling directly. An ordinary trimmed
    // spelling stands (`alice:smith\u{e9}`).
    // Only alphanumeric-category trailer material
    // trims here: an assignment separator is label
    // structure, not a trailer (`api_key:` trimmed
    // to `api_key` read the label itself as the
    // segmented value and redacted it whole behind
    // a generic label, breaking its follower chain).
    let trimmed = value.trim_end_matches(|c: char| {
        !c.is_ascii_alphanumeric()
            && (c.is_alphanumeric()
                || symbol_segment_glyph(c)
                || is_modifier_letter(c)
                || combining_mark_like(c))
    });
    if trimmed.len() < value.len()
        && !trimmed.is_empty()
        && segmented_label_credential_value(trimmed)
    {
        return true;
    }
    // An assignment spelling is a key label, not a
    // segmented value (`"api_key":` stands as the
    // label and chains its follower; eating it as
    // the value stood the follower whole). The
    // colon-like segment separator inside a value
    // (`hunter˸x`, `hunterꓽx`, `hunter：x`) is not
    // an assignment spelling.
    if value.is_empty() || value.len() > 256 || value.contains('@') {
        return false;
    }
    if percent_hex_segmented_value(value) {
        return true;
    }
    if value.contains(':') {
        return colon_segmented_value(value);
    }
    if value.contains('=') {
        return false;
    }
    let mut decoded = value.to_string();
    for _ in 0..3 {
        if !decoded.contains(['%', '&', '\\']) {
            break;
        }
        let next = decode_key_escapes(&percent_decode_key(&decoded));
        if next == decoded {
            break;
        }
        decoded = next;
    }
    if decoded.contains('@') {
        return false;
    }
    if decoded.contains(':') {
        // Encoded colon / colon-equals spelling
        // (`\u{b5}%3ax`, `\u{2100}%3a%3dx`) judges
        // like the literal colon spelling.
        return colon_segmented_value(&decoded);
    }
    if decoded.contains('=') {
        return false;
    }
    if symbol_segment_value(&decoded) {
        return true;
    }
    // Segment runs split on every separator class:
    // punctuation, modifier letters (`hunterꓽx`),
    // colon-like spellings (`hunter˸x`, `hunter：x`),
    // math/symbol spellings (`hunter\u{2200}x`), and a
    // script letter at a script boundary
    // (`hunterⵍx`, homoglyph `hunterкx`,
    // `охотникⵍx`, `键值ⵍx`) are segment separators
    // inside the value exactly like the label-side
    // joiners; judging only ASCII punctuation, or
    // only an ASCII predecessor, stood those
    // spellings whole behind joined generic forms
    // while the equals spelling judged them. A
    // same-script word run keeps its letters
    // (`охотник-x`, `ключ`, `éclair`): the boundary
    // letter there is the same script as its run,
    // not a joiner spelling between scripts.
    let chars: Vec<char> = decoded.chars().collect();
    let mut runs: Vec<String> = Vec::new();
    let mut cur = String::new();
    for (idx, c) in chars.iter().enumerate() {
        let script_boundary = c.is_alphabetic()
            && !crabby_redact::fold_char(*c).is_ascii_alphanumeric()
            && idx > 0
            && chars[idx - 1].is_alphanumeric()
            && (chars[idx - 1].is_ascii_alphanumeric()
                || script_class(chars[idx - 1]) != script_class(*c))
            && chars
                .get(idx + 1)
                .is_some_and(|next| crabby_redact::fold_char(*next).is_ascii_alphanumeric());
        let separator = (!c.is_alphanumeric() && symbol_letter_fold(*c).is_none())
            || is_modifier_letter(*c)
            || script_boundary
            || (unicode_joiner(*c).is_some()
                && symbol_letter_fold(*c).is_none()
                && !crabby_redact::fold_char(*c).is_ascii_alphanumeric());
        if separator {
            if !cur.is_empty() {
                runs.push(std::mem::take(&mut cur));
            }
        } else {
            cur.push(*c);
        }
    }
    if !cur.is_empty() {
        runs.push(cur);
    }
    if runs.is_empty() || runs.len() > 8 {
        return false;
    }
    if runs.iter().map(|run| run.chars().count()).sum::<usize>() > 64 {
        return false;
    }
    let mut label = false;
    let mut ordinary = false;
    let mut nonascii = false;
    let mut nonordinary_nonascii = false;
    // Credential tail segment (`hunter\u{2200}xx`,
    // `hunter-xxxxx`, `键值ⵍxxxxx`, `hunter\u{2200}xx1`):
    // a repeated-letter / non-word-shape tail does
    // not become ordinary by repetition or length.
    // Judging only ordinary segments exempted the
    // whole segmented value at certain tail lengths
    // (`hunter\u{2200}x`/`xxx`/`xxxx` redacted joined,
    // `xx`/`xxxxx`/`xxxxxxxx` stood), while the
    // equals spelling judged every tail.
    let mut credential_tail = split_alternating_tail(&decoded) || folded_symbol_segment(&runs);
    // Digit tail behind one segment
    // (`hunter\u{2200}12345678`, `键值ⵍ12345678`): the
    // word+digit credential spelling, judged by the
    // same ordinary-digit bound as the bare spelling
    // (`hunter2`/`alice-12345678` judge, `paris-2`
    // stands); a multi-segment name carrying an
    // index (`alice-smith-1`, `us-east-1`) stands.
    let mut digit_tail = false;
    let mut scripts: Vec<u32> = Vec::new();
    let mut segment_count = 0usize;
    for (idx, run) in runs.iter().enumerate() {
        // Digit residue on a segment spelling is the
        // same segment (`hunter-password2`,
        // `hunter2-password`).
        let core = run.trim_end_matches(|c: char| c.is_ascii_digit());
        if core.is_empty() {
            segment_count += 1;
            if idx == 1 && runs.len() == 2 {
                let head_chars = runs[0].chars().count();
                digit_tail = run.len() > 5 || head_chars > 5;
            }
            continue;
        }
        if !core
            .chars()
            .all(|c| c.is_alphanumeric() || symbol_letter_fold(c).is_some())
        {
            return false;
        }
        let folded: String = core
            .chars()
            .map(|c| crabby_redact::fold_char(c).to_ascii_lowercase())
            .collect();
        if folded.bytes().all(|b| b.is_ascii_alphanumeric()) {
            // Alternating letter/digit segment in a
            // segmented value (`hunter\u{2200}a1b2`,
            // `hunter\u{2200}x1y2`, `a1b2\u{2200}hunter`,
            // `hunter\u{2200}a1b`): two or more
            // letter/digit transitions is the
            // credential tail shape the equals spelling
            // judges, whatever symbol separator joins
            // it. Expanding it to its ordinary letter
            // segments (`a`/`b`) exempted the whole
            // value behind joined generic forms while
            // equals/colon/whitespace redacted. A
            // single-transition config tail is the
            // ordinary digit spelling it reads
            // (`hunter-abc123`, `hunter-ab12`,
            // `hunter\u{2200}sha256`, `hunter\u{2200}2fa`,
            // `us-central1-a` stand in every form), and
            // a standalone alternating spelling keeps
            // generic judgement (`colleague=a1b2`
            // stands; only a segmented value judges).
            let alternating = runs.len() >= 2
                && folded
                    .bytes()
                    .zip(folded.bytes().skip(1))
                    .filter(|(a, b)| a.is_ascii_alphabetic() != b.is_ascii_alphabetic())
                    .count()
                    >= 2;
            if alternating {
                credential_tail = true;
            }
            // Plural/camel/concatenated label segment
            // (`hunter-passwords`, `hunterPassword`,
            // `hunterpassword`, `myPasswords`) expands
            // to the same label+ordinary segments as
            // the separator spelling.
            let Some(expanded) = expand_label_value_segment(core) else {
                // Non-word-shape ASCII segment is a
                // credential tail, not an exemption
                // (`hunter-xxxxx`, `hunter\u{2200}xx`,
                // `键值ⵍxxxxx`, `hunterx-password`): the
                // segmented value judges whole behind
                // every generic form exactly like the
                // equals spelling. A natural-word-shape
                // segment with no label/ordinary
                // expansion keeps generic judgement.
                if ordinary_word_shape(core) && !alternating {
                    return false;
                }
                credential_tail = true;
                segment_count += 1;
                if !scripts.contains(&1) {
                    scripts.push(1);
                }
                continue;
            };
            // Repeated-letter tail segment (`hunter-aa`,
            // `hunter\u{2200}yy`, `hunter\u{2200}zz1`) is a
            // credential tail whatever vowel/consonant
            // it repeats: ordinary word shape alone
            // exempted it at length two while the
            // longer repeated tail judged.
            if idx > 0
                && core.len() >= 2
                && core
                    .chars()
                    .all(|c| c.to_ascii_lowercase() == core.chars().next().unwrap_or(' '))
            {
                credential_tail = true;
            }
            segment_count += expanded.len();
            for segment in &expanded {
                if label_segment_normalized(segment).is_some() {
                    label = true;
                } else {
                    ordinary = true;
                }
            }
            if !scripts.contains(&1) {
                scripts.push(1);
            }
        } else {
            segment_count += 1;
            nonascii = true;
            let class = script_class(core.chars().next().unwrap_or(' '));
            if !scripts.contains(&class) {
                scripts.push(class);
            }
            if ordinary_script_word(core) {
                ordinary = true;
            } else {
                nonordinary_nonascii = true;
            }
            // Short Latin segment spelled with
            // letters the fold does not reach
            // (`\u{de}-x`, `\u{fe}-x`, `hunter-\u{de}`,
            // `\u{100}-x`, `\u{14b}-x`, `\u{192}-x`,
            // `\u{de}\u{fe}-x`): the Latin script
            // class conflates it with the ASCII
            // segment beside it, so mixed-script
            // judgement never fired and thorn was
            // the only Latin-1 head standing whole
            // in every form while `\u{e9}-x` and
            // every script head judged. A short
            // non-folding Latin segment bounded by
            // a separator is a non-ordinary segment
            // like every other script's short
            // segment; a Latin word segment keeps
            // word judgement (`\u{100}lice-smith`,
            // `\u{fe}ing-smith` stand).
            if class == 1 && core.chars().count() <= 2 && runs.len() >= 2 {
                nonordinary_nonascii = true;
            }
        }
    }
    if (credential_tail || digit_tail) && (ordinary || label || nonascii) {
        return true;
    }
    if segment_count < 2 {
        return false;
    }
    if label && ordinary {
        return true;
    }
    // Non-ASCII segment judgement is
    // script-generative: a mixed-script segmented
    // spelling, or a non-word segment in its own
    // script, is the non-ordinary joined spelling
    // the equals form judges; a same-script
    // ordinary compound stands.
    nonascii && ordinary && (scripts.len() >= 2 || nonordinary_nonascii)
}

/// Segmented credential spelling carrying a symbol /
/// modifier / script-boundary segment separator
/// (`hunter\u{2200}x`, `colleague\u{2f8}hunter\u{2200}x`,
/// `охотникⵍx`, `键值ⵍx`): the symbol spelling is a
/// segment separator inside the value, judged by
/// category (math/symbol blocks, modifier letters,
/// a script letter between scripts), not by a finite
/// separator list. Reading it as an assignment
/// separator instead split the value into an
/// ordinary head and tail (`hunter` / `x`) and
/// protected or status-stood the whole token, while
/// the equals spelling judged the segmented value
/// (`colleague=hunter\u{2200}x` redacted,
/// `colleague\u{2f8}hunter\u{2200}x` stood). An ordinary
/// compound behind the same separator stands
/// (`name\u{2f8}alice-smith`, `alice\u{2200}smith` join
/// ordinary), and a literal assignment spelling
/// keeps ordinary/status judgement (`city=paris`,
/// `sealed:unknown`).
fn symbol_segmented_credential_token(token: &str) -> bool {
    if token.is_empty() || token.len() > 256 {
        return false;
    }
    // Percent spelling carrying a symbol segment
    // separator (`hunter%a1\u{2200}b2`,
    // `colleague\u{2f8}hunter%a1\u{2200}b2`): decoding
    // first ate the percent tail as a Latin-1 byte
    // (`hunter\u{a1}\u{2200}b2` reads as an ordinary
    // compound), so the token was protected as an
    // ordinary assignment behind colon/whitespace/
    // joined forms while equals judged. Judge the
    // original spelling's value suffixes too; an
    // ordinary compound (`alice\u{2200}smith`,
    // `hunter%a1-smith`) judges in neither spelling.
    if token.chars().any(|c| {
        is_symbol_glyph(c)
            || symbol_segment_glyph(c)
            || symbol_letter_fold(c).is_some()
            || is_modifier_letter(c)
            || combining_mark_like(c)
            || (!c.is_ascii() && !c.is_alphanumeric() && !c.is_whitespace())
    }) {
        let mut starts: Vec<usize> = vec![0];
        for (idx, c) in token.char_indices() {
            if !c.is_alphanumeric() && starts.len() < 16 {
                starts.push(idx + c.len_utf8());
            }
        }
        if starts.iter().any(|start| {
            let candidate = &token[*start..];
            !candidate.is_empty()
                && (segmented_label_credential_value(candidate)
                    || segmented_joined_credential_value(candidate))
                && !key_segments(candidate)
                    .first()
                    .is_some_and(|seg| label_segment_normalized(seg).is_some())
        }) {
            return true;
        }
    }
    let mut decoded = token.to_string();
    for _ in 0..3 {
        if !decoded.contains(['%', '&', '\\']) {
            break;
        }
        let next = decode_key_escapes(&percent_decode_key(&decoded));
        if next == decoded {
            break;
        }
        decoded = next;
    }
    // The segmented spelling may be the value behind
    // a generic label (`colleague\u{2f8}hunter\u{2200}12345678`,
    // `colleague=键值ⵍxxxxx`, `colleague=ኀለሐⵍx`), not
    // only the whole token: judging the whole token
    // alone read the label as one more ordinary
    // segment and the digit/repeated tail exempted
    // it, so the token stood as a status/ordinary
    // assignment (`hunter\u{2200}12345678` split at the
    // symbol as an assignment separator carrying a
    // numeric status tail) while the equals spelling
    // judged the value. Judge the whole token and
    // each value suffix behind a separator spelling,
    // bounded; an ordinary compound value
    // (`name\u{2f8}alice-smith`, `alice\u{2200}smith`)
    // judges in neither.
    let mut starts: Vec<usize> = vec![0];
    let decoded_chars: Vec<(usize, char)> = decoded.char_indices().collect();
    for (pos, (idx, c)) in decoded_chars.iter().enumerate() {
        // Separator spellings include modifier-letter
        // and script-boundary joiners (`colleagueꓽ…`,
        // `colleagueⵍ…`), which are alphanumeric
        // material, not punctuation.
        let boundary_joiner = is_modifier_letter(*c)
            || (c.is_alphabetic()
                && !crabby_redact::fold_char(*c).is_ascii_alphanumeric()
                && decoded_chars
                    .get(pos + 1)
                    .is_some_and(|(_, next)| next.is_ascii_alphanumeric()));
        if (!c.is_alphanumeric() || boundary_joiner) && starts.len() < 16 {
            starts.push(idx + c.len_utf8());
        }
    }
    let segmented = starts.iter().any(|start| {
        let candidate = &decoded[*start..];
        if candidate.is_empty() {
            return false;
        }
        let joined = segmented_joined_credential_value(candidate);
        if !joined && !segmented_label_credential_value(candidate) {
            return false;
        }
        // ASCII label-first display spelling
        // (`key\u{205a}value`, `hidden\u{205a}paris`) is
        // the metadata/status label it spells, not a
        // segmented credential value: only the pure
        // segmented spelling (`hunter\u{2200}x`), a label
        // tail (`hunter-password`), or a non-ASCII
        // segment (`охотникⵍx`, `键值ⵍx`) judges here.
        joined
            || candidate
                .chars()
                .any(|c| c.is_alphanumeric() && !c.is_ascii())
            || !key_segments(candidate)
                .first()
                .is_some_and(|seg| label_segment_normalized(seg).is_some())
    });
    if !segmented {
        return false;
    }
    let chars: Vec<char> = decoded.chars().collect();
    chars.iter().enumerate().any(|(idx, c)| {
        is_symbol_glyph(*c)
            // Alphanumeric symbol/modifier/math head
            // (`colleague=\u{aa}-x`, `colleague=\u{2b0}-x`,
            // `colleague=\u{1d6a8}-x`): plain-assignment
            // protection ate the head as a separator
            // run and protected the trailing segment
            // (`x`) whole, while the letterlike head
            // judged. The glyph property, not
            // alphanumeric-ness, is the segment
            // identity.
            || symbol_segment_glyph(*c)
            || symbol_letter_fold(*c).is_some()
            || is_modifier_letter(*c)
            || (!c.is_alphanumeric() && !c.is_whitespace() && !c.is_ascii_punctuation())
            || (c.is_alphabetic()
                && !crabby_redact::fold_char(*c).is_ascii_alphanumeric()
                && idx > 0
                && chars[idx - 1].is_alphanumeric()
                && (chars[idx - 1].is_ascii_alphanumeric()
                    || script_class(chars[idx - 1]) != script_class(*c))
                && chars
                    .get(idx + 1)
                    .is_some_and(|next| next.is_ascii_alphanumeric()))
            // Non-ASCII segment head/tail behind a
            // separator spelling
            // (`colleague\u{2f8}\u{b5}:x`,
            // `colleague\u{2f8}\u{de}-x`,
            // `colleague\u{2f8}hunter:\u{3b2}`): the
            // segmented suffix judged, but no symbol
            // glyph spelled the segment, so the token
            // stood as an ordinary assignment while
            // the equals spelling judged the value.
            || (c.is_alphabetic()
                && !c.is_ascii()
                && !crabby_redact::fold_char(*c).is_ascii_alphanumeric()
                && (idx == 0 || !chars[idx - 1].is_alphanumeric())
                && chars
                    .get(idx + 1)
                    .is_none_or(|next| !next.is_alphanumeric()))
    })
}

fn generic_assignment_value(value: &str) -> bool {
    memo_bool(4, value, || generic_assignment_value_uncached(value))
}

fn generic_assignment_value_uncached(value: &str) -> bool {
    if value.is_empty() {
        return false;
    }
    // Bounded head judgement: a long value segment
    // judges by its head, never by scanning the
    // remaining token at every separator.
    let mut head_end = value.len().min(256);
    while head_end > 0 && !value.is_char_boundary(head_end) {
        head_end -= 1;
    }
    let head = &value[..head_end];
    let segments = key_segments(head);
    // Benign shield prefix (`theme=dark,colleague=…`,
    // `city=paris,state=texas`): an ordinary first
    // segment behind a delimiter is not this
    // assignment's credential; the later key judges
    // on its own scan. Judging the whole tail here
    // read it as a planted marker and stood it whole.
    // The shield needs a later assignment spelling
    // behind the delimiter: a segmented credential
    // (`hunter|x`, `hunter;x`, `hunter|2`) carries the
    // same delimiter with no later key, and judging
    // the delimiter alone stood it whole.
    let later_assignment = head.char_indices().any(|(idx, c)| {
        matches!(c, ',' | ';' | '&' | '|') && {
            let tail = &head[idx + c.len_utf8()..];
            tail.contains(['=', ':'])
                || tail.to_ascii_lowercase().contains("%3d")
                || tail.contains("&#61;")
                || tail.contains("&equals;")
                || tail.contains("\\u003d")
        }
    });
    if segments.first().is_some_and(|seg| weak_ordinary_value(seg))
        && later_assignment
        && segments.len() >= 2
    {
        return false;
    }
    // URL userinfo shape (`user:hunter2@example.com/x`):
    // the foundation judges the password and preserves
    // the host; a generic colon assignment must not
    // consume the authority whole.
    if url_userinfo_value(head) {
        return false;
    }
    if ordinary_value_shape(head) {
        return false;
    }
    if bare_key_chains(head) || is_planted_marker(head) {
        return true;
    }
    if segments
        .iter()
        .all(|seg| seg.is_empty() || seg.bytes().all(|b| b.is_ascii_digit()))
        && !head.chars().any(|c| c.is_alphabetic())
    {
        return false;
    }
    // Plain e-mail identity value stands.
    if plain_email(head.trim_matches(|c: char| matches!(c, '<' | '>' | '"' | '\''))) {
        return false;
    }
    segmented_credential_value(head)
        || segmented_label_credential_value(head)
        || segments
            .iter()
            .any(|seg| !seg.is_empty() && !ordinary_word_segment(seg) && seg.len() >= 4)
        || credential_shaped_value(head)
}

/// Ordinary compound (`sign-up`, `log-in`,
/// `sign_up`, `signup`, `signin`, `check-in`,
/// `follow-up`, `setup`, `third-party`,
/// `user-friendly`, `team-spirited`, `code-review`):
/// ordinary segments joined by hyphen/underscore, or
/// a joined ordinary stem plus particle. Its
/// follower is judged as an assignment value
/// (ordinary prose stands: `sign-up form`,
/// `log-in page`, `third-party tool`,
/// `user-friendly design`; a non-ordinary follower
/// judges: `sign-up hunterx`, `code-review
/// hunterx`), instead of a weak segment inside the
/// compound (`user`, `team`, `login`) eating the
/// prose follower as a key label. A strong segment
/// is not ordinary (`password-up`, `token-in`,
/// `api-key` chain as key labels), and neither is a
/// marker/visibility segment (`hidden-value`,
/// `visible-page` chain).
fn ordinary_particle_compound(token: &str, segments: &[String]) -> bool {
    let segs: Vec<&String> = segments.iter().filter(|seg| !seg.is_empty()).collect();
    if segs.len() >= 2 {
        return (token.contains('-') || token.contains('_'))
            && segs.iter().all(|seg| {
                ordinary_word_segment(seg)
                    && !is_marker_word(seg)
                    && !segment_is_marker_residue(seg)
                    && !is_visibility_word(seg)
            });
    }
    let Some(seg) = segs.first() else {
        return false;
    };
    if is_secret_segment(seg) {
        return false;
    }
    ["up", "in", "out", "off"].iter().any(|particle| {
        seg.strip_suffix(particle)
            .is_some_and(|stem| stem.len() >= 3 && ordinary_word_segment(stem))
    })
}

/// Supplement pass: replace values the foundation would
/// only partially redact. Two shapes:
///  * `key<sep>value` where sep is slash/backslash or a
///    percent-encoded separator and the key segment before
///    it is credential-shaped (`mysid/SECRET`, `api\SECRET`,
///    `theme=dark,mysid/SECRET`, `mysid%252FSECRET`,
///    `https://host/mysid/SECRET`): the value run to the
///    token end is replaced whole (a `/tail` after a secret
///    value is continuation, not a proven path suffix).
///  * bare key / scheme word followed by a value token,
///    with separator tokens (`==`, `:=`, `=>`, `/`, `%3A`)
///    skipped as separators, never consumed as the value
///    (`key SECRET`, `tokenvalue SECRET`, `pass == SECRET`,
///    `mysid / SECRET`, `--mysid SECRET`).
/// Replacements use `placeholder` (proven absent from the
/// input) so the foundation cannot eat a benign tail behind
/// a marker it distrusts; the caller restores `[redacted]`.
/// Linear: one token pass, key candidates tail-bounded.
fn is_placeholder_token(token: &str, placeholder: &str) -> bool {
    // Protected identity placeholder (`examplezxqaaa`):
    // its non-word spelling is our own marker, never a
    // credential follower (`plan sha256:<hash>`,
    // `examplezxq user0@example.com` stand).
    let base = placeholder.strip_suffix("marker").unwrap_or(placeholder);
    token.starts_with(base)
}

fn supplement_redact(text: &str, placeholder: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut redact_next = false;
    let mut key_next = false;
    let mut weak_next = false;
    let mut weak_assign_next = false;
    // Follower behind a redacted value: a compound key
    // (`passwordhidden=`, `passwordField`, `api/foo`)
    // chains its plain follower and then a
    // credential-shaped one; a single weak assignment
    // (`api=`, `admin=`) chains only a credential-shaped
    // follower (`api=hunterx SECRETVALUE` stood while
    // `api=hunterx trail` is prose).
    let mut credential_next = false;
    // Judged-value chain: a redacted value arms
    // follower judgement, and an ordinary identity /
    // assignment intermediate behind it
    // (`colleague=hunterx alice:smith alice:bb`,
    // `x=hunterx user@example.com alice:bb`) must
    // carry that judgement to the colon follower
    // exactly like a plain ordinary intermediate
    // (`colleague=hunterx paris alice:bb` judged),
    // instead of expiring it by intermediate shape.
    let mut judged_chain_next = false;
    let mut follower_chain = 0u8;
    // Bare word token that may spell a structural
    // assignment key (`colleague = hunterx`): only an
    // assignment separator spelling next makes it a
    // key; spaced prose (`colleague page`) stands.
    let mut generic_next = false;
    // Bare marker/visibility word (`hidden true
    // colleague hunterx`): a following status value
    // makes it a status assignment, unlike ordinary
    // prose (`the true story`).
    let mut generic_status_key = false;
    // Colon label awaiting a possible status value
    // (`sealed : true colleague hunterx`): a status
    // value upgrades it to a status assignment, a
    // plain follower stays prose (`colleague :
    // hunterx` stands).
    let mut status_next = false;
    // Bare key label awaiting its value (`password
    // true colleague hunterx`, `hidden:1 password
    // true colleague hunterx`): a status value there
    // is a status assignment, unlike a plain
    // follower behind a redacted compound value
    // (`passwordField=hunterx true` eats `true`).
    let mut bare_key_next = false;
    // Bare pair (`sealed colleague hunterx`,
    // `hidden colleague hunterx`, `sealed unknown
    // colleague hunterx`): a bare word followed by a
    // key candidate judges a non-ordinary third token
    // as the credential, whatever status word spells
    // the first token. A finite bare-status list
    // leaked every neighbour (`sealed`/`hidden`/
    // `masked`/`visible colleague hunterx` stood);
    // ordinary prose thirds stand (`hello world
    // paris`, `the true story`).
    let mut pair_next = false;
    // Key label behind a redacted value (`sealed:zzqx
    // colleague hunterx`): its value judges next token.
    let mut pair_value_next = false;
    let mut quote: Option<char> = None;
    let mut rest = text;
    while !rest.is_empty() {
        let ws_len = rest.len() - rest.trim_start().len();
        out.push_str(&rest[..ws_len]);
        rest = &rest[ws_len..];
        if rest.is_empty() {
            break;
        }
        let tok_len = rest.find(char::is_whitespace).unwrap_or(rest.len());
        let (token, tail) = rest.split_at(tok_len);
        rest = tail;
        let bare_origin = bare_key_next;
        bare_key_next = false;
        if let Some(q) = quote {
            // A separator-only token is never the quoted
            // tail: `pass=< > hunterx` is an assignment
            // run whose credential follows the closing
            // separator, not a quoted value ending at it.
            // It stands, closes the quote if it carries
            // the closing glyph, and chains its follower.
            if separator_only_token(token).0 {
                out.push_str(token);
                if token.contains(q) {
                    quote = None;
                    redact_next = true;
                }
                continue;
            }
            // Continuation of a quoted secret value.
            redact_next = false;
            key_next = false;
            weak_next = false;
            weak_assign_next = false;
            generic_next = false;
            generic_status_key = false;
            status_next = false;
            pair_next = false;
            pair_value_next = false;
            out.push_str(placeholder);
            judged_chain_next = true;
            if token.contains(q) {
                quote = None;
                // One follower judgement: a
                // credential-shaped follower behind a
                // redacted quoted value chains like
                // every other redacted value.
                credential_next = true;
            }
            continue;
        }
        // Nested label in label context (`colleague:
        // x: ~y alice:bb`, `colleague=x: :y hunterx`,
        // `password =y hunterx`): separator class,
        // placement or encoding around the inner
        // label must not consume the outer context or
        // shield its follower, plain or
        // colon-segmented (`x: =y hunterx` stood
        // while `x: =y alice:bb` judged). The label
        // stands and re-arms label judgement for its
        // follower; an ordinary follower still stands
        // (`colleague: x: ~y paris`).
        if (nested_assignment_label_token(token)
            // Joined assignment spelling in a
            // non-literal separator class behind a
            // label (`colleague: x: y\u{2f8}z
            // alice:bb`): the ordinary assignment
            // value stands and re-arms follower
            // judgement exactly like the spaced
            // spelling (`y \u{2f8} z alice:bb`),
            // instead of consuming the label
            // context and shielding the colon
            // follower. Standalone it keeps the
            // plain-assignment judgement
            // (`y\u{2f8}z alice:bb` stands, like
            // `alice:smith alice:bb`).
            || joined_assignment_token(token))
            && (credential_next
                || generic_next
                || status_next
                || pair_next
                || pair_value_next
                || key_next
                || weak_next
                || weak_assign_next
                || redact_next
                // Separator-joined nested label
                // (`~y~z alice:bb`, `:y:z alice:bb`,
                // `y~z hunterx`): the joined
                // spelling re-arms follower
                // judgement exactly like the spaced
                // spelling (`~y ~z alice:bb`),
                // standalone included; an ordinary
                // follower still stands
                // (`~y~z paris`).
                || joined_label_segments(token))
        {
            redact_next = false;
            follower_chain = 0;
            key_next = false;
            weak_next = false;
            weak_assign_next = false;
            pair_next = false;
            pair_value_next = false;
            generic_status_key = false;
            generic_next = true;
            status_next = true;
            credential_next = true;
            out.push_str(token);
            continue;
        }
        if pair_value_next {
            pair_value_next = false;
            if !is_placeholder_token(token, placeholder)
                && !separator_only_token(token).0
                && assignment_run_split(token).is_none()
                && (separator_run_split(token).is_none() || segmented_value_token(token))
                && !status_value(token)
                // Segmented label value
                // (`sealed colleague hunter-password`,
                // `colleague hunter-token`) is the
                // credential, not a bare key label
                // awaiting a follower.
                && (!bare_key_chains(token) || segmented_label_credential_value(token))
                // Marker-first segmented value
                // (`colleague: hidden-hunter`) is the
                // credential in value position, not a
                // planted marker standing whole.
                && (!is_planted_marker(token) || segmented_label_credential_value(token))
                && (generic_assignment_value(token) || credential_shaped_value(token))
            {
                if let Some(q) = unclosed_quote(token) {
                    quote = Some(q);
                }
                generic_next = false;
                generic_status_key = false;
                status_next = false;
                out.push_str(placeholder);
                judged_chain_next = true;
                credential_next = quote.is_none();
                continue;
            }
            // Ordinary pair value: prose, processed below.
        }
        if credential_next {
            credential_next = false;
            // Ordinary identity / assignment
            // intermediate behind a judged value
            // (`colleague=hunterx alice:smith
            // alice:bb`, `x=hunterx theme=dark
            // alice:bb`, protected e-mail spelling
            // `x=hunterx user@example.com alice:bb`):
            // the intermediate stands and re-arms
            // follower judgement exactly like a plain
            // ordinary intermediate
            // (`colleague=hunterx paris alice:bb`
            // judged the colon follower, and
            // `colleague=hunterx alice:smith hunterx`
            // judged the plain follower; only the
            // identity-ordinary intermediate expired
            // the chain). An ordinary follower still
            // stands (`colleague=hunterx alice:smith
            // paris` / `alice:smith`), and the
            // standalone / label spelling keeps its
            // judgement (`alice:smith alice:bb`,
            // `colleague: alice:smith alice:bb`
            // stand: protection keeps those tokens
            // placeholdered, and no judged chain
            // arms here).
            if judged_chain_next
                && !colon_segmented_credential_value(token)
                && (is_placeholder_token(token, placeholder)
                    || plain_ordinary_assignment(token)
                    || status_assignment_token(token))
            {
                generic_next = true;
                status_next = true;
                credential_next = true;
                out.push_str(token);
                continue;
            }
            // Colon-segmented credential value behind
            // a colon label / redacted value
            // (`colleague: alice@host:x`,
            // `colleague: hunter@host=:x`): the whole
            // token is the value, not a bare key label
            // chaining its tail (`alice@host` read as
            // a key and only the identity part
            // redacted, leaving `:x` standing).
            if token.contains([':', '%', '&', '\\', '@'])
                && segmented_value_token(token)
                && !status_value(token)
            {
                generic_next = false;
                generic_status_key = false;
                status_next = false;
                if let Some(q) = unclosed_quote(token) {
                    quote = Some(q);
                }
                out.push_str(placeholder);
                judged_chain_next = true;
                credential_next = quote.is_none();
                continue;
            }
            // Plain non-ordinary follower behind a
            // redacted value is the next credential
            // (`x=hunterx hunterx`, `sealed:zzqx
            // hunterx`), and behind a generic colon
            // label exactly like the equals/whitespace
            // spellings (`colleague: hunterx`,
            // `x: hunterx`, `ключ: hunterx` judge;
            // `colleague: paris`, `warning: ruleset`
            // stand ordinary); an assignment spelling
            // judges on its own scan (`x=hunterx
            // colleague=hunterx` keeps the key label).
            let plain_value_follower = !is_placeholder_token(token, placeholder)
                && !token.contains(['=', ':'])
                && generic_assignment_value(token)
                // Segmented label follower
                // (`colleague: hunter-password`,
                // `x=hunterx hunter-token`) is the
                // credential value, not a bare key
                // label: the label segment must not
                // eat the value position.
                && (!bare_key_chains(token) || segmented_label_credential_value(token))
                // Marker-first segmented value
                // (`colleague: hidden-hunter`) is the
                // credential in value position, not a
                // planted marker standing whole.
                && (!is_planted_marker(token) || segmented_label_credential_value(token));
            if (credential_shaped_value(token) || bare_key_chains(token) || plain_value_follower)
                && !nested_assignment_label_token(token)
            {
                generic_next = false;
                generic_status_key = false;
                status_next = false;
                if bare_key_chains(token)
                    && !segmented_label_credential_value(token)
                    && !credential_shaped_value(token)
                {
                    out.push_str(token);
                    redact_next = true;
                    bare_key_next = true;
                    follower_chain = if compound_key_token(token) || generic_compound_key(token) {
                        2
                    } else {
                        1
                    };
                } else {
                    if let Some(q) = unclosed_quote(token) {
                        quote = Some(q);
                    }
                    out.push_str(placeholder);
                    judged_chain_next = true;
                    credential_next = quote.is_none();
                }
                continue;
            }
            // Ordinary follower is a key label in
            // follower position (`sealed:zzqx colleague
            // hunterx`, `x=hunterx colleague hunterx`):
            // its non-ordinary value chains, whatever
            // shape the redacted flag value spelled.
            // Prose pair stands (`x=hunterx trail
            // file`): the pair value is ordinary.
            if !status_next
                && generic_follower_key(token, placeholder)
                && !nested_assignment_label_token(token)
                && !status_value(token)
            {
                pair_value_next = true;
            }
            // Prose follower: processed normally below.
        }
        if pair_next {
            pair_next = false;
            if !is_placeholder_token(token, placeholder)
                && !separator_only_token(token).0
                && assignment_run_split(token).is_none()
                && (separator_run_split(token).is_none() || segmented_value_token(token))
                && !status_value(token)
                // Segmented label value
                // (`sealed colleague hunter-password`,
                // `colleague hunter-token`) is the
                // credential, not a bare key label
                // awaiting a follower.
                && (!bare_key_chains(token) || segmented_label_credential_value(token))
                // Marker-first segmented value
                // (`colleague: hidden-hunter`) is the
                // credential in value position, not a
                // planted marker standing whole.
                && (!is_planted_marker(token) || segmented_label_credential_value(token))
                && (generic_assignment_value(token) || credential_shaped_value(token))
            {
                if let Some(q) = unclosed_quote(token) {
                    quote = Some(q);
                }
                generic_next = false;
                generic_status_key = false;
                status_next = false;
                out.push_str(placeholder);
                judged_chain_next = true;
                credential_next = quote.is_none();
                continue;
            }
            // Ordinary third token: prose, processed
            // normally below (and may itself pair).
        }
        if weak_assign_next {
            // Value of a spaced weak assignment (`api =
            // hunterx`, `api := hunterx`, `api = = hunterx`):
            // assignment context judges plain values exactly
            // like `api=hunterx`; an ordinary single segment
            // (`api = endpoint`) stands.
            let (sep_only, _assignment) = separator_only_token(token);
            if sep_only {
                // Any separator spelling keeps assignment
                // context (`api = --- hunterx`,
                // `api = \u{2e34} hunterx`): downgrading to
                // spaced-prose judgement leaked the plain
                // value behind every non-assignment run.
                out.push_str(token);
                continue;
            }
            weak_assign_next = false;
            // Structural assignment origin (`colleague =
            // hunterx`): documented ordinary values stand
            // (`colleague = endpoint`); a listed weak key
            // keeps its stricter plain-value judgement.
            let generic_origin = generic_next;
            generic_next = false;
            if segmented_value_token(token) && !status_value(token) {
                // Segmented credential value behind a
                // spaced assignment (`colleague =
                // \u{24b6}\u{24b7}\u{24b8}-x`): symbol letters
                // are value material, not a separator
                // run carrying an ordinary core.
                weak_assign_next = false;
                if let Some(q) = unclosed_quote(token) {
                    quote = Some(q);
                }
                out.push_str(placeholder);
                judged_chain_next = true;
                credential_next = quote.is_none();
                // A joined segmented value in label
                // position (`colleague = ::1 alice:bb`)
                // re-arms generic follower judgement
                // exactly like the spaced nested label:
                // credential-next alone reads the plain
                // follower but not the colon follower,
                // and an ordinary follower stands.
                if joined_follower_rearm(token, true) {
                    generic_next = true;
                    status_next = true;
                }
                continue;
            }
            if let Some((prefix, core)) = assignment_run_split(token) {
                if status_value(core) {
                    // Spaced status assignment (`sealed
                    // =true colleague hunterx`): the
                    // follower is judged in key position.
                    out.push_str(token);
                    key_next = true;
                } else if (generic_origin && !generic_assignment_value(core))
                    || (!generic_origin
                        && weak_ordinary_value(core)
                        && !credential_shaped_value(core))
                {
                    // Ordinary spaced-assignment value
                    // must not shield a following
                    // credential (`city = paris
                    // hunterx`); prose followers stand
                    // through the credential-next pair
                    // judgement (`city = paris trail
                    // file`).
                    credential_next = true;
                    out.push_str(token);
                } else {
                    out.push_str(prefix);
                    out.push_str(placeholder);
                    judged_chain_next = true;
                    redact_next = assignment_run_count(prefix) >= 2;
                    credential_next = !redact_next;
                    follower_chain = if redact_next { 2 } else { 0 };
                }
                continue;
            }
            if let Some((prefix, core)) = separator_run_split(token) {
                if status_value(core) {
                    out.push_str(token);
                    key_next = true;
                } else if (generic_origin && !generic_assignment_value(core))
                    || (!generic_origin
                        && weak_ordinary_value(core)
                        && !credential_shaped_value(core))
                {
                    credential_next = true;
                    out.push_str(token);
                } else {
                    if let Some(q) = unclosed_quote(token) {
                        quote = Some(q);
                    }
                    out.push_str(prefix);
                    out.push_str(placeholder);
                    judged_chain_next = true;
                    redact_next = assignment_run_count(prefix) >= 2;
                    credential_next = !redact_next;
                    follower_chain = if redact_next { 2 } else { 0 };
                }
                continue;
            }
            if let Some(q) = quoted_credential_token(token) {
                quote = Some(q);
                out.push_str(placeholder);
                judged_chain_next = true;
                continue;
            }
            if (bare_key_chains(token) && !segmented_label_credential_value(token))
                || is_planted_marker(token)
            {
                out.push_str(token);
                redact_next = true;
                bare_key_next = true;
                follower_chain = if compound_key_token(token) || generic_compound_key(token) {
                    2
                } else {
                    1
                };
                continue;
            }
            if status_value(token) {
                // Spaced status assignment (`sealed = 1
                // colleague hunterx`, `api = true
                // colleague hunterx`, `x = 1 colleague
                // hunterx`): any key spelling, follower
                // in key position.
                out.push_str(token);
                key_next = true;
                continue;
            }
            if (generic_origin && !generic_assignment_value(token))
                || (!generic_origin
                    && weak_ordinary_value(token)
                    && !credential_shaped_value(token))
            {
                // Ordinary value (`city = paris`,
                // `sign-up form`) stands, but must not
                // shield a following credential
                // (`city = paris hunterx`, `sign-up
                // form hunterx`); prose followers stand
                // (`city = paris trail file`).
                credential_next = true;
                out.push_str(token);
                continue;
            }
            if let Some(q) = unclosed_quote(token) {
                quote = Some(q);
            }
            out.push_str(placeholder);
            judged_chain_next = true;
            credential_next = true;
            continue;
        }
        if generic_next {
            // Structural spaced separator (`colleague =
            // hunterx`, `colleague := hunterx`,
            // `colleague ... hunterx`, `colleague ///
            // hunterx`, `colleague --- hunterx`,
            // `colleague ⸴ hunterx`, `colleague ➜
            // hunterx`, `colleague &rarr; hunterx`,
            // `x ... hunterx`, `ключ --- hunterx`): any
            // separator spelling between a structural
            // key candidate and its value is assignment
            // context, exactly like the weak spelling
            // (`api ... hunterx`). Judging only
            // assignment spellings leaked the plain
            // value behind every other separator run.
            // Ordinary values still stand (`colleague -
            // paris`, `hello - world`, `hello ...
            // world`); spaced prose with no separator
            // (`colleague page`) stands.
            let (sep_only, _assignment) = separator_only_token(token);
            if sep_only {
                // A spaced colon spelling is assignment
                // context exactly like a spaced equals
                // (`colleague : hunterx` judges,
                // `colleague : paris` and
                // `warning : ruleset` stand ordinary,
                // `sealed : unknown colleague hunterx`
                // chains through the status value). The
                // joined colon label judges the same
                // (`colleague: hunterx`); only an
                // ordinary value is a prose heading
                // (`colleague: paris`).
                weak_assign_next = true;
                out.push_str(token);
                continue;
            }
            if status_next && status_value(token) {
                status_next = false;
                credential_next = false;
                generic_next = false;
                generic_status_key = false;
                out.push_str(token);
                key_next = true;
                continue;
            }
            // Joined colon label (`colleague: paris`)
            // is a prose heading only for an ordinary
            // value, already judged by the
            // credential-next plain-value judgement
            // above; the whitespace-pair judgement
            // below is for a bare word, not a label.
            let colon_label = status_next;
            status_next = false;
            // Nested label behind a colon label
            // (`colleague: x: alice:bb`,
            // `colleague: alice: alice:bb`,
            // `colleague: x= alice:bb`,
            // `colleague: x : alice:bb`): the inner
            // label spelling does not consume the
            // outer label context, so the value
            // behind it judges exactly like the
            // single-label spelling (`x: alice:bb`
            // redacts). An ordinary nested value
            // still stands (`colleague: name: alice`,
            // `colleague: key: value`).
            if colon_label {
                // Separator material around the label
                // core in any placement (`x:`, `x=`,
                // `:y:`, `=y=`): the spaced nested
                // spelling (`colleague: x :y: alice:bb`)
                // is the same inner label as
                // `x : y:`, and must neither consume
                // the outer context nor redact as a
                // segmented value itself.
                let core = token.trim_matches(|c: char| !c.is_alphanumeric());
                // A label trails its separator
                // (`x:`, `:y:`); a leading run alone
                // is the equals-run value (`=:x`
                // behind the outer label judges, it
                // is not an inner label).
                let trailing =
                    &token[token.trim_end_matches(|c: char| !c.is_alphanumeric()).len()..];
                let explicit_label = (token.len() > core.len()
                    && trailing.contains([':', '='])
                    && !core.is_empty()
                    && generic_assignment_key(core)
                    && !core.contains(['=', ':']))
                    // Leading-separator / encoded inner
                    // label (`:y`, `::y`, `=y`, `==y`,
                    // `%3ay%3a` behind `colleague: x:`):
                    // the same label as the trailing
                    // spelling, standing while its
                    // follower judges. A non-ordinary
                    // core is the assignment-run value
                    // itself (`:hunterx`, `=hunterx`
                    // judge), not a label.
                    || nested_assignment_label_token(token);
                let short_bare_label =
                    token == core && core.chars().count() <= 2 && generic_assignment_key(core);
                if explicit_label || short_bare_label {
                    out.push_str(token);
                    pair_value_next = false;
                    generic_next = true;
                    status_next = true;
                    // The inner label is itself a colon
                    // label for its follower: a plain
                    // non-ordinary value behind it
                    // (`colleague: x: hunterx`) judges
                    // exactly like the single-label
                    // spelling (`x: hunterx`), not only
                    // the segmented spelling
                    // (`colleague: x: alice:bb`). The
                    // outer label's credential-next
                    // judgement was consumed by the
                    // inner label token, and the bare
                    // pair judgement below excludes
                    // colon-label position, so without
                    // re-arming it the plain value
                    // stood whole. An ordinary nested
                    // value still stands
                    // (`colleague: x: paris`).
                    credential_next = true;
                    continue;
                }
            }
            if segmented_value_token(token) && !status_value(token) {
                // Segmented credential value behind a
                // bare word (`colleague
                // \u{24b6}\u{24b7}\u{24b8}-x`): symbol letters
                // are value material, not a separator
                // run carrying an ordinary core.
                generic_next = false;
                generic_status_key = false;
                if let Some(q) = unclosed_quote(token) {
                    quote = Some(q);
                }
                out.push_str(placeholder);
                judged_chain_next = true;
                credential_next = quote.is_none();
                // A joined segmented value behind a
                // label (`colleague: x: ::1 alice:bb`)
                // re-arms generic follower judgement
                // exactly like the spaced nested label:
                // credential-next alone reads the plain
                // follower but not the colon follower,
                // and an ordinary follower stands
                // (`colleague: x: ::1 paris`).
                if joined_follower_rearm(token, true) {
                    generic_next = true;
                    status_next = true;
                }
                continue;
            }
            if let Some((prefix, core)) = assignment_run_split(token) {
                generic_next = false;
                generic_status_key = false;
                if status_value(core) {
                    out.push_str(token);
                    key_next = true;
                } else if !generic_assignment_value(core) {
                    // Ordinary run value (`colleague
                    // =paris hunterx`) must not shield
                    // its follower, exactly like the
                    // spaced spelling (`city = paris
                    // hunterx`); prose followers stand
                    // through the credential-next pair
                    // judgement.
                    credential_next = true;
                    out.push_str(token);
                } else {
                    out.push_str(prefix);
                    out.push_str(placeholder);
                    judged_chain_next = true;
                    redact_next = assignment_run_count(prefix) >= 2;
                    credential_next = !redact_next;
                    follower_chain = if redact_next { 2 } else { 0 };
                }
                continue;
            }
            if let Some((prefix, core)) = separator_run_split(token) {
                // Separator run glued to the value after
                // a spaced structural key (`colleague
                // ...hunterx`, `colleague ---hunterx`,
                // `colleague ///hunterx`, `x
                // ⸴hunterx`): assignment context, plain
                // core judged, ordinary core stands.
                generic_next = false;
                generic_status_key = false;
                if status_value(core) {
                    out.push_str(token);
                    key_next = true;
                } else if is_planted_marker(core)
                    || key_segments(core)
                        .first()
                        .is_some_and(|seg| is_marker_word(seg) || segment_is_marker_residue(seg))
                {
                    // Standalone marker spelling after a
                    // bare word (`the [redacted] file`)
                    // is prose, not a separator-run
                    // value; its follower still judges
                    // (`the [redacted] hunterx`), prose
                    // followers standing through the
                    // credential-next pair judgement.
                    credential_next = true;
                    out.push_str(token);
                } else if !generic_assignment_value(core) {
                    // Ordinary wrapped/run value
                    // (`sealed (a) hunterx`, `colleague
                    // ...paris hunterx`) must not shield
                    // its follower: the bracket/quote
                    // wrapper is separator structure,
                    // not a prose boundary.
                    credential_next = true;
                    out.push_str(token);
                } else {
                    if let Some(q) = unclosed_quote(token) {
                        quote = Some(q);
                    }
                    out.push_str(prefix);
                    out.push_str(placeholder);
                    judged_chain_next = true;
                    redact_next = assignment_run_count(prefix) >= 2;
                    credential_next = !redact_next;
                    follower_chain = if redact_next { 2 } else { 0 };
                }
                continue;
            }
            if generic_status_key && status_value(token) {
                // Bare marker/visibility word + status
                // value (`hidden true colleague
                // hunterx`): status assignment.
                generic_next = false;
                generic_status_key = false;
                out.push_str(token);
                key_next = true;
                continue;
            }
            // Bare whitespace pair, chief fail-closed
            // ruling: a non-ordinary plain second token
            // behind any bare word is the credential
            // (`colleague hunterx`, NBSP/unicode-space
            // spellings included by tokenisation),
            // exactly like the assignment spelling.
            // Ordinary prose stands (`colleague page`,
            // `hello world`); an assignment/bare-key/
            // marker spelling judges on its own scan.
            // Accepted benign cost, documented: a
            // non-word prose token behind a bare word
            // redacts (`hello zzqx`).
            if !colon_label
                && !is_placeholder_token(token, placeholder)
                && !token.contains(['=', ':'])
                && !status_value(token)
                // Segmented label value
                // (`sealed colleague hunter-password`,
                // `colleague hunter-token`) is the
                // credential, not a bare key label
                // awaiting a follower.
                && (!bare_key_chains(token) || segmented_label_credential_value(token))
                // Marker-first segmented value
                // (`colleague: hidden-hunter`) is the
                // credential in value position, not a
                // planted marker standing whole.
                && (!is_planted_marker(token) || segmented_label_credential_value(token))
                && (generic_assignment_value(token) || credential_shaped_value(token))
            {
                if let Some(q) = unclosed_quote(token) {
                    quote = Some(q);
                }
                generic_next = false;
                generic_status_key = false;
                out.push_str(placeholder);
                judged_chain_next = true;
                credential_next = quote.is_none();
                continue;
            }
            if generic_follower_key(token, placeholder) && !status_value(token) {
                pair_next = true;
            }
            generic_next = false;
            generic_status_key = false;
        }
        if weak_next {
            // Follower of a bare weak key (`api SECRET`,
            // `code hunter2...`, literal NBSP spellings
            // included): a credential-shaped follower is
            // the value; prose (`code 200`, `user profile`)
            // stands and is processed normally below. A
            // separator token is never the value: an
            // assignment spelling (`api = hunterx`,
            // `api := hunterx`) keeps assignment context.
            let (sep_only, _assignment) = separator_only_token(token);
            if sep_only {
                // A separator token between a weak key and
                // its value is assignment context whatever
                // the spelling (`api \u{2e34} hunterx`,
                // `api --- hunterx`, `api ... hunterx`,
                // `api %2f hunterx`, `api &rarr; hunterx`):
                // judging only `=`/`:`/`>` runs left weak
                // keys behind every other separator
                // spelling, plain value standing. Ordinary
                // values still stand (`api / endpoint`,
                // `user / profile`, `code - 200`).
                weak_next = false;
                weak_assign_next = true;
                out.push_str(token);
                continue;
            }
            weak_next = false;
            if segmented_value_token(token) && !status_value(token) {
                if let Some(q) = unclosed_quote(token) {
                    quote = Some(q);
                }
                out.push_str(placeholder);
                judged_chain_next = true;
                credential_next = quote.is_none();
                if joined_follower_rearm(token, true) {
                    generic_next = true;
                    status_next = true;
                }
                continue;
            }
            if status_value(token) {
                // Bare weak key + status value (`api
                // true colleague hunterx`, `user 1
                // colleague hunterx`): status assignment.
                out.push_str(token);
                key_next = true;
                continue;
            }
            if let Some((prefix, core)) = assignment_run_split(token) {
                if status_value(core) {
                    out.push_str(token);
                    key_next = true;
                } else if weak_ordinary_value(core) && !credential_shaped_value(core) {
                    // Ordinary run/wrapped value
                    // (`api =paris hunterx`, `api
                    // (paris) hunterx`) must not shield
                    // its follower.
                    credential_next = true;
                    out.push_str(token);
                } else {
                    out.push_str(prefix);
                    out.push_str(placeholder);
                    judged_chain_next = true;
                    redact_next = assignment_run_count(prefix) >= 2;
                    credential_next = !redact_next;
                    follower_chain = if redact_next { 1 } else { 0 };
                }
                continue;
            }
            if let Some((prefix, core)) = separator_run_split(token) {
                // Separator run glued to the value after a
                // spaced weak key (`api ...hunterx`,
                // `api %2fhunterx`): assignment context,
                // plain core judged, ordinary core stands.
                if status_value(core) {
                    out.push_str(token);
                    key_next = true;
                } else if weak_ordinary_value(core) && !credential_shaped_value(core) {
                    // Ordinary run/wrapped value
                    // (`api =paris hunterx`, `api
                    // (paris) hunterx`) must not shield
                    // its follower.
                    credential_next = true;
                    out.push_str(token);
                } else {
                    if let Some(q) = unclosed_quote(token) {
                        quote = Some(q);
                    }
                    out.push_str(prefix);
                    out.push_str(placeholder);
                    judged_chain_next = true;
                    redact_next = assignment_run_count(prefix) >= 2;
                    credential_next = !redact_next;
                    follower_chain = if redact_next { 1 } else { 0 };
                }
                continue;
            }
            if (bare_key_chains(token) && !segmented_label_credential_value(token))
                || is_planted_marker(token)
            {
                if credential_masking_token(token) {
                    out.push_str(placeholder);
                    judged_chain_next = true;
                    redact_next = true;
                    continue;
                }
                if let Some(q) = quoted_credential_token(token) {
                    quote = Some(q);
                    out.push_str(placeholder);
                    judged_chain_next = true;
                    continue;
                }
                if is_planted_marker(token) {
                    if let Some(q) = unclosed_quote(token) {
                        quote = Some(q);
                    }
                }
                out.push_str(token);
                redact_next = true;
                bare_key_next = true;
                follower_chain = if compound_key_token(token) || generic_compound_key(token) {
                    2
                } else {
                    1
                };
                continue;
            }
            // Bare whitespace pair, chief fail-closed
            // ruling: plain non-ordinary value behind a
            // weak key judges like `api=hunterx`;
            // ordinary prose stands (`user profile`,
            // `code 200`).
            if credential_shaped_value(token)
                || (!is_placeholder_token(token, placeholder)
                    && !token.contains(['=', ':'])
                    && generic_assignment_value(token))
            {
                if let Some(q) = unclosed_quote(token) {
                    quote = Some(q);
                }
                out.push_str(placeholder);
                judged_chain_next = true;
                credential_next = quote.is_none();
                continue;
            }
        }
        if key_next {
            // Follower of a marker assignment, judged in
            // key position: a key spelling (weak and
            // concatenated included) chains to its
            // credential; a credential-shaped follower is
            // the value itself (embedded-marker path forms
            // like `foo.redacted/theme SECRET` judge here
            // too); anything else is prose and is
            // processed normally below. A key-shaped
            // innocent compound (`author`, `secretary`,
            // `passwordless`, `tokenless`) chains here: in
            // this position it is eaten as the assignment
            // tail and shields the credential.
            let (sep_only, assignment) = separator_only_token(token);
            if sep_only {
                if assignment {
                    key_next = false;
                    redact_next = true;
                }
                out.push_str(token);
                continue;
            }
            key_next = false;
            if segmented_value_token(token) && !status_value(token) {
                if let Some(q) = unclosed_quote(token) {
                    quote = Some(q);
                }
                out.push_str(placeholder);
                judged_chain_next = true;
                credential_next = quote.is_none();
                if joined_follower_rearm(token, true) {
                    generic_next = true;
                    status_next = true;
                }
                continue;
            }
            if let Some((prefix, core)) = assignment_run_split(token) {
                if bare_key_chains(core) || is_planted_marker(core) {
                    out.push_str(token);
                    redact_next = true;
                } else {
                    out.push_str(prefix);
                    out.push_str(placeholder);
                    judged_chain_next = true;
                    redact_next = assignment_run_count(prefix) >= 2;
                    credential_next = !redact_next;
                    follower_chain = if redact_next { 1 } else { 0 };
                }
                continue;
            }
            if bare_key_chains(token) || is_planted_marker(token) || key_shaped_spelling(token) {
                if credential_shaped_value(token) && !is_planted_marker(token) {
                    // Credential-shaped spelling that is
                    // also a key compound (`hidden:1
                    // SECRETVALUE`, `x=paris
                    // SECRETVALUE`): the value itself,
                    // not a key label awaiting a follower
                    // that never comes. Its follower
                    // chains like every redacted value.
                    if let Some(q) = unclosed_quote(token) {
                        quote = Some(q);
                    }
                    out.push_str(placeholder);
                    judged_chain_next = true;
                    credential_next = quote.is_none();
                    continue;
                }
                if credential_masking_token(token) {
                    out.push_str(placeholder);
                    judged_chain_next = true;
                    redact_next = true;
                    continue;
                }
                if let Some(q) = quoted_credential_token(token) {
                    quote = Some(q);
                    out.push_str(placeholder);
                    judged_chain_next = true;
                    continue;
                }
                if is_planted_marker(token) {
                    if let Some(q) = unclosed_quote(token) {
                        quote = Some(q);
                    }
                }
                out.push_str(token);
                redact_next = true;
                bare_key_next = true;
                follower_chain = if compound_key_token(token) || generic_compound_key(token) {
                    2
                } else {
                    1
                };
                continue;
            }
            if generic_follower_key(token, placeholder) && generic_key_label_token(token) {
                // Digit/separator compound key label
                // (`hidden:1 1colleague hunterx`,
                // `sealed:1 colleague2value hunterx`):
                // judged in key position before its
                // credential-shaped spelling is eaten
                // as the value and shields the follower.
                // Pair judgement, not eating the next
                // token whole: an ordinary pair value
                // stands (`hidden:1 a_b paris`).
                out.push_str(token);
                pair_value_next = true;
                continue;
            }
            if credential_shaped_value(token) {
                if let Some(q) = unclosed_quote(token) {
                    quote = Some(q);
                }
                out.push_str(placeholder);
                judged_chain_next = true;
                credential_next = quote.is_none();
                continue;
            }
            // Plain non-ordinary follower behind a
            // status/ordinary assignment is the
            // credential itself, not a key label
            // awaiting a value that never comes
            // (`sealed:unknown hunterx`, `hidden:1
            // hunterx`, `x=paris hunterx`,
            // `city=paris hunterx` stood whole when
            // every follower was eaten as a key).
            // An ordinary key label still chains
            // (`hidden:1 colleague hunterx`), and a
            // compound key label keeps its judgement
            // above (`hidden:1 a_b hunterx`).
            if !is_placeholder_token(token, placeholder)
                && !token.contains(['=', ':'])
                && !status_value(token)
                && !is_planted_marker(token)
                && !generic_key_label_token(token)
                && generic_assignment_value(token)
            {
                if let Some(q) = unclosed_quote(token) {
                    quote = Some(q);
                }
                out.push_str(placeholder);
                judged_chain_next = true;
                credential_next = quote.is_none();
                continue;
            }
            // Structural follower judgement: any word
            // spelling in marker-assignment follower
            // position is a key (`hidden:1 colleague
            // hunterx`, `hidden:1 flibberty hunterx`),
            // not only listed key/identity spellings.
            // The word itself stands as the key label;
            // its non-ordinary follower is the
            // credential, and a credential-shaped
            // follower behind that chains like every
            // redacted value.
            if generic_follower_key(token, placeholder) {
                // Pair judgement: a non-ordinary pair
                // value is the credential, an ordinary
                // prose pair stands (`hidden:1
                // colleague hunterx` vs `code=200
                // trail file`, `hidden:1 colleague
                // paris`).
                out.push_str(token);
                pair_value_next = true;
                continue;
            }
        }
        if redact_next {
            if bare_origin && status_value(token) {
                // Bare strong key + status value
                // (`password true colleague hunterx`,
                // `password = true colleague hunterx`,
                // `token 1 colleague hunterx`): status
                // assignment, follower in key position,
                // not a credential value eaten whole.
                redact_next = false;
                out.push_str(token);
                key_next = true;
                continue;
            }
            // Separator spelled as its own token is not the
            // value; a scheme/bare key chains to the real one.
            // Any punctuation spelling counts, literal or
            // encoded (`@`, `&#47;`, `&equals;`, `%2E`,
            // `%5F`, `\u002f`): a pure-punctuation token is
            // never the credential value itself.
            // No length cap: a long pure-punctuation token
            // (`mysid ========= SECRET`) is a separator,
            // never the value; fullwidth spellings fold.
            let (sep_only, _) = separator_only_token(token);
            // Assignment run glued to the value
            // (`pass= =hunterx`, `api= =hunterx`): the run
            // is a separator spelling, not a masking
            // wrapper, so the core is the value unless it
            // is itself a marker/key/scheme chaining to
            // the real credential.
            if let Some((prefix, core)) = assignment_run_split(token) {
                let core_segments = key_segments(core);
                let core_scheme = core_segments.len() == 1
                    && matches!(
                        core_segments[0].as_str(),
                        "bearer" | "basic" | "digest" | "negotiate" | "ntlm" | "authorization"
                    );
                if status_value(core) {
                    redact_next = false;
                    follower_chain = 0;
                    out.push_str(token);
                    key_next = true;
                } else if core_scheme
                    || is_planted_marker(core)
                    || (bare_key_chains(core) && !segmented_label_credential_value(core))
                {
                    if let Some(q) = unclosed_quote(core) {
                        quote = Some(q);
                    }
                    follower_chain = 2;
                    out.push_str(token);
                } else {
                    redact_next = assignment_run_count(prefix) >= 2;
                    credential_next = !redact_next;
                    follower_chain = if redact_next { 2 } else { 0 };
                    if let Some(q) = unclosed_quote(core) {
                        quote = Some(q);
                    }
                    out.push_str(prefix);
                    out.push_str(placeholder);
                    judged_chain_next = true;
                }
                continue;
            }
            // A scheme word chains (`Authorization: Basic
            // SECRET`), and so does a bare credential key:
            // a marker assignment in front of it
            // (`hidden/true sid SECRET`, `hidden%3dtrue
            // sid SECRET`, any separator spelling) must not
            // eat the key as its tail and leave the
            // credential standing. A value that merely
            // starts with a key prefix (`SECRETVALUE123`
            // after `tokenvalue`) is the value, not a key.
            if segmented_value_token(token) && !status_value(token) {
                // Segmented credential value in value
                // position (`password
                // \u{24b6}\u{24b7}\u{24b8}-x`): symbol letters
                // are value material, not a separator
                // run prefix standing whole.
                redact_next = false;
                follower_chain = 0;
                if let Some(q) = unclosed_quote(token) {
                    quote = Some(q);
                }
                out.push_str(placeholder);
                judged_chain_next = true;
                credential_next = quote.is_none();
                if joined_follower_rearm(token, true) {
                    generic_next = true;
                    status_next = true;
                }
                continue;
            }
            if let Some((prefix, core)) = separator_run_split(token) {
                if status_value(core) {
                    redact_next = false;
                    follower_chain = 0;
                    out.push_str(token);
                    key_next = true;
                    continue;
                }
                if !is_planted_marker(core)
                    && (!bare_key_chains(core) || segmented_label_credential_value(core))
                {
                    if let Some(q) = unclosed_quote(core) {
                        quote = Some(q);
                    }
                    redact_next = assignment_run_count(prefix) >= 2;
                    credential_next = !redact_next;
                    follower_chain = if redact_next { 2 } else { 0 };
                    out.push_str(prefix);
                    out.push_str(placeholder);
                    judged_chain_next = true;
                    continue;
                }
            }
            let token_segments = key_segments(token);
            let scheme = token_segments.len() == 1
                && matches!(
                    token_segments[0].as_str(),
                    "bearer" | "basic" | "digest" | "negotiate" | "ntlm" | "authorization"
                );
            // A planted marker in value position does not
            // shield the follower (`sid [redacted] SECRET`).
            let planted_marker = is_planted_marker(token);
            if sep_only
                || scheme
                || planted_marker
                || (bare_key_chains(token) && !segmented_label_credential_value(token))
            {
                if credential_masking_token(token) {
                    // Credential wearing a masking wrapper:
                    // replace it and keep chaining.
                    out.push_str(placeholder);
                    judged_chain_next = true;
                    continue;
                }
                if let Some(q) = quoted_credential_token(token) {
                    quote = Some(q);
                    out.push_str(placeholder);
                    judged_chain_next = true;
                    continue;
                }
                // Quoted marker-first value (`sid "[masked]
                // hunter SECRET"`): carry quote state through
                // the marker chain so the whole tail goes.
                if planted_marker {
                    if let Some(q) = unclosed_quote(token) {
                        quote = Some(q);
                    }
                }
                if compound_key_token(token)
                    || generic_compound_key(token)
                    || scheme
                    || planted_marker
                    || bare_key_chains(token)
                {
                    // Label/marker/scheme in value
                    // position (`sid [masked] colleague
                    // hunterx`, `sid Basic colleague
                    // hunterx`): plain follower and the
                    // plain value behind it both chain.
                    follower_chain = 2;
                }
                bare_key_next = bare_origin || scheme || planted_marker || bare_key_chains(token);
                out.push_str(token);
                continue;
            }
            // Compound-key follower chain: plain follower
            // first, then a credential-shaped one; a
            // single-key chain is credential-shaped only.
            // One follower judgement across keys and
            // separators: every redacted value chains a
            // credential-shaped follower (`pass~hunterx
            // SECRETVALUE`, `pass hunterx SECRETVALUE`),
            // while a prose follower stands
            // (`pass=hunterx trail`).
            match follower_chain {
                2 => {
                    redact_next = true;
                    follower_chain = 1;
                }
                _ => {
                    redact_next = false;
                    credential_next = true;
                    follower_chain = 0;
                }
            }
            if let Some(q) = unclosed_quote(token) {
                quote = Some(q);
            }
            out.push_str(placeholder);
            judged_chain_next = true;
            continue;
        }
        if status_assignment_token(token) || digit_fold_status_assignment(token) {
            // Status assignment (`sealed:1 colleague
            // hunterx`, `covered:true x hunterx`,
            // `password-hidden=true colleague hunterx`):
            // stands as the flag it spells, follower
            // judged in key position. A status-shaped
            // joined token that re-arms its follower
            // (`colleague==y:z`, `y:1~2`,
            // `yyy:\u{967}\u{968}\u{969}`) arms the
            // generic follower judgement too, exactly
            // like the non-status spelling, so the
            // colon follower judges and an ordinary
            // follower stands; a plain flag
            // (`sealed:unknown alice:bb`) keeps its
            // key-position follower judgement.
            out.push_str(token);
            key_next = true;
            if joined_follower_rearm(token, false) {
                generic_next = true;
                status_next = true;
                credential_next = true;
            }
            continue;
        }
        // Bounded-work flood guard: a long token whose
        // every segment is ordinary (`a=` x32768,
        // `colleague=` x6000, separator/entity/percent
        // floods) stands unchanged in one linear
        // segmentation, instead of re-judging a bounded
        // head window at every separator (quadratic:
        // `a=` x32768 redact+contains 28s,
        // `colleague=` x6000 73s). A strong/marker/
        // visibility/non-ordinary segment anywhere in
        // the token refuses the guard and the scan
        // judges it; short tokens keep exact scan
        // semantics, so the guard only bounds work
        // past the window the scan already caps.
        if plain_flood_token(token) {
            out.push_str(token);
            // A joined segmented token past the flood
            // bound (`y~y` x500 + `alice:bb`) stands
            // whole in one linear segmentation, but
            // the bound is a work bound, not a
            // judgement bound: it re-arms follower
            // judgement exactly like the spaced
            // nested labels, so the colon follower
            // judges and an ordinary follower stands
            // (`y~y` x500 + `paris`). A plain literal
            // assignment flood (`a=` x32768) keeps
            // its standalone judgement.
            if joined_follower_rearm(token, false) {
                generic_next = true;
                status_next = true;
                credential_next = true;
            } else {
                generic_next = generic_follower_key(token, placeholder);
            }
            continue;
        }
        // Internal separator shape: find the first supplement
        // separator whose preceding segment is a credential
        // key. Single forward byte pass (re-searching every
        // separator pattern from each position was quadratic
        // on separator floods); key candidates are judged
        // on a bounded tail window.
        let bytes = token.as_bytes();
        let mut replaced: Option<String> = None;
        let mut scan = 0usize;
        // Separator-run core cache (value_start, core_start,
        // credential-shaped core): trimming the remaining
        // token at every separator in a run was quadratic
        // on `@`/`/`/joiner floods.
        let mut core_cache: Option<(usize, usize, bool)> = None;
        // Strength cache by bounded before-window on long
        // tokens: separator/entity/percent/alternating
        // floods repeat the same window, and re-segmenting
        // it at every separator was quadratic in effect
        // (`&` x16k, `a&`/`a%` x8k, `&bull;` x4k).
        let mut strength_cache: Vec<(String, (KeyStrength, bool, bool, bool, bool))> = Vec::new();
        while scan < bytes.len() {
            let Some((sep_len, sep_char)) = separator_at(token, scan) else {
                scan += 1;
                continue;
            };
            let Some(sep_char) = sep_char else {
                // Decoded key material (`mys%69d`,
                // `mysid%c3%a9`): skip the whole spelling.
                scan += sep_len;
                continue;
            };
            let at = scan;
            // `://` authority slashes are structure, not a
            // key/value separator.
            if token[at..].starts_with("://") {
                scan = at + 3;
                continue;
            }
            // Assignment separators: supplement replaces the
            // whole value run for a strong key, because the
            // foundation reads some suffix delimiters as
            // structure and leaves the tail standing
            // (`password=SECRET;tail`, `password=SECRET@tail`).
            // Weak keys (`code=200`) stay foundation-judged.
            let assignment = matches!(sep_char, '=' | ':');
            // Punctuation joiners (`; , @ + | < > ~ # - _ .
            // ( [ {`, unicode bullets/dashes, and encoded
            // spellings) are judged for glued keys
            // (`mysid;SECRET` / `mysid%7ESECRET` leak without
            // foundation rescue) and for exact keys the
            // foundation does not cover (`pass•SECRET`,
            // `cert—SECRET`) when the value is
            // credential-shaped, while ordinary hyphen/dot
            // words (`password-reset`, `token.txt`) survive.
            // The space class (encoded whitespace/format
            // joiners, `sid%20SECRET`) is the spaced
            // bare-key form: exact strong keys judge too,
            // weak keys only on a credential-shaped value
            // (`code%20200` stands).
            let joiner = !matches!(sep_char, '=' | ':' | '/' | '\\' | ' ');
            // Generic joiners judge exact keys on plain
            // values too (`pass\u{2022}hunterx`,
            // `cert\u{2014}hunterx`, `pass;hunterx`): the
            // credential-shape gate was the hole, not the
            // joiner vocabulary, and `pass hunterx` /
            // `pass=hunterx` already redact. Hyphen/dot/
            // underscore keep ordinary-word judgement
            // (`password-reset`, `token.txt`, `sid_value`)
            // unless the value is credential-shaped. Weak
            // keys judge plain values behind symbol/entity
            // joiners (`api\u{2022}hunterx`,
            // `pass&bull;hunterx` is the strong spelling;
            // `api&bull;hunterx` the weak), never behind
            // spaced/slash/assignment prose spellings
            // (`code 200`, `user profile`, `code=200`).
            let generic_joiner = joiner && !matches!(sep_char, '-' | '.' | '_');
            // Weak keys judge plain values behind every
            // generic joiner (`api;hunterx`, `api,hunterx`,
            // `api@hunterx`): a punctuation joiner is not
            // the spaced/slash prose spelling weak judgement
            // protects (`code 200`, `user profile`,
            // `/home/user/app`).
            let weak_generic_joiner = generic_joiner;
            let mut window_start = at.saturating_sub(512);
            while window_start < at && !token.is_char_boundary(window_start) {
                window_start += 1;
            }
            let before = &token[window_start..at];
            let (strength, glued, exact_short_key, weak_assignment_key, exact_strong_key) =
                if token.len() > 1024 {
                    match strength_cache.iter().find(|(window, _)| window == before) {
                        Some((_, cached)) => *cached,
                        None => {
                            let judged = last_segment_strength(before);
                            if strength_cache.len() >= 8 {
                                strength_cache.remove(0);
                            }
                            strength_cache.push((before.to_string(), judged));
                            judged
                        }
                    }
                } else {
                    last_segment_strength(before)
                };
            let generic_candidate = generic_assignment_key(before);
            if strength == KeyStrength::None && !generic_candidate {
                // No key material before this separator:
                // never trim-scan the remaining token
                // (quadratic on `@`/`/` floods). A
                // structural key candidate (`colleague~`,
                // `x;`, `a1,`, `ключ#`, `flibberty->`)
                // judges behind every separator spelling:
                // judging only assignment spellings
                // leaked the plain value behind each
                // other joiner (`colleague~hunterx`,
                // `colleague;hunterx`, `colleague,hunterx`,
                // `colleague#hunterx`, `colleague-hunterx`,
                // `colleague/hunterx` stood whole).
                scan = at + sep_len;
                continue;
            }
            let value = &token[at + sep_len..];
            // Value behind a separator run (`pass++hunterx`,
            // `pass\u{2022}\u{2022}hunterx`): judge the
            // core, not the run, or the run reads as a
            // planted marker and the in-token credential
            // stands. Cached across the run (see above).
            let value_start = at + sep_len;
            let (core_start, core_credential) = match core_cache {
                Some((cached_value_start, cached_core_start, credential))
                    if value_start >= cached_value_start && value_start <= cached_core_start =>
                {
                    (cached_core_start, credential)
                }
                _ => {
                    // Separator run only: a script
                    // segment is value material
                    // (`colleague\u{2f8}\u{952e}\u{503c}-x` trimmed to
                    // `x` and stood whole behind the
                    // joined generic form while the
                    // equals spelling judged it), and a
                    // symbol segment head is value
                    // material (`colleague=\u{2100}-x`
                    // trimmed to `x` and stood whole
                    // while `hunter-\u{2100}` judged).
                    // A symbol run carrying an ordinary
                    // word (`pass\u{2022}\u{2022}hunterx`)
                    // keeps separator-run judgement.
                    let trim = if value.chars().next().is_some_and(symbol_segment_glyph)
                        && symbol_segment_value(value)
                    {
                        0
                    } else {
                        value.len()
                            - value
                                .trim_start_matches(|c: char| {
                                    symbol_letter_fold(c).is_none()
                                        && (!c.is_alphanumeric()
                                            || is_modifier_letter(c)
                                            || (unicode_joiner(c).is_some()
                                                && !crabby_redact::fold_char(c)
                                                    .is_ascii_alphanumeric()))
                                })
                                .len()
                    };
                    let core_start = value_start + trim;
                    let credential = credential_shaped_value(&token[core_start..]);
                    core_cache = Some((value_start, core_start, credential));
                    (core_start, credential)
                }
            };
            let value_core = &token[core_start..];
            // Assignment run behind the key, judged
            // generatively over separator spellings:
            // double assignment (`api==hunterx`,
            // `pass:= =hunterx` in-token), arrows
            // (`password-->hunterx`, `api->hunterx`),
            // compound assigns (`api+=hunterx`,
            // `api/=hunterx`, `token-=hunterx`), and
            // encoded runs (`pass%3d%20%3d hunterx`,
            // `api=&#61; hunterx`) are one run containing
            // an assignment/arrow spelling, whatever
            // operator glyphs precede it. A finite
            // spelling list leaked every neighbour.
            let mut run_pos = 0usize;
            let mut run_assignment = matches!(sep_char, '=' | ':' | '>');
            while run_pos < value.len() {
                match separator_at(value, run_pos) {
                    Some((len, Some(sep))) if sep != '"' => {
                        run_assignment |= matches!(sep, '=' | ':' | '>');
                        run_pos += len;
                    }
                    _ => break,
                }
            }
            let run_core = &value[run_pos..];
            // Exact short keys behind hyphen/dot/
            // underscore (`pass-hunterx`, `sid-hunterx`,
            // `auth-hunterx`, `cert.hunterx`,
            // `pass_hunterx`) judge plain values too: the
            // foundation does not cover these short keys,
            // and ordinary compounds keep their suffix
            // (`pass-reset`, `cert-file`, `pass_value`)
            // exactly like `password-reset`/`token.txt`.
            // The exemption covers the exact ordinary
            // suffix only: a tail behind it
            // (`pass-reset-hunterx`, `pass-reset=hunterx`,
            // `password-reset-hunterx`, `pass.value.hunterx`)
            // is the credential. Bounded head segmentation:
            // only the first two value segments judge.
            let mut value_head_end = value_core.len().min(128);
            while value_head_end > 0 && !value_core.is_char_boundary(value_head_end) {
                value_head_end -= 1;
            }
            let value_segments = key_segments(&value_core[..value_head_end]);
            // Immediate head segment judgement for a
            // generic joined separator: an ordinary head
            // (`colleague~paris`, `well-known`,
            // `theme/dark`, `example.com/password-reset`
            // at the slash) stands at this separator;
            // later separators judge their own tail
            // (`colleague~paris-hunterx` redacts the
            // tail). A strong/marker label head
            // (`colleague-password`, `colleague-hidden`)
            // stands in-token and chains its follower
            // as an embedded segment. Skipping to the
            // core keeps separator floods linear
            // (`a@@@@paris`, `a@a@a@paris`).
            let head_segment = value_segments.iter().find(|seg| !seg.is_empty());
            let head_ordinary = head_segment.map_or(true, |seg| ordinary_joined_head_segment(seg));
            // Segmented label / non-ASCII segment
            // value behind a joined generic separator
            // (`colleague˸hunter-password`,
            // `colleague~password-hunter`,
            // `colleague˸охотник-x`) judges whole at
            // this separator like the equals spelling.
            // Host/path structure keeps label
            // judgement (`example.com/password-reset`,
            // `/home/user/password-reset` stand): the
            // label compound there is a path segment,
            // not a value behind a generic label.
            let path_context =
                before.contains(['/', '\\']) || (sep_char == '/' && before.contains('.'));
            let segmented_label_joined =
                !path_context && segmented_label_credential_value(value_core);
            // Colon-segmented credential value behind
            // a joined/assignment separator
            // (`colleague~alice:bb`,
            // `colleague\u{2f8}hunter=:x`,
            // `colleague==:x`, `colleague:=:x`,
            // `colleague\u{2f8}=:x`): the value spelling
            // after the first separator is the
            // credential, not its ordinary tail segment
            // (`bb`, `x`). Judging only the run core
            // stood it whole behind every non-equals
            // form. The metadata display badge stands
            // (`name~\u{b5}:smith`), and host/path
            // structure keeps label judgement.
            let colon_segmented_joined = !path_context
                && colon_segmented_credential_value(value)
                && !metadata_display_segmented_value(before, value)
                && !metadata_percent_hex_value(before, value);
            if strength == KeyStrength::None
                && generic_candidate
                && !assignment
                && head_ordinary
                && !value_core.is_empty()
                // A pure segmented credential value
                // (`colleague\u{2f8}hunter-x`) judges
                // whole at this separator: its head
                // segment reads ordinary alone, so
                // skipping to the core stood every
                // segment in turn. An ordinary
                // compound value (`name\u{2f8}alice-smith`)
                // still skips and stands.
                && !segmented_joined_credential_value(value_core)
                && !segmented_label_joined
                && !colon_segmented_joined
            {
                scan = core_start.max(at + sep_len);
                continue;
            }
            let ordinary_first = !value_segments.is_empty()
                && matches!(
                    value_segments[0].as_str(),
                    "reset"
                        | "txt"
                        | "review"
                        | "key"
                        | "value"
                        | "id"
                        | "file"
                        | "name"
                        | "type"
                        | "login"
                        | "logout"
                        | "home"
                        | "index"
                        | "main"
                        | "default"
                        | "profile"
                        | "endpoint"
                        | "code"
                        | "token"
                );
            let _ = ordinary_first;
            // Ordinary compound suffix, structural
            // (`password-reset`, `token.txt`,
            // `password-paris`, `token-ready`,
            // `secret-data`, `pass-paris`): a single
            // ordinary head segment is the label; an
            // assignment tail behind it
            // (`password-field=hunterx`) judges below.
            let ordinary_suffix = value_segments.iter().filter(|seg| !seg.is_empty()).count() == 1
                && head_ordinary
                && value_core.len() <= 128;
            // Weak assignment ordinary value, whole
            // value judged (`api=endpoint`, `api=true`,
            // `code=200`, `api=dark-blue`, `owner=alice`
            // stand; `api=endpoint-hunterx`,
            // `api=true-hunterx`, `code=200-hunterx`
            // judge).
            let weak_ordinary = value_core.len() <= 256
                && (weak_ordinary_value(value_core) || url_userinfo_value(value_core));
            let weak_tail = assignment
                && strength == KeyStrength::Weak
                && value_segments.len() >= 2
                && !weak_ordinary
                && value_segments
                    .first()
                    .is_some_and(|seg| weak_ordinary_value(seg));
            // Plain value behind an assignment run is the
            // credential exactly like `api=hunterx`; an
            // ordinary weak value (`api->endpoint`,
            // `api+=endpoint`) stands like `api=endpoint`.
            // The run must carry a separator spelling
            // beyond the first separator itself: a plain
            // assignment (`https://user:hunter2@host`)
            // is foundation/weak judgement, not a run.
            let assignment_run = run_assignment
                && run_pos > 0
                && !run_core.is_empty()
                && !(strength != KeyStrength::Strong && weak_ordinary_value(run_core));
            // Separator-only assignment value
            // (`pass%3d%20%3d hunterx`, `api=&#61; hunterx`):
            // the credential is the follower.
            let assignment_separator_only =
                run_assignment && run_core.is_empty() && !value.is_empty();
            // Weak key behind a separator run or an
            // encoded separator spelling (`api...hunterx`,
            // `api///hunterx`, `api---hunterx`,
            // `api___hunterx`, `api%2fhunterx`,
            // `api%5chunterx`, `api&#47;hunterx`): a run /
            // encoded spelling is assignment context, not
            // the single hyphen/dot/slash prose spelling
            // weak judgement protects (`api-hunterx`,
            // `/home/user/app` stand). Ordinary run cores
            // stand (`api...endpoint`, `api///endpoint`).
            let weak_separator_run = strength == KeyStrength::Weak
                && (run_pos > 0 || sep_len > 1)
                && !run_core.is_empty()
                && !weak_ordinary_value(run_core);
            // Marker tail with its own credential behind
            // any key/separator (`api/hidden=hunterx`):
            // the tail assignment judges even where the
            // weak single-slash spelling alone would not.
            // Judged once, gated on the head segment (or a
            // short value, preserving exact short-token
            // semantics): the replaced branch below must
            // not re-judge the whole remaining token as a
            // marker tail at the first separator of a
            // generic assignment flood.
            // A colon-segmented credential value is
            // not a marker tail (`colleague=:xxx`,
            // `colleague~=:xxx`: the repeated tail
            // segment reads as masking material and
            // stood whole behind equals/joined forms
            // while colon-space judged it).
            let marker_tail_offset = if colon_segmented_joined {
                None
            } else if value_segments
                .first()
                .is_some_and(|seg| is_marker_word(seg) || is_visibility_word(seg))
                || value.len() <= 512
            {
                marker_tail_assignment(value)
            } else {
                None
            };
            let marker_tail = value_segments
                .first()
                .is_some_and(|seg| is_marker_word(seg) || is_visibility_word(seg))
                && marker_tail_offset.is_some();
            // Structural assignment judgement: any word
            // key behind an assignment separator/run
            // (`colleague=hunterx`, `chief:SECRETVALUE`,
            // `flibberty->hunterx`, `foo-bar=hunterx`,
            // `user=hunterx`, `code=hunterx`) judges a
            // non-ordinary value, exactly like a listed
            // weak key. Identity vocabulary is not the
            // judgement; assignment position is.
            // Documented ordinary values stand
            // (`theme=dark`, `colleague=endpoint`).
            let generic_assignment = (assignment || run_assignment)
                && generic_candidate
                && (generic_assignment_value(run_core)
                    // Digit-script segmented value
                    // behind a colon assignment
                    // (`yyy:\u{661}\u{662}\u{663}a` stood
                    // whole while `yyy:123a` redacted
                    // and the behind-label spelling
                    // judged): numeric category folds
                    // to the ASCII-digit spelling the
                    // foundation judges, so digit
                    // script cannot exempt the value.
                    // The equals spelling keeps its
                    // judgement (`yyy=123a` and
                    // `yyy=\u{661}\u{662}\u{663}a` stand),
                    // and a pure digit tail stands
                    // (`yyy:\u{661}\u{662}\u{663}`).
                    || (sep_char == ':' && digit_fold_judged(token))
                    // Segmented credential value whose
                    // symbol letters read as a separator
                    // run (`colleague=
                    // \u{24b6}\u{24b7}\u{24b8}\u{2d4d}x`): the run
                    // core is the trailing segment alone
                    // (`x`, ordinary), so judging only it
                    // stood the symbol segment whole and
                    // redacted the tail in part. The
                    // value core is the segmented value.
                    || segmented_label_credential_value(value_core)
                    || colon_segmented_joined
                    || (run_core.is_empty() && assignment));
            let generic_separator_only = generic_assignment && run_core.is_empty();
            // Generic joined separator (`colleague~hunterx`,
            // `flibberty|hunterx`, `colleague;hunterx`,
            // `colleague,hunterx`, `colleague#hunterx`,
            // `colleague-hunterx`, `colleague/hunterx`,
            // `colleague%2fhunterx`, `x~hunterx`,
            // `a1;hunterx`, `ключ#hunterx`,
            // `colleague"hunterx`,
            // `colleague<DEL>hunterx`,
            // `colleague<ZWSP>hunterx`): one follower
            // judgement across key spelling classes and
            // separator classes. The form-space `+` and
            // encoded-space spellings are the spaced
            // form (`colleague+hunterx`,
            // `colleague%20hunterx` stand like
            // `colleague hunterx`, documented weak
            // joined-identifier design); a format/control
            // joiner is strip-joined glue, not spaced
            // prose, and a quote joiner is a separator
            // spelling like every other. An ordinary
            // head stands (`colleague~paris`,
            // `colleague"paris`, `well-known`,
            // `theme/dark`).
            let format_joiner = sep_char == ' ' && {
                let raw_sep = &token[at..at + sep_len];
                // Percent spellings decode by byte here:
                // the key decoder maps format/control to
                // the space class (`%e2%80%8b`, `%7f`),
                // which would hide the joiner class.
                let mut percent_bytes: Vec<u8> = Vec::new();
                let mut rest = raw_sep;
                while let Some((byte, consumed)) = parse_percent_byte(rest) {
                    percent_bytes.push(byte);
                    rest = &rest[consumed..];
                }
                raw_sep
                    .chars()
                    .any(|c| c.is_control() || crate::is_identity_format_char(c))
                    || String::from_utf8(percent_bytes).is_ok_and(|decoded| {
                        decoded
                            .chars()
                            .any(|c| c.is_control() || crate::is_identity_format_char(c))
                    })
                    || decode_key_escapes(raw_sep)
                        .chars()
                        .any(|c| c.is_control() || crate::is_identity_format_char(c))
            };
            // Joined segmented credential value
            // (`colleague\u{2f8}hunter-x`,
            // `colleague~hunter_x`, `api/hunter.x`,
            // `x\u{589}hunter-2`): the whole segmented
            // spelling judges at the first joiner,
            // whatever key strength or separator class
            // spells it, exactly like the spaced/colon/
            // equals forms. The form-space `+` spelling
            // keeps the documented joined-identifier
            // design (`colleague+hunter-x` stands like
            // `colleague+hunterx`), and an ordinary
            // compound value stands
            // (`name\u{2f8}alice-smith`,
            // `city\u{2f8}new-york`).
            let segmented_joined = generic_candidate
                && !assignment
                && !run_assignment
                && sep_char != '+'
                // `@` keeps identity judgement, and a
                // dot carrying a slash tail is host/path
                // structure: the segmented domain behind
                // a userinfo password
                // (`https://user:hunter2@example.com/x`)
                // is the host, not the credential value.
                && (sep_char != '@' || colon_segmented_joined)
                && !(sep_char == '.' && value_core.contains('/'))
                && (sep_char != ' ' || format_joiner)
                && !run_core.is_empty()
                && (segmented_joined_credential_value(value_core)
                    || segmented_label_joined
                    || colon_segmented_joined);
            let generic_joined = segmented_joined
                || (strength == KeyStrength::None
                    && generic_candidate
                    && !assignment
                    && !run_assignment
                    && sep_char != '+'
                    && (sep_char != ' ' || format_joiner)
                    && !run_core.is_empty()
                    && !head_ordinary);
            if (joiner
                && ((glued && !(matches!(sep_char, '-' | '.' | '_') && ordinary_suffix))
                    || generic_joined
                    || (generic_joiner && strength == KeyStrength::Strong)
                    || (weak_generic_joiner && strength == KeyStrength::Weak)
                    || (exact_short_key && !ordinary_suffix)
                    // Exact strong key behind hyphen/dot/
                    // underscore, any key length
                    // (`password-field=hunterx`,
                    // `token-ready=hunterx`,
                    // `secret-data_hunterx`): one judgement
                    // for short and long keys; the exact
                    // ordinary compound stands
                    // (`password-reset`, `token.txt`), every
                    // other tail is the credential. Judging
                    // only short keys over a finite
                    // ordinary-tail vocabulary leaked the
                    // long-key neighbours.
                    || (exact_strong_key
                        && matches!(sep_char, '-' | '.' | '_')
                        && !ordinary_suffix)
                    // Compound key carrying a tail behind
                    // its first segment
                    // (`tokenvalue-field=hunterx`,
                    // `login-page=hunterx`,
                    // `account-name=hunterx`): the tail
                    // judges whatever the first segment
                    // spells. A single-segment compound
                    // label (`sshd-keygen-wrapper`,
                    // `login-page`) stands.
                    || (matches!(sep_char, '-' | '.' | '_')
                        && strength != KeyStrength::None
                        && value_segments.len() >= 2)
                    || assignment_run
                    || weak_separator_run
                    || marker_tail
                    || generic_assignment
                    || (assignment_separator_only
                        && (strength == KeyStrength::Strong
                            || weak_assignment_key
                            || generic_separator_only))
                    || (core_credential
                        && (strength != KeyStrength::None
                            || !value_core
                                .split('/')
                                .next()
                                .is_some_and(|head| head.contains(['=', ':']))))))
                || (!joiner
                    && (generic_joined
                        || strength == KeyStrength::Strong
                        || assignment_run
                        || weak_separator_run
                        || marker_tail
                        || generic_assignment
                        || (assignment_separator_only
                            && (weak_assignment_key || generic_separator_only))
                        // Weak assignment keys (`api=hunterx`,
                        // `refresh=hunterx`, `private=hunterx`)
                        // judge plain values: assignment is
                        // credential context, unlike spaced
                        // prose (`user profile`) and status
                        // spellings (`code=200`, `api=endpoint`).
                        || (assignment && weak_assignment_key && !weak_ordinary)
                        || weak_tail
                        || (!assignment
                            && credential_shaped_value(value)
                            && (strength != KeyStrength::None
                                || !value
                                    .split('/')
                                    .next()
                                    .is_some_and(|head| {
                                        head.contains(['=', ':'])
                                    })))))
            {
                // Value may be empty / separator-only / a
                // planted marker with the real value as the
                // next token (`mysid/ SECRET`,
                // `sid/[redacted] SECRET`): bare key spelling.
                // A separator run in front of an in-token
                // credential (`pass++SECRET`) is the value
                // itself, never a marker awaiting a follower.
                let separator_run_value = value_core.len() < value.len()
                    && !value_core.is_empty()
                    && !key_segments(value_core)
                        .first()
                        .is_some_and(|seg| is_marker_word(seg) || segment_is_marker_residue(seg));
                if let Some(core_offset) = marker_tail_offset {
                    // Marker tail with its own credential
                    // (`password-hidden=hunterx`): replace
                    // the core, keep the marker spelling,
                    // and chain the follower like a marker.
                    if let Some(q) = unclosed_quote(value) {
                        quote = Some(q);
                    }
                    replaced = Some(format!(
                        "{}{placeholder}",
                        &token[..at + sep_len + core_offset]
                    ));
                    redact_next = true;
                    follower_chain = 2;
                } else if !value.is_empty() && run_pos == value.len() {
                    // Separator-only value in any spelling
                    // (`pass%3d%20%3d hunterx`,
                    // `api=&#61; hunterx`, `sid=-- hunterx`):
                    // encoded digits in the spelling are
                    // not a value core; the follower is the
                    // credential.
                    if let Some(q) = unclosed_quote(value) {
                        quote = Some(q);
                    }
                    replaced = Some(token.to_string());
                    redact_next = true;
                } else if separator_run_value {
                    // In-token credential behind a separator
                    // run (`pass++hunterx`,
                    // `pass\u{2022}\u{2022}hunterx`,
                    // `api==hunterx`, `sid=\u{2020}hunterx`):
                    // replace the core whole. A masking run
                    // (`sid/***abcd SECRET`,
                    // `sid=\u{2022}\u{2022}abcd SECRET`) also
                    // chains its follower, and an unclosed
                    // symmetric quote (`sid=!hunterx SECRET!`,
                    // `sid=\u{2020}hunterx SECRET\u{2020}`)
                    // carries quote state to its tail.
                    let run = &value[..value.len() - value_core.len()];
                    let mut run_chars = run.chars();
                    let first_run = run_chars.next();
                    // An assignment run in front of the
                    // core (`sid=:hunterx SECRET:`,
                    // `api==hunterx SECRET`) chains its
                    // follower: the run is also a
                    // symmetric-quote spelling, and the
                    // tail behind it is ambiguous.
                    let masking_run = run_assignment
                        || run.chars().any(is_symbol_glyph)
                        || (run.chars().count() >= 2
                            && first_run.is_some_and(|first| {
                                run.chars().all(|c| c == first) && is_masking_glyph(first)
                            }));
                    if masking_run {
                        redact_next = true;
                        follower_chain = 2;
                    }
                    if let Some(q) = unclosed_quote(value) {
                        quote = Some(q);
                    }
                    replaced = Some(format!("{}{placeholder}", &token[..at + sep_len]));
                    // A leading `@` is the joined
                    // separator spelling (`@yyy@zzz
                    // paris`), not an e-mail local part:
                    // its follower judges as a credential
                    // follower, ordinary prose standing,
                    // exactly like the tilde spelling.
                    if sep_char == '@'
                        && at > 0
                        && token.chars().next().is_some_and(|c| c.is_alphanumeric())
                    {
                        redact_next = true;
                        follower_chain = 2;
                    }
                } else if value.is_empty()
                    || value.chars().all(|c| {
                        crabby_redact::fold_char(c).is_ascii_punctuation()
                            || unicode_joiner(c).is_some()
                    })
                    || is_planted_marker(value)
                    // Scheme / bare-key value (`sid=Basic
                    // SECRET`, `auth%20Basic SECRET`,
                    // `sid%20token SECRET`): the credential
                    // is the follower, not the scheme word.
                    || bare_key_chains(value)
                    || {
                        let segs = key_segments(value);
                        segs.len() == 1
                            && matches!(
                                segs[0].as_str(),
                                "bearer" | "basic" | "digest" | "negotiate" | "ntlm"
                                    | "authorization"
                            )
                    }
                {
                    // Quoted marker-first value
                    // (`sid="[masked] hunter SECRET"`): carry
                    // quote state through the marker chain.
                    if let Some(q) = unclosed_quote(value) {
                        quote = Some(q);
                    }
                    // A bare-key/scheme value is ambiguous:
                    // it may be a key label awaiting its
                    // credential (`sid=tokenvalue SECRET`)
                    // or the credential itself behind an
                    // exact key (`pass\u{2022}secretvalue`).
                    // Fail closed both ways: replace the
                    // in-token value and chain the follower.
                    // A planted marker stands as the marker
                    // it is (`sid=[masked] SECRET`); a
                    // marker-first segmented value
                    // (`colleague=hidden-hunter`) is the
                    // credential spelling behind the
                    // generic label and replaces whole.
                    replaced = Some(
                        if !value.is_empty()
                            && (!is_planted_marker(value)
                                || segmented_label_credential_value(value)
                                // Colon-segmented value whose
                                // tail reads as masking
                                // material (`colleague=:xxx`)
                                // replaces whole like the
                                // colon-space spelling.
                                || colon_segmented_joined)
                            && !value.chars().all(|c| {
                                crabby_redact::fold_char(c).is_ascii_punctuation()
                                    || unicode_joiner(c).is_some()
                            })
                        {
                            format!("{}{placeholder}", &token[..at + sep_len])
                        } else {
                            token.to_string()
                        },
                    );
                    redact_next = true;
                    // Label/marker/scheme value
                    // (`sid=[masked] colleague hunterx`,
                    // `overflow=hidden colleague hunterx`,
                    // `type=password colleague hunterx`):
                    // plain follower and the plain value
                    // behind it both chain.
                    follower_chain = 2;
                } else {
                    // Quoted multiword value (`sid="hunter
                    // two"`): carry quote state so the tail
                    // token is consumed too, instead of
                    // destroying the quote structure.
                    if let Some(q) = unclosed_quote(value) {
                        quote = Some(q);
                    }
                    replaced = Some(format!("{}{placeholder}", &token[..at + sep_len]));
                    // Glued key in an e-mail local part
                    // (`foo.mysid@example.com SECRET`): the
                    // domain consumed as the value is not
                    // the credential; the follower is. An
                    // exact-strong hyphen/dot/underscore
                    // compound label (`password-field
                    // hunterx`) chains the same: the
                    // in-token tail may be the label, the
                    // follower the credential.
                    if (sep_char == '@'
                        && at > 0
                        && token.chars().next().is_some_and(|c| c.is_alphanumeric()))
                        || (exact_strong_key && matches!(sep_char, '-' | '.' | '_'))
                        // Identity-shaped compound tail
                        // (`user.profile@example.com SECRET`):
                        // the follower chains like the
                        // e-mail local-part shape.
                        || (matches!(sep_char, '-' | '.' | '_') && value.contains('@'))
                    {
                        redact_next = true;
                    }
                }
                // Marker-first compound key
                // (`hidden-password=hunterx SECRET`,
                // `masked-token=`, `visible-secret=`,
                // `concealed-password=`, camel
                // `hiddenPassword=`): the in-token value
                // redacts, but the marker segment in front
                // of the key makes the follower ambiguous
                // exactly like the mirror spelling
                // (`password-hidden=hunterx SECRET`), which
                // chains. Eating the compound as a marker
                // tail left the follower standing.
                let compound = before
                    .rsplit(|c: char| {
                        !crabby_redact::fold_char(c).is_ascii_alphanumeric()
                            && !matches!(c, '-' | '.' | '_' | '/' | '%' | '&' | '\\' | ';' | '#')
                    })
                    .next()
                    .unwrap_or(before);
                let compound_segments = key_segments(compound);
                let marker_first = compound_segments.iter().any(|seg| {
                    is_marker_word(seg)
                        || is_visibility_word(seg)
                        || [
                            "redacted",
                            "masked",
                            "hidden",
                            "xxx",
                            "visible",
                            "concealed",
                            "omitted",
                            "protected",
                            "public",
                            "exposed",
                            "obscured",
                        ]
                        .iter()
                        .any(|marker| {
                            seg.strip_prefix(marker)
                                .is_some_and(|rest| is_secret_segment(rest))
                        })
                }) && compound_segments
                    .iter()
                    .any(|seg| is_secret_segment(seg) || glued_key_segment(seg));
                // Compound key in any spelling
                // (`passwordhidden=`, `passwordField=`,
                // `tokenValue=`, `api/foo=`): follower
                // chains like marker-first. The compound
                // spelling may straddle the separator
                // that triggered replacement
                // (`code-foo=hunterx`, `user-foo=hunterx`,
                // `api/foo=hunterx`): judging only the
                // segment before that separator (`code`,
                // `user`, `api`) left the plain follower
                // standing while `api-foo=` chained.
                // Judge the whole key spelling up to the
                // assignment separator.
                let compound_assignment = value
                    .find(['=', ':'])
                    .map(|pos| &value[..pos])
                    .filter(|head| {
                        !head.is_empty()
                            && head.len() <= 64
                            && head.chars().all(|c| {
                                c.is_alphanumeric()
                                    || matches!(
                                        c,
                                        '-' | '.'
                                            | '_'
                                            | '/'
                                            | '~'
                                            | '|'
                                            | ';'
                                            | ','
                                            | '#'
                                            | '@'
                                            | '%'
                                    )
                            })
                    })
                    .is_some_and(|head| {
                        let whole = format!("{compound}{sep_char}{head}");
                        compound_key_token(&whole) || generic_compound_key(&whole)
                    });
                // Leading-separator joined spelling
                // (`%7eyyy%7ezzz paris`, `@yyy@zzz
                // paris`): the compound judgement on
                // its segment material is the nested
                // label shape, not a compound key
                // chaining any follower; an exact
                // secret/marker segment (`@password
                // paris`) still chains.
                let leading_joined = token.chars().next().is_some_and(label_separator_material)
                    && joined_follower_rearm(token, false)
                    && !compound_segments.iter().any(|seg| {
                        is_secret_segment(seg)
                            || is_marker_word(seg)
                            || segment_is_marker_residue(seg)
                    });
                // Digit-script segmented value
                // (`yyy:\u{ff11}\u{ff12}\u{ff13}a paris`,
                // `yyy:\u{b9}\u{b2}\u{b3}a paris`): the
                // segmented spelling chains a credential
                // follower exactly like the ASCII
                // spelling (`yyy:123a alice:bb`), and an
                // ordinary follower stands exactly like
                // it (`yyy:123a paris`); eating any
                // follower was the symbol-segment chain
                // reading the digit script as segment
                // material. An exact secret / marker
                // segment still chains
                // (`password:\u{ff11}\u{ff12}\u{ff13}a paris`).
                let digit_script_joined = digit_fold_judged_spelling(token, false)
                    && !compound_segments.iter().any(|seg| {
                        is_secret_segment(seg)
                            || is_marker_word(seg)
                            || segment_is_marker_residue(seg)
                    });
                // Nested digit assignment replaced in
                // the supplement (`y:1:2 paris`,
                // `y=1:2 paris`): the segmented
                // spelling chains a credential follower
                // exactly like the long-tail spelling
                // (`y:12:34 alice:bb`), and an ordinary
                // follower stands exactly like it
                // (`y:12:34 paris`); eating any
                // follower was a tail-length table. An
                // exact secret / marker segment still
                // chains (`password:1:2 paris`).
                let nested_digit_joined = nested_digit_assignment_token(token)
                    && !compound_segments.iter().any(|seg| {
                        is_secret_segment(seg)
                            || is_marker_word(seg)
                            || segment_is_marker_residue(seg)
                    });
                if !leading_joined
                    && !digit_script_joined
                    && !nested_digit_joined
                    && (marker_first
                    || compound_key_token(compound)
                    || generic_compound_key(compound)
                    || compound_assignment
                    // Segmented credential value
                    // (`colleague=hunter-x hunterx`,
                    // `colleague\u{2f8}hunter-x hunterx`):
                    // the compound value spelling chains
                    // its plain follower like a compound
                    // key, whatever separator spelled it.
                    || (generic_assignment && segmented_credential_value(run_core))
                    // A leading-separator joined spelling
                    // (`@yyy@zzz paris`) is the nested
                    // label shape, not a compound key:
                    // its ordinary follower stands and a
                    // credential follower chains through
                    // credential-next judgement, exactly
                    // like the tilde spelling
                    // (`~yyy~zzz paris`).
                    || (segmented_joined
                        && !token
                            .chars()
                            .next()
                            .is_some_and(label_separator_material)))
                {
                    redact_next = true;
                    follower_chain = follower_chain.max(1);
                } else if !redact_next && joined_follower_rearm(token, false) {
                    // Joined segmented / mixed
                    // assignment token replaced in the
                    // supplement (`y:zz~w alice:bb`
                    // redacted the inner token while
                    // the colon follower stood, where
                    // `y:z~ww alice:bb` judged both):
                    // its follower judges in generic
                    // label context exactly like the
                    // spaced nested label, an ordinary
                    // follower standing (`y:zz~w
                    // paris`). Credential-next alone
                    // reads the plain follower
                    // (`hunterx`) but not the colon
                    // follower (`alice:bb`).
                    generic_next = true;
                    status_next = true;
                    credential_next = true;
                } else if !redact_next {
                    // One follower judgement across keys
                    // and separators: a credential-shaped
                    // follower behind any redacted value
                    // chains (`pass~hunterx SECRETVALUE`,
                    // `code~foo SECRETVALUE`,
                    // `colleague=hunterx SECRETVALUE`);
                    // a prose follower stands
                    // (`pass=hunterx trail`).
                    credential_next = true;
                }
                if generic_assignment
                    && strength == KeyStrength::None
                    && sep_char == ':'
                    && value.is_empty()
                {
                    // Colon label (`warning: ruleset`,
                    // `Name: Core`, `ssh: Allow`,
                    // `colleague: paris`) is a prose
                    // heading only for an ordinary
                    // follower: a plain non-ordinary
                    // follower judges exactly like the
                    // equals/whitespace spellings
                    // (`colleague: hunterx`, `x: hunterx`,
                    // `ключ: hunterx`), and a following
                    // `=` spelling still upgrades to
                    // assignment (`colleague: = hunterx`).
                    // Joined `colleague:hunterx` and
                    // equals assignment judge plain
                    // values above.
                    redact_next = false;
                    follower_chain = 0;
                    credential_next = true;
                    generic_next = true;
                    status_next = true;
                }
                break;
            }
            scan = at + sep_len;
        }
        if let Some(r) = replaced {
            // A label spelling standing whole
            // (`x:` behind `colleague:`) is not a
            // judged value: only a replacement
            // carrying the placeholder arms the
            // judged chain, or the ordinary inner
            // token behind the label
            // (`colleague: x: yyy:123 alice:bb`)
            // would stand as an intermediate while
            // its follower redacts.
            if r.contains(placeholder) {
                judged_chain_next = true;
            }
            out.push_str(&r);
            continue;
        }
        out.push_str(token);
        // Token ending in a bare key / planted marker
        // segment (`/home/redacted`, `…/password`,
        // `…/sid/[masked]`) chains to its follower.
        let trailing = token
            .rsplit(|c: char| c.is_ascii_punctuation())
            .find(|seg| !seg.is_empty())
            .unwrap_or("");
        // Embedded trailing segment only: a standalone
        // marker in prose (`the [redacted] file`) must not
        // chain, but `/home/redacted` / `…/password` must.
        let trimmed = token.trim_end_matches(|c: char| c.is_ascii_punctuation());
        let embedded = trimmed.len() > trailing.len()
            && trimmed[..trimmed.len() - trailing.len()]
                .chars()
                .last()
                .is_some_and(|c| {
                    matches!(
                        c,
                        '/' | '\\'
                            | '?'
                            | '#'
                            | '&'
                            | ';'
                            | ','
                            | '|'
                            | '='
                            | ':'
                            | '@'
                            | '.'
                            | '-'
                            | '_'
                            | '~'
                            | '+'
                    )
                });
        // Marker assignment (`hidden=true sid SECRET`,
        // `hidden/true api SECRET`): the marker already
        // carries its value in-token, so the follower is
        // judged in key position instead of being eaten
        // as the marker tail or shielding the credential
        // behind a weak/concatenated key spelling.
        // One full-token segmentation for trailing
        // judgement: recomputing it per check made
        // alternating floods quadratic in effect.
        let token_segments = key_segments_full(token);
        if status_assignment_token(token)
            || digit_fold_status_assignment(token)
            || marker_assignment_segments(token, &token_segments)
        {
            key_next = true;
            // Judged re-arm token reading as a status
            // assignment (`y:123a alice:smith
            // alice:bb`): the foundation judges the
            // inner token, so the judged chain carries
            // through an ordinary intermediate exactly
            // like a supplement-redacted value; a plain
            // status assignment (`sealed:unknown
            // alice:smith alice:bb`) arms nothing.
            if joined_follower_rearm(token, false)
                && assignment_label_core(token).is_none()
                && joined_label_core(
                    token,
                    rest.split_whitespace()
                        .next()
                        .is_some_and(nested_assignment_label_token),
                )
                .is_none()
            {
                generic_next = true;
                status_next = true;
                credential_next = true;
                judged_chain_next = true;
            }
        } else if joined_follower_rearm(token, false)
            && token.chars().next().is_some_and(label_separator_material)
            && !is_secret_segment(&trailing.to_ascii_lowercase())
            && !is_marker_word(&trailing.to_ascii_lowercase())
        {
            // Leading-separator joined segmented token
            // standing in the supplement (`@yyy@zzz
            // paris`, `/yyy/zzz alice:bb`): the
            // trailing repeated segment is segment
            // material, not an embedded marker key
            // chaining any follower. It re-arms
            // credential-follower judgement exactly
            // like the tilde spelling (`~yyy~zzz
            // paris` stands, `~yyy~zzz alice:bb`
            // judges); an exact marker/key tail
            // (`/home/redacted SECRET`) still chains.
            generic_next = true;
            status_next = true;
            credential_next = true;
            judged_chain_next = true;
        } else if ordinary_particle_compound(token, &token_segments) {
            // Ordinary particle compound (`sign-up form`,
            // `log-in page`, `signup form`): follower
            // judged as an assignment value, ordinary
            // prose standing, non-ordinary judging.
            // Behind a spaced status/ordinary key the
            // compound is the flag value and the pair
            // judgement already armed for its follower
            // must survive (`sealed a_b colleague
            // hunterx`, `sealed a-b colleague hunterx`,
            // `flibberty sign-up colleague hunterx`
            // stood whole when the compound consumed
            // the key label as its ordinary value);
            // segmented values in every other spelling
            // (`sealed a.b colleague hunterx`) already
            // chained through the pair judgement.
            if !pair_next {
                weak_assign_next = true;
                generic_next = true;
            }
        // Digit-script segmented token standing in
        // the supplement (`yyy:a\u{2460}\u{2461}\u{2462}
        // paris`): the circled-digit tail is digit
        // material, not an embedded marker key
        // chaining any follower; it re-arms
        // credential-follower judgement below exactly
        // like the ASCII spelling (`yyy:a123 paris`
        // stands, `yyy:a123 alice:bb` judges). An
        // exact secret / marker segment still chains.
        } else if (digit_fold_judged_spelling(token, false)
            && token_segments.iter().any(|seg| {
                is_secret_segment(seg) || is_marker_word(seg) || segment_is_marker_residue(seg)
            }))
            || (!digit_fold_judged_spelling(token, false)
                && (bare_secret_key(token)
                    || (embedded && (bare_secret_key(trailing) || is_planted_marker(trailing)))
            // Embedded marker/key segment (`foo.redacted`,
            // `redacted-foo`, `foo.redacted/theme`,
            // `my.api@example.com`, `x.api@example.com`):
            // in a multi-segment token it chains to the
            // follower, never standalone prose (`the
            // [redacted] file` must not chain). A token
            // refused plain-identity protection for a key
            // subsegment must not shield its follower
            // behind the foundation redacting it whole.
            // An e-mail local part that is itself a
            // concatenated key (`user.profile@example.com`,
            // `code.review@example.com`) chains the same.
            || {
                // Full-token scan: a marker/key early in a
                // long token still chains to its follower.
                token_segments.len() >= 2
                    && (any_subsegment_segments(token, &token_segments)
                        || token
                            .split_once('@')
                            .is_some_and(|(local, _)| {
                                secret_key_strength(local) == KeyStrength::Strong
                            }))
            }
            || masking_marker_token(token)
            // Weak/identity slash compound (`api/foo`,
            // `/api/foo`, `admin/panel`, `login/page`,
            // `person/foo`, `code/review`): the compound
            // is a key label, so its follower is the
            // credential exactly like `api/foo hunterx`
            // already chained; leading-slash spelling
            // was protected as a plain path and shielded
            // it. Filesystem heads (`/home/user/app`,
            // `/private/tmp/A.app`) and ordinary paths
            // (`theme/dark`, `foo/bar`) stand.
            || {
                (token.contains('/') || token.contains('\\'))
                    && !token.contains("://")
                    && token_segments.len() >= 2
                    && token_segments.first().is_some_and(|seg| {
                        (WEAK_SEGMENTS.contains(&seg.as_str()) || is_secret_segment(seg))
                            && !matches!(
                                seg.as_str(),
                                "home" | "private" | "usr" | "var" | "etc" | "opt" | "tmp"
                                    | "root" | "mnt" | "media" | "srv" | "proc" | "sys"
                                    | "dev" | "bin" | "sbin" | "lib" | "boot" | "run"
                            )
                    })
            }))
        {
            redact_next = true;
            bare_key_next = true;
            if compound_key_token(token) || generic_compound_key(token) {
                follower_chain = 2;
            }
        } else if joined_follower_rearm(token, false) {
            // Joined segmented / mixed assignment
            // token standing in the supplement at
            // any separator placement (`y:zz~w`,
            // `y:zz/w`, `y:zz.w` standalone stood
            // whole in the supplement and the
            // foundation redacted only the inner
            // token, leaving the colon follower
            // `alice:bb` standing, where `y:z~ww`
            // judged both and the leading-separator
            // spelling already re-armed): it
            // re-arms generic follower judgement
            // exactly like the spaced nested label,
            // an ordinary follower standing
            // (`y:zz~w paris`).
            generic_next = true;
            status_next = true;
            credential_next = true;
            judged_chain_next = true;
        } else if token_segments.iter().filter(|seg| !seg.is_empty()).count() == 1
            && token_segments
                .iter()
                .find(|seg| !seg.is_empty())
                .is_some_and(|seg| WEAK_SEGMENTS.contains(&seg.as_str()))
        {
            weak_next = true;
        } else if joined_label_core(
            token,
            rest.split_whitespace()
                .next()
                .is_some_and(nested_assignment_label_token),
        )
        .is_some()
        {
            // Inner label at the tail of a joined
            // assignment token (`colleague=x: :y
            // alice:bb`, `colleague=x ::y hunterx`,
            // `colleague~x: ~y alice:bb`): whitespace
            // after the outer separator must not
            // decide whether the nested label behind
            // it judges its follower, exactly like
            // the spaced spelling (`colleague: x:
            // :y alice:bb`). An ordinary follower
            // still stands (`colleague=x: :y
            // paris`).
            generic_next = true;
            status_next = true;
            credential_next = true;
        } else if generic_follower_key(token, placeholder) {
            // Bare key candidate, any spelling class:
            // only a separator spelling next makes it a
            // structural key (`colleague = hunterx`,
            // `colleague ... hunterx`, `x --- hunterx`,
            // `ключ /// hunterx`); spaced prose
            // (`colleague page`, `hello world`) stands.
            generic_next = true;
            generic_status_key = token_segments.iter().any(|seg| {
                is_marker_word(seg) || segment_is_marker_residue(seg) || is_visibility_word(seg)
            });
        }
    }
    out
}

/// Plain e-mail token (`user@example.com`) with no
/// credential shape: local part is not a secret key and
/// carries no separator-joined value, domain is dotted
/// labels. `user+SECRET@example.com` is not plain.
fn plain_email(token: &str) -> bool {
    let core =
        token.trim_matches(|c: char| matches!(c, '<' | '>' | '(' | ')' | ',' | ';' | '"' | '\''));
    let Some((local, domain)) = core.split_once('@') else {
        return false;
    };
    // Percent-encoded separator in the local part
    // (`user%2FSECRET@example.com`, `api%2FSECRET@…`)
    // shields a slash-joined value: not plain.
    let decoded_local = percent_decode_key(local);
    if decoded_local != local
        && decoded_local
            .chars()
            .any(|c| matches!(c, '/' | '\\' | ':' | '=' | ';' | ',' | '|' | '#' | '~'))
    {
        return false;
    }
    if local.is_empty()
        || domain.contains('@')
        || !local
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | '%'))
        || secret_key_strength(local) == KeyStrength::Strong
        || is_planted_marker(local)
    {
        return false;
    }
    // Any bare key / marker subsegment, domain labels
    // included (`example.redacted`, `example.password`,
    // `redacted.example.com`, `foo.redacted@…`), shields
    // its follower behind protection: never plain.
    if any_subsegment_is_marker_or_key(core) {
        return false;
    }
    let labels: Vec<&str> = domain.split('.').collect();
    labels.len() >= 2
        && labels
            .iter()
            .all(|l| !l.is_empty() && l.chars().all(|c| c.is_ascii_alphanumeric() || c == '-'))
        && labels
            .last()
            .is_some_and(|t| t.len() >= 2 && t.chars().all(|c| c.is_ascii_alphabetic()))
}

/// Plain-userinfo URL token (`https://user@example.com/x`):
/// no password colon in the authority, user is not a secret
/// key, and the remainder carries no secret shape.
fn plain_userinfo_url(token: &str) -> bool {
    let Some(scheme_end) = token.find("://") else {
        return false;
    };
    let rest = &token[scheme_end + 3..];
    let auth_end = rest
        .find(|c: char| matches!(c, '/' | '?' | '#'))
        .unwrap_or(rest.len());
    let authority = &rest[..auth_end];
    let Some((user, host)) = authority.split_once('@') else {
        return false;
    };
    // Host must be dotted labels with an optional numeric
    // port: `example.com,password=SECRET`,
    // `example.com:password=SECRET/`,
    // `example.com;token=SECRET` are not plain authorities.
    let (host_name, port_ok) = match host.rsplit_once(':') {
        Some((name, port)) => (
            name,
            !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit()),
        ),
        None => (host, true),
    };
    let host_ok = port_ok
        && !host_name.is_empty()
        && host_name.split('.').all(|label| {
            !label.is_empty() && label.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
        });
    if user.is_empty()
        || !host_ok
        || host.contains('@')
        || !user
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
        || secret_key_strength(user) == KeyStrength::Strong
    {
        return false;
    }
    // Remainder (host/path/query/fragment) must judge clean
    // through the same pipeline pieces: no foundation secret
    // and no supplement separator shape. A trailing bare
    // key / planted marker segment (`/password`,
    // `/sid/[masked]`, `/redacted`) judges clean in
    // isolation but shields its follower once protected
    // behind a placeholder, so it is never plain.
    let remainder = &rest[auth_end..];
    // Any bare key / marker subsegment in the token, so a
    // bare host label (`https://user@example.redacted`),
    // encoded tails (`/redacted%2f`), and mid-token
    // markers (`/foo.redacted/theme`) refuse too.
    !any_subsegment_is_marker_or_key(token)
        && !foundation_redactor().contains_secret(remainder)
        && supplement_redact(remainder, "[redacted]") == remainder
}

/// Labelled audit hash (`sha256:<64 hex>`): a digest of
/// public plan material, not a credential; the foundation
/// redacts the opaque run whole, which would break audit
/// token binding display. Exact shape only.
fn plain_labelled_hash(token: &str) -> bool {
    token
        .strip_prefix("sha256:")
        .is_some_and(|hex| hex.len() == 64 && hex.bytes().all(|b| b.is_ascii_hexdigit()))
}

/// Plain filesystem path (`/home/user/app`,
/// `/private/tmp/A.app`): no strong credential segment, no
/// assignment/query/userinfo punctuation, no
/// credential-shaped segment. The foundation redacts
/// `user/`-segment paths whole; firewall app identities
/// legitimately carry them.
fn plain_path(token: &str) -> bool {
    if !token.starts_with('/') || token.contains(['=', ':', '?', '#', '&', ';', ',', '@', '%']) {
        return false;
    }
    // A weak/identity first segment (`/api/foo`,
    // `/admin/panel`, `/login/page`, `/person/foo`) is a
    // slash compound key, not a filesystem path:
    // protecting it whole shielded its follower
    // (`/api/foo hunterx` stood, `api/foo hunterx`
    // chained). Documented filesystem heads
    // (`/home/user/app`, `/private/tmp/A.app`,
    // `/usr/libexec/...`) keep protection.
    let first = token.split('/').find(|seg| !seg.is_empty()).unwrap_or("");
    let first_segments = key_segments(first);
    let weak_head = first_segments
        .first()
        .is_some_and(|seg| WEAK_SEGMENTS.contains(&seg.as_str()))
        && !matches!(
            first,
            "home"
                | "private"
                | "usr"
                | "var"
                | "etc"
                | "opt"
                | "tmp"
                | "root"
                | "mnt"
                | "media"
                | "srv"
                | "proc"
                | "sys"
                | "dev"
                | "bin"
                | "sbin"
                | "lib"
                | "boot"
                | "run"
        );
    !weak_head
        && !any_subsegment_is_marker_or_key(token)
        && token.split('/').filter(|seg| !seg.is_empty()).count() >= 2
        && token.split('/').all(|seg| {
            seg.is_empty()
                || (seg
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | '+'))
                    && secret_key_strength(seg) != KeyStrength::Strong
                    && !is_planted_marker(seg)
                    && !credential_shaped_value(seg))
        })
}

/// Metadata-noun value (`key=value`, `key: value`,
/// `token=value`, `secret=data`): the value spelling
/// is a label noun, not credential material, whatever
/// strong word spells the key. A plain word value
/// behind an exact strong key still judges
/// (`password=purple`, `key=paris`).
fn metadata_value_word(value: &str) -> bool {
    let segments = key_segments(value);
    segments.len() == 1
        && matches!(
            segments[0].as_str(),
            "value"
                | "data"
                | "field"
                | "name"
                | "type"
                | "status"
                | "mode"
                | "kind"
                | "class"
                | "category"
                | "format"
                | "label"
                | "title"
                | "text"
                | "content"
                | "item"
                | "entry"
                | "record"
        )
}

/// Ordinary assignment key/value segment judgement,
/// shared by joined, spaced, and colon-label
/// spellings. Value segments are ordinary words /
/// digit-unit config (`xterm-256color`, `14px`,
/// `100m`, `us-central1-a`), never marker/visibility
/// or strong label segments (`type=password`,
/// `overflow=hidden`, `profile=public` refuse). Key
/// segments are ordinary, with a strong segment
/// allowed only in metadata context: a compound key
/// naming a field/type/desktop/session-type
/// (`DESKTOP_SESSION=gnome`, `XDG_SESSION_TYPE=tty`,
/// `password-field=paris`, `session-type=tty`), an
/// ordinary path value (`PWD=/home/alice/project`,
/// `OLDPWD=/home/alice`), or a metadata-noun value
/// (`key=value`). A compound credential key
/// (`token-value=paris`, `secret-data=paris`,
/// `auth-header=paris`) and an exact strong key
/// (`password=purple`, `session=gnome`) refuse:
/// assignment there is credential context.
fn ordinary_assignment_key_value_ok(key: &str, value: &str) -> bool {
    let key_segments = key_segments_full(key);
    let value_segments = key_segments_full(value);
    let total = key_segments
        .iter()
        .chain(value_segments.iter())
        .filter(|seg| !seg.is_empty())
        .count();
    if total > 32 {
        return false;
    }
    let value_seg_count = value_segments.iter().filter(|seg| !seg.is_empty()).count();
    if !value_segments.iter().all(|seg| {
        seg.is_empty()
            || ((ordinary_word_segment(seg) || digit_config_segment(seg, value_seg_count))
                && !is_visibility_word(seg)
                && !is_marker_word(seg))
    }) {
        return false;
    }
    let key_segs: Vec<&String> = key_segments.iter().filter(|seg| !seg.is_empty()).collect();
    let path_value = value.contains('/') && value_seg_count >= 2;
    let metadata_value = metadata_value_word(value);
    let credential_noun_tail = key_segs.last().is_some_and(|seg| {
        matches!(
            seg.as_str(),
            "value"
                | "data"
                | "hash"
                | "id"
                | "key"
                | "token"
                | "secret"
                | "password"
                | "auth"
                | "session"
                | "cookie"
                | "bearer"
                | "basic"
                | "digest"
                | "credential"
                | "sid"
                | "pass"
                | "cert"
                | "pin"
                | "otp"
                | "jwt"
                | "mfa"
                | "sig"
                | "nonce"
                | "opaque"
                | "csrf"
                | "header"
        )
    });
    let first_strong = key_segs.first().is_some_and(|seg| {
        (is_secret_segment(seg) && !WEAK_SEGMENTS.contains(&seg.as_str()))
            || glued_key_segment(seg)
            || concatenated_key(seg)
    });
    let compound_metadata = key_segs.len() >= 2 && !(first_strong && credential_noun_tail);
    key_segs.iter().all(|seg| {
        (ordinary_word_segment(seg) && !is_visibility_word(seg) && !is_marker_word(seg))
            || path_value
            || metadata_value
            || compound_metadata
    })
}

/// Plain ordinary assignment token (`city=paris`,
/// `user=alice`, `host=localhost`, `path=/tmp/foo`,
/// `format=json`, `username=alice`,
/// `hostname=localhost`, `login-page=paris`,
/// `"user":"alice"`, `city=paris,state=texas`,
/// `TERM=xterm-256color`, `PWD=/home/alice/project`,
/// `DESKTOP_SESSION=gnome`, `font-size=14px`,
/// `zone=us-central1-a`, `limit=100m`, `key=value`):
/// a generic/weak or compound-metadata key carrying
/// an ordinary-shaped value. Protected behind
/// a placeholder so neither the foundation
/// (`user=alice`, `region=us-east-1` redact whole
/// there) nor trailing compound judgement
/// (`name=all`, `api=endpoint`, `username=alice`
/// chain/redact in the supplement) over-redacts
/// ordinary config. A status assignment
/// (`sealed:1`, `code=200`, `profile=public`) is
/// never protected: its follower is judged in key
/// position. A protected token in value position
/// is still replaced (`password city=paris`
/// redacts), so protection cannot shield a
/// credential.
/// Joined generic label carrying a colon-segmented
/// credential value (`colleague/alice:bb`,
/// `colleague\\alice:bb`, `colleague"alice:bb`,
/// `colleague@alice:bb`, `colleague~alice:bb`):
/// the suffix behind the first separator is the
/// credential, whatever separator spelling joins
/// it, exactly like the plain value behind the
/// same separators. Host/path structure keeps
/// label judgement (`example.com/alice:bb`,
/// `/home/alice:bb`), the form-space `+` spelling
/// keeps the joined-identifier design
/// (`colleague+alice:bb`), and the metadata
/// display badge stands (`name~\u{b5}:smith`).
fn joined_colon_segmented_token(token: &str) -> bool {
    let mut scan = 0usize;
    while scan < token.len() {
        match separator_at(token, scan) {
            Some((sep_len, Some(sep))) if !matches!(sep, ' ' | '+') => {
                let before = &token[..scan];
                let suffix = &token[scan + sep_len..];
                let path_context = matches!(sep, '/' | '\\')
                    && (before.is_empty() || before.contains(['.', '/', '\\', '@']));
                return !path_context
                    && !suffix.starts_with('/')
                    && generic_assignment_key(before)
                    && colon_segmented_credential_value(suffix)
                    && !metadata_display_segmented_value(before, suffix)
                    && !metadata_percent_hex_value(before, suffix);
            }
            Some((sep_len, _)) => scan += sep_len,
            None => scan += token[scan..].chars().next().map_or(1, char::len_utf8),
        }
    }
    false
}

fn plain_ordinary_assignment(token: &str) -> bool {
    memo_bool(5, token, || plain_ordinary_assignment_uncached(token))
}

fn plain_ordinary_assignment_uncached(token: &str) -> bool {
    if token.len() > 512 {
        return false;
    }
    // A math/symbol/script-boundary segment
    // separator inside a segmented credential
    // spelling (`hunter\u{2200}x`, `охотникⵍx`,
    // `键值ⵍx`) is not an ordinary assignment
    // separator: protecting the token shielded the
    // value behind every generic label spelling
    // while the equals form judged it.
    // Metadata display assignment
    // (`name=\u{1f18e}-smith`, `name\u{2f8}alice\u{2200}a\u{301}1\u{301}b`):
    // protected like the percent-hex display value,
    // before symbol-segmented judgement refuses the
    // token whole.
    {
        let mut scan = 0usize;
        while scan < token.len() {
            match separator_at(token, scan) {
                Some((sep_len, Some(sep)))
                    if !matches!(sep, '/' | '\\' | ' ' | '+' | '@' | '"') =>
                {
                    let before = &token[..scan];
                    // Consume the assignment/joiner
                    // separator only (plus an `=`/`:` run):
                    // the value itself may start with
                    // symbol material (`name=\u{1f18e}-smith`)
                    // that separator judgement would
                    // otherwise eat whole.
                    let mut pos = scan + sep_len;
                    while pos < token.len() {
                        match separator_at(token, pos) {
                            Some((len, Some(sep))) if matches!(sep, '=' | ':') => pos += len,
                            _ => break,
                        }
                    }
                    let value = &token[pos..];
                    if (metadata_display_segmented_value(before, value)
                        || metadata_percent_hex_value(before, value))
                        && !status_value(value)
                    {
                        return true;
                    }
                    break;
                }
                Some((sep_len, _)) => scan += sep_len,
                None => scan += token[scan..].chars().next().map_or(1, char::len_utf8),
            }
        }
    }
    if symbol_segmented_credential_token(token) {
        return false;
    }
    // Joined generic label carrying a
    // colon-segmented credential value
    // (`colleague~alice:bb`, `colleague-alice:bb`,
    // `colleague\u{2f8}hunter=:x`, `colleague==:x`,
    // `colleague:=:x`, `colleague=\u{de}\u{fe}:x`):
    // the value suffix behind the first separator
    // is the credential the equals form judges, not
    // an ordinary assignment tail. Protecting the
    // token read the last colon segment as an
    // ordinary value (`bb`, `x`) and shielded the
    // whole spelling behind every joined form. The
    // standalone assignment spelling stands
    // (`alice:bb`, `key:value`, `\u{de}\u{fe}:x`
    // alone: the suffix behind their colon is an
    // ordinary segment), the metadata display
    // badge stands above (`name=\u{b5}:smith`), and
    // an authority spelling keeps URL judgement
    // (`https://example.com:8080`).
    {
        let mut scan = 0usize;
        while scan < token.len() {
            match separator_at(token, scan) {
                Some((sep_len, Some(sep))) if !matches!(sep, ' ' | '+') => {
                    let before = &token[..scan];
                    let suffix = &token[scan + sep_len..];
                    let path_context = matches!(sep, '/' | '\\')
                        && (before.is_empty() || before.contains(['.', '/', '\\', '@']));
                    if !path_context
                        && !suffix.starts_with('/')
                        && suffix.contains([':', '%', '&', '\\'])
                        && generic_assignment_key(before)
                        && colon_segmented_credential_value(suffix)
                        && !metadata_display_segmented_value(before, suffix)
                        && !metadata_percent_hex_value(before, suffix)
                    {
                        return false;
                    }
                    break;
                }
                Some((sep_len, _)) => scan += sep_len,
                None => scan += token[scan..].chars().next().map_or(1, char::len_utf8),
            }
        }
    }
    // Assignment separator first, decoded spellings
    // included (`city%3dparis`, `"user":"alice"`,
    // `XDG_SESSION_TYPE=tty`): a generic joiner in
    // the key compound must not pre-empt the
    // assignment judgement behind it.
    let mut scan = 0usize;
    let mut assignment: Option<(usize, char)> = None;
    while scan < token.len() {
        match separator_at(token, scan) {
            Some((_sep_len, Some(sep))) if matches!(sep, '=' | ':') => {
                assignment = Some((scan, sep));
                break;
            }
            Some((sep_len, _)) => scan += sep_len,
            None => scan += token[scan..].chars().next().map_or(1, char::len_utf8),
        }
    }
    if let Some((at, assignment_sep)) = assignment {
        let before = &token[..at];
        if !generic_assignment_key(before) {
            return false;
        }
        let mut pos = at;
        while pos < token.len() {
            match separator_at(token, pos) {
                Some((len, Some(sep))) if sep != '"' => pos += len,
                _ => break,
            }
        }
        let value = &token[pos..];
        let colon_segmented_credential = colon_segmented_credential_token(before, assignment_sep, value, token)
                // Equals-run / encoded / `@` colon value
                // behind the assignment (`colleague=:xxx`,
                // `colleague=%3d%3ax`,
                // `colleague=alice@host:x`): ordinary
                // shape alone (`xxx`, `x` tail segment)
                // protected the token whole while the
                // colon-space spelling judged the value.
                // The metadata display badge stands
                // (`name=\u{b5}:smith`).
                || (colon_segmented_credential_value(value)
                    && !metadata_display_segmented_value(before, value)
                    && !metadata_percent_hex_value(before, value));
        return !value.is_empty()
            && !status_value(value)
            && !colon_segmented_credential
            && ((ordinary_value_shape(value) && ordinary_assignment_key_value_ok(before, value))
                || metadata_percent_hex_value(before, value)
                || metadata_display_segmented_value(before, value));
    }
    // Colon-like/generic-joiner spelling of the same
    // ordinary assignment (`name\u{2f8}alice`,
    // `key\u{205a}value`, `name~alice` redacted
    // while `name:alice` / `key=value` stood):
    // protection is separator-class independent,
    // but only where label judgement would
    // over-redact -- a weak/strong label key or a
    // metadata value. A generic compound stands on
    // its own scan (`colleague~paris`, `a;b`,
    // `sign-up`), and protecting it shielded the
    // segmented credential spelling (`hunter-x`
    // behind `colleague:`) and the spaced
    // assignment behind it (`a_b = hunterx`).
    // Slash/backslash compounds keep weak-slash
    // judgement (`api/foo`), form `+` keeps the
    // spaced design (`user+alice`), and `@` keeps
    // identity judgement (`user@example.com`): a
    // decoded token carrying any of those, or an
    // assignment spelling, is never this shape
    // (`user+SECRET@example.com`,
    // `user%2FSECRET@example.com` judge whole).
    let mut decoded = token.to_string();
    for _ in 0..3 {
        if !decoded.contains(['%', '&', '\\']) {
            break;
        }
        let next = decode_key_escapes(&percent_decode_key(&decoded));
        if next == decoded {
            break;
        }
        decoded = next;
    }
    if decoded.contains(['=', ':', '@', '/', '\\', '+', ' ']) {
        return false;
    }
    let mut scan = 0usize;
    let mut joiner: Option<usize> = None;
    while scan < decoded.len() {
        match separator_at(&decoded, scan) {
            Some((_sep_len, Some(sep)))
                if !matches!(sep, '/' | '\\' | ' ' | '+' | '@' | '"')
                    && generic_assignment_key(&decoded[..scan]) =>
            {
                joiner = Some(scan);
                break;
            }
            Some((sep_len, _)) => scan += sep_len,
            None => scan += decoded[scan..].chars().next().map_or(1, char::len_utf8),
        }
    }
    let Some(at) = joiner else {
        return false;
    };
    let before = &decoded[..at];
    let mut pos = at;
    while pos < decoded.len() {
        match separator_at(&decoded, pos) {
            Some((len, Some(sep))) if sep != '"' => pos += len,
            _ => break,
        }
    }
    let value = &decoded[pos..];
    !value.is_empty()
        && !status_value(value)
        && ordinary_value_shape(value)
        && ordinary_assignment_key_value_ok(before, value)
        && (secret_key_strength(before) != KeyStrength::None || metadata_value_word(value))
}

/// Plain ordinary spaced assignment (`user = alice`,
/// `username = alice`, `code = paris`, `city = paris`,
/// `colleague ... paris`, `hello - world`): the spaced
/// spelling of `plain_ordinary_assignment`. Protected
/// as one sequence so the foundation (`user = alice`,
/// `code = paris` redact there) and glued weak-suffix
/// bare-key judgement (`username = alice` eats the
/// value in the supplement) do not over-redact
/// ordinary config. A bare colon label
/// (`warning : ruleset`) and a status value
/// (`sealed = 1`, `profile = public`) are never
/// protected: their follower judgement differs.
fn plain_ordinary_spaced_assignment(key: &str, separator: &str, value: &str) -> bool {
    memo_bool(6, &format!("{key}\0{separator}\0{value}"), || {
        plain_ordinary_spaced_assignment_uncached(key, separator, value)
    })
}

fn plain_ordinary_spaced_assignment_uncached(key: &str, separator: &str, value: &str) -> bool {
    if key.len() > 128 || separator.len() > 64 || value.len() > 256 {
        return false;
    }
    let (sep_only, _) = separator_only_token(separator);
    if !sep_only {
        return false;
    }
    let mut decoded = separator.to_string();
    for _ in 0..3 {
        if !decoded.contains(['%', '&', '\\']) {
            break;
        }
        let next = decode_key_escapes(&percent_decode_key(&decoded));
        if next == decoded {
            break;
        }
        decoded = next;
    }
    if decoded.contains(':') && !decoded.contains(['=', '>']) {
        // Bare colon is a prose label for a generic
        // key (`warning : ruleset`, `colleague :
        // paris` stand unprotected), but a weak /
        // weak-compound key colon assignment is
        // config the foundation over-redacts
        // (`user : alice`, `username : alice`).
        let weak_key = key_segments_full(key).iter().any(|seg| {
            WEAK_SEGMENTS.contains(&seg.as_str())
                || WEAK_SEGMENTS.iter().any(|weak| {
                    seg.len() > weak.len() && (seg.starts_with(weak) || seg.ends_with(weak))
                })
        });
        if !weak_key {
            return false;
        }
    }
    if !generic_assignment_key(key) || status_value(value) {
        return false;
    }
    if metadata_percent_hex_value(key, value) || metadata_display_segmented_value(key, value) {
        return true;
    }
    // Colon-segmented credential value behind the
    // spaced separator (`colleague : =:x`,
    // `colleague = alice:bb`): ordinary shape alone
    // (`=:x` reads as separator material plus an
    // ordinary segment) protected the sequence
    // whole while the joined spelling judged.
    if colon_segmented_credential_value(value) {
        return false;
    }
    ordinary_value_shape(value) && ordinary_assignment_key_value_ok(key, value)
}

/// Plain ordinary label sequence (`name: alice`,
/// `- name: alice`, `key: value`, `owner: alice`,
/// `username: alice`, `city: paris`, and the
/// colon-like/generic-joiner spellings
/// `name\u{589} alice`, `key\u{205a} value`,
/// `name~ alice`, `name%3a alice`): a label key
/// carrying an ordinary value in the next token,
/// whatever separator spelling trails the key.
/// Protected as one sequence so weak/strong label
/// judgement does not eat the ordinary value
/// (`name: alice` redacted `alice`, `key: value`
/// redacted `value`, and the colon-like spelling
/// leaked the mirror image: the label stood but
/// the ordinary value redacted, while a
/// non-ordinary follower stood whole). A
/// non-ordinary value judges (`name: hunterx`,
/// `name\u{2f8} hunterx`), a status value chains
/// its follower (`sealed: unknown colleague
/// hunterx`), and an exact strong key with a
/// plain word value judges (`key: paris`,
/// `password: purple`, `password\u{2f8} purple`).

/// Metadata/identity colon label carrying a
/// plural/camelCase/concatenated segmented display
/// value (`name: alice-passwords`,
/// `name: alicePassword`, `owner: alice-tokens`):
/// the label names a display field, so the ordinary
/// head segment is the display value and the
/// plural/camel label segment is its compound
/// spelling, exactly like `name: alice-smith`. A
/// generic label judges the same value
/// (`colleague: hunter-passwords`,
/// `colleague: alice-passwords` redact like the
/// equals spelling), and the exact singular
/// segmented spelling keeps credential judgement
/// behind every label (`name: alice-password`
/// redacts).
fn metadata_colon_label_segmented_value(key: &str, value: &str) -> bool {
    let key_segments = key_segments_full(key);
    let key_segs: Vec<&String> = key_segments.iter().filter(|seg| !seg.is_empty()).collect();
    if key_segs.len() != 1
        || !matches!(
            key_segs[0].as_str(),
            "admin"
                | "root"
                | "owner"
                | "tenant"
                | "operator"
                | "principal"
                | "subject"
                | "member"
                | "group"
                | "role"
                | "service"
                | "system"
                | "guest"
                | "customer"
                | "employee"
                | "manager"
                | "supervisor"
                | "person"
                | "actor"
                | "agent"
                | "identity"
                | "party"
                | "entity"
                | "contact"
                | "profile"
                | "device"
                | "host"
                | "node"
                | "peer"
                | "caller"
                | "sender"
                | "recipient"
                | "creator"
                | "editor"
                | "viewer"
                | "reader"
                | "writer"
                | "approver"
                | "reviewer"
                | "assignee"
                | "reporter"
                | "requester"
                | "provider"
                | "vendor"
                | "partner"
                | "organization"
                | "org"
                | "company"
                | "team"
                | "department"
                | "workspace"
                | "email"
                | "phone"
                | "address"
                | "name"
                | "author"
                | "staff"
                | "moderator"
                | "title"
                | "label"
                | "city"
                | "region"
                | "country"
                | "language"
                | "locale"
                | "type"
                | "mode"
                | "kind"
                | "class"
                | "category"
                | "format"
                | "text"
                | "content"
                | "item"
                | "entry"
                | "record"
                | "field"
        )
    {
        return false;
    }
    if !segmented_label_credential_value(value)
        || value.len() > 24
        || value.bytes().any(|b| b.is_ascii_digit())
    {
        return false;
    }
    // Display value shape only: one ordinary head
    // segment carrying one label segment
    // (`alice-passwords`, `alicePassword`). A
    // credential spelling behind the same label
    // (`name: hunter2secretvalue`,
    // `name: secretvalue`) is not a display value.
    let value_runs: Vec<&str> = value
        .split(|c: char| !c.is_alphanumeric() || is_modifier_letter(c))
        .filter(|run| !run.is_empty())
        .collect();
    let mut expanded: Vec<String> = Vec::new();
    for run in &value_runs {
        let Some(segments) = expand_label_value_segment(run) else {
            return false;
        };
        expanded.extend(segments);
    }
    if expanded.len() != 2
        || expanded[0].len() < 3
        || label_segment_normalized(&expanded[0]).is_some()
        || !ordinary_word_segment(&expanded[0])
        || label_segment_normalized(&expanded[1]).is_none()
    {
        return false;
    }
    // Plural/camel/concatenated spelling only: the
    // exact singular segmented spelling
    // (`alice-password`) is credential judgement
    // behind every label.
    let camel = value
        .chars()
        .zip(value.chars().skip(1))
        .any(|(prev, c)| prev.is_ascii_lowercase() && c.is_ascii_uppercase());
    if camel {
        return true;
    }
    let runs: Vec<&str> = value
        .split(|c: char| !c.is_alphanumeric() || is_modifier_letter(c))
        .filter(|run| !run.is_empty())
        .collect();
    runs.iter().any(|run| {
        let lower = run.to_ascii_lowercase();
        // Concatenated compound (`alicepassword`).
        expand_label_value_segment(run).is_some_and(|expanded| expanded.len() >= 2)
            && runs.len() == 1
            // Plural label segment (`alice-passwords`).
            || label_segment_normalized(&lower)
                .is_some_and(|normalized| normalized != lower)
    })
}

fn plain_ordinary_colon_label(key_token: &str, value: &str) -> bool {
    // Cheap gate before the memo key allocation:
    // a label token trails separator material
    // (literal, or an encoded spelling ending in
    // key-material bytes).
    if key_token.len() > 192
        || value.len() > 256
        || (key_token
            .chars()
            .last()
            .is_some_and(|c| c.is_alphanumeric())
            && !key_token.contains(['%', '&', '\\']))
    {
        return false;
    }
    memo_bool(7, &format!("{key_token}\0{value}"), || {
        plain_ordinary_colon_label_uncached(key_token, value)
    })
}

fn plain_ordinary_colon_label_uncached(key_token: &str, value: &str) -> bool {
    // Trailing separator run behind the key, any
    // spelling class (`name:`, `name\u{2f8}`,
    // `name~`, `name%3a`, `name&#58;`,
    // `colleague-foo\u{2f8}`): the first position
    // whose remainder is separator material whole.
    // Slash/backslash/form/identity spellings keep
    // their own judgement, as in
    // `plain_ordinary_assignment`.
    let mut key: Option<&str> = None;
    let mut scan = 0usize;
    while scan < key_token.len() {
        match separator_at(key_token, scan) {
            Some((sep_len, Some(sep))) if !matches!(sep, '/' | '\\' | ' ' | '+' | '@' | '"') => {
                let mut pos = scan;
                let mut separator_only = true;
                while pos < key_token.len() {
                    match separator_at(key_token, pos) {
                        Some((len, Some(sep)))
                            if !matches!(sep, '/' | '\\' | ' ' | '+' | '@' | '"') =>
                        {
                            pos += len;
                        }
                        _ => {
                            separator_only = false;
                            break;
                        }
                    }
                }
                if separator_only && pos == key_token.len() {
                    key = Some(&key_token[..scan]);
                    break;
                }
                scan += sep_len;
            }
            Some((sep_len, _)) => scan += sep_len,
            None => scan += key_token[scan..].chars().next().map_or(1, char::len_utf8),
        }
    }
    let Some(key) = key else {
        return false;
    };
    if key.is_empty()
        || key.len() > 128
        || key.contains(['=', ':'])
        || !generic_assignment_key(key)
        || status_value(value)
    {
        return false;
    }
    if metadata_colon_label_segmented_value(key, value)
        || metadata_percent_hex_value(key, value)
        || metadata_display_segmented_value(key, value)
    {
        return true;
    }
    // Colon-segmented credential value behind the
    // label (`colleague: =:x`, `colleague: alice:bb`,
    // `colleague: \u{de}\u{fe}:x`): ordinary shape
    // alone protected the sequence whole while the
    // equals spelling judged the same value. The
    // metadata display badge above stands
    // (`name: \u{b5}:smith`).
    if colon_segmented_credential_value(value) {
        return false;
    }
    ordinary_value_shape(value) && ordinary_assignment_key_value_ok(key, value)
}

/// Follower behind a protected ordinary assignment /
/// identity token that must judge instead of standing
/// behind protection (`city=paris hunterx`,
/// `city=paris colleague hunterx`,
/// `sealed:flibberty colleague hunterx`,
/// `city=paris SECRETVALUE`, `x=paris zzqx`): a
/// plain non-ordinary or credential-shaped follower
/// alone, a key candidate carrying a non-ordinary
/// value, or a status/ordinary assignment carrying
/// one. Prose followers stand (`city=paris trail
/// file`, `api=endpoint trail`), and a following
/// ordinary assignment / identity / labelled hash
/// judges on its own scan (`city=paris
/// state=texas`, `city=paris user@example.com`).
/// Credential value behind one or more nested
/// label / separator tokens (`:y alice:bb`,
/// `~y alice:bb`, `=y hunterx`, `%7ey alice:bb`,
/// `x: hunterx`): separator placement, class or
/// encoding around the inner label must not change
/// the judgement, and the plain and colon-segmented
/// value shapes share it (`x: =y hunterx` stood
/// while `x: =y alice:bb` and `x: :y hunterx`
/// judged). An ordinary follower stops the scan
/// (`~y paris`, `~y alice:smith` stand), and a
/// credential spelling with no nested label in
/// front of it keeps its standalone judgement
/// (`city=paris alice:bb` stands).
/// Separator-joined segmented token whose own
/// judgement is the credential value, not a nested
/// label (`~hunterx~y`, `~y~hunterx`, symbol-segment
/// spellings, `hunter-password`, a joined assignment
/// carrying its value): behind a label its follower
/// judges exactly like the spaced spelling
/// (`~hunterx ~y alice:bb`), so the scan looks
/// through it instead of letting it shield the
/// colon follower while the plain follower judged.
/// A plain ordinary assignment / identity / host
/// spelling keeps its standalone judgement
/// (`alice:bb`, `alice:smith`).
fn joined_segmented_token(token: &str) -> bool {
    if token.is_empty() || token.len() > 256 {
        return false;
    }
    // Digit-script status assignment
    // (`yyy:\u{661}\u{662}\u{663}`) is the status
    // spelling its ASCII form is (`yyy:123`), not a
    // joined segmented value carrying label context
    // to its follower (`yyy:\u{661}\u{662}\u{663}
    // alice:bb` judged the follower while
    // `yyy:123 alice:bb` stands).
    if digit_fold_status_assignment(token) {
        return false;
    }
    let mut decoded = token.to_string();
    for _ in 0..3 {
        if !decoded.contains(['%', '&', '\\']) {
            break;
        }
        let next = decode_key_escapes(&percent_decode_key(&decoded));
        if next == decoded {
            break;
        }
        decoded = next;
    }
    decoded
        .split(label_separator_material)
        .filter(|core| !core.is_empty())
        .count()
        >= 2
        && segmented_value_token(token)
        && !plain_ordinary_assignment(token)
        && !plain_email(token)
        && !plain_userinfo_url(token)
        && !plain_labelled_hash(token)
}

/// Joined assignment spelling in a non-literal
/// separator class (`y\u{2f8}z`, `alice\u{ff1a}smith`,
/// modifier/fullwidth colon or equals): an ordinary
/// assignment value behind a label, whose follower
/// judges exactly like the spaced spelling
/// (`y \u{2f8} z alice:bb`), instead of shielding it
/// while the literal spelling (`alice:smith
/// alice:bb`) keeps its standalone follower. A
/// credential spelling in the same class
/// (`alice\u{2f8}bb`) is the segmented value itself,
/// judged by `joined_segmented_token`.
fn joined_assignment_token(token: &str) -> bool {
    if token.is_empty() || token.len() > 256 || !plain_ordinary_assignment(token) {
        return false;
    }
    let mut decoded = token.to_string();
    for _ in 0..3 {
        if !decoded.contains(['%', '&', '\\']) {
            break;
        }
        let next = decode_key_escapes(&percent_decode_key(&decoded));
        if next == decoded {
            break;
        }
        decoded = next;
    }
    let cores = decoded
        .split(label_separator_material)
        .filter(|core| !core.is_empty())
        .count();
    let separators: Vec<char> = decoded
        .chars()
        .filter(|c| label_separator_material(*c))
        .collect();
    cores >= 2
        && !separators.is_empty()
        && separators.iter().all(|c| {
            matches!(crabby_redact::fold_char(*c), ':' | '=')
                || matches!(unicode_joiner(*c), Some(':' | '='))
        })
        && separators.iter().any(|c| !matches!(c, ':' | '='))
}

/// Separator-joined label segments in one token
/// (`~y~z`, `y~z`, `:y:z`, `alice~bb`), decoded:
/// the joined spelling of the spaced nested label
/// (`~y ~z`), re-arming follower judgement
/// wherever the spaced spelling does.
fn joined_label_segments(token: &str) -> bool {
    if token.is_empty() || token.len() > 256 {
        return false;
    }
    let mut decoded = token.to_string();
    for _ in 0..3 {
        if !decoded.contains(['%', '&', '\\']) {
            break;
        }
        let next = decode_key_escapes(&percent_decode_key(&decoded));
        if next == decoded {
            break;
        }
        decoded = next;
    }
    decoded
        .split(label_separator_material)
        .filter(|core| !core.is_empty())
        .count()
        >= 2
}

/// Joined segmented / assignment / label token whose
/// follower judges exactly like the spaced spelling,
/// judged by separator category and token shape, never
/// by segment length, segment count, separator class
/// or token length: `~yyy~zzz`, `~y~y~y`, a joined
/// token of 500 segments, the literal assignment
/// spelling behind a label (`y:z`, `y=z`, `alice:bb`
/// behind `colleague: x:`), a long label core
/// (`y` + 129 chars + `:`) and a long joined core
/// (`y` + 126 chars + modifier-colon + `z`) all
/// re-arm follower judgement, where the finite
/// segmented-value / label-core / 256-byte joined
/// judgements shielded the colon follower
/// (`alice:bb` stood in display and capped sinks
/// while `hunterx` chained). A plain literal
/// assignment spelling re-arms only in label context
/// and only where its own value judges
/// (`y:z alice:bb` behind a label judges, standalone
/// `y:z alice:bb`, `alice:smith alice:bb` and
/// `sealed:unknown alice:bb` stand), a mixed
/// assignment token (`y:z~w`, `y~z=w`, `a:b~c`)
/// re-arms by separator category at every segment
/// length, exactly like the non-literal joined
/// spelling (`y~z~w`) and the lengthened spelling
/// (`yyy:zzz~www`): judging only where the token
/// itself read as the credential shielded the colon
/// follower behind every short mixed spelling while
/// `hunterx` chained. A numeric segmented config
/// assignment standalone (`discount=50%off`,
/// `version=1~2`) keeps its standalone judgement,
/// and a digit-tail assignment / host spelling
/// (`yyy:123`, `host:8080`, `example.com:8080`,
/// `host=8080`) re-arms in label context at every
/// digit-tail length, where the inner token already
/// judges, while standalone it keeps its identity
/// judgement (`example.com:8080 alice:bb` stands).
/// Plain identity / path spellings keep their
/// standalone judgement (`user@example.com`,
/// `/home/user/app`). A standalone token the
/// foundation itself already judges as the
/// credential (`y:1=2`, `yyy:123.456`, `yyy:123a`,
/// `yyy:a123`, `yyy:12a3`) re-arms its follower by
/// that same judgement, never by a digit-core
/// category table: the inner token redacted while
/// the colon follower stood in display and capped
/// sinks, where the spaced / behind-label spelling
/// judged both and an ordinary follower stood. A
/// digit-core host spelling behind a label
/// (`127.0.0.1:8080`, `1.2.3:8080` behind
/// `colleague: x:`) re-arms exactly like the
/// alphabetic host spelling (`host:8080`,
/// `example.com:8080` there): gating on an
/// alphabetic core shielded the follower behind
/// every digit host, while standalone
/// `127.0.0.1:8080 alice:bb` and a bare time /
/// port spelling behind a label (`12:30`) stand.
/// An equals-joined outer label carrying a digit
/// host / digit-mixed value
/// (`colleague=127.0.0.1:8080`, `colleague=fe80::1:8080`,
/// `colleague=y:1=2`, encoded and run spellings)
/// is the same label context as the colon / spaced
/// spelling (`colleague: 127.0.0.1:8080`,
/// `colleague = 127.0.0.1:8080` judged the follower
/// while the joined equals spelling stood whole):
/// a token with two assignment-separator groups
/// and a digit core is a nested assignment, at
/// every digit-tail length and whichever
/// assignment separator came first (`y:12=34`,
/// `y=1=2`, `y=12:34` stood whole while `y:1=2`
/// judged both and the behind-label spelling
/// judged the follower). Digit judgement is by
/// numeric category in every script
/// (`yyy:\u{661}\u{662}\u{663}a` stood whole while
/// the ASCII and fullwidth spellings judged both,
/// and the same spelling behind a label judged):
/// gating the inner-judged re-arm on an ASCII
/// digit was a digit-script table. An ordinary
/// follower stands behind every spelling
/// (`colleague=127.0.0.1:8080 paris`), and a plain
/// ordinary assignment keeps its standalone
/// judgement (`colleague=paris`, `city=paris:france`,
/// `theme=dark=blue`, `name=\u{b5}:smith`).
fn joined_follower_rearm(token: &str, in_label_context: bool) -> bool {
    // Memoised by spelling and context: a repeated
    // joined-token flood (`y:z~w` x4000) re-judged
    // the same token, foundation scan included, at
    // every occurrence. Distinct spellings judge
    // once; the cache bound keeps work linear.
    memo_bool(if in_label_context { 11 } else { 10 }, token, || {
        joined_follower_rearm_uncached(token, in_label_context)
    })
}

/// Colon assignment carrying a digit-first mixed
/// tail (`y:123a`, `yy:123a`, `abc:1a`,
/// `y:\u{967}\u{968}\u{969}a`, `y:\u{967}a`): the
/// colon-segmented credential spelling at every
/// head length, tail length and digit script,
/// exactly like the repeated-head spelling
/// (`yyy:123a`) and the ASCII spelling
/// (`y:12a`). Judging by the head's ordinary-word
/// shape (`y` / `yy` / `abc` ordinary, `yyy`
/// repeated) and by the tail's digit-script /
/// digit-count shape shielded the follower behind
/// every short head (`y:123a alice:bb` stood whole
/// while `yyy:123a alice:bb` judged both;
/// `y:\u{967}\u{968}\u{969}a hunterx` redacted the
/// inner token while the follower stood;
/// `y:\u{967}\u{968}a hunterx` stood whole while
/// `y:12a hunterx` judged both). The equals
/// spelling keeps its config judgement
/// (`yyy=123a alice:bb`, `y=123a hunterx` stand
/// the inner token), a pure digit tail keeps the
/// digit-tail judgement (`yyy:123 alice:bb`
/// stands), an alpha-first acronym tail keeps its
/// judgement (`y:a1 alice:bb` stands), and an
/// ordinary follower stands (`y:123a paris`).
fn colon_digit_mixed_assignment(token: &str) -> bool {
    if token.is_empty() || token.len() > 256 {
        return false;
    }
    let mut decoded = token.to_string();
    for _ in 0..3 {
        if !decoded.contains(['%', '&', '\\']) {
            break;
        }
        let next = decode_key_escapes(&percent_decode_key(&decoded));
        if next == decoded {
            break;
        }
        decoded = next;
    }
    let assignment_class = |c: char| {
        matches!(crabby_redact::fold_char(c), ':' | '=')
            || matches!(unicode_joiner(c), Some(':' | '='))
    };
    let colon_class =
        |c: char| crabby_redact::fold_char(c) == ':' || unicode_joiner(c) == Some(':');
    let mut chars = decoded.char_indices().peekable();
    while let Some((at, c)) = chars.next() {
        if label_separator_material(c) && assignment_class(c) {
            let head = &decoded[..at];
            let mut end = at + c.len_utf8();
            let mut run_has_colon = colon_class(c);
            while let Some(&(next_at, next)) = chars.peek() {
                if label_separator_material(next) && assignment_class(next) {
                    run_has_colon |= colon_class(next);
                    end = next_at + next.len_utf8();
                    chars.next();
                } else {
                    break;
                }
            }
            if !run_has_colon || !head.chars().any(|c| c.is_alphabetic()) {
                return false;
            }
            let tail = decoded[end..].trim_end_matches(|c: char| !c.is_alphanumeric());
            return !tail.is_empty()
                && tail.chars().all(|c| c.is_alphanumeric())
                && tail.chars().next().is_some_and(|c| c.is_numeric())
                && tail.chars().any(|c| c.is_alphabetic());
        }
    }
    false
}

/// Digit-script spelling of a token the foundation
/// already judges in its ASCII-digit spelling
/// (`yyy:\u{661}\u{662}\u{663}a` for `yyy:123a`):
/// numeric-category chars fold to ASCII digits
/// for judgement only, so digit script cannot
/// exempt a segmented value the ASCII spelling
/// redacts, while a pure digit tail the ASCII
/// spelling keeps (`yyy:\u{661}\u{662}\u{663}` for
/// `yyy:123`) keeps its judgement. Only where the
/// foundation keeps the original spelling: a
/// spelling it already judges keeps its exact
/// output.
/// Numeric-category chars fold to varied ASCII
/// digits for judgement only (`\u{661}\u{662}\u{663}`
/// to `123`): folding every digit to one spelling
/// (`111`) read as a repeated-digit status tail
/// the varied spelling is not.
fn digit_fold_spelling(token: &str) -> String {
    let mut digit = 0u8;
    token
        .chars()
        .map(|c| {
            if c.is_numeric() {
                digit = digit % 9 + 1;
                (b'0' + digit) as char
            } else {
                c
            }
        })
        .collect()
}

fn digit_fold_judged(token: &str) -> bool {
    digit_fold_judged_spelling(token, true)
}

fn digit_fold_judged_spelling(token: &str, foundation_keeps_original: bool) -> bool {
    memo_bool(
        if foundation_keeps_original { 12 } else { 13 },
        token,
        || digit_fold_judged_spelling_uncached(token, foundation_keeps_original),
    )
}

fn digit_fold_judged_spelling_uncached(token: &str, foundation_keeps_original: bool) -> bool {
    if token.len() > 256
        || token.is_ascii()
        || !token.chars().any(|c| c.is_numeric() && !c.is_ascii_digit())
        || (foundation_keeps_original && foundation_redactor().redact(token) != token)
    {
        return false;
    }
    let folded = digit_fold_spelling(token);
    (!plain_ordinary_assignment(&folded) || colon_digit_mixed_assignment(&folded))
        && foundation_redactor().redact(&folded) != folded
}

/// Digit-script status assignment
/// (`yyy:\u{ff11}\u{ff12}\u{ff13}`, `yyy:\u{b9}\u{b2}\u{b3}`):
/// the ASCII-digit spelling (`yyy:123`) is a status
/// assignment standing with its follower in key
/// position, so the digit-script spelling is too;
/// reading the symbol-digit tail as an embedded
/// marker key ate the ordinary follower
/// (`yyy:\u{ff11}\u{ff12}\u{ff13} paris` redacted
/// `paris`).
fn digit_fold_status_assignment(token: &str) -> bool {
    if token.len() > 256
        || token.is_ascii()
        || !token.chars().any(|c| c.is_numeric() && !c.is_ascii_digit())
    {
        return false;
    }
    // Pure digit tail only: a separator or
    // alphabetic tail keeps its symbol judgement
    // (`colleague=\u{2460}-x` redacts the value,
    // `colleague=:x\u{b2}` redacts the value only),
    // where folding first read both as status
    // assignments standing whole.
    let Some((_, tail)) = token.rsplit_once(|c: char| {
        matches!(crabby_redact::fold_char(c), ':' | '=')
            || matches!(unicode_joiner(c), Some(':' | '='))
    }) else {
        return false;
    };
    if tail.is_empty() || !tail.chars().all(|c| c.is_numeric()) {
        return false;
    }
    let folded = digit_fold_spelling(token);
    status_assignment_token(&folded)
}

/// Nested assignment token shape: two
/// assignment-separator groups with a digit core
/// and an alphabetic core (`y:1:2`, `y=1:2`,
/// `colleague=127.0.0.1:8080`), judged by
/// separator category and numeric category in
/// every script, never by tail length.
fn nested_digit_assignment_token(token: &str) -> bool {
    let assignment_class = |c: char| {
        matches!(crabby_redact::fold_char(c), ':' | '=')
            || matches!(unicode_joiner(c), Some(':' | '='))
    };
    let mut assignment_groups = 0usize;
    let mut in_assignment_run = false;
    let mut in_core = false;
    let mut core_digits = true;
    let mut any_digit_core = false;
    let mut alphabetic_core = false;
    for c in token.chars() {
        if label_separator_material(c) {
            if in_core {
                any_digit_core |= core_digits;
                in_core = false;
            }
            if assignment_class(c) {
                if !in_assignment_run {
                    assignment_groups += 1;
                    in_assignment_run = true;
                }
            } else {
                in_assignment_run = false;
            }
        } else {
            if !in_core {
                in_core = true;
                core_digits = true;
            }
            alphabetic_core |= c.is_alphabetic();
            core_digits &= c.is_numeric();
            in_assignment_run = false;
        }
    }
    if in_core {
        any_digit_core |= core_digits;
    }
    assignment_groups >= 2 && any_digit_core && alphabetic_core
}

fn joined_follower_rearm_uncached(token: &str, in_label_context: bool) -> bool {
    if token.is_empty() || token.contains("://") {
        return false;
    }
    // Encoded spelling judges like the literal
    // spelling (`colleague%3d127.0.0.1:8080`,
    // `colleague&#61;127.0.0.1:8080` stood whole
    // while the literal equals spelling judged):
    // decode generatively and judge the decoded
    // token, which is always shorter, so the
    // recursion terminates. An ordinary encoded
    // assignment keeps its judgement
    // (`city%3dparis`).
    if token.len() <= 128 && token.contains(['%', '&', '\\']) {
        let mut decoded = token.to_string();
        for _ in 0..3 {
            let next = decode_key_escapes(&percent_decode_key(&decoded));
            if next == decoded {
                break;
            }
            decoded = next;
        }
        if decoded.len() < token.len() && joined_follower_rearm(&decoded, in_label_context) {
            return true;
        }
    }
    let assignment_class = |c: char| {
        matches!(crabby_redact::fold_char(c), ':' | '=')
            || matches!(unicode_joiner(c), Some(':' | '='))
    };
    let mut cores = 0usize;
    let mut in_core = false;
    let mut core_alphabetic = false;
    let mut core_digits = true;
    let mut alphabetic_core = false;
    let mut last_core_digits = false;
    let mut any_digit_core = false;
    let mut any_separator = false;
    let mut all_literal_assignment = true;
    let mut all_dot = true;
    let mut all_dot_or_colon = true;
    let mut contains_literal_assignment = false;
    let mut leading_separator = false;
    let mut trailing_separator = false;
    let mut leading_assignment = false;
    let mut trailing_assignment = false;
    let mut any_digit_char = false;
    let mut any_ascii_digit = false;
    let mut separator_count = 0usize;
    let mut has_assignment_separator = false;
    let mut assignment_groups = 0usize;
    let mut in_assignment_run = false;
    let mut separator_groups = 0usize;
    let mut in_separator_run = false;
    let mut first_assignment_class: Option<char> = None;
    for (idx, c) in token.chars().enumerate() {
        if label_separator_material(c) {
            if in_core {
                cores += 1;
                alphabetic_core |= core_alphabetic;
                last_core_digits = core_digits;
                any_digit_core |= core_digits;
                in_core = false;
            }
            any_separator = true;
            separator_count += 1;
            if !in_separator_run {
                separator_groups += 1;
                in_separator_run = true;
            }
            has_assignment_separator |= assignment_class(c);
            if assignment_class(c) && first_assignment_class.is_none() {
                first_assignment_class =
                    Some(if matches!(crabby_redact::fold_char(c), ':' | '=') {
                        crabby_redact::fold_char(c)
                    } else {
                        unicode_joiner(c).unwrap_or(':')
                    });
            }
            if assignment_class(c) {
                if !in_assignment_run {
                    assignment_groups += 1;
                    in_assignment_run = true;
                }
            } else {
                in_assignment_run = false;
            }
            if idx == 0 {
                leading_separator = true;
                leading_assignment = assignment_class(c);
            }
            trailing_separator = true;
            trailing_assignment = assignment_class(c);
            if matches!(c, ':' | '=') {
                contains_literal_assignment = true;
            } else {
                all_literal_assignment = false;
            }
            if c != '.' {
                all_dot = false;
            }
            if !matches!(c, '.' | ':') {
                all_dot_or_colon = false;
            }
        } else {
            if !in_core {
                in_core = true;
                core_alphabetic = false;
                core_digits = true;
            }
            core_alphabetic |= c.is_alphabetic();
            // Numeric category, every digit script:
            // an ASCII-digit gate exempted the
            // Arabic-Indic / Extended Arabic-Indic
            // spelling (`yyy:\u{661}\u{662}\u{663}a`)
            // the ASCII spelling judges.
            any_digit_char |= c.is_numeric();
            any_ascii_digit |= c.is_ascii_digit();
            core_digits &= c.is_numeric();
            in_separator_run = false;
            trailing_separator = false;
            trailing_assignment = false;
            in_assignment_run = false;
        }
    }
    if in_core {
        cores += 1;
        alphabetic_core |= core_alphabetic;
        last_core_digits = core_digits;
        any_digit_core |= core_digits;
    }
    let _ = any_ascii_digit;
    if cores == 0 || !any_separator || all_dot {
        return false;
    }
    // Colon digit-mixed assignment (`y:123a`,
    // `abc:1a`, `y:\u{967}\u{968}\u{969}a`):
    // follower judgement follows the inner
    // judgement at every head length, tail length
    // and digit script, exactly like the
    // repeated-head spelling (`yyy:123a`); the
    // plain-ordinary head shape must not shield
    // the colon follower (`y:123a alice:bb` stood
    // whole, contains=false, while `y:123a
    // hunterx` and `yyy:123a alice:bb` judged
    // both). An ordinary follower still stands
    // (`y:123a paris`).
    if colon_digit_mixed_assignment(token) {
        return true;
    }
    // The token's own foundation judgement, for a
    // digit / mixed assignment spelling the shape
    // branches below would exempt standalone
    // (`y:1=2`, `yyy:123.456`, `yyy:123a`): follower
    // judgement follows the inner judgement itself,
    // so no digit-core length / category table can
    // shield the follower behind a token that
    // already redacts, while a token the foundation
    // keeps (`discount=50%off`, `version=1~2`,
    // `example.com:8080`, `yyy=123a`) and a plain
    // ordinary assignment it would redact without
    // protection (`y:a1`, `alice:bb`) keep their
    // standalone follower judgement.
    // Inner-judged re-arm: an ASCII-digit or
    // multi-assignment inner token the
    // foundation judges (`yyy:123a`, `y:a=b`), or a
    // digit-script spelling it judges folded
    // (`yyy:\u{661}\u{662}\u{663}a`). A generic
    // assignment whose value the supplement judges
    // in place keeps its exact output
    // (`colleague=:x\u{b2}` redacts the value only).
    let inner_judged = || {
        token.len() <= 256
            && has_assignment_separator
            && !plain_ordinary_assignment(token)
            && ((any_digit_char || assignment_groups >= 2)
                && foundation_redactor().redact(token) != token
                || (any_digit_char && digit_fold_judged_spelling(token, false)))
    };
    // Nested assignment token: two
    // assignment-separator groups with a digit
    // core and an alphabetic core
    // (`colleague=127.0.0.1:8080`, `y:12=34`,
    // `y=1=2`, `y=12:34`, `fe80::1:8080`), at
    // every digit-tail length and whichever
    // separator came first. The equals-joined
    // outer label is the same label context as
    // the colon / spaced spelling, and the
    // digit-tail length must not expire follower
    // judgement where the short tail judged
    // (`y:1=2`, `y=1:2`). A plain ordinary
    // assignment with no digit core keeps its
    // standalone judgement (`city=paris:france`,
    // `theme=dark=blue`, `name=\u{b5}:smith`), a
    // digit-only time / port spelling keeps its
    // identity judgement (`12:30:45`), and an
    // ordinary follower stands
    // (`colleague=127.0.0.1:8080 paris`).
    let nested_digit_assignment = assignment_groups >= 2 && any_digit_core && alphabetic_core;
    // Judged assignment value: the value behind the
    // first assignment separator already judges as
    // the credential (`colleague=hunterx`,
    // `colleague==y:z`, `colleague==y=z` stood with
    // their colon follower while the colon / spaced
    // spellings and `colleague=alice:bb` judged
    // both), or the token itself is a judged
    // generic assignment that is not a status flag
    // (`team=k8s`, `password=paris`,
    // `yyy:\u{967}\u{968}\u{969}` where the
    // foundation already redacts the inner token).
    // Follower judgement follows the inner
    // judgement, whatever the outer separator
    // spelling or run length. A plain ordinary
    // assignment keeps its standalone judgement
    // (`colleague=paris`, `colleague=alice:smith`,
    // `name=\u{b5}:smith`, `key:value`), a status
    // flag keeps its follower judgement
    // (`hidden=paris`, `sealed:unknown`), and a
    // pure digit tail keeps the digit-tail
    // judgement (`yyy:123`, `yyy:\u{661}\u{662}\u{663}`
    // stand whole; a digit-script tail the
    // foundation already judges re-arms by the
    // token judgement above, never by script).
    let judged_assignment = {
        let mut suffix_judged = false;
        let mut chars = token.char_indices().peekable();
        while let Some((at, c)) = chars.next() {
            if label_separator_material(c) && assignment_class(c) {
                let mut end = at + c.len_utf8();
                while let Some(&(next_at, next)) = chars.peek() {
                    if label_separator_material(next) && assignment_class(next) {
                        end = next_at + next.len_utf8();
                        chars.next();
                    } else {
                        break;
                    }
                }
                let suffix = &token[end..];
                suffix_judged = !suffix.is_empty()
                    && suffix.chars().any(|c| c.is_alphabetic())
                    && (generic_assignment_value(suffix)
                        || colon_segmented_credential_value(suffix)
                        || segmented_value_token(suffix));
                break;
            }
        }
        !plain_ordinary_assignment(token)
            && (suffix_judged
                || (generic_assignment_value(token)
                    && !status_assignment_token(token)
                    && token.len() <= 256
                    && foundation_redactor().redact(token) != token))
    };
    // Colon-first mixed digit groups (`y:1~2`,
    // `y:1/2`, `y:1@2`, `y:1-2`, `y:1+2`, `y:1;2`
    // stood whole while `y~1~2`, `y/1/2` and
    // `y:1=2` judged the follower): two separator
    // groups with a digit core behind a colon
    // assignment is the segmented spelling, judged
    // category-generatively whatever the second
    // separator class. The equals-first spelling
    // is the numeric config assignment and keeps
    // its standalone judgement (`version=1~2`,
    // `discount=50%off`, `range=1~10` stand).
    let colon_first_digit_mixed = first_assignment_class == Some(':')
        && separator_groups >= 2
        && any_digit_core
        && alphabetic_core;
    if !alphabetic_core {
        // Digit-core host spelling behind a label
        // (`127.0.0.1:8080`, `1.2.3:8080`,
        // `1.2:8080`, `[::1]:8080`, `~127.0.0.1:8080`,
        // `127.0.0.1=8080` behind `colleague: x:`):
        // digit cores joined by separator material
        // with an assignment tail, re-arming exactly
        // like the alphabetic host spelling there.
        // Standalone it keeps its identity judgement
        // (`127.0.0.1:8080 alice:bb` stands), and a
        // single-separator time / port spelling
        // behind a label (`12:30`, `1:8080`) is not
        // a joined host and keeps its judgement.
        return in_label_context
            && ((cores >= 2
                && separator_count >= 2
                && has_assignment_separator
                && last_core_digits)
                // Single digit core in separator
                // placement behind a label (`::1`,
                // `~1` behind `colleague: x:`): the
                // inner label / value spelling the
                // alphabetic single-core branch below
                // already re-arms, gated out here by
                // the alphabetic-core check. Standalone
                // it keeps its judgement (`::1
                // alice:bb` stands).
                || (cores == 1 && (leading_separator || trailing_separator)));
    }
    // Plain literal assignment standalone keeps its
    // judgement without identity scans (`x=hunterx`
    // flood tokens judge in one shape scan), unless
    // the token itself already judges as the
    // credential (`y:1=2`, `yyy:123a`).
    if cores >= 2 && !leading_separator && all_literal_assignment && !in_label_context {
        return nested_digit_assignment || judged_assignment || inner_judged();
    }
    if plain_email(token) || plain_userinfo_url(token) || plain_labelled_hash(token) {
        return false;
    }
    if plain_path(token) {
        // Ordinary filesystem path (`/home/user/app`)
        // keeps its standalone judgement; a
        // path-shaped joined segmented spelling
        // (`/yyy/zzz`, equal segment lengths) is the
        // joined token, not a path identity, and
        // must not shield its follower where the
        // short spelling (`/y/z alice:bb`) judged.
        return token
            .split('/')
            .filter(|segment| !segment.is_empty())
            .any(|segment| !ordinary_value_shape(segment));
    }
    if cores >= 2 {
        // Digit-tail host / port spelling
        // (`example.com:8080`, `host:8080`,
        // `yyy:123`): identity structure standalone,
        // so its follower keeps the standalone
        // judgement (`example.com:8080 alice:bb`
        // stands). Behind a label the inner token
        // already judges at every digit-tail length
        // past one (`yyy:12` / `yyy:1234` /
        // `example.com:80` redacted while the colon
        // follower stood, where `yyy:1` judged
        // both), so follower judgement re-arms in
        // label context exactly like the
        // single-digit spelling; an ordinary
        // follower still stands (`yyy:123 paris`).
        if all_dot_or_colon && last_core_digits {
            // Standalone, a digit-segment sequence
            // the foundation already judges
            // (`yyy:123.456`) re-arms by that inner
            // judgement; the host / digit-tail
            // spelling it keeps (`example.com:8080`,
            // `yyy:123`) does not.
            // Colon-joined outer label carrying a
            // digit host (`colleague:127.0.0.1:8080`,
            // `colleague:1.2.3:8080`, encoded
            // `colleague%3a127.0.0.1:8080` stood whole
            // while the spaced and equals spellings
            // judged the follower): the nested digit
            // assignment re-arms exactly like the
            // equals spelling, whatever the outer
            // separator spelling. A single-assignment
            // host / digit tail keeps its identity
            // judgement (`example.com:8080`,
            // `yyy:123` stand).
            return in_label_context
                || nested_digit_assignment
                || judged_assignment
                || inner_judged();
        }
        if leading_separator {
            return true;
        }
        if all_literal_assignment {
            // Plain literal assignment behind a
            // label: re-arms where its own value
            // judges, and for a digit tail at every
            // length (`host=8080`, `count=42`,
            // `port=8080` behind a label redacted
            // while the colon follower stood, where
            // the equals spelling of the digit-tail
            // class was excluded from the colon
            // judgement). An ordinary alpha value
            // behind a label keeps its judgement
            // (`theme=dark alice:bb`,
            // `lang=en alice:bb` stand).
            return (in_label_context
                && (last_core_digits
                    || colon_segmented_credential_value(token)
                    || segmented_value_token(token)
                    || generic_assignment_value(token)))
                || nested_digit_assignment
                || inner_judged();
        }
        if contains_literal_assignment {
            // Mixed assignment token (`y:z~w`,
            // `yy:z~w`, `y=z~w`, `y:z/w`, `y:z@w`,
            // `y:z.w`, `y:z-w`, `a:b~c`, `ab:c~d`,
            // equals-second `y~z=w`): the joined
            // segmented spelling with a literal
            // assignment separator among its
            // separators, re-arming by category at
            // every segment length exactly like the
            // non-literal spelling (`y~z~w`) and the
            // lengthened spelling (`y:z~ww`,
            // `yyy:zzz~www`). Judging only where
            // the token itself read as the
            // credential was a segment-length table:
            // every short mixed spelling stood whole
            // with its colon follower in display and
            // capped sinks, contains=false, while
            // `hunterx` chained. A numeric segmented
            // config assignment standalone
            // (`discount=50%off`, `version=1~2`,
            // `range=1~10`) keeps its standalone
            // judgement; behind a label it re-arms
            // like every digit-segment spelling
            // there. An ordinary follower stands
            // behind every spelling (`y:z~w paris`).
            return in_label_context
                || colon_first_digit_mixed
                || judged_assignment
                || !any_digit_core
                || !plain_ordinary_assignment(token)
                || !ordinary_value_shape(token)
                || nested_digit_assignment
                || inner_judged();
        }
        return true;
    }
    // Single-core label spelling, any core length:
    // a trailing / leading assignment separator is
    // the label (`y` + 129 chars + `:` behind
    // `colleague: x:` shielded its follower where
    // the 128-char core judged), and behind a label
    // any separator placement is the inner label.
    trailing_assignment
        || leading_assignment
        || (in_label_context && (leading_separator || trailing_separator))
}

fn nested_follower_credential(tail: &str) -> bool {
    nested_follower_credential_seeded(tail, false) != Some(false)
}

fn nested_follower_credential_seeded(tail: &str, seeded_label: bool) -> Option<bool> {
    let mut skipped_label = seeded_label;
    let mut saw_token = false;
    for next in tail.split_whitespace().take(17) {
        saw_token = true;
        if separator_only_token(next).0
            || nested_assignment_label_token(next)
            || assignment_label_core(next).is_some_and(|label| !generic_assignment_value(&label))
            // A colon-segmented credential token
            // itself (`alice:bb\u{e9}`, `\u{b5}:smith`)
            // is the follower judgement, never a
            // label to skip past: skipping it
            // exhausted the scan window and the
            // unknown verdict shielded it.
            || (joined_segmented_token(next) && !colon_segmented_credential_value(next))
            || joined_assignment_token(next)
            // Joined segmented / assignment / label
            // token, any segment length, count, class
            // or token length (`~yyy~zzz`, `~y~y~y`,
            // 500 joined segments, a long label
            // core): the scan looks through it to
            // the follower exactly like the spaced
            // spelling. A colon-segmented credential
            // token itself (`alice:bb`, `y:z` behind
            // a label) is the follower judgement,
            // never a label to skip past.
            || (joined_follower_rearm(next, skipped_label)
                && !colon_segmented_credential_value(next))
        {
            skipped_label = true;
            continue;
        }
        return Some(
            skipped_label
                && (colon_segmented_credential_value(next)
                    || segmented_value_token(next)
                    || credential_shaped_value(next)
                    || (!next.contains(['=', ':'])
                        && !status_value(next)
                        && generic_assignment_value(next))),
        );
    }
    // Bound the work, not the judgement: the scan
    // window is a work bound, and judgement must
    // not expire by label count. A tail that is
    // still all nested label / separator /
    // joined-segmented tokens at the window edge
    // (`colleague: x:` + `=y` x17 + `hunterx`,
    // `:y` x17 behind `colleague=x:` stood whole
    // while 16 repetitions judged, and
    // non-assignment repetitions judged at any
    // length) fails closed: protection is refused
    // and the supplement re-arms per label, so the
    // value behind the nesting judges and an
    // ordinary follower still stands
    // (`=y` x17 + `paris` / `alice:smith`). No
    // follower at all is no judgement: a label
    // token at end of text keeps its protection.
    // The unknown verdict fails closed for
    // sequence / label-token protection, where
    // protecting the spelling would break the
    // re-arm chain; a plain identity in front of
    // the nesting keeps its protection
    // (`user@example.com` + `=y` x17 + `paris`
    // stands), as the labels behind it re-arm
    // follower judgement in the supplement.
    if skipped_label && saw_token {
        None
    } else {
        Some(false)
    }
}

fn follower_chains(tail: &str, placeholder_base: &str) -> bool {
    let mut tokens = tail.split_whitespace();
    let Some(first) = tokens.next() else {
        return false;
    };
    if first.starts_with(placeholder_base)
        || plain_email(first)
        || plain_userinfo_url(first)
        || plain_labelled_hash(first)
        || plain_path(first)
    {
        return false;
    }
    // Nested label follower (`colleague=x: :y
    // alice:bb`, `colleague: x: =y hunterx` behind
    // a protected sequence): protection must not
    // shield a value the inner label already judges.
    if nested_follower_credential(tail) {
        return true;
    }
    let second = tokens.next();
    if plain_ordinary_assignment(first) || status_assignment_token(first) {
        return second.is_some_and(|second| {
            generic_assignment_value(second)
                || credential_shaped_value(second)
                || bare_key_chains(second)
        });
    }
    if generic_assignment_value(first) || credential_shaped_value(first) || bare_key_chains(first) {
        return true;
    }
    let Some(second) = second else {
        return false;
    };
    generic_follower_key(first, placeholder_base)
        && (generic_assignment_value(second)
            || credential_shaped_value(second)
            || bare_key_chains(second))
}

/// Long ordinary-segment flood token (`a=` x32768,
/// `colleague=` x6000, separator/entity/percent
/// floods): every segment ordinary, no strong/
/// marker/visibility/masking segment anywhere.
/// Protected behind a placeholder and skipped by
/// the supplement scan, so neither engine re-judges
/// a bounded head window at every separator
/// (quadratic on the flood). A non-ordinary segment
/// anywhere refuses and the scan judges the token.
fn plain_flood_token(token: &str) -> bool {
    if token.len() <= 512 || has_masking_marker(token) {
        return false;
    }
    // Segment judgement cached by spelling: a flood
    // repeats one segment (`a=` x32768,
    // `colleague=` x6000), and re-judging it against
    // every vocabulary list per occurrence was itself
    // seconds in debug. Distinct segments are judged
    // once each, so work stays linear in token length.
    let judge = |segment: &str, seg_count: usize| {
        (ordinary_word_segment(segment) || digit_config_segment(segment, seg_count))
            && !is_visibility_word(segment)
            && !is_marker_word(segment)
    };
    if token.is_ascii() && !token.contains(['%', '&', '\\']) {
        // Fast path: segment slices, no decoding or
        // per-segment allocation.
        let bytes = token.as_bytes();
        let mut segments: Vec<&str> = Vec::new();
        let mut start: Option<usize> = None;
        let mut prev_lower = false;
        for (idx, b) in bytes.iter().enumerate() {
            if b.is_ascii_alphanumeric() {
                if b.is_ascii_uppercase() && prev_lower {
                    if let Some(s) = start.take() {
                        segments.push(&token[s..idx]);
                    }
                }
                if start.is_none() {
                    start = Some(idx);
                }
                prev_lower = b.is_ascii_lowercase() || b.is_ascii_digit();
            } else {
                if let Some(s) = start.take() {
                    segments.push(&token[s..idx]);
                }
                prev_lower = false;
            }
        }
        if let Some(s) = start {
            segments.push(&token[s..]);
        }
        let seg_count = segments.len();
        let mut cache: std::collections::HashMap<&str, bool> = std::collections::HashMap::new();
        return segments.iter().all(|segment| {
            if let Some(&judged) = cache.get(segment) {
                return judged;
            }
            let lower = segment.to_ascii_lowercase();
            let judged = judge(&lower, seg_count);
            cache.insert(segment, judged);
            judged
        });
    }
    let segments = key_segments_full(token);
    let seg_count = segments.iter().filter(|seg| !seg.is_empty()).count();
    let mut cache: std::collections::HashMap<&str, bool> = std::collections::HashMap::new();
    segments.iter().all(|segment| {
        if segment.is_empty() {
            return true;
        }
        if let Some(&judged) = cache.get(segment.as_str()) {
            return judged;
        }
        let judged = judge(segment, seg_count);
        cache.insert(segment.as_str(), judged);
        judged
    })
}

/// Protect plain e-mail / plain-userinfo URL / ordinary
/// assignment tokens behind placeholders proven absent
/// from the input, so the foundation does not redact a
/// legitimate identity or ordinary config whole.
/// A protected token in value position is still replaced by
/// the supplement/foundation, so protection cannot shield a
/// credential (`password user@example.com` redacts).
fn protect_plain_identities(text: &str, placeholder_base: &str) -> (String, Vec<(String, String)>) {
    let mut out = String::with_capacity(text.len());
    let mut protected: Vec<(String, String)> = Vec::new();
    // Previous token spelling a generic label
    // (`colleague`, `colleague:`, `"colleague":`,
    // `name`, `city:`): a colon-segmented
    // credential value behind it is in value
    // position and judges like the equals spelling
    // (`colleague: alice:bb`, `colleague
    // \u{de}\u{fe}:x`), so plain-assignment
    // protection must not shield it. The standalone
    // assignment spelling stands (`alice:bb`
    // alone), an assignment token is not a label
    // (`sealed:unknown alice:bb` keeps follower
    // judgement), and the metadata display badge
    // stands (`name \u{b5}:smith`, protected as a
    // sequence below).
    let mut prev_label: Option<String> = None;
    // Judged-value chain (`colleague=hunterx
    // alice:smith alice:bb`): a token the engines
    // judge as the credential arms follower
    // judgement, and an ordinary identity /
    // assignment / prose intermediate behind it
    // carries that judgement to the colon follower
    // exactly like a plain ordinary intermediate
    // (`colleague=hunterx paris alice:bb` judged).
    // Protecting the intermediate and the follower
    // behind placeholders expired the chain by
    // intermediate shape, while the plain follower
    // chained (`colleague=hunterx alice:smith
    // hunterx`). A bare label arms nothing
    // (`colleague: alice:smith alice:bb` stands,
    // like `city: paris alice:bb`), and neither
    // does a plain status / ordinary assignment
    // (`sealed:unknown alice:smith alice:bb`,
    // `city=paris alice:smith alice:bb` stand).
    let mut prev_judged_chain = false;
    // Bound the work, not the judgement: a
    // placeholder is longer than a short protected
    // sequence (`x: x:`), so protecting every pair
    // of a nested-label flood (`colleague:` +
    // `x:` x8000 + `alice:bb`) expanded the text
    // past the foundation scan bound and the
    // display sink truncated mid-placeholder while
    // contains/capped judged the value. Protection
    // stops once the expanded text would approach
    // the scan bound (reserve for supplement
    // placeholder expansion); unprotected label
    // tokens keep their supplement judgement, so
    // the value behind the nesting still redacts
    // in every sink.
    let protect_budget = crabby_redact::MAX_SCAN_CHARS.saturating_sub(4096);
    // Actual placeholder length for the next
    // protected identity: shrinking protection
    // (an e-mail token longer than its placeholder)
    // never expands the text and always fits,
    // whatever the input length; only expanding
    // protection is budgeted.
    let placeholder_len = |count: usize| {
        let mut suffix_len = 1usize;
        let mut n = count;
        while n >= 26 {
            n /= 26;
            suffix_len += 1;
        }
        placeholder_base.len() + suffix_len + 2
    };
    let mut rest = text;
    while !rest.is_empty() {
        let ws_len = rest.len() - rest.trim_start().len();
        out.push_str(&rest[..ws_len]);
        rest = &rest[ws_len..];
        if rest.is_empty() {
            break;
        }
        let tok_len = rest.find(char::is_whitespace).unwrap_or(rest.len());
        let (token, tail) = rest.split_at(tok_len);
        rest = tail;
        // Identity judgement/restore on the strip-joined
        // token (`user<ZWSP>@example.com` is the plain
        // identity it displays as); unprotected tokens keep
        // their format joiners for supplement judgement.
        // Spaced ordinary assignment sequence
        // (`user = alice`): protect the whole sequence
        // as one placeholder, whitespace included, so
        // restore is exact.
        let spaced = (|| {
            let ws1_len = tail.len() - tail.trim_start().len();
            if ws1_len == 0 {
                return None;
            }
            let after_ws1 = &tail[ws1_len..];
            let sep_len = after_ws1
                .find(char::is_whitespace)
                .unwrap_or(after_ws1.len());
            let (separator, after_sep) = after_ws1.split_at(sep_len);
            let ws2_len = after_sep.len() - after_sep.trim_start().len();
            if ws2_len == 0 {
                return None;
            }
            let after_ws2 = &after_sep[ws2_len..];
            let value_len = after_ws2
                .find(char::is_whitespace)
                .unwrap_or(after_ws2.len());
            let (value, after_value) = after_ws2.split_at(value_len);
            if plain_ordinary_spaced_assignment(token, separator, value) {
                Some((
                    format!("{token}{}", &tail[..tail.len() - after_value.len()]),
                    after_value,
                    value,
                ))
            } else {
                None
            }
        })();
        // Colon-label ordinary sequence (`name: alice`,
        // `key: value`): protect label and value as one
        // placeholder, whitespace included.
        let colon = (|| {
            let ws_len = tail.len() - tail.trim_start().len();
            if ws_len == 0 {
                return None;
            }
            let after_ws = &tail[ws_len..];
            let value_len = after_ws.find(char::is_whitespace).unwrap_or(after_ws.len());
            let (value, after_value) = after_ws.split_at(value_len);
            if plain_ordinary_colon_label(token, value) {
                Some((
                    format!("{token}{}", &tail[..tail.len() - after_value.len()]),
                    after_value,
                    value,
                ))
            } else {
                None
            }
        })();
        // Metadata display badge in whitespace-pair
        // spelling (`name \u{b5}:smith`,
        // `name \u{2100}-smith`,
        // `name alice%a1b2`): the display value stands
        // behind a metadata label in every separator
        // spelling, whitespace pair included, exactly
        // like `name=\u{b5}:smith`; the same value
        // behind a generic label judges
        // (`colleague \u{b5}:smith`).
        let pair = (|| {
            let ws_len = tail.len() - tail.trim_start().len();
            if ws_len == 0 {
                return None;
            }
            let after_ws = &tail[ws_len..];
            let value_len = after_ws.find(char::is_whitespace).unwrap_or(after_ws.len());
            let (value, after_value) = after_ws.split_at(value_len);
            if ((metadata_display_segmented_value(token, value)
                || metadata_percent_hex_value(token, value))
                // Ordinary value behind a nested label
                // (`~y paris`, `=y alice:smith`,
                // `:y paris`): the label spelling
                // stands with its ordinary value in
                // every separator class, exactly like
                // the trailing spelling (`y: paris`);
                // a credential value behind the same
                // label judges (`~y alice:bb`,
                // `=y hunterx`).
                || (nested_assignment_label_token(token)
                    && ordinary_value_shape(value)
                    && !colon_segmented_credential_value(value)
                    && !generic_assignment_value(value)))
                && !status_value(value)
            {
                Some((
                    format!("{token}{}", &tail[..tail.len() - after_value.len()]),
                    after_value,
                    value,
                ))
            } else {
                None
            }
        })();
        if let Some((sequence, after_value, _value)) =
            colon
                .or(spaced)
                .or(pair)
                .filter(|(sequence, after_value, value)| {
                    // Nested label (`colleague: x: alice:bb`,
                    // `colleague: alice: alice:bb`,
                    // `colleague: x : alice:bb`,
                    // `colleague: x= alice:bb`): the inner
                    // label spelling must not re-protect a
                    // colon-segmented value the outer
                    // generic label already judges, exactly
                    // like the single-label spelling
                    // (`x: alice:bb` redacts). An ordinary
                    // value sequence stands (`city: paris
                    // alice:bb` keeps the standalone
                    // assignment standing).
                    let mut after_tokens = after_value.split_whitespace();
                    let first_after = after_tokens.next().unwrap_or("");
                    // Look through nested label /
                    // separator tokens in any placement,
                    // class or encoding (`:y`, `::y`,
                    // `=y`, `==y`, `~y`, `-y`, `%7ey`,
                    // `%3ay%3a`, a bare `:` separator)
                    // to the credential value behind
                    // them, plain or colon-segmented:
                    // separator placement around the
                    // inner label must not re-protect a
                    // value the outer generic label
                    // already judges, exactly like the
                    // `x :y:` spelling (`x: =y hunterx`
                    // stood while `x: =y alice:bb`
                    // judged). An ordinary follower
                    // token stops the scan (`city:
                    // paris alice:bb` keeps the
                    // standalone assignment standing).
                    // The sequence value itself may be
                    // the inner label / joined token
                    // (`colleague: x: 127.0.0.1:8080
                    // alice:bb`, `x: ::1 alice:bb`):
                    // the tail behind it is in that
                    // label context, so the follower
                    // scan is seeded with it, exactly
                    // like the token-by-token spelling
                    // where label context carries
                    // through the digit host. An
                    // ordinary value (`city: paris
                    // alice:bb`) seeds nothing and the
                    // standalone assignment stands.
                    let value_label_context =
                        joined_follower_rearm(value, true) || nested_assignment_label_token(value);
                    let follower_credential_value =
                        nested_follower_credential_seeded(after_value, value_label_context)
                            != Some(false)
                            || colon_segmented_credential_value(first_after)
                            || (!first_after.contains(['=', ':'])
                                && !status_value(first_after)
                                && generic_assignment_value(first_after));
                    // Inner label core in any separator
                    // placement (`x:`, `:yy`, `:alice`,
                    // `=alice`, `%3ay%3a`): trimming
                    // only the trailing run read the
                    // leading-separator core as `:alice`
                    // and re-protected the sequence
                    // whole, while the short `:y`
                    // spelling judged. An ordinary
                    // value core keeps its shape
                    // (`city: paris alice:bb` stands).
                    let value_core = assignment_label_core(value).unwrap_or_else(|| {
                        value
                            .trim_matches(|c: char| !c.is_alphanumeric())
                            .to_string()
                    });
                    let nested_label = follower_credential_value
                        && (joined_follower_rearm(value, true)
                            || (!value_core.is_empty()
                                && generic_assignment_key(&value_core)
                                && (value.len() > value_core.len()
                            || value_core.chars().count() <= 2
                            || separator_only_token(first_after).0
                            // Joined label / assignment
                            // value (`x: y\u{2f8}z
                            // alice:bb`, `x: ~y~z
                            // alice:bb`): the sequence
                            // must not re-protect the
                            // inner spelling and shield
                            // its follower, exactly like
                            // the spaced nested label.
                            || joined_label_segments(value)
                            || joined_assignment_token(value))));
                    !nested_label
                        && !prev_judged_chain
                        && !follower_chains(after_value, placeholder_base)
                        && (placeholder_len(protected.len()) <= sequence.len()
                            || out.len() + placeholder_len(protected.len()) + after_value.len()
                                <= protect_budget)
                })
        {
            let mut n = protected.len();
            let mut suffix = String::new();
            loop {
                suffix.push((b'a' + (n % 26) as u8) as char);
                n /= 26;
                if n == 0 {
                    break;
                }
            }
            let placeholder = format!("{placeholder_base}{suffix}aa");
            out.push_str(&placeholder);
            protected.push((placeholder, strip_join_clean(&sequence)));
            prev_label = None;
            prev_judged_chain = false;
            rest = after_value;
            continue;
        }
        let cleaned_token = strip_join_clean(token);
        // Generic label spelling for the next token:
        // alphanumeric material with no internal
        // assignment separator, separator material
        // around it in any placement (`colleague`,
        // `colleague:`, `"colleague":`,
        // `colleague\u{2f8}`, and the spaced nested
        // label `:y:` in `colleague: x :y: alice:bb`:
        // trimming only the trailing run read the
        // inner label core as `:y`, lost the label
        // context, and plain-assignment protection
        // then shielded the colon value whole, while
        // the `x : y:` spacing judged it).
        let label_core = cleaned_token.trim_matches(|c: char| !c.is_alphanumeric());
        // A label is bare or trails its separator
        // material (`colleague`, `colleague:`,
        // `:y:`); a leading run alone is a value
        // spelling (`=:x`, `-paris`), not a label
        // for the next token.
        let label_spelling = cleaned_token == label_core
            || cleaned_token
                .trim_end_matches(|c: char| !c.is_alphanumeric())
                .len()
                < cleaned_token.len();
        // A joined label tail (`colleague=x:`) is
        // itself label context for its follower,
        // exactly like the spaced spelling
        // (`colleague: x:`): judging it standalone
        // protected it whole as a plain ordinary
        // assignment and shielded the digit-tail /
        // colon value behind it (`colleague=x:
        // yyy:1 alice:bb`, `colleague=x: alice:bb`
        // stood whole, where `colleague=x:
        // yyy:123 alice:bb` and the spaced spelling
        // judged). An ordinary follower keeps
        // protection (`colleague=x: paris`).
        let joined_rearm = joined_follower_rearm(
            &cleaned_token,
            prev_label.is_some()
                || joined_label_core(
                    &cleaned_token,
                    tail.split_whitespace()
                        .next()
                        .is_some_and(nested_assignment_label_token),
                )
                .is_some(),
        );
        let next_prev_label = if prev_label.is_some() && separator_only_token(&cleaned_token).0 {
            // Spaced separator between label and value
            // (`colleague = 127.0.0.1:8080 alice:bb`,
            // `colleague : ::1 alice:bb`): label
            // context carries through the separator
            // token exactly like the joined spelling
            // (`colleague= 127.0.0.1:8080 alice:bb`),
            // so plain-assignment protection does not
            // shield the colon follower behind the
            // digit host. An ordinary value behind
            // the separator keeps its sequence
            // protection (`colleague = paris
            // alice:bb` stands).
            prev_label.clone()
        } else if label_spelling
            && !label_core.is_empty()
            && label_core.len() <= 128
            && generic_assignment_key(label_core)
            && !label_core.contains(['=', ':'])
        {
            Some(label_core.to_string())
        } else {
            // Leading-separator / encoded label
            // (`:y`, `::y`, `=y`, `==y`, `~y`,
            // `%7ey`, `%3ay%3a`), or the inner label
            // at the tail of a joined assignment
            // token (`colleague=x:`, `colleague=alice`
            // before a nested label): the same label
            // context for the next token as the
            // trailing spelling, so plain-assignment
            // protection does not shield the colon
            // value behind it while the spaced
            // spelling judges it.
            assignment_label_core(&cleaned_token)
                .or_else(|| {
                    joined_label_core(
                        &cleaned_token,
                        tail.split_whitespace()
                            .next()
                            .is_some_and(nested_assignment_label_token),
                    )
                })
                .or_else(|| {
                    // Joined segmented value behind a
                    // label (`colleague: x: ~hunterx~y
                    // alice:bb`, symbol-segment and
                    // encoded spellings): the inner
                    // token judges as the value, and
                    // its colon follower judges
                    // exactly like the spaced spelling
                    // (`~hunterx ~y alice:bb`), so
                    // label context carries through it
                    // instead of plain-assignment
                    // protection shielding the
                    // follower. Standalone, the same
                    // token keeps its own judgement.
                    if joined_segmented_token(&cleaned_token)
                        || (prev_label.is_some() && joined_assignment_token(&cleaned_token))
                        // Joined segmented / assignment /
                        // label token, any segment length,
                        // count, separator class or token
                        // length (`~yyy~zzz`, `~y~y~y`,
                        // 500 joined segments, literal
                        // `y:z` behind a label, a long
                        // label core): label context
                        // carries through it, so
                        // plain-assignment protection
                        // does not shield the colon
                        // follower behind it while the
                        // spaced spelling judges it and
                        // the plain follower chained.
                        || joined_rearm
                    {
                        Some("x".to_string())
                    } else {
                        None
                    }
                })
        };
        let ordinary_intermediate = plain_ordinary_assignment(&cleaned_token)
            || status_assignment_token(&cleaned_token)
            || plain_email(&cleaned_token)
            || plain_userinfo_url(&cleaned_token)
            || plain_labelled_hash(&cleaned_token)
            || plain_path(&cleaned_token)
            || (!cleaned_token.contains(['=', ':'])
                && ordinary_value_shape(&cleaned_token)
                && !generic_assignment_value(&cleaned_token)
                && !credential_shaped_value(&cleaned_token)
                && !bare_key_chains(&cleaned_token));
        let judged_token = (joined_rearm
            && assignment_label_core(&cleaned_token).is_none()
            && joined_label_core(
                &cleaned_token,
                tail.split_whitespace()
                    .next()
                    .is_some_and(nested_assignment_label_token),
            )
            .is_none())
            || (prev_label.is_some()
                && (generic_assignment_value(&cleaned_token)
                    || colon_segmented_credential_value(&cleaned_token)
                    || segmented_value_token(&cleaned_token)));
        let next_judged_chain = judged_token
            || (prev_judged_chain
                && (ordinary_intermediate || separator_only_token(&cleaned_token).0));
        let colon_value_behind_label = prev_label.as_deref().is_some_and(|label| {
            colon_segmented_credential_value(&cleaned_token)
                && !metadata_display_segmented_value(label, &cleaned_token)
                && !metadata_percent_hex_value(label, &cleaned_token)
        });
        if (plain_flood_token(&cleaned_token)
            || plain_email(&cleaned_token)
            || plain_userinfo_url(&cleaned_token)
            || plain_labelled_hash(&cleaned_token)
            || plain_path(&cleaned_token)
            || plain_ordinary_assignment(&cleaned_token))
            && !colon_value_behind_label
            && !joined_colon_segmented_token(&cleaned_token)
            && (!follower_chains(tail, placeholder_base)
                // A plain identity in front of nesting
                // past the scan window keeps its
                // protection (`user@example.com` +
                // `=y` x17 + `paris` stands): the
                // unknown verdict fails closed for
                // assignment / label spellings, whose
                // placeholder would break the re-arm
                // chain, while the labels behind an
                // identity re-arm follower judgement
                // in the supplement.
                || ((plain_email(&cleaned_token)
                    || plain_userinfo_url(&cleaned_token)
                    || plain_labelled_hash(&cleaned_token)
                    || plain_path(&cleaned_token))
                    && nested_follower_credential_seeded(tail, false).is_none()))
            // A nested / joined label token itself
            // (`~y~z`, `y~z`, `=y`) must not be
            // protected whole where its follower is
            // the credential: the placeholder would
            // break the label context the follower
            // judges in, exactly like protecting
            // the spaced label spelling would.
            && !(nested_assignment_label_token(&cleaned_token)
                && nested_follower_credential_seeded(tail, true) != Some(false))
            // Same for a joined assignment spelling
            // in label context (`colleague: x:
            // y\u{2f8}z alice:bb`): protecting the
            // ordinary assignment token whole broke
            // the context its follower judges in.
            // Standalone it keeps plain-assignment
            // protection (`y\u{2f8}z alice:bb`).
            && !(prev_label.is_some()
                && joined_assignment_token(&cleaned_token)
                && nested_follower_credential_seeded(tail, true) != Some(false))
            // Same for every joined segmented /
            // assignment / label token, any segment
            // length, count, separator class or token
            // length (`~yyy~zzz alice:bb`, literal
            // `y:z alice:bb` behind a label, a long
            // label core, a 500-segment joined token
            // protected as a plain flood): protecting
            // it whole behind a placeholder broke the
            // label context its colon follower judges
            // in, while the plain follower chained and
            // the spaced spelling judged both. An
            // ordinary follower keeps protection
            // (`~y~y` x500 + `paris` stands whole).
            && !(joined_rearm
                && nested_follower_credential_seeded(tail, true) != Some(false))
            // Ordinary assignment intermediate and
            // colon credential follower behind a
            // judged value (`colleague=hunterx
            // alice:smith alice:bb`): protecting
            // either behind a placeholder expired
            // the judged chain by intermediate shape,
            // while the plain intermediate and plain
            // follower chained. Identity placeholders
            // (e-mail / path / hash) keep protection
            // and carry the chain in the supplement.
            && !(prev_judged_chain
                && (plain_ordinary_assignment(&cleaned_token)
                    || status_assignment_token(&cleaned_token)
                    || colon_segmented_credential_value(&cleaned_token)))
            && (placeholder_len(protected.len()) <= token.len()
                || out.len() + placeholder_len(protected.len()) + tail.len() <= protect_budget)
        {
            // Letters-only unique suffix; base proven absent
            // from the whole input, so no literal collision.
            let mut n = protected.len();
            let mut suffix = String::new();
            loop {
                suffix.push((b'a' + (n % 26) as u8) as char);
                n /= 26;
                if n == 0 {
                    break;
                }
            }
            // `aa` terminator: a suffix ending in a glued
            // key spelling (`…pw`) must not make the
            // placeholder itself a bare secret key that
            // redacts the next protected identity.
            let placeholder = format!("{placeholder_base}{suffix}aa");
            out.push_str(&placeholder);
            protected.push((placeholder, cleaned_token));
        } else {
            out.push_str(token);
        }
        prev_label = next_prev_label;
        prev_judged_chain = next_judged_chain;
    }
    (out, protected)
}

/// Replace secret values in free text with `[redacted]`,
/// preserving whitespace layout. Pipeline: strip-join clean,
/// protect plain identities, supplement (slash/backslash/
/// percent-separator and bare-key values), foundation
/// engine, restore placeholders. A bare secret key redacts
/// the next token too, and a scheme word chains to the real
/// credential (`Authorization: Basic SECRET`).
pub(crate) fn redact_secret_tokens(text: &str) -> String {
    let cleaned = strip_join_clean(text);
    // Placeholder base proven absent from the input (a
    // literal placeholder in hostile text must not be
    // restored into a protected identity).
    // Short absent base in one pass: collect the lowercase
    // letters following each literal prefix occurrence and
    // pick the shortest suffix none of them starts with.
    // (A z-run-length base repeated per protected identity
    // amplified a combined z-run + e-mail flood ~800x.)
    let following: Vec<String> = cleaned
        .match_indices("examplezxq")
        .map(|(idx, _)| {
            cleaned[idx + "examplezxq".len()..]
                .chars()
                .take_while(|c| c.is_ascii_lowercase())
                .take(4)
                .collect()
        })
        .collect();
    let mut suffix = String::new();
    'outer: for len in 1..=4usize {
        let present: std::collections::HashSet<&str> = following
            .iter()
            .filter(|f| f.len() >= len)
            .map(|f| &f[..len])
            .collect();
        // Odometer over a-z^len; bounded occurrences inside
        // the scan bound cannot cover every combo by len 4.
        let mut combo = vec![b'a'; len];
        loop {
            let candidate = std::str::from_utf8(&combo).unwrap_or("");
            if !present.contains(candidate) {
                suffix = candidate.to_string();
                break 'outer;
            }
            let mut pos = len;
            loop {
                if pos == 0 {
                    break;
                }
                pos -= 1;
                if combo[pos] < b'z' {
                    combo[pos] += 1;
                    break;
                }
                combo[pos] = b'a';
                if pos == 0 {
                    pos = usize::MAX;
                    break;
                }
            }
            if pos == usize::MAX {
                break;
            }
        }
    }
    let base = format!("examplezxq{suffix}");
    // Supplement judges format/control joiners before they
    // are strip-joined away (`mysid<ZWSP>SECRET`); the
    // foundation then sees the same cleaned text as before.
    let format_text = format_preserving_bounded(text);
    let (protected_text, protected) = protect_plain_identities(&format_text, &base);
    let supplement_placeholder = format!("{base}marker");
    let supplemented = supplement_redact(&protected_text, &supplement_placeholder);
    let supplemented = strip_join_clean(&supplemented);
    let mut out = foundation_redactor().redact(&supplemented);
    out = out.replace(&supplement_placeholder, crabby_redact::REDACTED);
    if protected.is_empty() {
        return out;
    }
    // Single-pass restore (one whole-string replace per
    // identity was quadratic on an e-mail flood). The base
    // was absent from the input, so every base occurrence
    // here is a placeholder we inserted.
    let lookup: std::collections::HashMap<&str, &str> = protected
        .iter()
        .map(|(placeholder, original)| (placeholder.as_str(), original.as_str()))
        .collect();
    let mut restored = String::with_capacity(out.len());
    let mut rest = out.as_str();
    while let Some(pos) = rest.find(&base) {
        restored.push_str(&rest[..pos]);
        let after = &rest[pos..];
        let suffix_len = after[base.len()..]
            .bytes()
            .take_while(|b| b.is_ascii_lowercase())
            .count();
        let candidate = &after[..base.len() + suffix_len];
        match lookup.get(candidate) {
            Some(original) => {
                restored.push_str(original);
                rest = &after[candidate.len()..];
            }
            None => {
                restored.push_str(&base);
                rest = &after[base.len()..];
            }
        }
    }
    restored.push_str(rest);
    restored
}

/// Whether `text` carries a secret shape, judged by the
/// exact pipeline that redacts it (contains/redact parity:
/// a gate must never wave through what display redacts, nor
/// refuse a plain identity display keeps). Fails closed
/// past the foundation scan bound.
pub(crate) fn contains_secret(text: &str) -> bool {
    if text.chars().take(crabby_redact::MAX_SCAN_CHARS + 1).count() > crabby_redact::MAX_SCAN_CHARS
    {
        return true;
    }
    redact_secret_tokens(text) != strip_join_clean(text)
}

/// Redact a bounded head of `text` sized for an output that
/// will be capped at `max_chars`: redaction always precedes
/// the cap, and the scan itself stays bounded on hostile
/// input. A construct unterminated at the scan boundary
/// (URL userinfo whose `@` lies past the head, a long JWT
/// segment, a value whose key sits in the preceding tokens)
/// is treated as secret-to-end: enlarging the window only
/// moves the leak. The final incomplete token of a
/// truncated head is always dropped (only shrinkage could
/// have pulled it inside the cap), with a marker when it
/// judges secret-shaped.
pub fn redact_before_cap(text: &str, max_chars: usize) -> String {
    let budget = max_chars
        .saturating_mul(4)
        .saturating_add(1024)
        .min(crabby_redact::MAX_SCAN_CHARS);
    let mut head: String = text.chars().take(budget).collect();
    let truncated = head.chars().count() < text.chars().count();
    if truncated {
        let tail_start = head
            .rfind(char::is_whitespace)
            .map(|i| i + head[i..].chars().next().map_or(1, char::len_utf8))
            .unwrap_or(0);
        let tail = head[tail_start..].to_string();
        if !tail.is_empty() {
            let prefix = head[..tail_start].to_string();
            let prev_token = prefix.split_whitespace().last().unwrap_or("");
            let lower_tail = tail.to_ascii_lowercase();
            let credential_fragment = [
                "eyj",
                "ghp_",
                "gho_",
                "github_pat_",
                "akia",
                "sk-ant-",
                "sk-proj-",
                "xoxb-",
                "xoxp-",
            ]
            .iter()
            .any(|pat| lower_tail.contains(pat));
            let suspicious = credential_fragment
                || contains_secret(&tail)
                || (!prev_token.is_empty() && contains_secret(&format!("{prev_token} {tail}")));
            head.truncate(tail_start);
            if suspicious {
                // Keep a safe scheme prefix for URL userinfo
                // fragments; otherwise no safe prefix exists.
                if let Some(auth) = tail.find("://") {
                    head.push_str(&tail[..auth + 3]);
                }
                if !head.ends_with(crabby_redact::REDACTED) {
                    head.push_str(crabby_redact::REDACTED);
                }
            }
        }
    }
    redact_secret_tokens(&head)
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
#[derive(Clone, PartialEq, Eq)]
pub struct Prefs {
    pub theme: String,
    pub profile: Profile,
    pub locale: Locale,
}
impl std::fmt::Debug for Prefs {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // `theme` is a pub field: a constructed value must not
        // dump an unbounded or secret-bearing string into logs.
        // Only the known theme tokens are ever shown.
        let theme = match self.theme.as_str() {
            "light" | "dark" | "glass" => self.theme.as_str(),
            _ => "[redacted]",
        };
        f.debug_struct("Prefs")
            .field("theme", &theme)
            .field("profile", &self.profile)
            .field("locale", &self.locale)
            .finish()
    }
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
        // key against a later canonical one. The scan is bounded
        // to the same 64 KiB the loader enforces: a hostile text
        // whose first line is megabytes must not be scanned whole
        // looking for a newline.
        let mut limit = s.len().min(64 * 1024);
        while limit > 0 && !s.is_char_boundary(limit) {
            limit -= 1;
        }
        for line in s[..limit].split('\n').take(1024) {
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
    // An explicit override that is relative is an error state
    // (None: callers block/report), never a silent fallthrough
    // to a path the operator did not name. A non-UTF8 absolute
    // override is still a usable path and is honoured.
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
            // Raw-length cap before unescaping allocates a copy
            // of a potentially huge anchor field.
            if f[2].len() > 128 {
                return Err("bad checkpoint anchor hash".into());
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
/// True when any entry field exceeds the per-field cap. The
/// scan stops one char past the cap: counting every char of a
/// hostile megabyte field first would defeat the bound.
fn audit_field_over_cap(entries: &[AuditEntry]) -> bool {
    entries.iter().any(|e| {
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
        .any(|f| f.chars().take(crate::AUDIT_FIELD_CAP + 1).count() > crate::AUDIT_FIELD_CAP)
    })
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
    if audit_field_over_cap(entries) {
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
    // Component/filename length: a >255-byte name passes a
    // not-found read, then save fails ENAMETOOLONG after the
    // mutation. Refuse it in preflight.
    for comp in path.components() {
        if comp.as_os_str().len() > 255 {
            return Err("audit path component exceeds 255 bytes; changes are disabled".into());
        }
    }
    // Parent chain trust (path-based view; fdio re-checks at
    // save time in the pinned directory). A bare file name has
    // the current directory as its parent: skipping the checks
    // for it let a group/world-writable cwd pass preflight and
    // fail only at save, after the mutation.
    {
        let parent = match path.parent() {
            Some(p) if !p.as_os_str().is_empty() => p,
            _ => Path::new("."),
        };
        let mut cur = PathBuf::new();
        for comp in parent.components() {
            cur.push(comp.as_os_str());
            if let Ok(meta) = std::fs::symlink_metadata(&cur) {
                if meta.file_type().is_symlink() {
                    // macOS canonical prefixes are the one
                    // exception fdio also allows, and only when
                    // the link really points at /private/*: a
                    // planted /tmp link to elsewhere must not
                    // inherit the exception by name alone.
                    #[cfg(target_os = "macos")]
                    if matches!(cur.to_str(), Some("/tmp" | "/var" | "/etc"))
                        && std::fs::read_link(&cur)
                            .map(|t| t.to_str() == Some(&format!("private{}", cur.display())))
                            .unwrap_or(false)
                    {
                        #[cfg(unix)]
                        {
                            use std::os::unix::fs::MetadataExt as _;
                            if let Ok(target) = std::fs::metadata(&cur) {
                                if target.is_dir()
                                    && !dir_trusted(target.mode(), target.uid(), euid())
                                {
                                    return Err(format!(
                                        "audit parent {} is group/world-writable or owned by another user; changes are disabled",
                                        cur.display()
                                    ));
                                }
                            }
                        }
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
        // Writability probe without creating the log: the
        // nearest existing ancestor must be a directory the
        // save can create entries in. That includes the final
        // parent itself when it already exists: a read-only
        // existing parent previously passed preflight and
        // failed only at save, after the mutation executed.
        let mut probe = parent;
        loop {
            match std::fs::metadata(probe) {
                Ok(m) if m.is_dir() => {
                    #[cfg(unix)]
                    {
                        // access(W_OK|X_OK), not mode bits alone:
                        // write without search (0200/0600) cannot
                        // create/rename entries, group class and
                        // ACLs decide real writability, and a
                        // read-only mount fails W_OK. Mode-bit
                        // probing passed all three, so the
                        // mutation ran and the audit save failed.
                        if !unix_access(probe, 0o3) {
                            return Err(format!(
                                "audit parent {} is not writable/searchable; changes are disabled",
                                probe.display()
                            ));
                        }
                        // Every existing ancestor needs search.
                        let mut anc = probe.parent();
                        while let Some(a) = anc {
                            if !a.as_os_str().is_empty()
                                && std::fs::metadata(a).is_ok_and(|am| am.is_dir())
                                && !unix_access(a, 0o1)
                            {
                                return Err(format!(
                                    "audit ancestor {} is not searchable; changes are disabled",
                                    a.display()
                                ));
                            }
                            anc = a.parent();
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
                    _ if probe != Path::new(".") => probe = Path::new("."),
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
    // Bound before serializing, as save does: a huge field must
    // be refused without first allocating its full text form.
    if audit_field_over_cap(entries) {
        return Err("audit log has an over-cap field; changes are disabled".into());
    }
    let proposed = audit_to_text_checkpoint(entries, dropped, anchor_seq, anchor_hash);
    if proposed.len() > 16 * 1024 * 1024 {
        return Err("audit log exceeds the loadable size cap; changes are disabled".into());
    }
    let (parsed, p_dropped, p_anchor_seq, p_anchor_hash) = verify_audit_text(&proposed)
        .map_err(|e| format!("audit log would not verify ({e}); changes are disabled"))?;
    if parsed != entries
        || p_dropped != dropped
        || p_anchor_seq != anchor_seq
        || p_anchor_hash != anchor_hash
    {
        return Err("audit log would not round-trip exactly; changes are disabled".into());
    }
    // A read-only existing log: rename-over fails on Windows
    // and a 0400 log is a deliberate no-write state elsewhere;
    // either way the mutation must not run unaudited.
    if let Ok(meta) = std::fs::metadata(path) {
        if meta.is_file() && meta.permissions().readonly() {
            return Err("existing audit log is read-only; changes are disabled".into());
        }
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
#[derive(Clone, PartialEq, Eq)]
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
impl std::fmt::Debug for LogEvent {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Fields are pub and `raw` is untrusted log text: Debug
        // must redact secrets and cap every string, never dump
        // a constructed event whole into a log.
        f.debug_struct("LogEvent")
            .field("action", &clean_text(&self.action, 64))
            .field("direction", &clean_text(&self.direction, 64))
            .field("src", &self.src.as_deref().map(|s| clean_text(s, 128)))
            .field("dst", &self.dst.as_deref().map(|s| clean_text(s, 128)))
            .field("proto", &self.proto.as_deref().map(|s| clean_text(s, 64)))
            .field("spt", &self.spt)
            .field("dpt", &self.dpt)
            .field("raw", &clean_text(&self.raw, 256))
            .finish()
    }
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
        let plain = tokens.windows(2).enumerate().find_map(|(idx, w)| {
            (["BLOCK", "ALLOW", "DENY", "LIMIT", "LOG"].contains(&w[0])
                && matches!(w[1], "IN" | "OUT"))
            .then_some((idx, w[0], w[1]))
        });
        let (action, plain_direction, verdict_end) = match bracket {
            Some(a) => {
                // Token index just past `[UFW ACTION]`: fields
                // are only the run after the verdict, so a
                // `note=...` prefix token cannot start (and
                // thereby truncate) the field run, and fields
                // in a trailing comment cannot supply values.
                let closing = format!("{a}]");
                let toks: Vec<&str> = line.split(' ').filter(|w| !w.is_empty()).collect();
                let end = toks
                    .windows(2)
                    .position(|w| {
                        w[0].eq_ignore_ascii_case("[UFW") && w[1].eq_ignore_ascii_case(&closing)
                    })
                    .map(|idx| idx + 2)
                    .unwrap_or(toks.len());
                (Some(*a), None, end)
            }
            None => match plain {
                Some((idx, a, d)) => (Some(a), Some(d), idx + 2),
                None => (None, None, 0),
            },
        };
        let Some(action) = action else { continue };
        // Duplicate fields with different values are conflicting
        // evidence: the field is unknown, never first-wins.
        // Field tokens are only the contiguous KEY=VALUE run
        // immediately after the verdict (bare TCP flag tokens
        // such as DF/SYN, which real kernel lines interleave
        // before PROTO=/SPT=/DPT=, do not break the run):
        // `BLOCK IN note SRC=1.2.3.4` in a comment must not
        // supply direction/source, and a plain verdict with no
        // SRC=/DPT= in its field run is prose, not an event.
        let field_tokens: Vec<&str> = {
            let toks: Vec<&str> = line.split(' ').filter(|w| !w.is_empty()).collect();
            let mut fields = Vec::new();
            for tok in toks.iter().skip(verdict_end) {
                let is_field = tok.split('=').next().is_some_and(|k| {
                    tok.contains('=') && !k.is_empty() && k.bytes().all(|b| b.is_ascii_alphabetic())
                });
                if is_field {
                    fields.push(*tok);
                } else if matches!(
                    tok.to_ascii_uppercase().as_str(),
                    "DF" | "SYN" | "ACK" | "FIN" | "RST" | "PSH" | "URG" | "ECE" | "CWR"
                ) {
                    continue;
                } else {
                    break;
                }
            }
            fields
        };
        let has_field_token = field_tokens.iter().any(|w| {
            w.get(..4)
                .is_some_and(|h| h.eq_ignore_ascii_case("SRC=") || h.eq_ignore_ascii_case("DPT="))
        });
        if bracket.is_none() && !has_field_token {
            continue;
        }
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
        // Raw is untrusted terminal-bound text: redact secrets
        // first (the line is already bounded to 16 KiB, so the
        // whole line is redacted before any cap can leave half
        // a secret straddling it), then strip control (incl.
        // ESC) and bidi/format characters so a log line cannot
        // inject terminal escapes or disguise itself, and cap
        // it at 1024 bytes on a char boundary.
        let redacted = redact_secret_tokens(line);
        let mut raw = String::new();
        let mut raw_truncated = false;
        for c in redacted.chars() {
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
    // Without the detailed scan flag, a set at the event cap
    // may have been truncated, so it is reported as capped.
    log_summary_detailed(events, events.len() >= MAX_LOG_EVENTS)
}

pub fn log_summary_detailed(events: &[LogEvent], truncated: bool) -> String {
    let blocked = events
        .iter()
        .filter(|e| e.action == "BLOCK" || e.action == "DENY")
        .count();
    // The detailed flag is authoritative: a complete scan that
    // happened to land exactly on the event cap is an exact
    // count, not "at least".
    if truncated {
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
#[derive(Clone, PartialEq, Eq)]
pub struct A11yNode {
    pub role: &'static str,
    pub label: String,
    pub state: String,
}
impl std::fmt::Debug for A11yNode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Label/state carry untrusted rule/warning text: redact
        // and cap in Debug, as in the rendered tree.
        f.debug_struct("A11yNode")
            .field("role", &self.role)
            .field("label", &clean_text(&self.label, 256))
            .field("state", &clean_text(&self.state, 256))
            .finish()
    }
}
/// Semantic tree a screen-reader bridge can consume; labels include
/// action/direction/target/profile so rows are not colour-only.
pub fn a11y_tree(snap: &Snapshot, locale: Locale, selected: Option<&str>) -> Vec<A11yNode> {
    // Delete is enabled only for a selection that resolves to
    // exactly one rule in a live (non-demo) snapshot: a stale
    // or duplicate id is ambiguous, and demo rules are not
    // deletable even when the detail line does not say so.
    let demo = snap.status.detail.starts_with("Demo data")
        || snap.rules.iter().any(|r| r.id.starts_with("demo:"));
    let selected_unique =
        selected.is_some_and(|id| snap.rules.iter().filter(|r| r.id == id).take(2).count() == 1);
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
            state: if selected_unique && snap.status.available && !demo {
                "enabled".into()
            } else {
                "disabled".into()
            },
        },
    ];
    if demo {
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
                if selected_unique && Some(r.id.as_str()) == selected {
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
    // Clean each untrusted component BEFORE formatting: the
    // previous form allocated the full name + target label
    // (an unbounded app path) and only then capped it.
    let target = if let Some(app) = &r.app {
        clean_text(app, 256)
    } else {
        match r.ports {
            Some((a, b)) if a == b => format!("port {a}/{}", r.protocol.label()),
            Some((a, b)) => format!("ports {a}-{b}/{}", r.protocol.label()),
            None => match &r.remote {
                Some(remote) => clean_text(remote, 128),
                None => "any".to_string(),
            },
        }
    };
    clean_text(
        &format!(
            "{}: {} {} {}, profile {}",
            clean_text(&r.name, 256),
            action_label(locale, r.action),
            direction_label(locale, r.direction),
            target,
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
    // Partial is not warnings-only: an unavailable backend, an
    // unknown enabled state, or a rule list past the analysis
    // cap is partial evidence even with no warnings attached.
    let partial = !snap.status.available
        || !snap.warnings.is_empty()
        || snap.status.enabled.is_none()
        || snap.rules.len() > crate::analysis::MAX_ANALYZE_RULES;
    format!("{{\"backend\":\"{}\",\"available\":{},\"enabled\":{},\"demo\":{},\"partial\":{},\"rules\":{},\"enabled_rules\":{},\"allow\":{},\"block\":{},\"other\":{},\"warnings\":{},\"captured_at\":{},\"privileged\":{}}}",
        json_escape_local(snap.status.backend.label()), snap.status.available,
        snap.status.enabled.map(|b| b.to_string()).unwrap_or_else(|| "null".into()),
        demo, partial, snap.rules.len(), enabled, allow, block, other, snap.warnings.len(),
        snap.captured_at, snap.status.privileged)
}

/// Redact, then sanitize+cap untrusted text for analysis/a11y
/// output (same discipline as finding messages): newline/ESC/
/// bidi in backend text must not forge lines or terminal
/// escapes, and a secret must not survive merely because the
/// cap cut it in half (redaction precedes the cap).
fn clean_text(s: &str, max_chars: usize) -> String {
    crate::sanitize_untrusted(&redact_before_cap(s, max_chars), max_chars)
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
    // Fail-open default: with a default-allow inbound policy,
    // every packet no Block rule matches is accepted, however
    // careful the rule list looks. This was previously
    // invisible to analysis (only the OFF state was flagged).
    // An unknown default (None) is not flagged here: several
    // backends do not report one, and unknown enabled state is
    // already reported above.
    if snap.status.available
        && snap.status.enabled != Some(false)
        && snap.status.default_inbound == Some(crate::Action::Allow)
    {
        out.push(
            "default inbound policy is Allow: inbound traffic that no Block rule \
             matches is accepted (fail-open); consider a default Block policy"
                .into(),
        );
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
    // Findings are capped like every other section, with the
    // total stated, and carry rule indices: duplicate rule
    // names would otherwise make a finding ambiguous.
    let findings = crate::analysis::analyze_rules(&snap.rules);
    for f in findings.iter().take(64) {
        out.push(format!(
            "{}: rule {} (earlier rule {}): {}",
            f.kind.label(),
            f.later,
            f.earlier,
            clean_text(&f.message, 512)
        ));
    }
    if findings.len() > 64 {
        out.push(format!(
            "…[truncated: showing 64 of {} duplicate/shadow/conflict findings]",
            findings.len()
        ));
    }
    if snap.rules.len() > crate::analysis::MAX_ANALYZE_RULES {
        out.push(format!(
            "only the first {} of {} rules were analysed for exposure warnings and duplicates/conflicts",
            crate::analysis::MAX_ANALYZE_RULES,
            snap.rules.len()
        ));
    }
    out
}
/// One exported text field: secrets redacted BEFORE the cap
/// (a cap-first export could leave half a secret that
/// straddles it), then sanitized/capped to the same limits
/// `rule_to_json`/`snapshot_to_json` apply. The bool reports
/// whether the exported text differs from the source, so the
/// export can say so instead of silently presenting a
/// truncated app path as the rule's real target.
fn export_text(s: &str, cap: usize) -> (String, bool) {
    let out = crate::sanitize_untrusted(&redact_before_cap(s, cap), cap);
    let altered = out != s;
    (out, altered)
}

pub fn export_rules_json(snap: &Snapshot) -> String {
    // Same grammar and count caps as `snapshot_to_json`, but
    // every text field is redacted before it is capped and any
    // field the export had to truncate/sanitize/redact is
    // counted in a warning: an exported rule whose app path
    // was silently shortened would otherwise import back as a
    // different rule with no sign anything changed.
    let mut altered_rules = 0usize;
    let rules: Vec<String> = snap
        .rules
        .iter()
        .take(crate::MAX_PARSE_RULES)
        .map(|r| {
            let (id, a1) = export_text(&r.id, 512);
            let (name, a2) = export_text(&r.name, 512);
            let (app, a3) = match &r.app {
                Some(app) => {
                    let (text, altered) = export_text(app, 512);
                    (Some(text), altered)
                }
                None => (None, false),
            };
            let (remote, a4) = match &r.remote {
                Some(remote) => {
                    let (text, altered) = export_text(remote, 128);
                    (Some(text), altered)
                }
                None => (None, false),
            };
            if a1 || a2 || a3 || a4 {
                altered_rules += 1;
            }
            crate::rule_to_json(&Rule {
                id,
                name,
                enabled: r.enabled,
                action: r.action,
                direction: r.direction,
                protocol: r.protocol,
                ports: r.ports,
                app,
                remote,
                profile: r.profile,
                backend: r.backend,
                handle: r.handle,
                number: r.number,
                raw: String::new(),
            })
        })
        .collect();
    let mut altered_text = 0usize;
    let mut warnings: Vec<String> = snap
        .warnings
        .iter()
        .take(crate::MAX_PARSE_WARNINGS)
        .map(|w| {
            let (text, altered) = export_text(w, 512);
            if altered {
                altered_text += 1;
            }
            format!("\"{}\"", json_escape_local(&text))
        })
        .collect();
    let (detail, detail_altered) = export_text(&snap.status.detail, 512);
    if detail_altered {
        altered_text += 1;
    }
    if snap.rules.len() > crate::MAX_PARSE_RULES || snap.warnings.len() > crate::MAX_PARSE_WARNINGS
    {
        warnings.push(format!(
            "\"truncated: showing {} of {} rules, {} of {} warnings\"",
            rules.len(),
            snap.rules.len(),
            snap.warnings.len().min(crate::MAX_PARSE_WARNINGS),
            snap.warnings.len()
        ));
    }
    if altered_rules > 0 || altered_text > 0 {
        warnings.push(format!(
            "\"export fields truncated/sanitized/redacted: {altered_rules} rules and {altered_text} warning/detail texts affected; exported text is not exact\""
        ));
    }
    format!(
        "{{\"backend\":\"{}\",\"available\":{},\"enabled\":{},\"profile\":\"{}\",\"detail\":\"{}\",\"privileged\":{},\"captured_at\":{},\"default_inbound\":{},\"default_outbound\":{},\"warnings\":[{}],\"rules\":[{}]}}",
        snap.status.backend.label(),
        snap.status.available,
        match snap.status.enabled {
            Some(b) => b.to_string(),
            None => "null".into(),
        },
        snap.status.profile.label(),
        json_escape_local(&detail),
        snap.status.privileged,
        snap.captured_at,
        snap.status
            .default_inbound
            .map(|a| format!("\"{}\"", a.label()))
            .unwrap_or_else(|| "null".into()),
        snap.status
            .default_outbound
            .map(|a| format!("\"{}\"", a.label()))
            .unwrap_or_else(|| "null".into()),
        warnings.join(","),
        rules.join(",")
    )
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

#[cfg(test)]
mod firewall_depth_tests {
    use super::*;

    #[test]
    fn analyze_flags_fail_open_default_inbound() {
        let mut snap = crate::demo_snapshot();
        snap.status.available = true;
        snap.status.enabled = Some(true);
        snap.status.default_inbound = Some(crate::Action::Allow);
        let out = analyze(&snap);
        assert!(
            out.iter()
                .any(|l| l.contains("default inbound policy is Allow")),
            "{out:?}"
        );
        // Default Block and unknown defaults are not flagged.
        snap.status.default_inbound = Some(crate::Action::Block);
        assert!(!analyze(&snap)
            .iter()
            .any(|l| l.contains("default inbound policy is Allow")));
        snap.status.default_inbound = None;
        assert!(!analyze(&snap)
            .iter()
            .any(|l| l.contains("default inbound policy is Allow")));
        // When the firewall is OFF that finding already says
        // rules are not enforced; no duplicate fail-open line.
        snap.status.default_inbound = Some(crate::Action::Allow);
        snap.status.enabled = Some(false);
        assert!(!analyze(&snap)
            .iter()
            .any(|l| l.contains("default inbound policy is Allow")));
    }
}

#[cfg(test)]
mod firewall_depth2_bundle_tests {
    use super::*;
    use crate::{Backend, FirewallStatus, Protocol};

    #[test]
    fn redaction_precedes_cap_and_covers_bare_keys() {
        let secret = "hunter2hunter2hunter2hunter2";
        // Secret straddling the cap: no partial value survives.
        let text = format!("{} token={secret} tail", "x".repeat(280));
        let out = clean_text(&text, 300);
        assert!(!out.contains(secret), "{out}");
        assert!(!out.contains("hunter2"), "{out}");
        // Foundation passphrase continuation over-redacts
        // prose after a password key on the same line
        // (fail-closed by design; flipped pin from the
        // deleted local engine, which kept `ok`).
        assert_eq!(
            redact_secret_tokens("password: hunter2 ok"),
            "password: [redacted]"
        );
        // Foundation scheme consumption over-redacts the
        // scheme word and trailing prose (fail-closed;
        // flipped pin from the deleted local engine).
        assert_eq!(
            redact_secret_tokens("Authorization: Bearer hunter2 ok"),
            "Authorization: [redacted]"
        );
        assert_eq!(
            redact_secret_tokens("see https://user:hunter2@example.com/x"),
            "see https://[redacted]@example.com/x"
        );
        // A `/tail` after a secret value is secret
        // continuation, not a proven path suffix: dropped.
        assert_eq!(
            redact_secret_tokens("/opt/token=hunter2/app"),
            "/opt/token=[redacted]"
        );
    }

    #[test]
    fn log_fields_come_from_run_after_verdict() {
        // A key=value prefix token must not truncate the field
        // run, and DF before PROTO= must not hide proto/ports.
        let ev = parse_log(
            "Jan 1 host note=boot kernel: [UFW BLOCK] IN=eth0 OUT= SRC=1.2.3.4 DST=5.6.7.8 LEN=60 ID=7 DF PROTO=TCP SPT=1111 DPT=22\n",
        );
        assert_eq!(ev.len(), 1);
        assert_eq!(ev[0].direction, "inbound");
        assert_eq!(ev[0].src.as_deref(), Some("1.2.3.4"));
        assert_eq!(ev[0].proto.as_deref(), Some("TCP"));
        assert_eq!(ev[0].dpt, Some(22));
        // Comment fields after a plain verdict are not evidence.
        assert!(parse_log("BLOCK IN note SRC=1.2.3.4 DPT=22\n").is_empty());
        // Secrets in the raw line are redacted before the cap.
        let ev =
            parse_log("[UFW BLOCK] IN=eth0 SRC=1.2.3.4 DST=5.6.7.8 DPT=22 token=hunter2hunter2\n");
        assert_eq!(ev.len(), 1);
        assert!(!ev[0].raw.contains("hunter2"), "{}", ev[0].raw);
        assert!(!format!("{:?}", ev[0]).contains("hunter2"));
    }

    #[test]
    fn log_summary_exact_at_cap_when_not_truncated() {
        let events: Vec<LogEvent> = (0..MAX_LOG_EVENTS)
            .map(|_| LogEvent {
                action: "BLOCK".into(),
                direction: "inbound".into(),
                src: None,
                dst: None,
                proto: None,
                spt: None,
                dpt: None,
                raw: String::new(),
            })
            .collect();
        assert_eq!(
            log_summary_detailed(&events, false),
            format!("{MAX_LOG_EVENTS} events, {MAX_LOG_EVENTS} blocked/denied")
        );
        assert!(log_summary_detailed(&events, true).contains("at least"));
        // Without the detailed flag the cap still reads capped.
        assert!(log_summary(&events).contains("at least"));
    }

    #[test]
    fn a11y_delete_needs_unique_live_selection() {
        let mut snap = Snapshot {
            captured_at: 1,
            status: FirewallStatus {
                backend: Backend::Ufw,
                available: true,
                enabled: Some(true),
                profile: Profile::All,
                default_inbound: None,
                default_outbound: None,
                detail: "ok".into(),
                privileged: false,
            },
            rules: vec![],
            warnings: vec![],
        };
        let mut rule = Rule::new_port(
            "web",
            Action::Allow,
            Direction::Inbound,
            Protocol::Tcp,
            (80, 80),
            Profile::All,
            Backend::Ufw,
        );
        rule.id = "ufw:1".into();
        snap.rules.push(rule.clone());
        let delete_state = |snap: &Snapshot, selected: Option<&str>| {
            a11y_tree(snap, Locale::En, selected)
                .into_iter()
                .find(|n| n.label == "Delete rule")
                .unwrap()
                .state
        };
        assert_eq!(delete_state(&snap, Some("ufw:1")), "enabled");
        assert_eq!(delete_state(&snap, Some("ufw:missing")), "disabled");
        // Duplicate id: ambiguous selection, delete disabled and
        // no row claims to be selected.
        snap.rules.push(rule);
        assert_eq!(delete_state(&snap, Some("ufw:1")), "disabled");
        assert!(a11y_tree(&snap, Locale::En, Some("ufw:1"))
            .iter()
            .all(|n| !n.state.contains("selected")));
        // Demo rule ids disable delete even with a live detail.
        snap.rules.truncate(1);
        snap.rules[0].id = "demo:1".into();
        assert_eq!(delete_state(&snap, Some("demo:1")), "disabled");
    }

    #[test]
    fn health_partial_when_unavailable_and_export_redacts() {
        let mut snap = Snapshot::default();
        snap.status.enabled = Some(true);
        assert!(health_json(&snap).contains("\"partial\":true"));
        // Export: secret redacted before the field cap, and the
        // alteration is counted in a warning instead of silent.
        snap.status.available = true;
        snap.status.detail = "token=hunter2hunter2".into();
        let mut rule = Rule::new_app(
            "browser",
            Action::Allow,
            Direction::Outbound,
            "/opt/token=hunter2hunter2/browser",
            Profile::All,
            Backend::WindowsDefender,
        );
        rule.id = "windows:1".into();
        snap.rules.push(rule);
        let out = export_rules_json(&snap);
        assert!(!out.contains("hunter2"), "{out}");
        assert!(
            out.contains("export fields truncated/sanitized/redacted"),
            "{out}"
        );
        assert!(out.contains("\"rules\":["), "{out}");
        // An over-long app path is truncated only with a warning.
        snap.rules[0].app = Some(format!("/{}", "a".repeat(600)));
        snap.status.detail = "ok".into();
        let out = export_rules_json(&snap);
        assert!(out.contains("1 rules and 0 warning/detail"), "{out}");
    }

    #[test]
    fn debug_output_redacts_and_caps() {
        let prefs = Prefs {
            theme: "token=hunter2hunter2".into(),
            profile: Profile::All,
            locale: Locale::En,
        };
        assert!(!format!("{prefs:?}").contains("hunter2"));
        let node = A11yNode {
            role: "alert",
            label: format!("password: hunter2 {}", "x".repeat(1000)),
            state: "warning".into(),
        };
        let dbg = format!("{node:?}");
        assert!(!dbg.contains("hunter2"), "{dbg}");
        assert!(dbg.len() < 400, "{dbg}");
    }

    #[cfg(unix)]
    #[test]
    fn preflight_refuses_readonly_existing_parent() {
        if euid() == 0 {
            return; // root can write regardless of mode bits
        }
        use std::os::unix::fs::PermissionsExt as _;
        let dir = std::env::temp_dir().join(format!("cfw-depth2-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o500)).unwrap();
        let path = dir.join("audit.log");
        let result = audit_preflight(&path, &[], 0, 0, "genesis");
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        let _ = std::fs::remove_dir_all(&dir);
        assert!(result.is_err(), "read-only parent passed preflight");
    }
}

#[cfg(test)]
mod remy_mustfix_bundle_tests {
    use super::*;

    fn secret() -> String {
        ["hunter", "2secret", "value"].concat()
    }

    #[test]
    fn redactor_corpus_no_leaks() {
        let s = secret();
        let cases = [
            format!("Authorization: Basic {s}"),
            format!("Proxy-Authorization: Basic {s}"),
            format!("Basic {s}"),
            format!("Digest username=\"u\", response={s}"),
            format!("password = {s}"),
            format!("password: {s}"),
            format!("password -> {s}"),
            format!("{{\"password\":\"{s} tailword\"}}"),
            format!("\"password\":{s}"),
            format!("x:password={s}"),
            format!("x=password:{s}"),
            format!("password:={s}"),
            format!("token=\"{s};tailword\""),
            format!("https://user:{s}@example.com/x"),
            format!("https://user%3A{s}@example.com/x"),
            format!("//user:{s}@example.com/x"),
            format!("x-api-key={s}"),
            format!("auth_token={s}"),
            format!("csrf-token={s}"),
            format!("aws_secret_access_key={s}"),
            format!("pass={s}"),
            format!("Cookie: a=1; session={s}"),
            format!("token%3A{s}"),
            format!("%70assword={s}"),
            format!("pass%77ord={s}"),
            format!("bearer%20{s}"),
            format!("password\\u003d{s}"),
            format!("password&#61;{s}"),
            format!("pass\u{1}word={s}"),
            format!("--password {s}"),
            format!("password {s}"),
            format!("bearer={s}"),
            format!("bearer: {s}"),
        ];
        for case in cases {
            let out = redact_secret_tokens(&case);
            assert!(!out.contains(&s), "leaked in {case:?} -> {out:?}");
            assert!(!out.contains("tailword"), "tail leaked {case:?} -> {out:?}");
        }
    }

    #[test]
    fn redact_before_cap_straddle_sweep() {
        let s = secret();
        let jwt = format!(
            "eyJ{}.{}.{}",
            "a".repeat(40),
            "b".repeat(40),
            "c".repeat(20)
        );
        for pad in (0..=96).step_by(8) {
            let out = redact_before_cap(
                &format!("{} https://user:{s}@example.com", "x".repeat(pad)),
                64,
            );
            assert!(!out.contains(&s), "pad {pad}: {out:?}");
            assert!(!out.contains(&s[..8]), "pad {pad}: {out:?}");
            let out = redact_before_cap(&format!("{} {jwt}", "x".repeat(pad)), 64);
            assert!(!out.contains(&jwt[..24]), "jwt pad {pad}: {out:?}");
        }
    }

    #[test]
    fn redactor_suffix_compound_separator_and_shrinkage() {
        let s = secret();
        let tail = "tailsecretvalue";
        let cases = [
            // Suffix after a value delimiter is secret
            // continuation, not a fake path/query tail.
            format!("password={s}/{tail}"),
            format!("password={s};{tail}"),
            format!("password={s},{tail}"),
            format!("password={s}&{tail}"),
            format!("password={s}&{tail}=1"),
            format!("password={s}?{tail}"),
            format!("password={s}#{tail}"),
            format!("password={s}|{tail}"),
            format!("password=\"{s}\"{tail}"),
            format!("password=\"{s}\",{tail}"),
            // Compound keys, bare and assigned.
            format!("token_value={s}"),
            format!("password_hash={s}"),
            format!("api_key_id={s}"),
            format!("private_key_pem={s}"),
            format!("passwordHash={s}"),
            format!("x-api-key {s}"),
            format!("auth_token {s}"),
            format!("aws_secret_access_key {s}"),
            format!("token_value {s}"),
            // Compound separators, attached and spaced: the
            // scheme word must still chain to the credential.
            format!("password:={s}"),
            format!("password=>{s}"),
            format!("password->{s}"),
            format!("password::Bearer {s}"),
            format!("password:=Bearer {s}"),
            format!("password=>Bearer {s}"),
            format!("password:==Bearer {s}"),
            format!("password =: {s}"),
            format!("password = > {s}"),
            format!("password %3D {s}"),
            format!("password =Bearer {s}"),
            format!("password/=Bearer {s}"),
            format!("password;=Bearer {s}"),
            // Audit residuals: suffix pair values, glued
            // delimiters, encoded separators, plural/digit
            // keys, cookie compounds, URL authority tails.
            format!("password=\"abc\",user={s}"),
            format!("token=abc&next={s}"),
            format!("password:-> {s}"),
            format!("password:=->Bearer {s}"),
            format!("password>{s}"),
            format!("token-{s}"),
            format!("foo_password_{s}"),
            format!("password\u{ff1d}{s}"),
            format!("password&equals;{s}"),
            format!("passwords={s}"),
            format!("token2={s}"),
            format!("Cookie=session=abc other={s}"),
            format!("X-Cookie: a=abc b={s}"),
            format!("https://user:pa/{s}@example.com"),
            format!("user:{s}@example.com"),
            format!("otp={s}"),
        ];
        for case in cases {
            let out = redact_secret_tokens(&case);
            assert!(!out.contains(&s), "leaked in {case:?} -> {out:?}");
            assert!(!out.contains(tail), "tail leaked in {case:?} -> {out:?}");
        }
        // Structural suffixes are dropped: the next pair's
        // value is indistinguishable from secret continuation.
        assert_eq!(
            redact_secret_tokens(&format!("token={s}&next=home")),
            "token=[redacted]"
        );
        // Shrinkage second straddle: redacting the first long
        // secret pulls a second, scan-truncated construct
        // inside the cap; its fragment must not show.
        let first = "a".repeat(900);
        for second in [
            format!("https://user:{s}/{tail}/{}", "b".repeat(600)),
            format!("https://user:{s}@{tail}/{}", "b".repeat(600)),
            format!("alice:{s}/{tail}/{}", "b".repeat(600)),
            format!("eyJ{}", "c".repeat(600)),
            format!("Bearer {s}{}", "d".repeat(600)),
        ] {
            let text = format!("password={first} {second}");
            let out = redact_before_cap(&text, 64);
            let capped: String = out.chars().take(64).collect();
            assert!(!capped.contains(&s[..8]), "shrinkage leak: {capped:?}");
            assert!(!capped.contains(tail), "shrinkage tail leak: {capped:?}");
            assert!(!capped.contains("eyJ"), "shrinkage jwt leak: {capped:?}");
        }
    }

    #[test]
    fn redactor_residuals2_no_leaks() {
        let s = "SECRETVALUE123";
        let mut cases: Vec<String> = [
            // Compound keys whose last segment is `key`, exact
            // `key`, and the signature/session-id/jwt keys.
            format!("ssh_key={s}"),
            format!("ssh-key={s}"),
            format!("sshKey={s}"),
            format!("signing_key={s}"),
            format!("signingKey={s}"),
            format!("encryption_key={s}"),
            format!("master_key={s}"),
            format!("key={s}"),
            format!("ssh_key {s}"),
            format!("key {s}"),
            format!("signature={s}"),
            format!("sig={s}"),
            format!("sid={s}"),
            format!("jwt={s}"),
            format!("auth_code={s}"),
            format!("oauth_code={s}"),
            format!("oauth-code={s}"),
            // Fullwidth keys, separator and scheme word; a bare
            // fullwidth key/scheme chains to the next token.
            format!("ｐａｓｓｗｏｒｄ={s}"),
            format!("ｔｏｋｅｎ＝{s}"),
            format!("Ｂｅａｒｅｒ {s}"),
            format!("ｐａｓｓｗｏｒｄ {s}"),
            format!("ｔｏｋｅｎ {s}"),
            // Entity/escape spellings in the key and as the
            // separator (optional semicolon, leading zeros,
            // named entities, \uXXXX, \xXX).
            format!("pass&#119;ord={s}"),
            format!("&#112;assword={s}"),
            format!("password&#61{s}"),
            format!("password&equals{s}"),
            format!("password&#0000061;{s}"),
            format!("password&#x3d{s}"),
            format!("password&colon{s}"),
            format!("pass\\u0077ord={s}"),
            format!("password\\x3d{s}"),
            // Encoded-`@` authority (incl. double-encoded),
            // bare any-separator userinfo, and query keys.
            format!("https://user:{s}%40example.com/"),
            format!("https://user:{s}@example.com/?token={s}"),
            format!("https://user:{s}@example.com/#token={s}"),
            format!("user:{s}@example.com?token={s}"),
            format!("https://user:{s}%2540example.com/"),
            format!("https://user;{s}@example.com/"),
            format!("user;{s}@example.com"),
            format!("user|{s}@example.com"),
            format!("user={s}@example.com"),
            format!("user,{s}@example.com"),
            format!("user+{s}@example.com"),
            format!("https://example.com/?key={s}"),
            format!("https://example.com/?sig={s}"),
            format!("https://example.com/?signature={s}"),
            format!("https://example.com/?sid={s}"),
            format!("https://example.com/?next=home&key={s}"),
            // Prefix-glued keys with no delimiter at all.
            format!("password{s}"),
            format!("token{s}"),
            format!("AuthorizationBearer{s}"),
            format!("secret{s}"),
            format!("apikey{s}"),
            format!("credential{s}"),
            format!("session{s}"),
            format!("cookie{s}"),
            format!("basic{s}"),
            format!("digest{s}"),
            format!("passphrase{s}"),
            format!("tokenvalue {s}"),
            format!("passwordhash {s}"),
            format!("authorizationheader {s}"),
            format!("user*{s}@example.com"),
            format!("user#{s}@example.com"),
            format!("primary_key={s}"),
            format!("ssh_key: {s}"),
            format!("key: {s}"),
            format!("Ｂｅａｒｅｒ：{s}"),
            format!("password&#x3a;{s}"),
            format!("password\\u003a{s}"),
            format!("pass&#x77;ord={s}"),
            format!("https://user={s}@example.com/"),
            format!("https://example.com/?jwt={s}"),
            format!("ｓｓｈ＿ｋｅｙ＝{s}"),
            format!("Authorization：Ｂｅａｒｅｒ {s}"),
            format!("password#Bearer {s}"),
            format!("passwordSECRET=Bearer {s}"),
        ]
        .into_iter()
        .collect();
        // Glued delimiters: every punctuation spelling.
        for c in [
            '#', '@', '+', '~', '!', '$', '%', '^', '&', '*', '(', '[', '{', '<', ';', ',', '?',
            '>', '|', '/', '.', '-', '_', '"', '\'', '`', '\\', ')', ']', '}',
        ] {
            cases.push(format!("password{c}{s}"));
        }
        cases.push(format!("password({s})"));
        cases.push(format!("password[{s}]"));
        cases.push(format!("password{{{s}}}"));
        cases.push(format!("password<{s}>"));
        for case in &cases {
            let out = redact_secret_tokens(case);
            assert!(!out.contains(s), "leaked in {case:?} -> {out:?}");
            let capped = redact_before_cap(case, 300);
            assert!(!capped.contains(s), "cap leaked in {case:?} -> {capped:?}");
        }
        // Innocent text stays innocent: single-segment words
        // merely containing `key`, qualifier/plural remainders,
        // bare `code`, and plain user/host/query shapes.
        for innocent in [
            "monkey=banana",
            "hotkey=banana",
            "monkey banana",
            "hotkey banana",
            "passwordless banana",
            "tokenize banana",
            "secretary banana",
            "passwords",
            "code=200",
            "https://example.com/?next=home",
            "user@example.com",
            "https://user@example.com/",
        ] {
            assert_eq!(
                redact_secret_tokens(innocent),
                innocent,
                "innocent text changed"
            );
        }
        // Quadratic guard: separator/delimiter/encoded-space
        // floods must stay (near-)linear and unchanged.
        let flood = "a=".repeat(1000);
        assert_eq!(redact_before_cap(&flood, 100_000), flood);
        let flood = "a-".repeat(5000);
        assert_eq!(redact_secret_tokens(&flood), flood);
        let flood = "a%20".repeat(2000);
        assert_eq!(redact_secret_tokens(&flood), flood);
        let flood = "a%3d".repeat(2000);
        assert_eq!(redact_secret_tokens(&flood), flood);
    }

    #[test]
    fn migration_1804_residuals_and_services_lessons() {
        // #1804 residuals folded into the migration: AKIA /
        // JWT shapes, multibyte safety, entity/escape
        // spellings, concatenated compounds. Services
        // lessons: glued short keys on every surface
        // (slash/backslash/percent/double-encoded, spaced,
        // flag, separator runs, planted markers), benign
        // assignment shielding, contains/redact parity.
        let s = "SECRETVALUE123";
        let cases = [
            "AKIAIOSFODNN7EXAMPLE".to_string(),
            "xAKIAIOSFODNN7EXAMPLE".to_string(),
            format!(
                "eyJ{}.{}.{}",
                "a".repeat(40),
                "b".repeat(40),
                "c".repeat(20)
            ),
            format!("session{s}"),
            format!("basic{s}"),
            format!("password{s}"),
            format!("tokenvalue {s}"),
            format!("key {s}"),
            format!("pass == {s}"),
            format!("sid := {s}"),
            format!("pass => {s}"),
            format!("mysid={s}"),
            format!("dbpass={s}"),
            format!("appcode={s}"),
            format!("mypw={s}"),
            format!("myjwt={s}"),
            format!("mysid {s}"),
            format!("--mysid {s}"),
            format!("mysid/{s}"),
            format!("mysid\\{s}"),
            format!("api/{s}"),
            format!("user/{s}"),
            format!("auth/{s}"),
            format!("session/{s}"),
            format!("key/{s}"),
            format!("refresh/{s}"),
            format!("private/{s}"),
            format!("bearer/{s}"),
            format!("cookie/{s}"),
            format!("nonce/{s}"),
            format!("https://host/mysid/{s}"),
            format!("https://host\\mysid\\{s}"),
            format!("https://host/x#mysid={s}"),
            format!("theme=dark,mysid/{s}"),
            format!("theme=dark&mysid/{s}"),
            format!("theme=dark|mysid/{s}"),
            format!("mysid%3A{s}"),
            format!("mys%69d%3A{s}"),
            format!("mysid%2F{s}"),
            format!("mysid%5C{s}"),
            format!("mysid%252F{s}"),
            format!("api%252F{s}"),
            format!("mysid%3A {s}"),
            format!("mysid / {s}"),
            format!("mysid/= {s}"),
            format!("sid [redacted] {s}"),
            format!("mysid [redacted] {s}"),
            format!("foo= [redacted] {s}"),
            format!("sid%3A[redacted] {s}"),
            format!("sid/[redacted] {s}"),
            format!("token/[redacted] {s}"),
            format!("bearer <redacted> password={s}"),
            format!("Digest abc123 Digest {s}"),
            format!("DIGEST {s}"),
            format!("password={s};tailsecretvalue"),
            format!("password={s}@tailsecretvalue"),
            format!("éépassword=\"hunter two\""),
            format!("pass&#119;ord={s}"),
            format!("pass\\u0077ord={s}"),
            format!("password&#61;{s}"),
        ];
        for case in &cases {
            let out = redact_secret_tokens(case);
            assert!(!out.contains(s), "leaked in {case:?} -> {out:?}");
            assert!(
                !out.contains("tailsecretvalue"),
                "tail leaked {case:?} -> {out:?}"
            );
            assert!(
                !out.contains("hunter two"),
                "quoted leaked {case:?} -> {out:?}"
            );
            // No value prefix stands (`SECRET[redacted]`).
            assert!(!out.contains("SECRET"), "prefix leaked {case:?} -> {out:?}");
            assert!(contains_secret(case), "contains parity {case:?}");
            let capped = redact_before_cap(case, 300);
            assert!(!capped.contains(s), "cap leaked {case:?} -> {capped:?}");
        }
        // Multibyte inputs never panic (netsh/localized
        // output reaches these sinks verbatim).
        for case in ["ééééa=", "%€=hunter2", "é".repeat(500).as_str()] {
            let _ = redact_secret_tokens(case);
            let _ = redact_before_cap(case, 64);
            let _ = contains_secret(case);
        }
        // Innocent neighbours survive, and the gate agrees.
        for innocent in [
            "the [redacted] file",
            "https://host/theme/dark",
            "theme/dark",
            "docs/guide",
            "example.com:8080",
            "user@example.com",
            "https://user@example.com/",
            "/home/user/app",
            "/private/tmp/A.app",
            "code=200",
            "monkey=banana",
        ] {
            assert_eq!(redact_secret_tokens(innocent), innocent, "innocent changed");
            assert!(
                !contains_secret(innocent),
                "contains parity innocent {innocent:?}"
            );
        }
        // Separator floods stay linear and unchanged.
        for flood in ["a=".repeat(4000), "a/".repeat(4000), "a%3d".repeat(2000)] {
            assert_eq!(redact_secret_tokens(&flood), flood);
        }
        // Placeholder collisions: literal base text and
        // more than 26 protected identities survive intact.
        let many = (0..30)
            .map(|i| format!("user{i}@example.com"))
            .collect::<Vec<_>>()
            .join(" ");
        let with_literal = format!("examplezxq {many}");
        assert_eq!(redact_secret_tokens(&with_literal), with_literal);
        // Labelled audit hash is not a credential.
        let hash = format!("plan sha256:{}", "a".repeat(64));
        assert_eq!(redact_secret_tokens(&hash), hash);
        assert!(!contains_secret(&hash));
    }

    #[test]
    fn remy_1982_protect_marker_joiner_quote_panic_quadratic() {
        let s = "SECRETVALUE123";
        let mut cases: Vec<String> = vec![
            // Protect-restore must not shield authority /
            // local-part credential shapes.
            format!("https://user@example.com,password={s}"),
            format!("https://user@example.com:password={s}/"),
            format!("https://user@example.com;token={s}"),
            format!("user%2F{s}@example.com"),
            format!("api%2F{s}@example.com"),
            // Other-marker followers, every spelling.
            format!("sid *** {s}"),
            format!("sid [masked] {s}"),
            format!("sid [hidden] {s}"),
            format!("sid (redacted) {s}"),
            format!("sid REDACTED {s}"),
            format!("sid [redacted]. {s}"),
            format!("sid/[masked] {s}"),
            format!("sid%3D[masked] {s}"),
            format!("sid=[masked] {s}"),
            // Glued joiners / spaced joiners / triple /
            // entity separators.
            format!("mysid # {s}"),
            format!("mysid ; {s}"),
            format!("mysid %7E {s}"),
            format!("mysid%25252F{s}"),
            format!("mysid&#47;{s}"),
            format!("mysid&#x2f;{s}"),
            // Quoted multiword assignment tails.
            "sid=\"hunter two\"".to_string(),
            "token=\"hunter two\"".to_string(),
            "mysid=\"hunter two\"".to_string(),
            "sid='hunter two'".to_string(),
        ];
        for c in ['~', '#', '-', '_', '.', '(', '[', '{'] {
            cases.push(format!("mysid{c}{s}"));
            cases.push(format!("dbpass{c}{s}"));
        }
        cases.push(format!("mysid({s})"));
        cases.push(format!("mysid[{s}]"));
        for case in &cases {
            let out = redact_secret_tokens(case);
            assert!(!out.contains(s), "leaked in {case:?} -> {out:?}");
            assert!(!out.contains("hunter"), "quoted leaked {case:?} -> {out:?}");
            assert!(
                !out.contains("two"),
                "quoted tail leaked {case:?} -> {out:?}"
            );
            assert!(contains_secret(case), "contains parity {case:?}");
            let capped = redact_before_cap(case, 300);
            assert!(!capped.contains(s), "cap leaked in {case:?} -> {capped:?}");
            assert!(
                !capped.contains("hunter"),
                "cap quoted {case:?} -> {capped:?}"
            );
        }
        // Multibyte escape decoder never panics.
        for case in [
            format!("pass\\x€word={s}"),
            format!("pass\\ué€word={s}"),
            "pass\\x€word=".to_string(),
            "pass\\ué€word=".to_string(),
        ] {
            let out = redact_secret_tokens(&case);
            assert!(!out.contains(s), "escape leaked {case:?} -> {out:?}");
            let _ = contains_secret(&case);
            let _ = redact_before_cap(&case, 64);
        }
        // Innocent neighbours survive.
        for innocent in [
            "password-reset",
            "https://user@example.com:8443/x",
            "user@example.com",
            "the [redacted] file",
            "version 1.2.3",
        ] {
            assert_eq!(redact_secret_tokens(innocent), innocent, "innocent changed");
            assert!(!contains_secret(innocent), "contains innocent {innocent:?}");
        }
        // Quadratic guards: z flood after literal base and
        // e-mail flood restore stay linear.
        let flood = format!("examplezxq{}", "z".repeat(65_526));
        let out = redact_secret_tokens(&flood);
        assert_eq!(out, flood);
        let emails = (0..2000)
            .map(|i| format!("user{i}@example.com"))
            .collect::<Vec<_>>()
            .join(" ");
        let restored = redact_secret_tokens(&emails);
        if restored != emails {
            let at = restored
                .bytes()
                .zip(emails.bytes())
                .position(|(a, b)| a != b)
                .unwrap_or_else(|| restored.len().min(emails.len()));
            panic!(
                "email flood diff at {at}: got {:?} want {:?}",
                &restored[at.saturating_sub(40)..(at + 60).min(restored.len())],
                &emails[at.saturating_sub(40)..(at + 60).min(emails.len())]
            );
        }
    }

    #[test]
    fn remy_2002_protect_marker_joiner_quote_flood() {
        let s = "SECRETVALUE123";
        let mut cases: Vec<String> = vec![
            // A: protected token ending in bare key/marker
            // must not shield its follower.
            format!("https://user@example.com/password {s}"),
            format!("https://user@example.com/sid/[masked] {s}"),
            format!("https://user@example.com/redacted {s}"),
            format!("/home/redacted {s}"),
            format!("/home/masked {s}"),
            format!("/home/hidden {s}"),
            format!("/home/xxx {s}"),
            // Lowercase follower: not opaque-token-shaped,
            // so only the trailing-segment chain can catch it.
            "https://user@example.com/password hunter2secretvalue".to_string(),
            "https://user@example.com/sid/[masked] hunter2secretvalue".to_string(),
            "https://user@example.com/redacted hunter2secretvalue".to_string(),
            "/home/redacted hunter2secretvalue".to_string(),
            // B: marker punctuation / wrapper / stars.
            format!("sid [masked]: {s}"),
            format!("sid [masked]) {s}"),
            format!("sid [masked]/ {s}"),
            format!("sid ([masked]) {s}"),
            format!("sid **** {s}"),
            format!("sid=[masked]: {s}"),
            format!("sid/[masked]/ {s}"),
            // C: remaining glued joiner spellings.
            format!("theme=dark,mysid;{s}"),
            format!("mysid%7E{s}"),
            format!("mysid%23{s}"),
            format!("mysid%3B{s}"),
            format!("mysid%2C{s}"),
            format!("mysid%7C{s}"),
            format!("mysid&#47{s}"),
            format!("mysid&#0000047;{s}"),
            format!("mysid&equals{s}"),
            format!("mysid\\u002f{s}"),
            format!("mysid\\x2f{s}"),
            format!("mysid &#47; {s}"),
            format!("mysid &equals; {s}"),
            format!("mysid %2E {s}"),
            format!("mysid %5F {s}"),
            format!("mysid @ {s}"),
            // D: quoted marker-first tails.
            format!("sid=\"[masked] hunter {s}\""),
            format!("sid \"[masked] hunter {s}\""),
        ];
        for c in [';', ',', '@', '+', '|', '<'] {
            cases.push(format!("mysid{c}{s}"));
            cases.push(format!("dbpass{c}{s}"));
        }
        cases.push(format!("mysid<{s}>"));
        for case in &cases {
            let out = redact_secret_tokens(case);
            assert!(!out.contains(s), "leaked in {case:?} -> {out:?}");
            assert!(!out.contains("hunter"), "quoted leaked {case:?} -> {out:?}");
            assert!(
                !out.contains("hunter2secretvalue"),
                "follower leaked {case:?} -> {out:?}"
            );
            assert!(contains_secret(case), "contains parity {case:?}");
            let capped = redact_before_cap(case, 300);
            assert!(!capped.contains(s), "cap leaked in {case:?} -> {capped:?}");
            assert!(
                !capped.contains("hunter"),
                "cap quoted {case:?} -> {capped:?}"
            );
        }
        // Innocent neighbours survive.
        for innocent in [
            "password-reset",
            "code-review",
            "https://user@example.com:8443/x",
            "https://user@example.com/theme/dark",
            "/home/user/app",
            "the [redacted] file",
            "version 1.2.3",
        ] {
            assert_eq!(redact_secret_tokens(innocent), innocent, "innocent changed");
            assert!(!contains_secret(innocent), "contains innocent {innocent:?}");
        }
        // E: combined z-run + identity flood stays linear
        // (short absent base, not repeated per identity).
        let emails = (0..1480)
            .map(|i| format!("user{i}@example.com"))
            .collect::<Vec<_>>()
            .join(" ");
        let combined = format!("examplezxq{} {emails}", "z".repeat(32_768));
        assert_eq!(redact_secret_tokens(&combined), combined);
    }

    #[test]
    fn remy_2013_subsegment_marker_fullwidth_quote() {
        let s = "hunter2secretvalue";
        let mut cases: Vec<String> = vec![
            // A: trailing subsegment bare key/marker shields
            // its follower behind identity protection.
            format!("https://user@example.com/foo.redacted {s}"),
            format!("https://user@example.com/foo_redacted {s}"),
            format!("https://user@example.com/redacted-foo {s}"),
            format!("https://user@example.com/redacted%2f {s}"),
            format!("https://user@example.redacted {s}"),
            format!("/home/foo.redacted {s}"),
            format!("/home/redacted-foo {s}"),
            format!("/home/foo_redacted {s}"),
            format!("user@example.redacted {s}"),
            format!("user@example.password {s}"),
            format!("user@example.masked {s}"),
            format!("user@example.foo-redacted {s}"),
            // B: marker trailing punctuation / wrappers.
            format!("sid=[masked]! {s}"),
            format!("sid/[masked]! {s}"),
            format!("sid <redacted>! {s}"),
            format!("sid masked! {s}"),
            format!("sid hidden? {s}"),
            // C: spaced fullwidth / long separators.
            format!("mysid ／ {s}"),
            format!("mysid ========= {s}"),
            format!("mysid ---------- {s}"),
            format!("mysid ////////// {s}"),
            format!("mysid ########## {s}"),
            format!("mysid @@@@@@@@@@ {s}"),
            // D: curly/fullwidth quoted marker-first tails.
            format!("sid=\u{201c}[masked] hunter {s}\u{201d}"),
            format!("sid=\u{ab}[masked] hunter {s}\u{bb}"),
            format!("sid=\u{ff02}[masked] hunter {s}\u{ff02}"),
            format!("sid \u{201c}[masked] hunter {s}\u{201d}"),
            format!("sid \u{2018}[masked] hunter {s}\u{2019}"),
            format!("https://user@example.com/foo%2eredacted {s}"),
            format!("/home/redacted.foo {s}"),
            format!("sid [masked]\u{ff01} {s}"),
            format!("mysid \u{ff1d}\u{ff1d}\u{ff1d}\u{ff1d}\u{ff1d} {s}"),
            format!("sid=\u{2018}[masked] hunter {s}\u{2019}"),
            format!("sid \u{ab}[masked] hunter {s}\u{bb}"),
            format!("https://user@example.com/foo.redacted/theme {s}"),
            format!("/home/foo.redacted/theme {s}"),
            format!("user@redacted.example.com {s}"),
        ];
        for c in [
            '!', '?', '#', '&', '=', '+', '~', '-', '_', '@', '$', '%', '^', '*',
        ] {
            cases.push(format!("sid [masked]{c} {s}"));
        }
        for prefix in [
            "![masked]",
            "*[masked]*",
            "**[masked]**",
            "__[masked]__",
            "--[masked]",
        ] {
            cases.push(format!("sid {prefix} {s}"));
        }
        for c in [
            '\u{ff0f}', '\u{ff0c}', '\u{ff5c}', '\u{ff5e}', '\u{ff03}', '\u{ff05}', '\u{ff06}',
            '\u{ff0a}', '\u{ff0d}', '\u{ff0e}', '\u{ff3c}', '\u{ff3e}', '\u{ff40}', '\u{ff5b}',
            '\u{ff5d}', '\u{ff3b}', '\u{ff3d}', '\u{ff1c}', '\u{ff1e}', '\u{ff1f}', '\u{ff01}',
            '\u{ff04}', '\u{ff02}', '\u{ff07}', '\u{ff08}', '\u{ff09}',
        ] {
            cases.push(format!("mysid{c}{s}"));
            cases.push(format!("dbpass{c}{s}"));
        }
        for case in &cases {
            let out = redact_secret_tokens(case);
            assert!(!out.contains(s), "leaked in {case:?} -> {out:?}");
            assert!(!out.contains("hunter"), "quoted leaked {case:?} -> {out:?}");
            assert!(contains_secret(case), "contains parity {case:?}");
            let capped = redact_before_cap(case, 300);
            assert!(!capped.contains(s), "cap leaked in {case:?} -> {capped:?}");
            assert!(
                !capped.contains("hunter"),
                "cap quoted {case:?} -> {capped:?}"
            );
        }
        // Innocent neighbours survive.
        for innocent in [
            "password-reset",
            "code-review",
            "https://user@example.com:8443/x",
            "https://user@example.com/theme/dark",
            "/home/user/app",
            "user@example.com",
            "the [redacted] file",
            "version 1.2.3",
        ] {
            assert_eq!(redact_secret_tokens(innocent), innocent, "innocent changed");
            assert!(!contains_secret(innocent), "contains innocent {innocent:?}");
        }
    }

    #[test]
    fn remy_2024_subsegment_marker_joiner_quote() {
        let s = "hunter2secretvalue";
        let long_path = "/aaaa".repeat(140);
        let mut cases: Vec<String> = vec![
            // A: marker/key early in a long protected token,
            // encoded-space and plural subsegments, glued
            // key in an e-mail local part.
            format!("/home/foo.redacted{long_path} {s}"),
            format!("https://user@redacted.example.com{long_path} {s}"),
            format!("user@redacted{}.example.com {s}", ".aaaa".repeat(60)),
            format!("https://user@example.com/foo%20redacted {s}"),
            format!("foo%20redacted@example.com {s}"),
            format!("https://user@example.com/foo.maskeds {s}"),
            format!("/home/foo.hiddens {s}"),
            format!("user@example.xxxs {s}"),
            format!("foo.maskeds {s}"),
            format!("foo.mysid@example.com {s}"),
            format!("mysid@example.com {s}"),
            // B: marker residue spellings.
            format!("sid [masked]1 {s}"),
            format!("sid masked123 {s}"),
            format!("sid redacted1 {s}"),
            format!("sid maskedX {s}"),
            format!("sid mas.ked {s}"),
            format!("sid red-acted {s}"),
            format!("sid \u{a1}masked! {s}"),
            format!("sid \u{bf}masked? {s}"),
            format!("sid=[masked]1 {s}"),
            format!("sid/masked123 {s}"),
            format!("sid \u{2022}masked\u{2022} {s}"),
            format!("sid \u{2014}masked\u{2014} {s}"),
            format!("sid \u{3010}masked\u{3011} {s}"),
            format!("sid \u{300c}masked\u{300d} {s}"),
            format!("sid masked\u{2026} {s}"),
            format!("sid masked\u{3002} {s}"),
            // C: unicode joiners attached/spaced, %u spaced.
            format!("mysid\u{2014}{s}"),
            format!("mysid\u{2022}{s}"),
            format!("mysid\u{3001}{s}"),
            format!("mysid \u{2014}\u{2014}\u{2014} {s}"),
            format!("theme=dark,mysid\u{2014}{s}"),
            format!("mysid %u002f {s}"),
            format!("mysid\u{2044}{s}"),
            // D: reversed/ornamental/CJK quote pairs.
            format!("sid=\u{bb}[masked] hunter {s}\u{ab}"),
            format!("sid=\u{203a}[masked] hunter {s}\u{2039}"),
            format!("sid=\u{201b}[masked] hunter {s}\u{2019}"),
            format!("sid=\u{275d}[masked] hunter {s}\u{275e}"),
            format!("sid=\u{276e}[masked] hunter {s}\u{276f}"),
            format!("sid=\u{2e02}[masked] hunter {s}\u{2e03}"),
            format!("sid=\u{301d}[masked] hunter {s}\u{301e}"),
            format!("sid=\u{300c}[masked] hunter {s}\u{300d}"),
            format!("sid=\u{300e}[masked] hunter {s}\u{300f}"),
            format!("sid=\u{3010}[masked] hunter {s}\u{3011}"),
            format!("sid=\u{3008}[masked] hunter {s}\u{3009}"),
            format!("sid=\u{300a}[masked] hunter {s}\u{300b}"),
            format!("sid=\u{3014}[masked] hunter {s}\u{3015}"),
            format!("sid=\u{ff62}[masked] hunter {s}\u{ff63}"),
            format!("sid=\u{b4}[masked] hunter {s}\u{b4}"),
            format!("sid=\u{2b9}hunter {s}\u{2b9}"),
            format!("sid=\u{2bc}hunter {s}\u{2bc}"),
        ];
        // Unicode joiner sweep: general punctuation, CJK
        // punctuation, small forms, modifier letters,
        // symbols — attached and spaced.
        for c in [
            '\u{2010}', '\u{2013}', '\u{2014}', '\u{2015}', '\u{2022}', '\u{2026}', '\u{2030}',
            '\u{2032}', '\u{2035}', '\u{2044}', '\u{2053}', '\u{3001}', '\u{3002}', '\u{30fb}',
            '\u{fe50}', '\u{fe54}', '\u{fe5f}', '\u{fe68}', '\u{2c9}', '\u{2cb}', '\u{2d8}',
            '\u{2e5}', '\u{2ef}', '\u{a1}', '\u{bf}', '\u{b7}', '\u{d7}', '\u{f7}', '\u{2192}',
            '\u{2605}', '\u{2713}', '\u{2e2e}', '\u{2e3a}', '\u{2042}', '\u{204e}', '\u{205c}',
            '\u{29f8}',
        ] {
            cases.push(format!("mysid{c}{s}"));
            cases.push(format!("mysid {c} {s}"));
            cases.push(format!("dbpass{c}{s}"));
        }
        for case in &cases {
            let out = redact_secret_tokens(case);
            assert!(!out.contains(s), "leaked in {case:?} -> {out:?}");
            assert!(!out.contains("hunter"), "quoted leaked {case:?} -> {out:?}");
            assert!(contains_secret(case), "contains parity {case:?}");
            let capped = redact_before_cap(case, 300);
            assert!(!capped.contains(s), "cap leaked in {case:?} -> {capped:?}");
            assert!(
                !capped.contains("hunter"),
                "cap quoted {case:?} -> {capped:?}"
            );
        }
        for innocent in [
            "password-reset",
            "code-review",
            "https://user@example.com:8443/x",
            "https://user@example.com/theme/dark",
            "/home/user/app",
            "/private/tmp/A.app",
            "user@example.com",
            "first.last@example.com",
            "the [redacted] file",
            "hiddenvalley trail",
            "version 1.2.3",
        ] {
            assert_eq!(redact_secret_tokens(innocent), innocent, "innocent changed");
            assert!(!contains_secret(innocent), "contains innocent {innocent:?}");
        }
    }

    #[test]
    fn remy_2042_subsegment_residue_joiner_bracket() {
        let s = "hunter2secretvalue";
        let mut cases: Vec<String> = vec![
            // A: subsegment marker/key residue and encoded
            // whitespace shield the follower behind identity
            // protection.
            format!("foo.masked1s@example.com {s}"),
            format!("foo.masked1x@example.com {s}"),
            format!("foo.maskedx@example.com {s}"),
            format!("foo.redacted1s@example.com {s}"),
            format!("foo.xxx1s@example.com {s}"),
            format!("foo.sid1s@example.com {s}"),
            format!("foo.mysid1s@example.com {s}"),
            format!("https://user@example.com/foo.masked1s {s}"),
            format!("/home/foo.maskedabcd {s}"),
            format!("foo%09redacted@example.com {s}"),
            format!("https://user@example.com/foo%09redacted {s}"),
            // B: marker residue 4+ and marker-assignment
            // shield.
            format!("sid masked1234 {s}"),
            format!("sid=masked1234 {s}"),
            format!("sid maskedabcd {s}"),
            format!("sid [masked]1234 {s}"),
            format!("sid redacted2024 {s}"),
            format!("sid masked\u{ff11}\u{ff12}\u{ff13}\u{ff14} {s}"),
            format!("sid masked\u{2460}\u{2461}\u{2462}\u{2463} {s}"),
            format!("hidden=true sid {s}"),
            format!("masked=false sid {s}"),
            // C: circled/math/fullwidth alphanumeric joiners,
            // format-char joiners, encoded-whitespace
            // joiners.
            format!("mysid\u{24b6}{s}"),
            format!("mysid \u{24b6} {s}"),
            format!("mysid\u{2460}{s}"),
            format!("mysid \u{2460} {s}"),
            format!("mysid\u{b9}{s}"),
            format!("mysid\u{1d400}{s}"),
            format!("mysid\u{ff21}{s}"),
            format!("mysid%20{s}"),
            format!("mysid%09{s}"),
            format!("mysid%0a{s}"),
            format!("mysid\\u0009{s}"),
            format!("mysid\\x09{s}"),
            format!("mysid&#9;{s}"),
            // D: plain bracketed values and bracket/quote
            // pair tails, marker-first and plain.
            format!("sid=(hunter {s})"),
            format!("sid=[hunter {s}]"),
            format!("sid={{hunter {s}}}"),
            format!("sid=\u{ff08}hunter {s}\u{ff09}"),
            format!("sid=\u{ff3b}hunter {s}\u{ff3d}"),
            format!("sid=\u{ff5b}hunter {s}\u{ff5d}"),
            format!("sid=[[masked] hunter {s}]"),
            format!("sid=\u{27e6}[masked] hunter {s}\u{27e7}"),
            format!("sid=\u{27ea}[masked] hunter {s}\u{27eb}"),
            format!("sid=\u{2768}[masked] hunter {s}\u{2769}"),
            format!("sid=\u{301a}[masked] hunter {s}\u{301b}"),
            format!("sid=\u{fd3e}[masked] hunter {s}\u{fd3f}"),
            format!("sid=\u{ff5f}[masked] hunter {s}\u{ff60}"),
            format!("sid=\u{201f}[masked] hunter {s}\u{201d}"),
            format!("sid=\u{2033}hunter {s}\u{2033}"),
            format!("sid=\u{2ba}hunter {s}\u{2ba}"),
            format!("sid=\u{5f3}hunter {s}\u{5f3}"),
            format!("sid=\u{27c5}[masked] hunter {s}\u{27c6}"),
            format!("sid=\u{27e8}[masked] hunter {s}\u{27e9}"),
            format!("sid=\u{2983}[masked] hunter {s}\u{2984}"),
            format!("sid=\u{2997}[masked] hunter {s}\u{2998}"),
            format!("sid (hunter {s})"),
            format!("sid \u{27e6}hunter {s}\u{27e7}"),
        ];
        for enc in ["%09", "%0a", "%0d", "%00", "%0b", "%0c"] {
            cases.push(format!("foo{enc}redacted@example.com {s}"));
        }
        // Format-char joiners: stripped joining would fuse
        // the glued key to its value.
        for c in [
            '\u{200b}',
            '\u{200c}',
            '\u{200d}',
            '\u{2060}',
            '\u{feff}',
            '\u{ad}',
            '\u{34f}',
            '\u{61c}',
            '\u{180b}',
            '\u{180f}',
            '\u{fe00}',
            '\u{fe0f}',
            '\u{2800}',
            '\u{fffc}',
            '\u{e0041}',
        ] {
            cases.push(format!("mysid{c}{s}"));
            cases.push(format!("dbpass{c}{s}"));
        }
        // Circled/superscript/math/fullwidth sweep.
        for c in [
            '\u{24b6}',
            '\u{24d0}',
            '\u{2460}',
            '\u{24ea}',
            '\u{b9}',
            '\u{b2}',
            '\u{2074}',
            '\u{2081}',
            '\u{1d400}',
            '\u{1d41a}',
            '\u{1d7ce}',
            '\u{ff21}',
            '\u{ff41}',
            '\u{ff11}',
            '\u{2160}',
            '\u{bd}',
            '\u{aa}',
        ] {
            cases.push(format!("mysid{c}{s}"));
            cases.push(format!("mysid {c} {s}"));
        }
        for case in &cases {
            let out = redact_secret_tokens(case);
            assert!(!out.contains(s), "leaked in {case:?} -> {out:?}");
            assert!(!out.contains("hunter"), "tail leaked {case:?} -> {out:?}");
            assert!(contains_secret(case), "contains parity {case:?}");
            let capped = redact_before_cap(case, 300);
            assert!(!capped.contains(s), "cap leaked in {case:?} -> {capped:?}");
            assert!(
                !capped.contains("hunter"),
                "cap tail {case:?} -> {capped:?}"
            );
        }
        for innocent in [
            "password-reset",
            "code-review",
            "https://user@example.com:8443/x",
            "https://user@example.com/theme/dark",
            "/home/user/app",
            "user@example.com",
            "first.last@example.com",
            "author@example.com",
            "secretary@example.com",
            "keynote@example.com",
            "the [redacted] file",
            "hiddenvalley trail",
            "version 1.2.3",
        ] {
            assert_eq!(redact_secret_tokens(innocent), innocent, "innocent changed");
            assert!(!contains_secret(innocent), "contains innocent {innocent:?}");
        }
        // Innocent format text displays strip-joined and
        // does not contain-judge as a secret.
        assert_eq!(redact_secret_tokens("hel\u{200b}lo trail"), "hello trail");
        assert!(!contains_secret("hel\u{200b}lo trail"));
    }

    #[test]
    fn remy_2049_star_marker_encoded_space_bracket() {
        let s = "hunter2secretvalue";
        let mut cases: Vec<String> = vec![
            // B: star-marker residue chains like masked1234.
            format!("sid ***abcd {s}"),
            format!("sid **abcd {s}"),
            format!("sid ****abcd {s}"),
            format!("sid ***x {s}"),
            format!("sid ***value {s}"),
            format!("sid ***1s {s}"),
            format!("sid ***-abcd {s}"),
            format!("sid [***]abcd {s}"),
            format!("sid=***abcd {s}"),
            format!("sid/***abcd {s}"),
            format!("sid \u{ff0a}\u{ff0a}abcd {s}"),
            format!("/home/***abcd {s}"),
            format!("foo.***abcd@example.com {s}"),
            format!("sid *abcd {s}"),
            format!("sid [*]abcd {s}"),
            format!("sid *-abcd {s}"),
            format!("sid abcd* {s}"),
            format!("sid \u{2731}abcd {s}"),
            format!("***abcd {s}"),
            format!("auth=Basic {s}"),
            format!("sid=Basic {s}"),
            format!("sid/Basic {s}"),
            format!("auth%20Basic {s}"),
            format!("sid%20token {s}"),
            // B: marker assignment with any separator
            // spelling must not eat the following bare key.
            format!("hidden/true sid {s}"),
            format!("hidden.true sid {s}"),
            format!("hidden-true sid {s}"),
            format!("hidden_true sid {s}"),
            format!("hidden~true sid {s}"),
            format!("hidden+true sid {s}"),
            format!("hidden|true sid {s}"),
            format!("hidden%3dtrue sid {s}"),
            format!("hidden&#61;true sid {s}"),
            format!("hidden&equals;true sid {s}"),
            format!("masked/false sid {s}"),
            format!("xxx/true sid {s}"),
            format!("foo.hidden/true sid {s}"),
            format!("hidden/true mysid {s}"),
            format!("hidden/true token {s}"),
            format!("hidden/true --sid {s}"),
            // C: exact short key behind encoded whitespace
            // judges like the spaced bare-key form.
            format!("sid%20{s}"),
            format!("sid%09{s}"),
            format!("sid%0a{s}"),
            format!("sid\\u0020{s}"),
            format!("sid&#32;{s}"),
            format!("pass%20{s}"),
            format!("auth%09{s}"),
            format!("key%20{s}"),
            format!("sig%0a{s}"),
            format!("sid%u0020{s}"),
            format!("sid&Tab;{s}"),
            format!("sid&NewLine;{s}"),
            format!("sid&nbsp;{s}"),
            format!("sid%2520{s}"),
            format!("sid\\x20{s}"),
            format!("sid\u{200b}{s}"),
            format!("sid%20[masked] {s}"),
            format!("theme=dark,sid%20{s}"),
            // D: primes and symmetric quotes carry state.
            format!("sid=\u{2032}hunter {s}\u{2032}"),
            format!("sid=\u{2034}hunter {s}\u{2034}"),
            format!("sid=\u{2035}hunter {s}\u{2035}"),
            format!("sid=\u{2036}hunter {s}\u{2036}"),
            format!("sid=\u{2037}hunter {s}\u{2037}"),
            format!("sid=\u{2057}hunter {s}\u{2057}"),
            format!("sid \u{2032}[masked] hunter {s}\u{2032}"),
            format!("sid=\u{fd3e}hunter {s}\u{fd3f}"),
            format!("sid=\u{301f}hunter {s}\u{301d}"),
        ];
        // D: every Ps/Pi opener (plus the category
        // exceptions and ornamental pairs) carries plain
        // and marker-first bracket state, and every
        // Pe/Pf closer used as a reversed opener does too.
        for (open, close) in [
            ('\u{28}', '\u{29}'),
            ('\u{3c}', '\u{3e}'),
            ('\u{5b}', '\u{5d}'),
            ('\u{7b}', '\u{7d}'),
            ('\u{ab}', '\u{bb}'),
            ('\u{f3a}', '\u{f3b}'),
            ('\u{f3c}', '\u{f3d}'),
            ('\u{169b}', '\u{169c}'),
            ('\u{2018}', '\u{2019}'),
            ('\u{201a}', '\u{2019}'),
            ('\u{201b}', '\u{2019}'),
            ('\u{201c}', '\u{201d}'),
            ('\u{201e}', '\u{201d}'),
            ('\u{201f}', '\u{201d}'),
            ('\u{2039}', '\u{203a}'),
            ('\u{2045}', '\u{2046}'),
            ('\u{207d}', '\u{207e}'),
            ('\u{208d}', '\u{208e}'),
            ('\u{2308}', '\u{2309}'),
            ('\u{230a}', '\u{230b}'),
            ('\u{2329}', '\u{232a}'),
            ('\u{275b}', '\u{275c}'),
            ('\u{275d}', '\u{275e}'),
            ('\u{275f}', '\u{2760}'),
            ('\u{2762}', '\u{2763}'),
            ('\u{2768}', '\u{2769}'),
            ('\u{276a}', '\u{276b}'),
            ('\u{276c}', '\u{276d}'),
            ('\u{276e}', '\u{276f}'),
            ('\u{2770}', '\u{2771}'),
            ('\u{2772}', '\u{2773}'),
            ('\u{2774}', '\u{2775}'),
            ('\u{27c5}', '\u{27c6}'),
            ('\u{27e6}', '\u{27e7}'),
            ('\u{27e8}', '\u{27e9}'),
            ('\u{27ea}', '\u{27eb}'),
            ('\u{27ec}', '\u{27ed}'),
            ('\u{27ee}', '\u{27ef}'),
            ('\u{2983}', '\u{2984}'),
            ('\u{2985}', '\u{2986}'),
            ('\u{2987}', '\u{2988}'),
            ('\u{2989}', '\u{298a}'),
            ('\u{298b}', '\u{298c}'),
            ('\u{298d}', '\u{298e}'),
            ('\u{298f}', '\u{2990}'),
            ('\u{2991}', '\u{2992}'),
            ('\u{2993}', '\u{2994}'),
            ('\u{2995}', '\u{2996}'),
            ('\u{2997}', '\u{2998}'),
            ('\u{29d8}', '\u{29d9}'),
            ('\u{29da}', '\u{29db}'),
            ('\u{29fc}', '\u{29fd}'),
            ('\u{2e02}', '\u{2e03}'),
            ('\u{2e04}', '\u{2e05}'),
            ('\u{2e09}', '\u{2e0a}'),
            ('\u{2e0c}', '\u{2e0d}'),
            ('\u{2e1c}', '\u{2e1d}'),
            ('\u{2e20}', '\u{2e21}'),
            ('\u{2e22}', '\u{2e23}'),
            ('\u{2e24}', '\u{2e25}'),
            ('\u{2e26}', '\u{2e27}'),
            ('\u{2e28}', '\u{2e29}'),
            ('\u{2e42}', '\u{201d}'),
            ('\u{2e55}', '\u{2e56}'),
            ('\u{2e57}', '\u{2e58}'),
            ('\u{2e59}', '\u{2e5a}'),
            ('\u{2e5b}', '\u{2e5c}'),
            ('\u{3008}', '\u{3009}'),
            ('\u{300a}', '\u{300b}'),
            ('\u{300c}', '\u{300d}'),
            ('\u{300e}', '\u{300f}'),
            ('\u{3010}', '\u{3011}'),
            ('\u{3014}', '\u{3015}'),
            ('\u{3016}', '\u{3017}'),
            ('\u{3018}', '\u{3019}'),
            ('\u{301a}', '\u{301b}'),
            ('\u{301d}', '\u{301e}'),
            ('\u{fd3f}', '\u{fd3e}'),
            ('\u{fe17}', '\u{fe18}'),
            ('\u{fe35}', '\u{fe36}'),
            ('\u{fe37}', '\u{fe38}'),
            ('\u{fe39}', '\u{fe3a}'),
            ('\u{fe3b}', '\u{fe3c}'),
            ('\u{fe3d}', '\u{fe3e}'),
            ('\u{fe3f}', '\u{fe40}'),
            ('\u{fe41}', '\u{fe42}'),
            ('\u{fe43}', '\u{fe44}'),
            ('\u{fe47}', '\u{fe48}'),
            ('\u{fe59}', '\u{fe5a}'),
            ('\u{fe5b}', '\u{fe5c}'),
            ('\u{fe5d}', '\u{fe5e}'),
            ('\u{fe64}', '\u{fe65}'),
            ('\u{ff08}', '\u{ff09}'),
            ('\u{ff1c}', '\u{ff1e}'),
            ('\u{ff3b}', '\u{ff3d}'),
            ('\u{ff5b}', '\u{ff5d}'),
            ('\u{ff5f}', '\u{ff60}'),
            ('\u{ff62}', '\u{ff63}'),
        ] {
            cases.push(format!("sid={open}hunter {s}{close}"));
            cases.push(format!("sid={open}[masked] hunter {s}{close}"));
            cases.push(format!("sid={close}hunter {s}{open}"));
        }
        for case in &cases {
            let out = redact_secret_tokens(case);
            assert!(!out.contains(s), "leaked in {case:?} -> {out:?}");
            assert!(!out.contains("hunter"), "tail leaked {case:?} -> {out:?}");
            assert!(contains_secret(case), "contains parity {case:?}");
            let capped = redact_before_cap(case, 300);
            assert!(!capped.contains(s), "cap leaked in {case:?} -> {capped:?}");
            assert!(
                !capped.contains("hunter"),
                "cap tail {case:?} -> {capped:?}"
            );
        }
        for innocent in [
            "password-reset",
            "code-review",
            "code%20200",
            "user%20profile",
            "https://user@example.com/theme/dark",
            "/home/user/app",
            "user@example.com",
            "first.last@example.com",
            "the [redacted] file",
            "hiddenvalley trail",
            "version 1.2.3",
            "**bold** text",
            "2 ** 3",
            "a * b",
        ] {
            assert_eq!(redact_secret_tokens(innocent), innocent, "innocent changed");
            assert!(!contains_secret(innocent), "contains innocent {innocent:?}");
        }
    }

    #[test]
    fn remy_2059_marker_glyph_encoded_space_quote() {
        let s = "hunter2secretvalue";
        let mut cases: Vec<String> = Vec::new();
        // B1: marker assignment (any separator) in front
        // of a non-single-segment key must not eat the key.
        for follower in [
            "pw",
            "api-key",
            "tokenvalue",
            "sid-value",
            "mfa-code",
            "access-token",
            "x-api-key",
            "client-secret",
            "private-key",
            "--pw",
            "[pw]",
            "passwordvalue",
            "sessionvalue",
            "secretvalue",
            "credentialvalue",
            "bearervalue",
            "cookievalue",
            "apikeyvalue",
            "auth-token",
            "api_key",
            "api.key",
            "my-sid",
            "foo.mysid",
            "code",
            "api",
            "user",
            "private",
            "refresh",
            "token2",
            "sid1",
        ] {
            cases.push(format!("hidden/true {follower} {s}"));
            cases.push(format!("hidden=true {follower} {s}"));
        }
        for assignment in [
            "hidden.true",
            "hidden-true",
            "hidden_true",
            "hidden~true",
            "hidden+true",
            "hidden|true",
            "hidden%3dtrue",
            "hidden&#61;true",
            "hidden&equals;true",
            "masked/false",
            "xxx/true",
            "foo.hidden/true",
            "hidden:true",
        ] {
            cases.push(format!("{assignment} pw {s}"));
            cases.push(format!("{assignment} api-key {s}"));
        }
        cases.push(format!("sid=api-key {s}"));
        cases.push(format!("sid/pw {s}"));
        cases.push(format!("auth%20api-key {s}"));
        cases.push(format!("hidden/true client-id {s}"));
        cases.push(format!("xxx/1 client-id {s}"));
        cases.push(format!("sid \u{200b}abcd {s}"));
        cases.push(format!("sid \u{2057}\u{2057}abcd {s}"));
        cases.push(format!("sid abcd<< {s}"));
        cases.push(format!("api\u{a0}{s}"));
        cases.push(format!("code\u{a0}{s}"));
        cases.push(format!("sid=\u{301}hunterx {s}\u{301}"));
        // B2: masking-glyph residue, judged by property.
        for glyph in [
            '\u{273e}',
            '\u{273f}',
            '\u{2740}',
            '\u{2741}',
            '\u{2742}',
            '\u{2744}',
            '\u{2746}',
            '\u{2748}',
            '\u{274c}',
            '\u{274e}',
            '\u{274f}',
            '\u{2750}',
            '\u{2751}',
            '\u{2752}',
            '\u{2022}',
            '\u{25cf}',
            '\u{2605}',
            '\u{2726}',
            '\u{d7}',
            '\u{b7}',
            '\u{25a0}',
            '\u{2665}',
            '\u{2b50}',
            '\u{1f512}',
            '#',
            '@',
            '$',
            '%',
            '^',
            '&',
            '~',
            '|',
            '?',
            '!',
            '-',
            '=',
        ] {
            cases.push(format!("sid {glyph}{glyph}abcd {s}"));
        }
        for case in [
            format!("sid \u{2022}abcd {s}"),
            format!("sid \u{2605}abcd {s}"),
            format!("sid \u{273e}abcd {s}"),
            format!("sid #abcd {s}"),
            format!("sid=\u{2022}\u{2022}abcd {s}"),
            format!("sid/\u{2022}\u{2022}abcd {s}"),
            format!("\u{2022}\u{2022}abcd {s}"),
            format!("##abcd {s}"),
            format!("\u{2605}abcd {s}"),
            format!("/home/\u{2022}\u{2022}abcd {s}"),
            format!("foo.\u{2022}\u{2022}abcd@example.com {s}"),
            format!("/home/\u{2605}abcd {s}"),
            format!("foo.\u{2605}abcd@example.com {s}"),
        ] {
            cases.push(case);
        }
        // C: UTF-8 percent whitespace, exact pw behind
        // format/control joiners, form-space `+`.
        for case in [
            format!("mysid%c2%a0{s}"),
            format!("pass%a0{s}"),
            format!("cert%e2%80%83{s}"),
            format!("dbpass%c2%a0{s}"),
            format!("mycode%c2%a0{s}"),
            format!("mysid%A0{s}"),
            format!("sid%c2%a0{s}"),
            format!("pw%c2%a0{s}"),
            format!("mysid%25c2%25a0{s}"),
            format!("foo%c2%a0redacted@example.com {s}"),
            format!("mysid%e2%80%8b{s}"),
            format!("mysid%c2%85{s}"),
            format!("auth%e2%80%82{s}"),
            format!("pw\u{200b}{s}"),
            format!("pw\u{feff}{s}"),
            format!("pw\u{b}{s}"),
            format!("pw\u{c}{s}"),
            format!("pw\u{85}{s}"),
            format!("pw\u{200c}{s}"),
            format!("pw\u{2060}{s}"),
            format!("pass+{s}"),
            format!("cert+{s}"),
            format!("auth+{s}"),
            format!("key+{s}"),
            format!("sig+{s}"),
            format!("pw+{s}"),
            format!("token+{s}"),
            format!("dbpass+{s}"),
            format!("pass%2b{s}"),
            format!("pass&plus;{s}"),
            format!("pass\\u002b{s}"),
            format!("pass\u{ff0b}{s}"),
            format!("theme=dark,pass+{s}"),
        ] {
            cases.push(case);
        }
        // D: symmetric quote/modifier blocks carry state,
        // plain and marker-first.
        for cp in (0x2b0..=0x2ff)
            .chain(0x2e00..=0x2e7f)
            .chain(0xa700..=0xa71f)
            .chain(0x1f650..=0x1f67f)
            .chain([0x55a, 0x5f3, 0x5f4, 0xa788, 0xa78b])
        {
            let Some(c) = char::from_u32(cp) else {
                continue;
            };
            cases.push(format!("sid={c}hunterx {s}{c}"));
            cases.push(format!("sid={c}[masked] hunterx {s}{c}"));
        }
        for case in &cases {
            let out = redact_secret_tokens(case);
            assert!(!out.contains(s), "leaked in {case:?} -> {out:?}");
            assert!(!out.contains("hunter"), "tail leaked {case:?} -> {out:?}");
            assert!(contains_secret(case), "contains parity {case:?}");
            let capped = redact_before_cap(case, 300);
            assert!(!capped.contains(s), "cap leaked in {case:?} -> {capped:?}");
            assert!(
                !capped.contains("hunter"),
                "cap tail {case:?} -> {capped:?}"
            );
        }
        // Uppercase follower: opaque-token redaction must
        // not mask the encoded-whitespace/form judgement.
        let upper = "SECRETVALUE";
        for case in [
            format!("mysid%c2%a0{upper}"),
            format!("pass%a0{upper}"),
            format!("cert%e2%80%83{upper}"),
            format!("pw\u{200b}{upper}"),
            format!("pw\u{feff}{upper}"),
            format!("pw\u{b}{upper}"),
            format!("pw\u{85}{upper}"),
            format!("pass+{upper}"),
            format!("cert+{upper}"),
            format!("code\u{200b}{upper}"),
            format!("api\u{200b}{upper}"),
            format!("hidden/true pw {upper}"),
            format!("hidden/true api-key {upper}"),
            format!("sid \u{2022}\u{2022}abcd {upper}"),
            format!("sid=\u{2dd}hunterx {upper}\u{2dd}"),
        ] {
            let out = redact_secret_tokens(&case);
            assert!(!out.contains(upper), "leaked in {case:?} -> {out:?}");
            assert!(contains_secret(&case), "contains parity {case:?}");
            let capped = redact_before_cap(&case, 300);
            assert!(
                !capped.contains(upper),
                "cap leaked in {case:?} -> {capped:?}"
            );
        }
        // A concatenated opaque value is consumed as the
        // value, not chained as a key.
        assert!(!redact_secret_tokens("tokenvalue SECRETVALUE123").contains("SECRETVALUE123"));
        for innocent in [
            "password-reset",
            "code-review",
            "code%20200",
            "user%20profile",
            "code+200",
            "user+profile",
            "a+b",
            "c++",
            "user@example.com",
            "first.last@example.com",
            "/home/user/app",
            "https://user@example.com/theme/dark",
            "the [redacted] file",
            "hiddenvalley trail",
            "**bold** text",
            "2 ** 3",
            "a * b",
            "--verbose trail",
            "well-known trail",
            "hello\u{2014}world trail",
            "caf\u{e9} trail",
            "version 1.2.3",
            "hidden=true trail",
            "code 200",
            "user profile",
            "hidden/true trail",
            "masked=false trail",
        ] {
            assert_eq!(redact_secret_tokens(innocent), innocent, "innocent changed");
            assert!(!contains_secret(innocent), "contains innocent {innocent:?}");
        }
    }

    #[test]
    fn remy_2070_compound_joiner_entity_quote() {
        let s = "hunter2secretvalue";
        let mut cases: Vec<String> = Vec::new();
        // (1) Marker assignment with any value spelling in
        // front of a compound follower key.
        for assignment in [
            "hidden:1",
            "xxx/1",
            "hidden=maybe",
            "hidden=2",
            "hidden=unknown",
            "hidden=yesplease",
            "hidden=truely",
            "hidden=truex",
            "masked=partial",
            "masked=0x",
            "masked=1x",
            "masked=01",
            "masked=00",
            "masked=1_0",
            "masked=1.0",
            "masked=1e0",
            "masked=+1",
            "masked=-1",
            "visible=1",
            "nonsecret=1",
            "public=1",
            "protected=1",
            "concealed=1",
            "omitted=1",
            "hidden/unknown",
            "foo.visible=1",
        ] {
            cases.push(format!("{assignment} tokenvalue1 {s}"));
            cases.push(format!("{assignment} authvalue {s}"));
        }
        cases.push(format!("hidden=true/redacted {s}"));
        cases.push(format!("hidden=redacted {s}"));
        cases.push(format!("visible=tokenvalue {s}"));
        // (2) Concatenated compound prefixes are generative
        // over the secret-segment vocabulary.
        for key in [
            "authvalue",
            "keyvalue",
            "pwvalue",
            "sidvalue",
            "passvalue",
            "passwdvalue",
            "pwdvalue",
            "certvalue",
            "otpvalue",
            "pinvalue",
            "authhash",
            "keydata",
            "pwdata",
            "tokenvalue1",
        ] {
            cases.push(format!("{key} {s}"));
            cases.push(format!("hidden/true {key} {s}"));
            cases.push(format!("{key}={s}"));
        }
        // (3) Exact pass/cert behind generic joiners, named
        // whitespace entities, repeated/fullwidth plus, and
        // mixed percent layers.
        for joiner in [
            '\u{2022}', '\u{2014}', '\u{b7}', '\u{a9}', '\u{ae}', '\u{b0}', '\u{2605}', '\u{273e}',
            '\u{3001}', '\u{ff0b}', '\u{fe62}', '\u{2795}', '\u{2002}', '\u{2003}', '\u{2009}',
            '\u{202f}', '\u{205f}', '\u{ad}',
        ] {
            cases.push(format!("pass{joiner}{s}"));
            cases.push(format!("cert{joiner}{s}"));
        }
        for case in [
            format!("pass++{s}"),
            format!("cert++{s}"),
            format!("pass&ensp;{s}"),
            format!("pass&emsp;{s}"),
            format!("cert&thinsp;{s}"),
            format!("pass&hairsp;{s}"),
            format!("pass&zwnj;{s}"),
            format!("pass&ZeroWidthSpace;{s}"),
            format!("cert&VeryThinSpace;{s}"),
            format!("pass%2525c2%2525a0{s}"),
            format!("mysid%c2%25a0{s}"),
            format!("pass%c2%25a0{s}"),
            format!("theme=dark,pass\u{2022}{s}"),
        ] {
            cases.push(case);
        }
        // (4) Sk spacing-accent symmetric quotes.
        for c in [
            '\u{a8}', '\u{af}', '\u{b8}', '\u{384}', '\u{385}', '\u{ff3e}', '\u{ffe3}', '^',
            '\u{a789}', '\u{a6}', '\u{1fbd}', '\u{2016}', '\u{3003}', '\u{30fc}',
        ] {
            cases.push(format!("sid={c}hunterx {s}{c}"));
            cases.push(format!("sid={c}[masked] hunterx {s}{c}"));
        }
        for case in &cases {
            let out = redact_secret_tokens(case);
            assert!(!out.contains(s), "leaked in {case:?} -> {out:?}");
            assert!(!out.contains("hunter"), "tail leaked {case:?} -> {out:?}");
            assert!(contains_secret(case), "contains parity {case:?}");
            let capped = redact_before_cap(case, 300);
            assert!(!capped.contains(s), "cap leaked in {case:?} -> {capped:?}");
            assert!(
                !capped.contains("hunter"),
                "cap tail {case:?} -> {capped:?}"
            );
        }
        let upper = "SECRETVALUE";
        for case in [
            format!("hidden:1 tokenvalue1 {upper}"),
            format!("authvalue {upper}"),
            format!("pass\u{2022}{upper}"),
            format!("cert\u{2014}{upper}"),
            format!("pass++{upper}"),
            format!("pass&ensp;{upper}"),
            format!("pass%2525c2%2525a0{upper}"),
            format!("sid=\u{a8}hunterx {upper}\u{a8}"),
        ] {
            let out = redact_secret_tokens(&case);
            assert!(!out.contains(upper), "leaked in {case:?} -> {out:?}");
            assert!(contains_secret(&case), "contains parity {case:?}");
            let capped = redact_before_cap(&case, 300);
            assert!(
                !capped.contains(upper),
                "cap leaked in {case:?} -> {capped:?}"
            );
        }
        for innocent in [
            "password-reset",
            "pass-reset",
            "auth-login",
            "key-name",
            "token.txt",
            "sid_value",
            "code-review",
            "keynote trail",
            "author trail",
            "secretary@example.com",
            "signal trail",
            "certificate trail",
            "passing trail",
            "tokenize trail",
            "passwordless trail",
            "hidden=true trail",
            "hidden=maybe trail",
            "visible=1 trail",
            "theme=dark trail",
            "code 200",
            "user profile",
            "the [redacted] file",
            "hiddenvalley trail",
        ] {
            assert_eq!(redact_secret_tokens(innocent), innocent, "innocent changed");
            assert!(!contains_secret(innocent), "contains innocent {innocent:?}");
        }
    }

    #[test]
    fn remy_2083_compound_joiner_quote_flood() {
        let s = "hunter2secretvalue";
        let mut cases: Vec<String> = Vec::new();
        // A: concatenated/glued judgement is generative
        // over the whole secret-segment vocabulary, any
        // remainder/suffix, standalone and as a
        // marker-assignment follower.
        for key in [
            "authpayload",
            "keypayload",
            "sidpayload",
            "passpayload",
            "certpayload",
            "authvaluex",
            "authvalue1s",
            "keyvaluex",
            "authbody",
            "sidinput",
            "pwbody",
            "keyitem",
            "authstuff",
            "sidraw",
            "passplain",
            "keyactual",
            "authfull",
            "sidparam",
            "keyarg",
            "myotp",
            "mypin",
            "mysessionid",
            "myapi",
            "myuser",
            "myrefresh",
            "myprivate",
        ] {
            cases.push(format!("{key} {s}"));
            cases.push(format!("hidden:1 {key} {s}"));
            cases.push(format!("hidden=maybe {key} {s}"));
            cases.push(format!("{key}={s}"));
        }
        // B: exact pass/cert behind generic joiners redact
        // plain values; unknown named entities judge as
        // generic joiners; weak assignment runs redact.
        for case in [
            "pass\u{2022}hunterx".to_string(),
            "cert\u{2014}hunterx".to_string(),
            "pass\u{2022}secretvalue".to_string(),
            "pass\u{2022}\u{2022}hunterx".to_string(),
            "pass;hunterx".to_string(),
            "cert,hunterx".to_string(),
            "api\u{2022}hunterx".to_string(),
            "code\u{2022}hunterx".to_string(),
            format!("pass&bull;{s}"),
            format!("cert&middot;{s}"),
            format!("pass&copy;{s}"),
            format!("pass&reg;{s}"),
            format!("pass&deg;{s}"),
            format!("pass&star;{s}"),
            format!("pass&sect;{s}"),
            format!("pass&para;{s}"),
            format!("pass&dagger;{s}"),
            format!("pass&hellip;{s}"),
            format!("pass&laquo;{s}"),
            format!("pass&ENSP;{s}"),
            format!("pass&BULL;{s}"),
            "pass&#8226;hunterx".to_string(),
            format!("api=={s}"),
            "api==hunterx".to_string(),
            "api:=hunterx".to_string(),
            "api=>hunterx".to_string(),
            format!("au.thpayload {s}"),
            format!("tok.enpayload {s}"),
            format!("my.api@example.com {s}"),
            format!("user.profile@example.com {s}"),
            format!("code.review@example.com {s}"),
            "pass-hunterx".to_string(),
            "pass.hunterx".to_string(),
            "pass_hunterx".to_string(),
            "api=hunterx".to_string(),
            "refresh=hunterx".to_string(),
            "private=hunterx".to_string(),
            "api;hunterx".to_string(),
            "api,hunterx".to_string(),
            format!("sid=\u{2020}\u{2020}hunterx {s}\u{2020}\u{2020}"),
            format!("pass+++hunterx {s}"),
            "api===hunterx".to_string(),
            "auth&bull;hunterx".to_string(),
            "sid-hunterx".to_string(),
            "pw-hunterx".to_string(),
            "auth-hunterx".to_string(),
            "key-hunterx".to_string(),
            "cert.hunterx".to_string(),
        ] {
            cases.push(case);
        }
        // C: symmetric-quote judgement is generative over
        // punctuation/symbol heads, plain and marker-first.
        for c in [
            '\u{2020}', '\u{2021}', '\u{2022}', '\u{2026}', '\u{2038}', '\u{203e}', '\u{2042}',
            '\u{2047}', '\u{2055}', '\u{a720}', '\u{a721}', '\u{16ed}', '\u{2605}', '\u{25cf}',
            '!', '?', '#', '$', '@', '~', '|', '%', '^', '&', '*', '+', '-', '.', '/', '\\', ':',
            ';', ',', '=', '_',
        ] {
            cases.push(format!("sid={c}hunterx {s}{c}"));
            cases.push(format!("sid={c}[masked] hunterx {s}{c}"));
        }
        for case in &cases {
            let out = redact_secret_tokens(case);
            assert!(!out.contains(s), "leaked in {case:?} -> {out:?}");
            assert!(!out.contains("hunter"), "tail leaked {case:?} -> {out:?}");
            assert!(contains_secret(case), "contains parity {case:?}");
            let capped = redact_before_cap(case, 300);
            assert!(!capped.contains(s), "cap leaked in {case:?} -> {capped:?}");
            assert!(
                !capped.contains("hunter"),
                "cap tail {case:?} -> {capped:?}"
            );
        }
        let upper = "SECRETVALUE";
        for case in [
            format!("authpayload {upper}"),
            format!("hidden:1 authpayload {upper}"),
            format!("myotp {upper}"),
            format!("pass&bull;{upper}"),
            format!("api=={upper}"),
            format!("sid=\u{2020}hunterx {upper}\u{2020}"),
            format!("sid=!hunterx {upper}!"),
        ] {
            let out = redact_secret_tokens(&case);
            assert!(!out.contains(upper), "leaked in {case:?} -> {out:?}");
            assert!(contains_secret(&case), "contains parity {case:?}");
            let capped = redact_before_cap(&case, 300);
            assert!(
                !capped.contains(upper),
                "cap leaked in {case:?} -> {capped:?}"
            );
        }
        // D: separator floods stay linear and unchanged
        // (strength judged before any remaining-token trim,
        // last segment extracted in O(segment)).
        for flood in [
            "@".repeat(16_384),
            "/".repeat(16_384),
            "a@".repeat(8_192),
            "a/".repeat(8_192),
        ] {
            assert_eq!(redact_secret_tokens(&flood), flood);
            assert!(!contains_secret(&flood));
            let _ = redact_before_cap(&flood, 300);
        }
        for innocent in [
            "password-reset",
            "pass-reset",
            "auth-login",
            "key-name",
            "token.txt",
            "sid_value",
            "code-review",
            "keynote trail",
            "keyboard trail",
            "author trail",
            "secretary@example.com",
            "signal trail",
            "certificate trail",
            "passing trail",
            "basically trail",
            "monkey banana",
            "hotkey banana",
            "code=200",
            "api=endpoint",
            "code 200",
            "user profile",
            "user@example.com",
            "first.last@example.com",
            "author@example.com",
            "keynote@example.com",
            "https://user@example.com/theme/dark",
            "/home/user/app",
            "/private/tmp/A.app",
            "the [redacted] file",
            "hiddenvalley trail",
            "version 1.2.3",
        ] {
            assert_eq!(redact_secret_tokens(innocent), innocent, "innocent changed");
            assert!(!contains_secret(innocent), "contains innocent {innocent:?}");
        }
    }

    #[test]
    fn remy_2094_flood_spaced_assignment_exemption_suffix() {
        let s = "hunter2secretvalue";
        let mut cases: Vec<String> = Vec::new();
        // Spaced assignment runs: a separator token/run in
        // value position is never the credential, and an
        // assignment spelling after a weak key keeps the
        // assignment context for its plain value.
        for case in [
            "pass= =hunterx",
            "pass: :hunterx",
            "api= =hunterx",
            "api = = hunterx",
            "api := hunterx",
            "api => hunterx",
            "api = hunterx",
            "api =hunterx",
            "pass = = hunterx",
            "token= =hunterx",
            "hidden:1 sid = hunterx",
            "pass= &#61;hunterx",
            "api &equals; hunterx",
            "pass= =tokenvalue hunterx",
            "tokenlessx=hunterx",
            "passwordlessx hunterx",
            "pass-reset-2024hunterx",
        ] {
            cases.push(case.to_string());
        }
        // Exemption-suffix compounds: less/ize/ise/ary
        // residue beyond the exact innocent spelling is a
        // credential key, standalone, in assignment, and
        // as a marker-assignment follower (innocent
        // compounds included: they must not shield).
        for key in [
            "tokenless",
            "secretless",
            "authless",
            "passless",
            "sidless",
            "keyless",
            "certless",
            "jwtless",
            "otpless",
            "pinless",
            "sessionless",
            "cookieless",
            "tokenise",
            "secretise",
            "authise",
            "passise",
            "tokenizex",
            "secretaryx",
            "authary",
            "passary",
            "keyary",
            "author",
            "secretary",
            "passwordless",
        ] {
            cases.push(format!("hidden:1 {key} hunterx"));
            cases.push(format!("hidden:1 {key} {s}"));
        }
        for key in [
            "tokenless",
            "secretless",
            "authless",
            "passless",
            "sidless",
            "keyless",
            "certless",
            "jwtless",
            "otpless",
            "pinless",
            "sessionless",
            "cookieless",
            "tokenise",
            "secretise",
            "authise",
            "passise",
            "tokenizex",
            "secretaryx",
            "authary",
            "passary",
            "keyary",
        ] {
            cases.push(format!("{key}=hunterx"));
            cases.push(format!("{key} hunterx"));
        }
        cases.push("tokenless SECRETVALUE123".to_string());
        // Ordinary-suffix tails: the exemption covers the
        // exact ordinary suffix only, never a tail behind
        // it, in hyphen/dot/underscore and assignment form.
        for case in [
            "pass-reset-hunterx",
            "pass-reset=hunterx",
            "auth-login-hunterx",
            "cert-file-hunterx",
            "pass_value_hunterx",
            "pass.value.hunterx",
            "password-reset-hunterx",
            "api=endpoint-hunterx",
            "api=true-hunterx",
            "code=200-hunterx",
        ] {
            cases.push(case.to_string());
        }
        for case in &cases {
            let out = redact_secret_tokens(case);
            assert!(!out.contains(s), "leaked in {case:?} -> {out:?}");
            assert!(!out.contains("hunter"), "tail leaked {case:?} -> {out:?}");
            assert!(contains_secret(case), "contains parity {case:?}");
            let capped = redact_before_cap(case, 300);
            assert!(!capped.contains(s), "cap leaked in {case:?} -> {capped:?}");
            assert!(
                !capped.contains("hunter"),
                "cap tail {case:?} -> {capped:?}"
            );
        }
        // Separator/entity/percent/alternating floods stay
        // linear and unchanged, capped sink included.
        for flood in [
            "&".repeat(16_384),
            "a&".repeat(8_192),
            "a%".repeat(8_192),
            "%".repeat(16_384),
            "#".repeat(16_384),
            ";".repeat(16_384),
            "a@".repeat(8_192),
            "\u{2022}".repeat(4_096),
            "&bull;".repeat(4_096),
            "%25".repeat(8_192),
            "a;".repeat(8_192),
            "a#".repeat(8_192),
            "&amp;".repeat(4_096),
            "%2f".repeat(8_192),
        ] {
            assert_eq!(redact_secret_tokens(&flood), flood);
            assert!(!contains_secret(&flood));
            let _ = redact_before_cap(&flood, 300);
        }
        for innocent in [
            "password-reset",
            "pass-reset",
            "auth-login",
            "cert-file",
            "pass_value",
            "key-name",
            "token.txt",
            "sid_value",
            "code-review",
            "api=endpoint",
            "api=true",
            "api = endpoint",
            "code=200",
            "code 200",
            "user profile",
            "passwordless trail",
            "tokenize trail",
            "secretary banana",
            "author trail",
            "keynote trail",
            "user@example.com",
            "secretary@example.com",
            "/home/user/app",
            "the [redacted] file",
            "hiddenvalley trail",
        ] {
            assert_eq!(redact_secret_tokens(innocent), innocent, "innocent changed");
            assert!(!contains_secret(innocent), "contains innocent {innocent:?}");
        }
    }

    #[test]
    fn remy_2101_ordinary_assignment_follower_format_quote() {
        let s = "hunter2secretvalue";
        let mut cases: Vec<String> = Vec::new();
        // Long strong key + ordinary/metadata tail: one
        // judgement for short and long keys, assignment and
        // hyphen/dot/underscore tail forms alike.
        for key in ["password", "token", "secret"] {
            for tail in [
                "field", "entry", "change", "mode", "kind", "data", "ready", "enabled", "disabled",
                "only", "ring", "manager", "payload",
            ] {
                cases.push(format!("{key}-{tail}=hunterx"));
                cases.push(format!("{key}-{tail}-hunterx"));
                cases.push(format!("{key}_{tail}_hunterx"));
                cases.push(format!("{key}.{tail}.hunterx"));
                cases.push(format!("{key}-{tail}={s}"));
            }
        }
        for case in [
            "tokenvalue-field=hunterx",
            "authvalue-field=hunterx",
            "password-field hunterx",
        ] {
            cases.push(case.to_string());
        }
        // Spaced/encoded double assignment, arrows, and
        // compound assigns: separator-run judgement is
        // category-generative, entity/percent spellings and
        // unicode assignment glyphs included.
        for case in [
            "pass:= = hunterx",
            "pass=< > hunterx",
            "pass &#61; &#61; hunterx",
            "pass%3d%20%3d hunterx",
            "pass%3d%3d hunterx",
            "password-->hunterx",
            "token-=hunterx",
            "secret-->hunterx",
            "api->hunterx",
            "api+=hunterx",
            "api-=hunterx",
            "api/=hunterx",
            "api*=hunterx",
            "api%=hunterx",
            "api=&#61; hunterx",
            "api &#61; hunterx",
            "pass := = hunterx",
            "pass -> hunterx",
            "api -> hunterx",
            "api += hunterx",
            "hidden:1 pass:= = hunterx",
        ] {
            cases.push(case.to_string());
        }
        for glyph in [
            '\u{2254}', '\u{2255}', '\u{2236}', '\u{2a74}', '\u{2a75}', '\u{2192}', '\u{21d2}',
            '\u{2261}', '\u{2248}',
        ] {
            cases.push(format!("api {glyph} hunterx"));
            cases.push(format!("api{glyph}hunterx"));
            cases.push(format!("pass {glyph} hunterx"));
        }
        // Marker-assignment follower shield: credential-
        // adjacent spellings chain in follower position and
        // judge in assignment, compounds included.
        for key in [
            "login",
            "account",
            "access",
            "client",
            "master",
            "accountid",
            "login-id",
            "account-name",
            "access-token",
            "client-secret",
            "master-key",
            "loginvalue",
            "accountvalue",
            "mylogin",
            "user-login",
        ] {
            cases.push(format!("hidden:1 {key} hunterx"));
            cases.push(format!("hidden:1 {key} {s}"));
            cases.push(format!("{key}=hunterx"));
        }
        // Cc/Cf symmetric-quote tails: control/format heads
        // close with themselves, plain and marker-first.
        for glyph in [
            '\u{7f}', '\u{200b}', '\u{200c}', '\u{200d}', '\u{200e}', '\u{202a}', '\u{2060}',
            '\u{2066}', '\u{61c}', '\u{17b4}', '\u{17b5}', '\u{180b}', '\u{180f}', '\u{2800}',
            '\u{ad}', '\u{feff}',
        ] {
            cases.push(format!("sid={glyph}hunterx {s}{glyph}"));
            cases.push(format!("sid={glyph}[masked] hunter {s}{glyph}"));
            cases.push(format!("sid {glyph}hunterx {s}{glyph}"));
        }
        for case in [
            "login-page=hunterx",
            "account-name=hunterx",
            "user-profile=hunterx",
            "code-review=hunterx",
            "pass ->hunterx",
            "sid +=hunterx hunter2secretvalue",
            "sid ->hunterx hunter2secretvalue",
            "api += hunterx",
            "api ->hunterx",
            "hidden:1 login-page hunterx",
            "hidden:1 pagelogin hunterx",
            "hidden:1 loginpage hunterx",
            "sid=\u{200b} hunterx hunter2secretvalue\u{200b}",
            "sid=! hunterx hunter2secretvalue!",
            "password--> hunterx",
            "api=endpoint-hunterx",
            "access=denied-hunterx",
        ] {
            cases.push(case.to_string());
        }
        for case in &cases {
            let out = redact_secret_tokens(case);
            assert!(!out.contains(s), "leaked in {case:?} -> {out:?}");
            assert!(!out.contains("hunter"), "tail leaked {case:?} -> {out:?}");
            assert!(contains_secret(case), "contains parity {case:?}");
            let capped = redact_before_cap(case, 300);
            assert!(!capped.contains(s), "cap leaked in {case:?} -> {capped:?}");
            assert!(
                !capped.contains("hunter"),
                "cap tail {case:?} -> {capped:?}"
            );
        }
        for innocent in [
            "password-reset",
            "token.txt",
            "auth-login",
            "cert-file",
            "pass_value",
            "sid_value",
            "code-review",
            "sshd-keygen-wrapper",
            "/usr/libexec/sshd-keygen-wrapper",
            "login page",
            "account settings",
            "access denied",
            "client name",
            "master branch",
            "login@example.com",
            "account@example.com",
            "access@example.com",
            "client@example.com",
            "master@example.com",
            "api=endpoint",
            "code=200",
            "user profile",
            "login=endpoint",
            "access=denied",
            "account=locked",
            "the [redacted] file",
        ] {
            assert_eq!(redact_secret_tokens(innocent), innocent, "innocent changed");
            assert!(!contains_secret(innocent), "contains innocent {innocent:?}");
        }
    }

    #[test]
    fn remy_2107_camel_marker_weak_separator_identity() {
        let s = "hunter2secretvalue";
        let mut cases: Vec<String> = Vec::new();
        // Secret-first camelCase assignment: judge every
        // segment / the joined compound, not only the last
        // segment (`field`/`value`/`data`).
        for key in [
            "passwordField",
            "tokenValue",
            "secretData",
            "authHeader",
            "privateData",
            "passwordFIELD",
            "myPasswordField",
            "userProfile",
            "codeReview",
            "loginPage",
            "accountName",
            "adminValue",
            "rootData",
        ] {
            cases.push(format!("{key}=hunterx"));
            cases.push(format!("{key}:{s}"));
            cases.push(format!("{key} hunterx"));
        }
        // Marker/visibility tail carrying its own value:
        // the compact marker judgement must not stand
        // `hidden=hunterx` as residue.
        for key in ["password", "token", "secret", "api", "sid"] {
            for tail in ["hidden", "masked", "redacted", "visible", "xxx"] {
                for sep in ["-", ".", "_", "/"] {
                    cases.push(format!("{key}{sep}{tail}=hunterx"));
                    cases.push(format!("{key}{sep}{tail}={s}"));
                }
            }
        }
        cases.push("password-hidden hunterx".to_string());
        cases.push(format!("password-hidden {s}"));
        // Weak-key separator runs / spaced separator
        // tokens, encoded slash/backslash included:
        // separator spelling is assignment context.
        for sep in [
            "\u{2e34}", "\u{279c}", "\u{2794}", "\u{2f8}", "\u{2d1}", "\u{ff03}", "&rarr;",
            "&rArr;", "<<", "<<<", "<--", ";;;", "...", "///", "|||", "&&&", "---", "___", "***",
            "+++", "~~~", "^^^", "###", "@@@", "!!!", "???", "%2f", "%5c", "&#47;", "-", ".", "/",
            ";", ":", "=", ">", "+", "~", "#", "@", "!", "?", "*", "_", "|",
        ] {
            cases.push(format!("api {sep} hunterx"));
            cases.push(format!("api {sep} {s}"));
        }
        for case in [
            "api...hunterx",
            "api///hunterx",
            "api---hunterx",
            "api___hunterx",
            "api+++hunterx",
            "api;;;hunterx",
            "api<<<hunterx",
            "api%2fhunterx",
            "api%5chunterx",
            "api&#47;hunterx",
            "api %2fhunterx",
            "api %5chunterx",
            "api ...hunterx",
            "api ///hunterx",
            "api = --- hunterx",
            "api = \u{2e34} hunterx",
            "hidden:1 api \u{2e34} hunterx",
            "api - - hunterx",
            "api \u{2e34}\u{2e34} hunterx",
            "passwordField-hunterx",
            "adminField=hunterx",
            "tenantId=hunterx",
            "sid=hidden=hunterx",
            "api [masked]=hunterx",
            "hidden:1 adminField hunterx",
            "root / hunterx",
            "owner...hunterx",
            "tenant%2fhunterx",
        ] {
            cases.push(case.to_string());
            cases.push(case.replace("hunterx", s));
        }
        // Identity-role vocabulary: assignment and
        // marker-assignment follower position judge,
        // compounds included.
        for key in ["admin", "root", "owner", "tenant"] {
            cases.push(format!("{key}=hunterx"));
            cases.push(format!("{key}:hunterx"));
            cases.push(format!("{key}={s}"));
            cases.push(format!("hidden:1 {key} hunterx"));
            cases.push(format!("hidden:1 {key} {s}"));
            cases.push(format!("{key}value=hunterx"));
            cases.push(format!("my{key}=hunterx"));
            cases.push(format!("hidden:1 {key}value hunterx"));
        }
        for case in &cases {
            let out = redact_secret_tokens(case);
            assert!(!out.contains(s), "leaked in {case:?} -> {out:?}");
            assert!(!out.contains("hunter"), "tail leaked {case:?} -> {out:?}");
            assert!(contains_secret(case), "contains parity {case:?}");
            let capped = redact_before_cap(case, 300);
            assert!(!capped.contains(s), "cap leaked in {case:?} -> {capped:?}");
            assert!(
                !capped.contains("hunter"),
                "cap tail {case:?} -> {capped:?}"
            );
        }
        for innocent in [
            "password-reset",
            "token.txt",
            "auth-login",
            "cert-file",
            "pass_value",
            "sid_value",
            "code-review",
            "login page",
            "account settings",
            "access denied",
            "client name",
            "master branch",
            "admin page",
            "root directory",
            "owner name",
            "tenant settings",
            "login@example.com",
            "admin@example.com",
            "root@example.com",
            "owner@example.com",
            "tenant@example.com",
            "api=endpoint",
            "api / endpoint",
            "user / profile",
            "code - 200",
            "login - page",
            "account / settings",
            "access - denied",
            "client - name",
            "master - branch",
            "api...endpoint",
            "api///endpoint",
            "code=200",
            "code 200",
            "user profile",
            "passwordless trail",
            "tokenize trail",
            "secretary banana",
            "author trail",
            "keynote trail",
            "the [redacted] file",
            "hidden=true trail",
            "/home/user/app",
        ] {
            assert_eq!(redact_secret_tokens(innocent), innocent, "innocent changed");
            assert!(!contains_secret(innocent), "contains innocent {innocent:?}");
        }
    }

    #[test]
    fn remy_2111_symbol_quote_marker_first_identity() {
        let s = "hunter2secretvalue";
        let mut cases: Vec<String> = Vec::new();
        // Alphanumeric symbol-block quote heads judge by
        // the joiner judgement, not `is_alphanumeric`:
        // plain, marker-first, bare value, and joiner
        // forms all carry/consume the tail.
        for head in [
            '\u{2102}',
            '\u{2107}',
            '\u{210a}',
            '\u{210b}',
            '\u{210c}',
            '\u{210d}',
            '\u{210e}',
            '\u{210f}',
            '\u{2110}',
            '\u{2111}',
            '\u{2112}',
            '\u{2113}',
            '\u{2115}',
            '\u{2119}',
            '\u{211a}',
            '\u{211b}',
            '\u{211c}',
            '\u{211d}',
            '\u{2124}',
            '\u{2126}',
            '\u{2128}',
            '\u{212a}',
            '\u{212b}',
            '\u{212c}',
            '\u{212d}',
            '\u{212f}',
            '\u{2130}',
            '\u{2131}',
            '\u{2132}',
            '\u{2133}',
            '\u{24b6}',
            '\u{2460}',
            '\u{b9}',
            '\u{1d400}',
            '\u{ff21}',
            '\u{00aa}',
            '\u{00ba}',
            '\u{2153}',
            '\u{2189}',
            '\u{2776}',
            '\u{3200}',
            '\u{1f110}',
        ] {
            cases.push(format!("sid={head}hunterx {s}{head}"));
            cases.push(format!("sid={head}[masked] hunter {s}{head}"));
            cases.push(format!("sid {head}hunterx {s}{head}"));
            cases.push(format!("pass{head}hunterx"));
            cases.push(format!("sid={head}hunterx {s}"));
        }
        // Marker-first compound key: value redacts and
        // the follower chains, mirror of
        // `password-hidden=hunterx SECRET`.
        for key in [
            "hidden-password",
            "masked-password",
            "redacted-token",
            "visible-secret",
            "concealed-password",
            "hidden-token",
            "masked-secret",
            "hidden.password",
            "hidden_password",
            "hidden/password",
            "hiddenPassword",
            "hiddenpassword",
            "visiblepassword",
            "foo.hidden-password",
            "hidden-api",
        ] {
            cases.push(format!("{key}=hunterx {s}"));
            cases.push(format!("{key}:{s} hunterx"));
            cases.push(format!("{key}=hunterx hunterx"));
        }
        // Identity-role vocabulary: assignment,
        // marker-assignment follower, compounds, and
        // weak+weak camel (`rootUser=`).
        for key in [
            "operator",
            "principal",
            "subject",
            "member",
            "group",
            "role",
            "service",
            "system",
            "guest",
            "customer",
            "employee",
            "manager",
            "supervisor",
        ] {
            cases.push(format!("{key}=hunterx"));
            cases.push(format!("{key}:hunterx"));
            cases.push(format!("{key}={s}"));
            cases.push(format!("hidden:1 {key} hunterx"));
            cases.push(format!("hidden:1 {key} {s}"));
            cases.push(format!("{key}value=hunterx"));
            cases.push(format!("my{key}=hunterx"));
        }
        for case in [
            "rootUser=hunterx",
            "adminUser=hunterx",
            "userAdmin=hunterx",
            "operatorId=hunterx",
            "serviceAccount=hunterx",
            "systemUser=hunterx",
            "groupName=hunterx",
            "hidden:1 rootUser hunterx",
        ] {
            cases.push(case.to_string());
            cases.push(case.replace("hunterx", s));
        }
        for case in &cases {
            let out = redact_secret_tokens(case);
            assert!(!out.contains(s), "leaked in {case:?} -> {out:?}");
            assert!(!out.contains("hunter"), "tail leaked {case:?} -> {out:?}");
            assert!(contains_secret(case), "contains parity {case:?}");
            let capped = redact_before_cap(case, 300);
            assert!(!capped.contains(s), "cap leaked in {case:?} -> {capped:?}");
            assert!(
                !capped.contains("hunter"),
                "cap tail {case:?} -> {capped:?}"
            );
        }
        for innocent in [
            "operator page",
            "principal name",
            "subject line",
            "member settings",
            "group settings",
            "role name",
            "service status",
            "system status",
            "guest page",
            "customer name",
            "employee name",
            "manager name",
            "supervisor name",
            "operator@example.com",
            "service@example.com",
            "system@example.com",
            "group@example.com",
            "api=endpoint",
            "code=200",
            "user profile",
            "admin page",
            "root directory",
            "password-reset",
            "token.txt",
            "hidden=true trail",
            "the [redacted] file",
            "/home/user/app",
            "filesystem trail",
            "ecosystem trail",
            "workgroup trail",
            "membership trail",
            "services trail",
            "systems trail",
            "groups trail",
        ] {
            assert_eq!(redact_secret_tokens(innocent), innocent, "innocent changed");
            assert!(!contains_secret(innocent), "contains innocent {innocent:?}");
        }
    }

    #[test]
    fn remy_2118_identity_marker_follower_weak_slash() {
        let s = "hunter2secretvalue";
        let mut cases: Vec<String> = Vec::new();
        // Identity neighbours: assignment, marker
        // follower, compounds.
        for key in [
            "person",
            "actor",
            "agent",
            "identity",
            "party",
            "entity",
            "contact",
            "profile",
            "device",
            "host",
            "node",
            "peer",
            "caller",
            "sender",
            "recipient",
            "creator",
            "editor",
            "viewer",
            "reader",
            "writer",
            "approver",
            "reviewer",
            "assignee",
            "reporter",
            "requester",
            "provider",
            "vendor",
            "partner",
            "organization",
            "org",
            "company",
            "team",
            "department",
            "workspace",
            "email",
            "phone",
            "address",
            "name",
            "author",
            "staff",
            "moderator",
        ] {
            cases.push(format!("{key}=hunterx"));
            cases.push(format!("{key}:hunterx"));
            cases.push(format!("hidden:1 {key} hunterx"));
            cases.push(format!("{key}value=hunterx"));
            cases.push(format!("my{key}=hunterx"));
            cases.push(format!("{key}Id=hunterx"));
        }
        // Marker/compound follower: concatenated, camel,
        // and weak assignment spellings chain the
        // follower behind the redacted value.
        for case in [
            "passwordhidden=hunterx SECRETVALUE",
            "passwordhidden=hunterx hunterx",
            "passwordmasked=hunterx SECRETVALUE",
            "tokenhidden=hunterx SECRETVALUE",
            "passwordField=hunterx SECRETVALUE",
            "passwordField=hunterx hunterx",
            "passwordField hunterx SECRETVALUE",
            "passwordhidden hunterx SECRETVALUE",
            "passwordvalue=hunterx SECRETVALUE",
            "tokenValue=hunterx SECRETVALUE",
            "authHeader=hunterx SECRETVALUE",
            "secretData=hunterx SECRETVALUE",
            "apiKey=hunterx SECRETVALUE",
            "api=hunterx SECRETVALUE",
            "admin=hunterx SECRETVALUE",
            "person=hunterx SECRETVALUE",
            "hidden:1 passwordField hunterx",
            "hidden:1 passwordhidden hunterx",
            "tokenmasked=hunterx SECRETVALUE",
            "hiddenToken =hunterx SECRETVALUE",
            "hiddenToken=hunterx SECRETVALUE",
            "suppressed-password=hunterx SECRETVALUE",
            "confidential-token=hunterx SECRETVALUE",
            "sensitive-token=hunterx SECRETVALUE",
            "password-suppressed=hunterx SECRETVALUE",
            "token-confidential=hunterx SECRETVALUE",
        ] {
            cases.push(case.to_string());
            cases.push(case.replace("SECRETVALUE", s));
        }
        // Weak slash compound: assignment behind the
        // slash tail, leading-slash follower, and
        // separator tails judge like the camel spelling.
        for case in [
            "api/foo=hunterx",
            "api/foo:hunterx",
            "api/foo#hunterx",
            "api/foo?x=hunterx",
            "api/foo/bar=hunterx",
            "admin/foo=hunterx",
            "admin/panel=hunterx",
            "login/foo=hunterx",
            "login/page=hunterx",
            "person/foo=hunterx",
            "user/settings=hunterx",
            "/api/foo hunterx",
            "/admin/panel hunterx",
            "/login/page hunterx",
            "/person/foo hunterx",
            "/code/review hunterx",
            "api/foo hunterx SECRETVALUE",
            "private/foo=hunterx",
            "api/endpoint=hunterx",
        ] {
            cases.push(case.to_string());
            cases.push(case.replace("hunterx", s));
        }
        for case in &cases {
            let out = redact_secret_tokens(case);
            assert!(!out.contains(s), "leaked in {case:?} -> {out:?}");
            assert!(!out.contains("hunter"), "tail leaked {case:?} -> {out:?}");
            assert!(!out.contains("SECRETVALUE"), "follower {case:?} -> {out:?}");
            assert!(contains_secret(case), "contains parity {case:?}");
            let capped = redact_before_cap(case, 300);
            assert!(!capped.contains(s), "cap leaked in {case:?} -> {capped:?}");
            assert!(
                !capped.contains("hunter"),
                "cap tail {case:?} -> {capped:?}"
            );
            assert!(
                !capped.contains("SECRETVALUE"),
                "cap follower {case:?} -> {capped:?}"
            );
        }
        for innocent in [
            "person page",
            "actor name",
            "agent settings",
            "contact name",
            "profile=public",
            "profile=home",
            "device name",
            "host name",
            "team settings",
            "company name",
            "email@example.com",
            "person@example.com",
            "author trail",
            "staff page",
            "moderator name",
            "staff@example.com",
            "api=endpoint",
            "api=hunterx trail",
            "code=200",
            "user profile",
            "theme/dark trail",
            "foo/bar trail",
            "/home/user/app",
            "/private/tmp/A.app",
            "/usr/libexec/sshd-keygen-wrapper",
            "https://host/theme/dark",
            "/System/Volumes/Data/Applications/A.app",
            "api/foo/bar",
            "password-reset",
            "token.txt",
            "hidden=true trail",
            "the [redacted] file",
        ] {
            // `api=hunterx trail`: value redacts, prose
            // follower stands (credential-shaped only).
            if innocent == "api=hunterx trail" {
                assert_eq!(redact_secret_tokens(innocent), "api=[redacted] trail");
                continue;
            }
            assert_eq!(redact_secret_tokens(innocent), innocent, "innocent changed");
            assert!(!contains_secret(innocent), "contains innocent {innocent:?}");
        }
    }

    #[test]
    fn remy_2127_structural_identity_follower() {
        let s = "hunter2secretvalue";
        let mut cases: Vec<String> = Vec::new();
        // Identity judgement is structural: assignment and
        // marker-assignment follower position judge any
        // word spelling, not a role-noun list. Invented
        // spellings (`flibberty`, `zzqx`) pin that the
        // judgement is position, not vocabulary.
        for key in [
            "colleague",
            "participant",
            "attendee",
            "subscriber",
            "follower",
            "leader",
            "chief",
            "boss",
            "worker",
            "clerk",
            "officer",
            "guard",
            "judge",
            "director",
            "astronaut",
            "plumber",
            "electrician",
            "librarian",
            "technician",
            "poet",
            "chef",
            "nurse",
            "pilot",
            "captain",
            "general",
            "sergeant",
            "flibberty",
            "zzqx",
        ] {
            cases.push(format!("{key}=hunterx"));
            cases.push(format!("{key}:hunterx"));
            cases.push(format!("{key}=SECRETVALUE"));
            cases.push(format!("hidden:1 {key} hunterx"));
            cases.push(format!("hidden:1 {key} SECRETVALUE"));
            cases.push(format!("{key}Id=hunterx"));
            cases.push(format!("{key}value=hunterx"));
        }
        for case in [
            "colleague = hunterx",
            "colleague := hunterx",
            "colleague => hunterx",
            "colleague= hunterx",
            "colleague =hunterx",
            "flibberty = hunterx",
            "colleague%3dhunterx",
            "colleague&#61;hunterx",
            "colleague==hunterx",
            "foo-bar=hunterx",
            "theme=dark,colleague=hunterx",
            "colleague=hunterx SECRETVALUE",
            "colleague: SECRETVALUE",
            "colleague : SECRETVALUE",
            "colleague: = hunterx",
            "colleague : = hunterx",
            "hidden=true colleague hunterx",
            "masked=false flibberty hunterx",
        ] {
            cases.push(case.to_string());
            cases.push(case.replace("hunterx", s));
        }
        // One follower judgement across keys/separators:
        // a credential-shaped follower behind a redacted
        // value chains whatever key/separator spelled it;
        // a compound key chains a plain follower too.
        for case in [
            "pass~hunterx SECRETVALUE",
            "user~hunterx SECRETVALUE",
            "code~hunterx SECRETVALUE",
            "api~hunterx SECRETVALUE",
            "code-foo=hunterx SECRETVALUE",
            "user-foo=hunterx SECRETVALUE",
            "code-foo=hunterx hunterx",
            "user-foo=hunterx hunterx",
            "api/foo=hunterx hunterx",
            "code~foo SECRETVALUE",
            "code|foo SECRETVALUE",
            "code;foo SECRETVALUE",
            "code%2ffoo SECRETVALUE",
            "pass hunterx SECRETVALUE",
            "pass=hunterx SECRETVALUE",
            "pass ~ hunterx SECRETVALUE",
            "user ~ hunterx SECRETVALUE",
            "code ~ hunterx SECRETVALUE",
        ] {
            cases.push(case.to_string());
            cases.push(case.replace("SECRETVALUE", s));
        }
        // `+` is the form-space class: weak joined
        // spellings (`user+hunterx`, `api+hunterx`)
        // stand by documented weak-key design.
        for sep in ["~", "|", ";", ",", "@", "#", "<", ">", "*", "!", "?"] {
            cases.push(format!("pass{sep}hunterx SECRETVALUE"));
            cases.push(format!("code{sep}foo SECRETVALUE"));
            cases.push(format!("user{sep}hunterx SECRETVALUE"));
        }
        for case in &cases {
            let out = redact_secret_tokens(case);
            assert!(!out.contains(s), "leaked in {case:?} -> {out:?}");
            assert!(!out.contains("hunter"), "tail leaked {case:?} -> {out:?}");
            assert!(!out.contains("SECRETVALUE"), "follower {case:?} -> {out:?}");
            assert!(contains_secret(case), "contains parity {case:?}");
            let capped = redact_before_cap(case, 300);
            assert!(!capped.contains(s), "cap leaked in {case:?} -> {capped:?}");
            assert!(
                !capped.contains("hunter"),
                "cap tail {case:?} -> {capped:?}"
            );
            assert!(
                !capped.contains("SECRETVALUE"),
                "cap follower {case:?} -> {capped:?}"
            );
        }
        for innocent in [
            "colleague page",
            "chief page",
            "flibberty page",
            "theme=dark",
            "theme=light",
            "profile=public",
            "profile=home",
            "monkey=banana",
            "name=all",
            "locale=fr",
            "IN=eth0",
            "PROTO=TCP",
            "SRC=1.2.3.4",
            "DPT=22",
            "api=endpoint",
            "code=200",
            "colleague=endpoint",
            "colleague=true",
            "colleague=public",
            "hidden=true trail",
            "warning: ruleset is partial",
            "ssh: Allow Inbound port 22",
            "user profile",
            "password-reset",
            "the [redacted] file",
        ] {
            assert_eq!(redact_secret_tokens(innocent), innocent, "innocent changed");
            assert!(!contains_secret(innocent), "contains innocent {innocent:?}");
        }
        // Prose follower behind a redacted single-key
        // value stands; only credential-shaped followers
        // chain there.
        assert_eq!(
            redact_secret_tokens("pass=hunterx trail"),
            "pass=[redacted] trail"
        );
        assert_eq!(
            redact_secret_tokens("colleague=hunterx trail"),
            "colleague=[redacted] trail"
        );
    }

    #[test]
    fn remy_2131_generic_separator_status_ordinary() {
        let s = "hunter2secretvalue";
        let mut cases: Vec<String> = Vec::new();
        // Generic key judgement is structural across
        // spelling classes: short, digit-bearing,
        // compound, and non-ASCII keys judge in
        // assignment and marker/status follower
        // position, not only alphabetic words.
        for key in [
            "x",
            "a",
            "a1",
            "k9",
            "a_b",
            "a-b",
            "a.b",
            "1colleague",
            "9chief",
            "colleague2value",
            "ключ",
            "键值",
            "x9y",
            "_x",
            "x_",
            "1",
            "123",
            "%78",
            "&#120;",
            "\\u0078",
            "ｘ",
            "colleague",
            "flibberty",
            "zzqx",
        ] {
            cases.push(format!("{key}=hunterx"));
            cases.push(format!("{key}:hunterx"));
            cases.push(format!("{key}=SECRETVALUE"));
            cases.push(format!("hidden:1 {key} hunterx"));
            cases.push(format!("sealed:1 {key} hunterx"));
            cases.push(format!("{key} = hunterx"));
            cases.push(format!("{key} ... hunterx"));
        }
        // One follower judgement across generic keys
        // and separator classes, joined and spaced.
        for sep in [
            "~", "|", ";", ",", "#", "-", "/", "\\", ".", "_", "@", "*", "!", "?", "<", "%2f",
            "%5c", "&#126;", "&bull;", "⸴", "➜", "&rarr;",
        ] {
            cases.push(format!("colleague{sep}hunterx SECRETVALUE"));
            cases.push(format!("flibberty{sep}hunterx SECRETVALUE"));
            cases.push(format!("x{sep}hunterx SECRETVALUE"));
            cases.push(format!("a1{sep}hunterx SECRETVALUE"));
            cases.push(format!("ключ{sep}hunterx SECRETVALUE"));
        }
        for sep in [
            "...", "///", "|||", "---", "⸴", "➜", "&rarr;", "~", "|", ";", ",", "#", "-", "/",
            "%2f", "&#126;",
        ] {
            cases.push(format!("colleague {sep} hunterx"));
            cases.push(format!("colleague {sep}hunterx"));
            cases.push(format!("x {sep} hunterx"));
            cases.push(format!("ключ {sep} hunterx"));
        }
        // Marker/status follower judgement is the
        // assignment shape, not a status vocabulary:
        // every status neighbour and invented key
        // carrying a boolean/numeric flag chains its
        // follower in key position.
        for key in [
            "sealed",
            "covered",
            "classified",
            "restricted",
            "internal",
            "external",
            "open",
            "closed",
            "locked",
            "secure",
            "confidential",
            "sensitive",
            "suppressed",
            "hidden",
            "masked",
            "visible",
            "flibberty",
            "zzqx",
            "x",
            "a1",
            "ключ",
            "键值",
        ] {
            cases.push(format!("{key}:1 colleague hunterx"));
            cases.push(format!("{key}=1 colleague hunterx"));
            cases.push(format!("{key}:true colleague hunterx"));
            cases.push(format!("{key}=true colleague hunterx"));
            cases.push(format!("{key} = 1 colleague hunterx"));
            cases.push(format!("{key} : true colleague hunterx"));
            cases.push(format!("{key}:1 x hunterx"));
            cases.push(format!("{key}:1 a1 hunterx"));
            cases.push(format!("{key}:1 ключ hunterx"));
        }
        for case in [
            "hidden=hunterx",
            "visible=hunterx",
            "sealed=hunterx",
            "password-hidden=true colleague hunterx",
            "overflow=hidden colleague hunterx",
            "sid=[masked] colleague hunterx",
            "colleague-foo=hunterx hunterx",
            "foo-bar=hunterx hunterx",
            "a_b=hunterx hunterx",
            "a1=hunterx hunterx",
            "1colleague=hunterx hunterx",
            "colleague2value=hunterx hunterx",
            "colleaguevalue=hunterx hunterx",
            "colleagueId=hunterx hunterx",
            "https://example.com/hunterx",
            "colleague=hunter2",
            "colleague=secretvalue",
            "type=password",
            "colleague=secret",
        ] {
            cases.push(case.to_string());
            cases.push(case.replace("hunterx", s));
        }
        for case in &cases {
            let out = redact_secret_tokens(case);
            assert!(!out.contains(s), "leaked in {case:?} -> {out:?}");
            assert!(!out.contains("hunter"), "tail leaked {case:?} -> {out:?}");
            assert!(!out.contains("SECRETVALUE"), "follower {case:?} -> {out:?}");
            assert!(contains_secret(case), "contains parity {case:?}");
            let capped = redact_before_cap(case, 300);
            assert!(!capped.contains(s), "cap leaked in {case:?} -> {capped:?}");
            assert!(
                !capped.contains("hunter"),
                "cap tail {case:?} -> {capped:?}"
            );
            assert!(
                !capped.contains("SECRETVALUE"),
                "cap follower {case:?} -> {capped:?}"
            );
        }
        // Ordinary judgement is structural across
        // key/value neighbours: natural-word config
        // values stand whatever word spells the key,
        // joined, spaced, quoted, and followed by
        // prose. A strong secret key still judges a
        // plain value (`password=purple` above in
        // spirit: pinned in the leak cases via
        // `type=password` fail-closed label value).
        for innocent in [
            "city=paris",
            "owner=alice",
            "user=alice",
            "host=localhost",
            "path=/tmp/foo",
            "title=hello",
            "file=report",
            "role=admin",
            "branch=develop",
            "format=json",
            "level=high",
            "color=blue",
            "job=teacher",
            "region=europe",
            "label=important",
            "country=france",
            "language=english",
            "currency=euro",
            "timezone=utc",
            "method=post",
            "scheme=https",
            "protocol=tcp",
            "encoding=utf8",
            "algorithm=sha256",
            "version=stable",
            "channel=stable",
            "environment=production",
            "stage=staging",
            "tier=premium",
            "plan=free",
            "size=large",
            "weight=bold",
            "style=italic",
            "align=center",
            "position=absolute",
            "display=block",
            "cursor=pointer",
            "border=solid",
            "font=serif",
            "type=text",
            "input=search",
            "city=new-york",
            "branch=feature/login",
            "region=us-east-1",
            "color=dark-blue",
            "level=HIGH",
            "name=Alice",
            "city=Paris",
            "format=html",
            "username=alice",
            "hostname=localhost",
            "filename=report",
            "pathname=/tmp/foo",
            "administrator=alice",
            "theme=dark",
            "name=all",
            "api=endpoint",
            "profile=public",
            "code=200",
            "hidden=true",
            "hidden=maybe",
            "sealed:1",
            "colleague=purple",
            "api=purple",
            "x=paris",
            "a1=paris",
            "ключ=paris",
            "city:paris",
            "user:alice",
            "city = paris",
            "user = alice",
            "user : alice",
            "owner = alice",
            "username = alice",
            "colleague = paris",
            "\"city\":\"paris\"",
            "\"user\":\"alice\"",
            "city=paris,",
            "(city=paris)",
            "city=paris,state=texas",
            "city=paris trail file",
            "theme=dark trail file",
            "name=all trail file",
            "api=endpoint trail file",
            "username=alice trail file",
            "format=json trail file",
            "level=high trail file",
            "well-known",
            "mother-in-law",
            "state-of-the-art",
            "follow-up",
            "theme/dark",
            "foo/bar",
            "user_profile",
            "example.com",
            "file.rs",
            "apples,oranges",
            "hello - world",
            "hello ... world",
            "colleague - paris",
            "colleague~paris",
            "colleague-paris",
            "colleague page",
            "warning: ruleset is partial",
            "ssh: Allow Inbound port 22",
            "12:30",
            "version=v2",
            "the [redacted] file",
            "password-field",
            "token-ready",
            "secret-data",
            "colleague-password",
            "/usr/libexec/sshd-keygen-wrapper",
            "https://example.com/theme/dark",
            "https://example.com/password-reset",
            "overflow=hidden",
            "display=hidden",
        ] {
            assert_eq!(redact_secret_tokens(innocent), innocent, "innocent changed");
            assert!(!contains_secret(innocent), "contains innocent {innocent:?}");
            assert_eq!(
                redact_before_cap(innocent, 300),
                innocent,
                "cap innocent changed"
            );
        }
        // Prose follower behind a redacted single-key
        // value stands; only credential-shaped
        // followers chain there.
        assert_eq!(
            redact_secret_tokens("colleague=hunterx trail"),
            "colleague=[redacted] trail"
        );
        assert_eq!(
            redact_secret_tokens("x=hunterx trail"),
            "x=[redacted] trail"
        );
    }

    #[test]
    fn remy_2141_flood_punctuated_status_separator_benign() {
        let s = "hunter2secretvalue";
        let mut cases: Vec<String> = Vec::new();
        // Punctuated generic value: trailing sentence
        // punctuation is not a masking wrapper, so the
        // value judges exactly like the bare spelling.
        for case in [
            "x=hunterx.",
            "colleague=hunterx,",
            "api=hunterx!",
            "x=hunterx?",
            "colleague=hunterx;",
            "api=hunterx:",
            "x=hunterx...",
            "colleague=hunterx)",
            "x=hunterx. SECRETVALUE",
            "sid=[masked]. SECRETVALUE",
            "sid=[masked]! SECRETVALUE",
        ] {
            cases.push(case.to_string());
        }
        // Segmented generic value: segments read
        // ordinary alone, the joined spelling is the
        // credential (`hunterx`, `hunter2`).
        for case in [
            "x=hunter-x SECRETVALUE",
            "colleague=hunter_x SECRETVALUE",
            "api=hunter.x SECRETVALUE",
            "x=hunter/x SECRETVALUE",
            "x=paris-x SECRETVALUE",
            "x=hunter-2 SECRETVALUE",
            "api=endpoint-2 SECRETVALUE",
            "colleague=hunter-x hunterx",
        ] {
            cases.push(case.to_string());
            cases.push(case.replace("SECRETVALUE", s));
        }
        // Status flag judgement is structural: any
        // flag value in assignment position chains its
        // follower in key position, invented status
        // and invented flag included; bare status
        // pairs judge the same.
        for case in [
            "sealed:unknown colleague hunterx",
            "sealed:partial colleague hunterx",
            "hidden:unknown colleague hunterx",
            "hidden:partial colleague hunterx",
            "flibberty:unknown colleague hunterx",
            "status=partial colleague hunterx",
            "sealed=unknown colleague hunterx",
            "sealed:flibberty colleague hunterx",
            "city=paris colleague hunterx",
            "api=endpoint colleague hunterx",
            "sealed colleague hunterx",
            "hidden colleague hunterx",
            "masked colleague hunterx",
            "visible colleague hunterx",
            "flibberty colleague hunterx",
            "sealed unknown colleague hunterx",
            "status partial colleague hunterx",
            "hidden unknown colleague hunterx",
        ] {
            cases.push(case.to_string());
            cases.push(case.replace("hunterx", s));
        }
        // Generic separator sweep residual: spaced
        // colon is assignment, quote-joined and
        // Cc/format strip-joined spellings are generic
        // joiners.
        for case in [
            "colleague : hunterx",
            "x : hunterx",
            "sealed : unknown colleague hunterx",
            "colleague\"hunterx SECRETVALUE",
            "x\"hunterx SECRETVALUE",
            "colleague\u{7f}hunterx SECRETVALUE",
            "colleague\u{80}hunterx SECRETVALUE",
            "colleague\u{9f}hunterx SECRETVALUE",
            "colleague\u{200b}hunterx SECRETVALUE",
            "colleague%e2%80%8bhunterx SECRETVALUE",
            "colleague%7fhunterx SECRETVALUE",
            "colleague&ZeroWidthSpace;hunterx SECRETVALUE",
            "colleague\\u200bhunterx SECRETVALUE",
        ] {
            cases.push(case.to_string());
            cases.push(case.replace("SECRETVALUE", s).replace("hunterx", s));
        }
        for case in &cases {
            let out = redact_secret_tokens(case);
            assert!(!out.contains(s), "leaked in {case:?} -> {out:?}");
            assert!(!out.contains("hunter"), "tail leaked {case:?} -> {out:?}");
            assert!(!out.contains("SECRETVALUE"), "follower {case:?} -> {out:?}");
            assert!(contains_secret(case), "contains parity {case:?}");
            let capped = redact_before_cap(case, 300);
            assert!(!capped.contains(s), "cap leaked in {case:?} -> {capped:?}");
            assert!(
                !capped.contains("hunter"),
                "cap tail {case:?} -> {capped:?}"
            );
            assert!(
                !capped.contains("SECRETVALUE"),
                "cap follower {case:?} -> {capped:?}"
            );
        }
        // Generic assignment flood is bounded work at
        // the scan cap: shape and timing pinned.
        for flood in ["a=".repeat(32768), "colleague=".repeat(6000)] {
            let started = std::time::Instant::now();
            let out = redact_secret_tokens(&flood);
            assert!(!contains_secret(&flood), "flood contains parity");
            assert!(
                started.elapsed() < std::time::Duration::from_secs(5),
                "flood unbounded: {:?}",
                started.elapsed()
            );
            assert_eq!(out, flood, "flood shape unchanged");
        }
        // Benign ordinary judgement is structural:
        // digit/unit values, compound metadata keys,
        // path values, colon labels, and particle
        // compounds stand with their prose followers.
        for innocent in [
            "TERM=xterm-256color",
            "PWD=/home/alice/project",
            "OLDPWD=/home/alice",
            "XDG_SESSION_TYPE=tty",
            "DESKTOP_SESSION=gnome",
            "font-size=14px",
            "margin=10px",
            "zone=us-central1-a",
            "limit=100m",
            "request=250m",
            "- name: alice",
            "key: value",
            "sign-up form",
            "log-in page",
            "font-size=1rem",
            "limit=1000m",
            "zone=eu-west2-b",
            "width=100%",
            "opacity=0.5",
            "ratio=16/9",
            "city=paris.",
            "city=new-york",
            "colleague : paris",
            "warning : ruleset is partial",
            "sealed:unknown",
            "status=partial",
            "signup form",
            "signin form",
            "check-in desk",
            "follow-up meeting",
            "hello world paris",
            "the true story",
            "city=paris trail file",
            "api=endpoint trail file",
            "DESKTOP_SESSION=gnome trail file",
            "PWD=/home/alice/project trail file",
            "colleague+hunterx",
            "colleague%20hunterx",
            "model-x",
            "zone=model-x",
            "key=value",
            "name: alice",
            "owner: alice",
            "password-field=paris",
            "session-type=tty",
            "ssh: Allow Inbound port 22",
        ] {
            assert_eq!(redact_secret_tokens(innocent), innocent, "innocent changed");
            assert!(!contains_secret(innocent), "contains innocent {innocent:?}");
            assert_eq!(
                redact_before_cap(innocent, 300),
                innocent,
                "cap innocent changed"
            );
        }
    }

    #[test]
    fn remy_2151_trailing_segmented_status_whitespace_benign() {
        let s = "hunter2secretvalue";
        let mut cases: Vec<String> = Vec::new();
        // Trailing punctuation category: any trailing
        // punctuation/symbol spelling is structure, not
        // a masking wrapper, so the value judges like
        // the bare spelling.
        for case in [
            "x=hunterx|",
            "x=hunterx*",
            "x=hunterx#",
            "x=hunterx~",
            "x=hunterx^",
            "x=hunterx$",
            "x=hunterx@",
            "colleague=hunterx|",
            "api=hunterx*",
            "flibberty=hunterx#",
            "zzqx=hunterx|",
            "a1=hunterx*",
            "k9=hunterx#",
            "person=hunterx|",
            "chief=hunterx*",
            "x=hunterx| SECRETVALUE",
            "x=hunterx** SECRETVALUE",
            "x=hunterx## SECRETVALUE",
            "x=hunterx-- SECRETVALUE",
        ] {
            cases.push(case.to_string());
            cases.push(case.replace("SECRETVALUE", s));
        }
        // Segmented value separator category: single,
        // doubled, symbol, and plus spellings behind
        // any key script judge the joined credential.
        for case in [
            "x=hunter|x SECRETVALUE",
            "x=hunter;x SECRETVALUE",
            "x=hunter--x SECRETVALUE",
            "x=hunter__x SECRETVALUE",
            "x=hunter//x SECRETVALUE",
            "x=hunter||x SECRETVALUE",
            "x=hunter;;x SECRETVALUE",
            "x=hunter**x SECRETVALUE",
            "x=hunter##x SECRETVALUE",
            "x=hunter~~x SECRETVALUE",
            "x=hunter|2 SECRETVALUE",
            "x=hunter;2 SECRETVALUE",
            "colleague=hunter|x SECRETVALUE",
            "api=hunter--x SECRETVALUE",
            "ключ=hun+terx SECRETVALUE",
            "键值=hun+terx SECRETVALUE",
            "ключ=hunter-2 SECRETVALUE",
            "ключ=hunterx SECRETVALUE",
            "ключ=hunter|x SECRETVALUE",
        ] {
            cases.push(case.to_string());
            cases.push(case.replace("SECRETVALUE", s));
        }
        // Status follower chaining does not depend on
        // the flag value shape: invented flag value,
        // any status spelling, follower pair chains.
        for case in [
            "sealed:zzqx colleague hunterx",
            "sealed=zzqx colleague hunterx",
            "visible:zzqx colleague hunterx",
            "flibberty:zzqx colleague hunterx",
            "zzqx:zzqx colleague hunterx",
            "classified:zzqx colleague hunterx",
            "restricted:zzqx colleague hunterx",
            "internal:zzqx colleague hunterx",
            "locked:zzqx colleague hunterx",
            "secure:zzqx colleague hunterx",
            "confidential:zzqx colleague hunterx",
            "sensitive:zzqx colleague hunterx",
            "suppressed:zzqx colleague hunterx",
            "disabled:zzqx colleague hunterx",
            "enabled:zzqx colleague hunterx",
            "true:zzqx colleague hunterx",
            "open:zzqx colleague hunterx",
            "closed:zzqx colleague hunterx",
            "active:zzqx colleague hunterx",
            "pending:zzqx colleague hunterx",
            "ready:zzqx colleague hunterx",
            "valid:zzqx colleague hunterx",
            "expired:zzqx colleague hunterx",
            "revoked:zzqx colleague hunterx",
            "private:zzqx colleague hunterx",
            "public:zzqx colleague hunterx",
            "hidden:zzqx colleague hunterx",
            "unknown:zzqx colleague hunterx",
            "partial:zzqx colleague hunterx",
            "x=hunterx colleague hunterx",
            "x=hunterx hunterx",
        ] {
            cases.push(case.to_string());
            cases.push(case.replace("hunterx", s));
        }
        // Bare whitespace pair, chief fail-closed
        // ruling: non-ordinary second token behind a
        // bare/weak word judges, unicode-space
        // spellings included.
        for case in [
            "colleague hunterx",
            "colleague\u{a0}hunterx",
            "colleague\u{2003}hunterx",
            "colleague\u{2028}hunterx",
            "colleague\u{3000}hunterx",
            "api hunterx",
            "user hunterx",
            "code hunterx",
            "flibberty zzqx",
        ] {
            cases.push(case.to_string());
            cases.push(case.replace("hunterx", s));
        }
        for case in &cases {
            let out = redact_secret_tokens(case);
            assert!(!out.contains(s), "leaked in {case:?} -> {out:?}");
            assert!(!out.contains("hunter"), "tail leaked {case:?} -> {out:?}");
            assert!(!out.contains("SECRETVALUE"), "follower {case:?} -> {out:?}");
            assert!(contains_secret(case), "contains parity {case:?}");
            let capped = redact_before_cap(case, 300);
            assert!(!capped.contains(s), "cap leaked in {case:?} -> {capped:?}");
            assert!(
                !capped.contains("hunter"),
                "cap tail {case:?} -> {capped:?}"
            );
            assert!(
                !capped.contains("SECRETVALUE"),
                "cap follower {case:?} -> {capped:?}"
            );
        }
        // Benign structural ordinary compounds stand
        // with prose followers; ordinary whitespace
        // pairs and punctuated ordinary values stand.
        for innocent in [
            "third-party tool",
            "user-friendly design",
            "team-spirited player",
            "code-review meeting",
            "login-page form",
            "well-known fact",
            "hello world",
            "colleague page",
            "user profile",
            "code 200",
            "city=paris|",
            "city=paris*",
            "city=paris#",
            "city=new|york",
            "city=new-york",
            "colleague+hunterx",
            "theme=dark,colleague=paris",
            "city=paris,state=texas",
        ] {
            assert_eq!(redact_secret_tokens(innocent), innocent, "innocent changed");
            assert!(!contains_secret(innocent), "contains innocent {innocent:?}");
            assert_eq!(
                redact_before_cap(innocent, 300),
                innocent,
                "cap innocent changed"
            );
        }
        assert_eq!(
            redact_secret_tokens("sealed:zzqx colleague paris"),
            "[redacted] colleague paris"
        );
        assert_eq!(
            redact_secret_tokens("x=hunterx trail file"),
            "x=[redacted] trail file"
        );
        // Chief-accepted fail-closed benign cost,
        // documented: a strong label word as a plain
        // value (`test=pass`) and a non-word prose
        // token behind a bare word (`hello zzqx`)
        // redact; ordinary judgement cannot separate
        // them from the credential spelling.
        for accepted in ["test=pass", "hello zzqx"] {
            assert!(contains_secret(accepted), "accepted benign {accepted:?}");
            assert_ne!(redact_secret_tokens(accepted), accepted);
        }
        // Repeated assignment flood stays linear with
        // a small constant at the scan cap.
        let flood = "x=hunterx ".repeat(4000);
        let started = std::time::Instant::now();
        let out = redact_secret_tokens(&flood);
        assert!(!out.contains("hunter"), "flood leaked");
        assert!(contains_secret(&flood), "flood contains parity");
        assert!(
            started.elapsed() < std::time::Duration::from_secs(5),
            "flood unbounded: {:?}",
            started.elapsed()
        );
    }

    #[test]
    fn remy_2157_spaced_segmented_colon_ordinary_follower() {
        let s = "hunter2secretvalue";
        let mut cases: Vec<String> = Vec::new();
        // Spaced status/ordinary assignment with a
        // segmented flag value: follower chaining is
        // independent of flag-value segmentation
        // (underscore/hyphen compounds included), any
        // status spelling, invented included.
        for case in [
            "sealed a_b colleague hunterx",
            "sealed a-b colleague hunterx",
            "flibberty a_b colleague hunterx",
            "flibberty a-b colleague hunterx",
            "zzqx a_b colleague hunterx",
            "visible a_b x hunterx",
            "sealed sign-up colleague hunterx",
            "sealed well-known colleague hunterx",
            "sealed a_b flibberty hunterx",
            "sealed a_b hunterx",
            "sealed=a_b colleague hunterx",
            "sealed: a_b colleague hunterx",
            "sealed a.b colleague hunterx",
            "sealed a/b colleague hunterx",
            "sealed a|b colleague hunterx",
        ] {
            cases.push(case.to_string());
            cases.push(case.replace("hunterx", s));
        }
        // Generic colon assignment judges a plain
        // non-ordinary value exactly like equals /
        // whitespace, any key spelling class.
        for case in [
            "colleague: hunterx",
            "x: hunterx",
            "ключ: hunterx",
            "键值: hunterx",
            "a1: hunterx",
            "flibberty: hunterx",
            "zzqx: hunterx",
            "colleague: hunter-x",
            "colleague: hunter_x",
            "colleague: hunterx.",
            "colleague: hunterx|",
            "chief: hunterx",
            "colleague: SECRETVALUE",
            "name: hunterx",
            "owner: hunterx",
        ] {
            cases.push(case.to_string());
            cases.push(case.replace("hunterx", s));
        }
        // Ordinary/status assignment must not shield a
        // following credential-shaped token, joined,
        // spaced, and colon spellings alike.
        for case in [
            "x=paris hunterx",
            "city=paris hunterx",
            "name=alice hunterx",
            "sealed:unknown hunterx",
            "hidden:1 hunterx",
            "x=paris SECRETVALUE",
            "x=paris zzqx",
            "api=endpoint hunterx",
            "theme=dark hunterx",
            "code=200 hunterx",
            "profile=public hunterx",
            "sealed=unknown hunterx",
            "status=partial hunterx",
            "city = paris hunterx",
            "user = alice hunterx",
            "username = alice hunterx",
            "city: paris hunterx",
            "name: alice hunterx",
            "- name: alice hunterx",
            "key: value hunterx",
            "sign-up form hunterx",
            "third-party tool hunterx",
            "city=paris trail hunterx",
            "city=paris a_b colleague hunterx",
        ] {
            cases.push(case.to_string());
            cases.push(case.replace("hunterx", s));
        }
        for case in &cases {
            let out = redact_secret_tokens(case);
            assert!(!out.contains(s), "leaked in {case:?} -> {out:?}");
            assert!(!out.contains("hunter"), "tail leaked {case:?} -> {out:?}");
            assert!(!out.contains("SECRETVALUE"), "follower {case:?} -> {out:?}");
            assert!(contains_secret(case), "contains parity {case:?}");
            let capped = redact_before_cap(case, 300);
            assert!(!capped.contains(s), "cap leaked in {case:?} -> {capped:?}");
            assert!(
                !capped.contains("hunter"),
                "cap tail {case:?} -> {capped:?}"
            );
            assert!(
                !capped.contains("SECRETVALUE"),
                "cap follower {case:?} -> {capped:?}"
            );
        }
        // Benign labels / ordinary assignments /
        // segmented flag values with prose followers
        // stand whole.
        for innocent in [
            "city: paris",
            "name: alice",
            "key: value",
            "colleague: paris",
            "warning: ruleset is partial",
            "ssh: Allow Inbound port 22",
            "sealed a_b colleague paris",
            "sealed a-b trail file",
            "sign-up form",
            "third-party tool",
            "city=paris trail file",
            "city = paris trail file",
            "city: paris trail file",
            "x=paris trail",
            "api=endpoint trail",
            "city=paris state=texas",
            "city=paris user@example.com",
            "hello world paris",
            "code=200 trail file",
            "hidden:1 colleague paris",
            "hidden:1 a_b paris",
        ] {
            assert_eq!(redact_secret_tokens(innocent), innocent, "innocent changed");
            assert!(!contains_secret(innocent), "contains innocent {innocent:?}");
            assert_eq!(
                redact_before_cap(innocent, 300),
                innocent,
                "cap innocent changed"
            );
        }
    }

    #[test]
    fn remy_2168_segmented_wrapped_colonlike() {
        let s = "hunter2secretvalue";
        let mut cases: Vec<String> = Vec::new();
        // Spaced/colon status with a bracket/quote/
        // comma/semicolon segmented or wrapped value:
        // follower chaining is independent of the
        // flag value's separator/wrapper spelling,
        // any status spelling, invented included.
        for case in [
            "sealed a;b hunterx",
            "sealed a,b hunterx",
            "sealed a(b hunterx",
            "sealed a[b hunterx",
            "sealed a'b hunterx",
            "sealed a{b hunterx",
            "sealed a<b hunterx",
            "sealed a\"b hunterx",
            "sealed (a) hunterx",
            "sealed [a] hunterx",
            "sealed 'a' hunterx",
            "sealed: a;b hunterx",
            "sealed: (a) hunterx",
            "x a;b hunterx",
            "flibberty a;b hunterx",
            "flibberty (a) hunterx",
            "sealed a;b colleague hunterx",
            "sealed (a) colleague hunterx",
            "colleague =paris hunterx",
            "api (paris) hunterx",
            "colleague (paris) hunterx",
            "colleague ...paris hunterx",
        ] {
            cases.push(case.to_string());
            cases.push(case.replace("hunterx", s));
        }
        // Colon-like label spellings judge like the
        // colon label, by separator category, not a
        // lookalike table: trailing label, spaced,
        // and joined forms, Sk neighbours and the
        // modifier-letter joined form included.
        for sep in [
            '\u{2f8}', '\u{589}', '\u{16ec}', '\u{1804}', '\u{205a}', '\u{2e2e}', '\u{a4fd}',
        ] {
            cases.push(format!("colleague{sep} hunterx"));
            cases.push(format!("colleague{sep} {s}"));
            cases.push(format!("colleague{sep}hunterx"));
            cases.push(format!("name{sep} hunterx"));
        }
        for code in 0x02f6..=0x02ffu32 {
            let sep = char::from_u32(code).unwrap();
            cases.push(format!("colleague{sep} hunterx"));
            cases.push(format!("colleague{sep}hunterx"));
        }
        cases.push("password\u{2f8} hunterx".to_string());
        cases.push("sealed\u{2f8} unknown colleague hunterx".to_string());
        for case in &cases {
            let out = redact_secret_tokens(case);
            assert!(!out.contains(s), "leaked in {case:?} -> {out:?}");
            assert!(!out.contains("hunter"), "tail leaked {case:?} -> {out:?}");
            assert!(contains_secret(case), "contains parity {case:?}");
            let capped = redact_before_cap(case, 300);
            assert!(!capped.contains(s), "cap leaked in {case:?} -> {capped:?}");
            assert!(
                !capped.contains("hunter"),
                "cap tail {case:?} -> {capped:?}"
            );
        }
        // Benign segmented/wrapped values, colon-like
        // ordinary labels/assignments, and prose
        // stand whole.
        for innocent in [
            "sealed a;b paris",
            "sealed a,b paris",
            "sealed (a) paris",
            "sealed [a] paris",
            "sealed 'a' paris",
            "sealed a;b colleague paris",
            "colleague\u{2f8} paris",
            "city\u{2f8} paris",
            "name\u{589} alice",
            "key\u{205a} value",
            "name~ alice",
            "name\u{2f8}alice",
            "key\u{205a}value",
            "name~alice",
            "name%3a alice",
            "name&#58; alice",
            "colleague\u{a4fd}paris",
            "hello, world",
            "hello, world paris",
            "(hello) world",
            "don't panic",
            "api (paris) trail",
            "colleague =paris trail file",
            "city: paris",
            "colleague: paris",
        ] {
            assert_eq!(redact_secret_tokens(innocent), innocent, "innocent changed");
            assert!(!contains_secret(innocent), "contains innocent {innocent:?}");
            assert_eq!(
                redact_before_cap(innocent, 300),
                innocent,
                "cap innocent changed"
            );
        }
    }

    #[test]
    fn remy_2173_joined_colonlike_segmented() {
        let s = "hunter2secretvalue";
        let mut cases: Vec<String> = Vec::new();
        // Joined colon-like label with a segmented
        // value: the whole segmented spelling judges
        // like the spaced/colon/equals forms, every
        // key spelling class and colon-like separator
        // included. The follower chains like the
        // assignment segmented spelling.
        for sep in [
            '\u{2f8}', '\u{589}', '\u{16ec}', '\u{1804}', '\u{205a}', '\u{2d4d}', '\u{a4fd}',
            '\u{ff1a}',
        ] {
            for key in [
                "colleague",
                "x",
                "flibberty",
                "name",
                "city",
                "\u{43a}\u{43b}\u{44e}\u{447}",
            ] {
                cases.push(format!("{key}{sep}hunter-x"));
                cases.push(format!("{key}{sep}hunter-x {s}"));
            }
            cases.push(format!("colleague{sep}hunterx"));
        }
        for value in [
            "hunter-x",
            "hunter_x",
            "hunter.x",
            "hunter/x",
            "hunter;x",
            "hunter,x",
            "hunter|x",
            "hunter+x",
            "hunter~x",
            "hunter--x",
            "hunter-2",
            "paris-x",
        ] {
            cases.push(format!("colleague\u{2f8}{value}"));
            cases.push(format!("colleague\u{2f8}{value} hunterx"));
        }
        // Same judgement behind every generic joiner
        // spelling, not only the colon-like class.
        for case in [
            "colleague~hunter-x",
            "colleague;hunter-x",
            "colleague-hunter-x",
            "colleague/hunter-x",
            "api/hunter-x",
            "colleague\u{43a}hunterx",
        ] {
            cases.push(case.to_string());
        }
        for case in &cases {
            let out = redact_secret_tokens(case);
            assert!(!out.contains(s), "leaked in {case:?} -> {out:?}");
            assert!(!out.contains("hunter"), "tail leaked {case:?} -> {out:?}");
            assert!(contains_secret(case), "contains parity {case:?}");
            let capped = redact_before_cap(case, 300);
            assert!(!capped.contains(s), "cap leaked in {case:?} -> {capped:?}");
            assert!(
                !capped.contains("hunter"),
                "cap tail {case:?} -> {capped:?}"
            );
        }
        // Display-name-like benign pairs and ordinary
        // compounds stand whole; the form-space plus
        // joined identifier keeps its documented
        // design, fullwidth spelling included.
        for innocent in [
            "name\u{2f8}alice-smith",
            "city\u{2f8}new-york",
            "name\u{589}alice-smith",
            "city\u{205a}new-york",
            "name\u{2d4d}alice-smith",
            "city\u{2d4d}new-york",
            "name\u{2d4d}alice",
            "colleague\u{2f8}alice-smith",
            "colleague\u{2f8}dark-blue",
            "colleague\u{2f8}mother-in-law",
            "colleague\u{2f8}feature/login",
            "colleague\u{2f8}us-east-1",
            "colleague\u{2f8}paris-2",
            "colleague\u{2f8}model-2",
            "theme/dark-blue",
            "feature/login",
            "example.com/password-reset",
            "example.com/x",
            "https://example.com/x",
            "well-known",
            "sign-up form",
            "na\u{ef}ve",
            "\u{e9}clair=paris",
            "colleague+hunterx",
            "colleague+hunter-x",
            "colleague\u{ff0b}hunterx",
            "colleague\u{ff0b}hunter-x",
            "name\u{ff0b}alice",
            "name\u{ff0b}alice-smith",
        ] {
            assert_eq!(redact_secret_tokens(innocent), innocent, "innocent changed");
            assert!(!contains_secret(innocent), "contains innocent {innocent:?}");
            assert_eq!(
                redact_before_cap(innocent, 300),
                innocent,
                "cap innocent changed"
            );
        }
    }

    #[test]
    fn remy_2181_segmented_label_nonascii_segment() {
        let s = "hunter2secretvalue";
        let mut cases: Vec<String> = Vec::new();
        // Segmented value carrying a label segment
        // (`hunter-password`, `password-hunter`,
        // `my-secret-password`) judges behind every
        // generic label spelling, exactly like the
        // equals form; the follower chains.
        for value in [
            "hunter-password",
            "hunter-token",
            "hunter-secret",
            "hunter-key",
            "hunter-auth",
            "hunter-credential",
            "hunter-passwd",
            "hunter-pwd",
            "hunter-pin",
            "hunter-otp",
            "hunter-session",
            "hunter-cookie",
            "hunter-bearer",
            "hunter-cert",
            "password-hunter",
            "token-hunter",
            "my-password",
            "my-secret-password",
            "a-password",
            "hunter_password",
            "hunter.password",
            "hunter/password",
            "hunter-hidden",
            "hidden-hunter",
            "masked-hunter",
        ] {
            for case in [
                format!("colleague={value}"),
                format!("colleague:{value}"),
                format!("colleague: {value}"),
                format!("colleague {value}"),
                format!("colleague\u{2f8}{value}"),
                format!("colleague\u{2f8} {value}"),
                format!("colleague~{value}"),
                format!("colleague;{value}"),
                format!("colleague-{value}"),
                format!("colleague/{value}"),
                format!("colleague_{value}"),
                // Dot joiner carrying a slash-segmented
                // value is host/path structure
                // (`example.com/password-reset` stands),
                // not a generic label spelling.
                if value.contains('/') {
                    format!("colleague~{value}")
                } else {
                    format!("colleague.{value}")
                },
                format!("colleague:{value} {s}"),
                format!("colleague {value} {s}"),
            ] {
                cases.push(case);
            }
        }
        // Non-ASCII segment / colon-like segment
        // separator inside the value judges like the
        // equals spelling, whatever script spells the
        // segment.
        for case in [
            "colleague=hunter\u{2f8}x".to_string(),
            "colleague=\u{43e}\u{445}\u{43e}\u{442}\u{43d}\u{438}\u{43a}-x".to_string(),
            "colleague=hunter-\u{43a}\u{43b}\u{44e}\u{447}".to_string(),
            "colleague:hunter\u{2f8}x".to_string(),
            "colleague: hunter\u{2f8}x".to_string(),
            "colleague hunter\u{2f8}x".to_string(),
            "colleague\u{2f8}hunter\u{2f8}x".to_string(),
            "colleague:\u{43e}\u{445}\u{43e}\u{442}\u{43d}\u{438}\u{43a}-x".to_string(),
            "colleague: \u{43e}\u{445}\u{43e}\u{442}\u{43d}\u{438}\u{43a}-x".to_string(),
            "colleague \u{43e}\u{445}\u{43e}\u{442}\u{43d}\u{438}\u{43a}-x".to_string(),
            "colleague\u{2f8}\u{43e}\u{445}\u{43e}\u{442}\u{43d}\u{438}\u{43a}-x".to_string(),
            "colleague:hunter-\u{43a}\u{43b}\u{44e}\u{447}".to_string(),
            "colleague hunter-\u{43a}\u{43b}\u{44e}\u{447}".to_string(),
            format!("colleague:hunter\u{2f8}x {s}"),
            format!("colleague \u{43e}\u{445}\u{43e}\u{442}\u{43d}\u{438}\u{43a}-x {s}"),
        ] {
            cases.push(case);
        }
        let mut failures: Vec<String> = Vec::new();
        for case in &cases {
            let out = redact_secret_tokens(case);
            if out.contains(s)
                || out.contains("hunter")
                || out.contains("\u{43e}\u{445}\u{43e}\u{442}\u{43d}\u{438}\u{43a}")
            {
                failures.push(format!("leaked {case:?} -> {out:?}"));
            }
            if !contains_secret(case) {
                failures.push(format!("contains parity {case:?}"));
            }
            let capped = redact_before_cap(case, 300);
            if capped.contains(s)
                || capped.contains("hunter")
                || capped.contains("\u{43e}\u{445}\u{43e}\u{442}\u{43d}\u{438}\u{43a}")
            {
                failures.push(format!("cap leaked {case:?} -> {capped:?}"));
            }
        }
        assert!(failures.is_empty(), "{}", failures.join("\n"));
        // A segmented label token carrying its
        // assignment separator is a key label, not a
        // segmented value: it stands and its follower
        // redacts.
        let labelled = "\"api_key\": \"shhhsecret\"";
        assert!(!redact_secret_tokens(labelled).contains("shhhsecret"));
        assert!(contains_secret(labelled));
        assert!(!redact_before_cap(labelled, 300).contains("shhhsecret"));
        // Display-name-like benign segmented pairs and
        // ordinary compounds stand whole in the same
        // spellings.
        for innocent in [
            "name:alice-smith",
            "name: alice-smith",
            "name alice-smith",
            "city:new-york",
            "city: new-york",
            "colleague:alice-smith",
            "colleague alice-smith",
            "colleague:dark-blue",
            "colleague dark-blue",
            "colleague:mother-in-law",
            "name\u{2f8}alice-smith",
            "password-reset",
            "example.com/password-reset",
            "theme/dark-blue",
            "sign-up form",
            "name:\u{430}\u{43b}\u{438}\u{441}\u{430}",
            "city:\u{43f}\u{430}\u{440}\u{438}\u{436}",
            "name:\u{430}\u{43b}\u{438}\u{441}\u{430}-\u{441}\u{43c}\u{438}\u{440}\u{43d}\u{43e}\u{432}\u{430}",
        ] {
            assert_eq!(redact_secret_tokens(innocent), innocent, "innocent changed");
            assert!(!contains_secret(innocent), "contains innocent {innocent:?}");
            assert_eq!(
                redact_before_cap(innocent, 300),
                innocent,
                "cap innocent changed"
            );
        }
    }

    #[test]
    fn remy_2189_plural_camel_concat_colonlike_value() {
        let s = "hunter2secretvalue";
        let mut cases: Vec<String> = Vec::new();
        // Plural / camelCase / concatenated label
        // segment (`hunter-passwords`, `hunterPassword`,
        // `hunterpassword`, `myPasswords`) judges
        // behind every generic label spelling, exactly
        // like the equals form; the follower chains.
        for value in [
            "hunter-passwords",
            "hunter-tokens",
            "hunter-secrets",
            "hunter-sessions",
            "hunter-cookies",
            "hunter-certs",
            "hunter-keys",
            "passwords-hunter",
            "tokens-hunter",
            "my-passwords",
            "hunterPassword",
            "passwordHunter",
            "hunterpassword",
            "myPassword",
            "myPasswords",
            "hunterTokens",
            "tokenHunter",
            "huntertoken",
            "mySecret",
            "mySecrets",
            "alice-passwords",
            "alicePassword",
            "hunterHidden",
            "hiddenHunter",
            "hunterhidden",
            "hunter-maskeds",
            "hunterVisible",
            "visibleHunter",
        ] {
            for case in [
                format!("colleague={value}"),
                format!("colleague:{value}"),
                format!("colleague: {value}"),
                format!("colleague {value}"),
                format!("colleague\u{2f8}{value}"),
                format!("colleague\u{2f8} {value}"),
                format!("colleague~{value}"),
                format!("colleague;{value}"),
                format!("colleague-{value}"),
                format!("colleague/{value}"),
                format!("colleague_{value}"),
                format!("colleague.{value}"),
                format!("x: {value}"),
                format!("flibberty {value}"),
                format!("colleague:{value} {s}"),
                format!("colleague {value} {s}"),
            ] {
                cases.push(case);
            }
        }
        // Colon-like segment separator inside the
        // value (`hunterꓽx`, `hunter：x`, `键值-x`)
        // judges in every generic form, exactly like
        // the equals spelling.
        for value in [
            "hunter\u{a4fd}x".to_string(),
            "hunter\u{ff1a}x".to_string(),
            "hunter\u{2f8}x".to_string(),
            "hunter\u{589}x".to_string(),
            "hunter\u{16ec}x".to_string(),
            "hunter\u{1804}x".to_string(),
            "hunter\u{205a}x".to_string(),
            "hunter\u{2e2e}x".to_string(),
            "hunter\u{2d4d}x".to_string(),
            "\u{952e}\u{503c}-x".to_string(),
        ] {
            for case in [
                format!("colleague={value}"),
                format!("colleague:{value}"),
                format!("colleague: {value}"),
                format!("colleague {value}"),
                format!("colleague\u{2f8}{value}"),
                format!("colleague~{value}"),
                format!("colleague:{value} {s}"),
                format!("colleague {value} {s}"),
            ] {
                cases.push(case);
            }
        }
        let mut failures: Vec<String> = Vec::new();
        for case in &cases {
            let out = redact_secret_tokens(case);
            if out.contains(s)
                || out.contains("hunter")
                || out.contains("alice-password")
                || out.contains("alicePassword")
                || out.contains("\u{952e}\u{503c}")
            {
                failures.push(format!("leaked {case:?} -> {out:?}"));
            }
            if !contains_secret(case) {
                failures.push(format!("contains parity {case:?}"));
            }
            let capped = redact_before_cap(case, 300);
            if capped.contains(s)
                || capped.contains("hunter")
                || capped.contains("alice-password")
                || capped.contains("alicePassword")
                || capped.contains("\u{952e}\u{503c}")
            {
                failures.push(format!("cap leaked {case:?} -> {capped:?}"));
            }
        }
        assert!(failures.is_empty(), "{}", failures.join("\n"));
        // Metadata colon label display values and
        // ordinary compounds stand whole.
        for innocent in [
            "name: alice-passwords",
            "name: alicePassword",
            "name: alice-tokens",
            "name: aliceToken",
            "owner: alice-passwords",
            "city: alice-passwords",
            "title: alice-passwords",
            "name: alice-smith",
            "name:alice-smith",
            "city:new-york",
            "colleague:alice-smith",
            "colleague: authentication",
            "colleague: tokenization",
            "colleague: secretary",
            "colleague: passwordless",
            "colleague: author",
            "colleague: monkey",
            "colleague: keynote",
            "name: alice\u{a4fd}smith",
            "name: alice\u{ff1a}smith",
            "colleague: alice\u{ff1a}smith",
            "alice\u{ff1a}smith",
            "name: alice",
            "city: paris",
            "key: value",
            "font-size=14px",
            "password-reset",
            "example.com/password-reset",
            "colleague: hunter-login",
            "code-review",
            "user-friendly design",
            "sign-up form",
        ] {
            assert_eq!(redact_secret_tokens(innocent), innocent, "innocent changed");
            assert!(!contains_secret(innocent), "contains innocent {innocent:?}");
            assert_eq!(
                redact_before_cap(innocent, 300),
                innocent,
                "cap innocent changed"
            );
        }
    }

    #[test]
    fn remy_2272_doubled_modifier_nonascii_head_symbol_colon() {
        // Doubled/mixed modifier split alternating
        // tail: a modifier run between split segments
        // judges generatively by run position
        // (flanked by alphanumeric material, no
        // same-script flank), whatever its length or
        // mixing, like the single-modifier and doubled
        // combining spellings; the metadata
        // modifier-split display value stands.
        // Non-ASCII alphanumeric symbol/modifier/math
        // segment head: ordinal/fraction/superscript/
        // subscript/modifier/math-letter spellings are
        // symbol segments by position/property (the
        // joiner classification), not only
        // non-alphanumeric glyphs, in head, tail, and
        // alternating-tail positions in every form;
        // the metadata badge stands, a symbol prefix
        // carrying an ordinary word or one-transition
        // tail stands, and ordinary script compounds
        // keep script judgement.
        // Symbol segment behind an ASCII colon
        // separator judges like every other separator
        // spelling; a plain colon assignment and the
        // metadata colon badge stand.
        for (case, expected) in [
            (
                "colleague=hunter\u{2200}a\u{2b0}\u{2b0}1\u{2b0}\u{2b0}b",
                "colleague=[redacted]",
            ),
            (
                "colleague: hunter\u{2200}a\u{2b0}\u{2b0}1\u{2b0}\u{2b0}b",
                "colleague: [redacted]",
            ),
            (
                "colleague hunter\u{2200}a\u{2b0}\u{2b0}1\u{2b0}\u{2b0}b",
                "colleague [redacted]",
            ),
            (
                "colleague\u{2f8}hunter\u{2200}a\u{2b0}\u{2b0}1\u{2b0}\u{2b0}b",
                "colleague\u{2f8}[redacted]",
            ),
            (
                "colleague=hunter\u{2200}a\u{2b0}\u{2c2}1\u{2c2}\u{2b0}b",
                "colleague=[redacted]",
            ),
            (
                "colleague=hunter-a\u{2b0}\u{2b0}1\u{2b0}\u{2b0}b",
                "colleague=[redacted]",
            ),
            (
                "colleague=hunter\u{2200}a\u{2b0}\u{2b0}\u{2b0}1\u{2b0}\u{2b0}\u{2b0}b",
                "colleague=[redacted]",
            ),
            (
                "colleague=hunter\u{2200}a\u{1d2c}\u{1d2c}1\u{1d2c}\u{1d2c}b",
                "colleague=[redacted]",
            ),
            (
                "colleague=hunter\u{2200}a\u{a700}\u{a700}1\u{a700}\u{a700}b",
                "colleague=[redacted]",
            ),
            (
                "colleague=hunter\u{2200}a\u{1df00}\u{1df00}1\u{1df00}\u{1df00}b",
                "colleague=[redacted]",
            ),
            (
                "colleague=hunter\u{2200}a\u{1d165}\u{1d165}1\u{1d165}\u{1d165}b",
                "colleague=[redacted]",
            ),
            (
                "colleague=hunter\u{2200}a\u{2b0}\u{2b0}1\u{2b0}\u{2b0}b hunter2secretvalue",
                "colleague=[redacted] [redacted]",
            ),
            ("colleague=\u{aa}-x", "colleague=[redacted]"),
            ("colleague: \u{aa}-x", "colleague: [redacted]"),
            ("colleague \u{aa}-x", "colleague [redacted]"),
            ("colleague\u{2f8}\u{aa}-x", "colleague\u{2f8}[redacted]"),
            ("colleague=\u{ba}-x", "colleague=[redacted]"),
            ("colleague=\u{bc}-x", "colleague=[redacted]"),
            ("colleague=\u{2071}-x", "colleague=[redacted]"),
            ("colleague=\u{207f}-x", "colleague=[redacted]"),
            ("colleague=\u{2080}-x", "colleague=[redacted]"),
            ("colleague=\u{b2}-x", "colleague=[redacted]"),
            ("colleague=\u{2070}-x", "colleague=[redacted]"),
            ("colleague=\u{b9}-x", "colleague=[redacted]"),
            ("colleague=\u{2074}-x", "colleague=[redacted]"),
            ("colleague=\u{2090}-x", "colleague=[redacted]"),
            ("colleague=\u{2b0}-x", "colleague=[redacted]"),
            ("colleague: \u{2b0}-x", "colleague: [redacted]"),
            ("colleague \u{2b0}-x", "colleague [redacted]"),
            ("colleague=\u{2b0}-smith", "colleague=[redacted]"),
            ("colleague=\u{aa}-smith", "colleague=[redacted]"),
            ("colleague=\u{1d2c}-x", "colleague=[redacted]"),
            ("colleague=\u{ab5c}-x", "colleague=[redacted]"),
            ("colleague=\u{559}-x", "colleague=[redacted]"),
            ("colleague=\u{1c78}-x", "colleague=[redacted]"),
            ("colleague=\u{10780}-x", "colleague=[redacted]"),
            ("colleague=\u{1df00}-x", "colleague=[redacted]"),
            ("colleague=\u{16fe0}-x", "colleague=[redacted]"),
            ("colleague=\u{16fe1}-x", "colleague=[redacted]"),
            ("colleague=\u{16fe3}-x", "colleague=[redacted]"),
            ("colleague=\u{1d6a8}-x", "colleague=[redacted]"),
            ("colleague\u{2f8}\u{1d6a8}-x", "colleague\u{2f8}[redacted]"),
            ("colleague=\u{aa}\u{aa}-x", "colleague=[redacted]"),
            ("colleague=\u{2b0}\u{2b0}-x", "colleague=[redacted]"),
            ("colleague=\u{aa}1-x", "colleague=[redacted]"),
            ("colleague=hunter-\u{aa}", "colleague=[redacted]"),
            ("colleague=hunter-\u{2b0}", "colleague=[redacted]"),
            ("colleague=hunter-\u{1d6a8}", "colleague=[redacted]"),
            ("colleague=hunter-\u{16fe0}", "colleague=[redacted]"),
            ("colleague=hunter-\u{aa}\u{aa}", "colleague=[redacted]"),
            ("colleague \u{aa}a1b2", "colleague [redacted]"),
            ("colleague \u{2b0}a1b2", "colleague [redacted]"),
            ("colleague \u{b2}a1b2", "colleague [redacted]"),
            ("colleague \u{1d6a8}a1b2", "colleague [redacted]"),
            ("colleague=\u{aa}a1b2", "colleague=[redacted]"),
            ("name=\u{aa}-x", "name=[redacted]"),
            (
                "colleague=\u{aa}-x hunter2secretvalue",
                "colleague=[redacted] [redacted]",
            ),
            ("colleague=\u{2100}:x", "colleague=[redacted]"),
            ("colleague: \u{2100}:x", "colleague: [redacted]"),
            ("colleague \u{2100}:x", "colleague [redacted]"),
            ("colleague\u{2f8}\u{2100}:x", "colleague\u{2f8}[redacted]"),
            ("colleague=\u{2776}:x", "colleague=[redacted]"),
            ("colleague=\u{24b6}:x", "colleague=[redacted]"),
            ("colleague=\u{2605}:x", "colleague=[redacted]"),
            ("colleague=\u{aa}:x", "colleague=[redacted]"),
            ("colleague=\u{2b0}:x", "colleague=[redacted]"),
            ("colleague=\u{2100}:smith", "colleague=[redacted]"),
            ("colleague=hunter:\u{2100}", "colleague=[redacted]"),
            ("name=\u{2100}:x", "name=[redacted]"),
            (
                "colleague=\u{2100}:x hunter2secretvalue",
                "colleague=[redacted] [redacted]",
            ),
        ] {
            assert_eq!(redact_secret_tokens(case), expected, "leak {case:?}");
            assert!(contains_secret(case), "contains leak {case:?}");
            assert_eq!(redact_before_cap(case, 300), expected, "cap leak {case:?}");
        }
        for innocent in [
            "name=alice\u{2200}a\u{2b0}\u{2b0}1\u{2b0}\u{2b0}b",
            "name: alice\u{2200}a\u{2b0}\u{2b0}1\u{2b0}\u{2b0}b",
            "name = alice\u{2200}a\u{2b0}\u{2b0}1\u{2b0}\u{2b0}b",
            "name\u{2f8}alice\u{2200}a\u{2b0}\u{2b0}1\u{2b0}\u{2b0}b",
            "name=alice\u{2200}a\u{2b0}\u{2c2}1\u{2c2}\u{2b0}b",
            "name=alice-a\u{2b0}\u{2b0}1\u{2b0}\u{2b0}b",
            "name=\u{aa}-smith",
            "name: \u{aa}-smith",
            "name = \u{aa}-smith",
            "name\u{2f8}\u{aa}-smith",
            "name=\u{2b0}-smith",
            "name=\u{bc}-smith",
            "name=\u{2071}-smith",
            "name=\u{1d6a8}-smith",
            "name=\u{2100}:smith",
            "name: \u{2100}:smith",
            "name = \u{2100}:smith",
            "name\u{2f8}\u{2100}:smith",
            "name=\u{aa}:smith",
            "colleague=\u{aa}smith",
            "colleague=\u{aa}ab1",
            "colleague=\u{aa}abc1",
            "colleague=\u{2100}ab1",
            "colleague=sealed:unknown",
            "colleague=example.com:8080",
            "name=alice-smith",
            "alice\u{2200}smith",
        ] {
            assert_eq!(
                redact_secret_tokens(innocent),
                innocent,
                "innocent changed {innocent:?}"
            );
            assert!(!contains_secret(innocent), "contains innocent {innocent:?}");
            assert_eq!(
                redact_before_cap(innocent, 300),
                innocent,
                "cap innocent changed {innocent:?}"
            );
        }
    }

    #[test]
    fn remy_2289_multichar_colon_short_tail_equals_run() {
        // Form parity of the colon-segmented value:
        // a multi-char segment head (`\u{de}\u{fe}:x`,
        // `\u{df}\u{df}:x`, `ab:x`, `a1:x`), a short
        // tail segment (`alice:b`/`bb`/`bbb`/`bbbb`),
        // and an equals-run value (`hunter=:x`,
        // `=:x`) judge in every generic form — equals,
        // colon label, whitespace pair, modifier-colon
        // joiner, joined separator, and JSON — not
        // only the equals spelling. Judging the value
        // token as a plain/status assignment in its
        // own right (`alice:bb` reads as key `alice`
        // carrying ordinary `bb`) protected it whole
        // behind the non-equals forms, and the bare
        // equals-run value read as separator material
        // plus an ordinary segment. The standalone
        // assignment spelling stands (`alice:bb`
        // alone), a plain colon assignment carrying
        // an ordinary value stands in every form
        // (`alice:smith`, `alice:dark`, `lang:en`,
        // `12:30`, `example.com:8080`), an ordinary
        // equals-run tail stands (`=:smith`), and the
        // metadata display badge stands
        // (`name=\u{b5}:smith`).
        for (case, expected) in [
            ("colleague=\u{de}\u{fe}:x", "colleague=[redacted]"),
            ("colleague: \u{de}\u{fe}:x", "colleague: [redacted]"),
            ("colleague \u{de}\u{fe}:x", "colleague [redacted]"),
            (
                "colleague\u{2f8}\u{de}\u{fe}:x",
                "colleague\u{2f8}[redacted]",
            ),
            ("colleague~\u{de}\u{fe}:x", "colleague~[redacted]"),
            ("colleague-\u{de}\u{fe}:x", "colleague-[redacted]"),
            ("colleague: \u{df}\u{df}:x", "colleague: [redacted]"),
            ("colleague: \u{250}\u{250}:x", "colleague: [redacted]"),
            ("colleague: \u{b5}\u{b5}:x", "colleague: [redacted]"),
            ("colleague: \u{3b2}\u{3b2}:x", "colleague: [redacted]"),
            ("colleague: \u{952e}\u{952e}:x", "colleague: [redacted]"),
            ("colleague: \u{ff4b}\u{ff4b}:x", "colleague: [redacted]"),
            ("colleague: \u{1d4cc}\u{1d4cc}:x", "colleague: [redacted]"),
            ("colleague: ab:x", "colleague: [redacted]"),
            ("colleague ab:x", "colleague [redacted]"),
            ("colleague: a\u{b5}:x", "colleague: [redacted]"),
            ("colleague: \u{b5}a:x", "colleague: [redacted]"),
            ("colleague=a1:x", "colleague=[redacted]"),
            ("colleague: a1:x", "colleague: [redacted]"),
            ("colleague a1:x", "colleague [redacted]"),
            ("colleague=1a:x", "colleague=[redacted]"),
            ("colleague: 1a:x", "colleague: [redacted]"),
            ("colleague=a:x", "colleague=[redacted]"),
            ("colleague: aa:x", "colleague: [redacted]"),
            ("colleague: aaa:x", "colleague: [redacted]"),
            ("colleague: \u{de}\u{fe}:smith", "colleague: [redacted]"),
            ("colleague \u{b5}\u{b5}:smith", "colleague [redacted]"),
            ("name \u{b5}\u{b5}:smith", "name [redacted]"),
            ("colleague=alice:b", "colleague=[redacted]"),
            ("colleague: alice:b", "colleague: [redacted]"),
            ("colleague alice:b", "colleague [redacted]"),
            ("colleague=alice:bb", "colleague=[redacted]"),
            ("colleague: alice:bb", "colleague: [redacted]"),
            ("colleague alice:bb", "colleague [redacted]"),
            ("colleague\u{2f8}alice:bb", "colleague\u{2f8}[redacted]"),
            ("colleague~alice:bb", "colleague~[redacted]"),
            ("colleague-alice:bb", "colleague-[redacted]"),
            ("colleague: alice:bbb", "colleague: [redacted]"),
            ("colleague: alice:bbbb", "colleague: [redacted]"),
            ("colleague: alice:bbbbb", "colleague: [redacted]"),
            ("name: alice:bb", "name: [redacted]"),
            ("name alice:bb", "name [redacted]"),
            ("city: alice:bb", "city: [redacted]"),
            ("colleague: key:value", "colleague: [redacted]"),
            ("colleague key:value", "colleague [redacted]"),
            ("colleague=hunter=:x", "colleague=[redacted]"),
            ("colleague: hunter=:x", "colleague: [redacted]"),
            ("colleague hunter=:x", "colleague [redacted]"),
            ("colleague\u{2f8}hunter=:x", "colleague\u{2f8}[redacted]"),
            ("colleague~hunter=:x", "colleague~[redacted]"),
            ("colleague: hunter==:x", "colleague: [redacted]"),
            ("colleague hunter===:x", "colleague [redacted]"),
            ("colleague: =:x", "colleague: [redacted]"),
            ("colleague =:x", "colleague [redacted]"),
            ("colleague\u{2f8}=:x", "colleague\u{2f8}[redacted]"),
            ("colleague==:x", "colleague=[redacted]"),
            ("colleague~=:x", "colleague~[redacted]"),
            ("colleague-=:x", "colleague-[redacted]"),
            ("colleague : =:x", "colleague : [redacted]"),
            ("colleague: =:xx", "colleague: [redacted]"),
            ("colleague: =:bbb", "colleague: [redacted]"),
            (
                "\"colleague\": \"\u{de}\u{fe}:x\"",
                "\"colleague\": [redacted]",
            ),
            ("\"colleague\": \"alice:bb\"", "\"colleague\": [redacted]"),
            ("\"colleague\": \"hunter=:x\"", "\"colleague\": [redacted]"),
            ("\"colleague\": \"=:x\"", "\"colleague\": [redacted]"),
            (
                "colleague: alice:bb hunter2secretvalue",
                "colleague: [redacted] [redacted]",
            ),
            (
                "colleague \u{de}\u{fe}:x hunter2secretvalue",
                "colleague [redacted] [redacted]",
            ),
            (
                "sealed:unknown colleague hunterx",
                "sealed:unknown colleague [redacted]",
            ),
            (
                "alice:bb colleague hunterx",
                "alice:bb colleague [redacted]",
            ),
        ] {
            assert_eq!(redact_secret_tokens(case), expected, "case {case:?}");
            assert!(contains_secret(case), "contains {case:?}");
            assert_eq!(redact_before_cap(case, 300), expected, "cap {case:?}");
        }
        for innocent in [
            "alice:bb",
            "\u{de}\u{fe}:x",
            "key:value",
            "=:x",
            "alice:b",
            "a1:x",
            "a:x",
            "\u{b5}\u{b5}:smith",
            "name=\u{b5}:smith",
            "name: \u{b5}:smith",
            "name \u{b5}:smith",
            "name\u{2f8}\u{b5}:smith",
            "colleague=alice:smith",
            "colleague: alice:smith",
            "colleague alice:smith",
            "alice:smith",
            "sealed:unknown",
            "colleague: sealed:unknown",
            "example.com:8080",
            "colleague: example.com:8080",
            "https://example.com:8080",
            "12:30",
            "colleague: 12:30",
            "api_key:",
            "colleague: api_key:",
            "name: alice",
            "key: value",
            "colleague: alice:dark",
            "colleague=alice:dark",
            "colleague: alice:ab",
            "colleague: ab:cd",
            "colleague: lang:en",
            "colleague: ab:smith",
            "colleague=ab:smith",
            "colleague: hunter:smith",
            "colleague: =:smith",
            "colleague =:smith",
            "colleague==:smith",
            "colleague: =:aa",
            "alice:bb trail file",
            "plan sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "\"name\": \"alice\"",
            "\"colleague\": \"alice:smith\"",
        ] {
            assert_eq!(
                redact_secret_tokens(innocent),
                innocent,
                "innocent changed {innocent:?}"
            );
            assert!(!contains_secret(innocent), "contains innocent {innocent:?}");
            assert_eq!(
                redact_before_cap(innocent, 300),
                innocent,
                "cap innocent changed {innocent:?}"
            );
        }
    }

    #[test]
    fn remy_2286_segment_colon_colon_equals_thorn() {
        // Segment + ASCII colon parity: a script /
        // IPA / Latin / symbol segment behind a colon
        // separator judges generatively like the dash
        // spelling (the colon/equals separator run
        // normalizes to the dash segment separator),
        // not by extending the symbol table; a plain
        // colon assignment carrying an ordinary value
        // and the metadata display badge stand.
        // Colon-equals separator run: the `:=` / `=:`
        // spelling of the symbol-colon value judges
        // in every form, follower included.
        // Thorn head/tail: a short Latin segment the
        // fold does not reach is a non-ordinary
        // segment like every other script's short
        // segment; a Latin word segment stands.
        for (case, expected) in [
            ("colleague=\u{b5}:x", "colleague=[redacted]"),
            ("colleague: \u{b5}:x", "colleague: [redacted]"),
            ("colleague \u{b5}:x", "colleague [redacted]"),
            ("colleague\u{2f8}\u{b5}:x", "colleague\u{2f8}[redacted]"),
            ("colleague=\u{ab30}:x", "colleague=[redacted]"),
            ("colleague=\u{16ff0}:x", "colleague=[redacted]"),
            ("colleague=\u{107bb}:x", "colleague=[redacted]"),
            ("colleague=\u{1e08f}:x", "colleague=[redacted]"),
            ("colleague=\u{3b2}:x", "colleague=[redacted]"),
            ("colleague=\u{250}:x", "colleague=[redacted]"),
            ("colleague=\u{952e}:x", "colleague=[redacted]"),
            ("colleague=\u{952e}\u{503c}:x", "colleague=[redacted]"),
            ("colleague=\u{b5}:smith", "colleague=[redacted]"),
            ("colleague=\u{3b2}:smith", "colleague=[redacted]"),
            ("colleague=hunter:\u{b5}", "colleague=[redacted]"),
            ("colleague=alice:\u{3b2}", "colleague=[redacted]"),
            ("colleague=hunter:\u{952e}", "colleague=[redacted]"),
            (
                "colleague=\u{b5}:x hunter2secretvalue",
                "colleague=[redacted] [redacted]",
            ),
            ("colleague=\u{2100}:=x", "colleague=[redacted]"),
            ("colleague=\u{2100}=:x", "colleague=[redacted]"),
            ("colleague: \u{2100}:=x", "colleague: [redacted]"),
            ("colleague \u{2100}:=x", "colleague [redacted]"),
            ("colleague\u{2f8}\u{2100}:=x", "colleague\u{2f8}[redacted]"),
            ("colleague=\u{b5}:=x", "colleague=[redacted]"),
            ("colleague=hunter:=\u{b5}", "colleague=[redacted]"),
            ("colleague=\u{2100}:=smith", "colleague=[redacted]"),
            (
                "colleague=\u{2100}=:x hunter2secretvalue",
                "colleague=[redacted] [redacted]",
            ),
            ("colleague=\u{de}-x", "colleague=[redacted]"),
            ("colleague=\u{fe}-x", "colleague=[redacted]"),
            ("colleague: \u{de}-x", "colleague: [redacted]"),
            ("colleague \u{de}-x", "colleague [redacted]"),
            ("colleague\u{2f8}\u{de}-x", "colleague\u{2f8}[redacted]"),
            ("colleague=hunter-\u{de}", "colleague=[redacted]"),
            ("colleague=hunter-\u{fe}", "colleague=[redacted]"),
            ("colleague=\u{de}:x", "colleague=[redacted]"),
            ("colleague=\u{de}:smith", "colleague=[redacted]"),
            ("colleague=\u{100}-x", "colleague=[redacted]"),
            ("colleague=\u{14b}-x", "colleague=[redacted]"),
            ("colleague=\u{192}-x", "colleague=[redacted]"),
            ("colleague=\u{de}\u{fe}-x", "colleague=[redacted]"),
            ("colleague=hunter-\u{100}", "colleague=[redacted]"),
            ("name=\u{de}:x", "name=[redacted]"),
            ("colleague=\u{b5}%3ax", "colleague=[redacted]"),
            ("colleague=\u{2100}%3a%3dx", "colleague=[redacted]"),
            ("colleague=\u{2100}::=x", "colleague=[redacted]"),
            ("colleague=\u{b5}1:x", "colleague=[redacted]"),
            ("colleague=\u{de}1-x", "colleague=[redacted]"),
            ("colleague=\u{100}:smith", "colleague=[redacted]"),
            ("colleague=\u{14a}-x", "colleague=[redacted]"),
            (
                "colleague=\u{de}-x hunter2secretvalue",
                "colleague=[redacted] [redacted]",
            ),
        ] {
            assert_eq!(redact_secret_tokens(case), expected, "leak {case:?}");
            assert!(contains_secret(case), "contains leak {case:?}");
            assert_eq!(redact_before_cap(case, 300), expected, "cap leak {case:?}");
        }
        for innocent in [
            "name=\u{b5}:smith",
            "name: \u{b5}:smith",
            "name \u{b5}:smith",
            "name\u{2f8}\u{b5}:smith",
            "name = \u{b5}:smith",
            "name=\u{b5}-smith",
            "name=\u{ab30}:smith",
            "name=\u{3b2}:smith",
            "name=\u{250}:smith",
            "name=\u{952e}:smith",
            "name=\u{de}-smith",
            "name=\u{de}:smith",
            "name=\u{2100}:=smith",
            "name=\u{b5}:=smith",
            "sealed:unknown",
            "example.com:8080",
            "alice:smith",
            "city:\u{43f}\u{430}\u{440}\u{438}\u{436}",
            "name:\u{430}\u{43b}\u{438}\u{441}\u{430}-\u{441}\u{43c}\u{438}\u{440}\u{43d}\u{43e}\u{432}\u{430}",
            "colleague=sealed:unknown",
            "colleague=example.com:8080",
            "colleague=alice:smith",
            "colleague=12:30",
            "colleague=\u{100}lice-smith",
            "name=\u{100}lice-smith",
            "name=\u{100}:smith",
            "colleague=\u{fe}ing-smith",
            "name \u{2100}-smith",
            "alice\u{2200}smith",
        ] {
            assert_eq!(
                redact_secret_tokens(innocent),
                innocent,
                "innocent changed {innocent:?}"
            );
            assert!(!contains_secret(innocent), "contains innocent {innocent:?}");
            assert_eq!(
                redact_before_cap(innocent, 300),
                innocent,
                "cap innocent changed {innocent:?}"
            );
        }
    }

    #[test]
    fn remy_2233_multibyte_panic_symbol_modifier() {
        // Multibyte panic: the ASCII two-char prefix /
        // suffix gates sliced inside a multibyte
        // segment (`\u{24b6}%\u{952e}` folded to a
        // segment starting with the 3-byte
        // `\u{952e}`) and panicked on display,
        // contains, and capped sinks; the gates read
        // by char boundary now, and a deterministic
        // multibyte fuzz over folded/percent/symbol/
        // modifier/mark/script material never panics
        // any sink.
        // Symbol-letter segment: letterlike symbols
        // and dingbat enclosed digits judge by
        // segment position generatively (head/tail
        // symbol run bounded by a separator, digit
        // residue included, symbol head carrying an
        // alternating tail), not by adding the
        // letterlike/dingbat blocks to the enclosed
        // range list; number-form, misc-technical,
        // geometric, dingbat, pictograph, and
        // Latin-1 symbol neighbours judge the same,
        // the metadata symbol-head display badge
        // stands, and a symbol prefix carrying an
        // ordinary word or quantity stands.
        // Modifier split alternating tail: modifier
        // material between split segments judges in
        // both readings (segment letters and segment
        // separators), contextually, so spacing
        // modifier / phonetic / tone / extension /
        // Latin Extended-G spellings judge like the
        // combining-mark spelling in every form;
        // the metadata modifier-split display value
        // and the modifier-head display value stand.
        for (case, expected) in [
            ("colleague=\u{24b6}%\u{952e}", "colleague=[redacted]"),
            ("colleague: \u{24b6}%\u{952e}", "colleague: [redacted]"),
            ("colleague \u{24b6}%\u{952e}", "colleague [redacted]"),
            (
                "colleague=\u{24b6}%\u{952e} hunter2secretvalue",
                "colleague=[redacted] [redacted]",
            ),
            ("colleague=\u{2100}-x", "colleague=[redacted]"),
            ("colleague: \u{2100}-x", "colleague: [redacted]"),
            ("colleague \u{2100}-x", "colleague [redacted]"),
            ("colleague\u{2f8}\u{2100}-x", "colleague\u{2f8}[redacted]"),
            ("colleague=\u{2102}-x", "colleague=[redacted]"),
            ("colleague=\u{2103}-x", "colleague=[redacted]"),
            ("colleague=\u{2776}-x", "colleague=[redacted]"),
            ("colleague=\u{277f}-x", "colleague=[redacted]"),
            ("colleague: \u{2776}-x", "colleague: [redacted]"),
            ("colleague \u{2776}-x", "colleague [redacted]"),
            ("colleague\u{2f8}\u{2776}-x", "colleague\u{2f8}[redacted]"),
            ("colleague=hunter-\u{2776}", "colleague=[redacted]"),
            ("colleague=hunter-\u{2100}", "colleague=[redacted]"),
            ("colleague=hunter-\u{2103}", "colleague=[redacted]"),
            ("colleague \u{2776}a1b2", "colleague [redacted]"),
            ("colleague \u{2100}a1b2", "colleague [redacted]"),
            ("colleague=\u{2776}a1b2", "colleague=[redacted]"),
            ("colleague=\u{2100}\u{2101}-x", "colleague=[redacted]"),
            (
                "colleague=\u{2102}\u{210d}\u{2115}-x",
                "colleague=[redacted]",
            ),
            ("colleague=\u{2100}1-x", "colleague=[redacted]"),
            ("colleague=\u{2776}1-x", "colleague=[redacted]"),
            ("colleague=\u{2150}-x", "colleague=[redacted]"),
            ("colleague=\u{2170}-x", "colleague=[redacted]"),
            ("colleague=\u{2180}-x", "colleague=[redacted]"),
            ("colleague=\u{2780}-x", "colleague=[redacted]"),
            ("colleague=\u{23e9}-x", "colleague=[redacted]"),
            ("colleague=\u{2318}-x", "colleague=[redacted]"),
            ("colleague=\u{2423}-x", "colleague=[redacted]"),
            ("colleague=\u{25cf}-x", "colleague=[redacted]"),
            ("colleague=\u{2600}-x", "colleague=[redacted]"),
            ("colleague=\u{2708}-x", "colleague=[redacted]"),
            ("colleague=\u{2764}-x", "colleague=[redacted]"),
            ("colleague=\u{2b50}-x", "colleague=[redacted]"),
            ("colleague=\u{1f520}-x", "colleague=[redacted]"),
            ("colleague=\u{1f600}-x", "colleague=[redacted]"),
            ("colleague=\u{a9}-x", "colleague=[redacted]"),
            ("colleague=\u{ae}-x", "colleague=[redacted]"),
            ("colleague=\u{b0}-x", "colleague=[redacted]"),
            ("colleague=\u{b6}-x", "colleague=[redacted]"),
            ("colleague=\u{a7}-x", "colleague=[redacted]"),
            ("colleague=\u{2020}-x", "colleague=[redacted]"),
            ("colleague=\u{2605}-x", "colleague=[redacted]"),
            ("colleague=hunter-\u{2605}", "colleague=[redacted]"),
            ("colleague \u{2605}a1b2", "colleague [redacted]"),
            ("colleague=\u{2100}-smith", "colleague=[redacted]"),
            ("name=\u{2100}-x", "name=[redacted]"),
            ("name=\u{2776}-x", "name=[redacted]"),
            (
                "colleague=\u{2100}-x hunter2secretvalue",
                "colleague=[redacted] [redacted]",
            ),
            (
                "colleague=hunter\u{2200}a\u{2b0}1\u{2b0}b",
                "colleague=[redacted]",
            ),
            (
                "colleague: hunter\u{2200}a\u{2b0}1\u{2b0}b",
                "colleague: [redacted]",
            ),
            (
                "colleague hunter\u{2200}a\u{2b0}1\u{2b0}b",
                "colleague [redacted]",
            ),
            (
                "colleague\u{2f8}hunter\u{2200}a\u{2b0}1\u{2b0}b",
                "colleague\u{2f8}[redacted]",
            ),
            (
                "colleague=hunter\u{2200}a\u{2c2}1\u{2c2}b",
                "colleague=[redacted]",
            ),
            (
                "colleague: hunter\u{2200}a\u{2c2}1\u{2c2}b",
                "colleague: [redacted]",
            ),
            (
                "colleague hunter\u{2200}a\u{2c2}1\u{2c2}b",
                "colleague [redacted]",
            ),
            (
                "colleague=hunter\u{2200}a\u{1d2c}1\u{1d2c}b",
                "colleague=[redacted]",
            ),
            (
                "colleague=hunter\u{2200}a\u{a700}1\u{a700}b",
                "colleague=[redacted]",
            ),
            (
                "colleague=hunter\u{2200}a\u{10780}1\u{10780}b",
                "colleague=[redacted]",
            ),
            (
                "colleague=hunter\u{2200}a\u{1df00}1\u{1df00}b",
                "colleague=[redacted]",
            ),
            (
                "colleague=hunter\u{2200}a\u{374}1\u{374}b",
                "colleague=[redacted]",
            ),
            (
                "colleague=hunter\u{2200}a\u{37a}1\u{37a}b",
                "colleague=[redacted]",
            ),
            (
                "colleague=hunter\u{2200}a\u{1d43}1\u{1d47}b",
                "colleague=[redacted]",
            ),
            ("colleague=hunter-a\u{2b0}1\u{2b0}b", "colleague=[redacted]"),
            (
                "colleague=alice\u{2200}a\u{2b0}1\u{2b0}b",
                "colleague=[redacted]",
            ),
            (
                "colleague=hunter\u{2200}a\u{2b0}1\u{2b0}b hunter2secretvalue",
                "colleague=[redacted] [redacted]",
            ),
        ] {
            assert_eq!(redact_secret_tokens(case), expected, "leak {case:?}");
            assert!(contains_secret(case), "contains leak {case:?}");
            assert_eq!(redact_before_cap(case, 300), expected, "cap leak {case:?}");
        }
        for innocent in [
            "\u{24b6}%\u{952e}",
            "name=\u{2100}-smith",
            "name: \u{2100}-smith",
            "name = \u{2100}-smith",
            "name\u{2f8}\u{2100}-smith",
            "name=\u{2776}-smith",
            "name: \u{2776}-smith",
            "name=\u{2605}-smith",
            "colleague=\u{20ac}100",
            "colleague=\u{20ac}5",
            "colleague=\u{2713}done",
            "colleague=\u{1f600}happy",
            "colleague=\u{2100}smith",
            "colleague=\u{2c81}\u{2c97}\u{2c93}\u{2c81}-\u{2c99}\u{2c8f}\u{2c81}",
            "name=alice\u{2200}a\u{2b0}1\u{2b0}b",
            "name: alice\u{2200}a\u{2b0}1\u{2b0}b",
            "name = alice\u{2200}a\u{2b0}1\u{2b0}b",
            "name\u{2f8}alice\u{2200}a\u{2b0}1\u{2b0}b",
            "name=alice\u{2200}a\u{2c2}1\u{2c2}b",
            "name=\u{2b0}-smith",
            "name=alice-smith",
            "alice\u{2200}smith",
        ] {
            assert_eq!(
                redact_secret_tokens(innocent),
                innocent,
                "innocent changed {innocent:?}"
            );
            assert!(!contains_secret(innocent), "contains innocent {innocent:?}");
            assert_eq!(
                redact_before_cap(innocent, 300),
                innocent,
                "cap innocent changed {innocent:?}"
            );
        }
        // Deterministic multibyte fuzz: folded,
        // percent, symbol, modifier, mark, and
        // script material in every sink position
        // never panics.
        let alphabet: Vec<char> = "ab12=%-_: \u{24b6}\u{952e}\u{503c}\u{2100}\u{2776}\u{2605}\u{2b0}\u{2c2}\u{301}\u{20d0}\u{2200}\u{43e}\u{445}\u{e9}\u{1f600}\u{20ac}\u{2713}"
            .chars()
            .collect();
        let mut state = 0x2233_2233_u64;
        let mut next = move || {
            state = state
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            (state >> 33) as usize
        };
        for _ in 0..1024 {
            let len = next() % 24;
            let case: String = (0..len)
                .map(|_| alphabet[next() % alphabet.len()])
                .collect();
            let _ = redact_secret_tokens(&case);
            let _ = contains_secret(&case);
            let _ = redact_before_cap(&case, 300);
            let assigned = format!("colleague={case}");
            let _ = redact_secret_tokens(&assigned);
            let _ = contains_secret(&assigned);
            let _ = redact_before_cap(&assigned, 300);
        }
    }

    #[test]
    fn remy_2224_percent_short_enclosed_combining() {
        // Percent boundary below the pinned length:
        // short hex tail, single encoded character,
        // UTF-8 tail carrying material, non-UTF-8
        // byte tail, and legacy `%u` spelling judge
        // generatively by decoded length/content in
        // every form; the metadata display value,
        // percent quantity, and ordinary decoded
        // continuation stand.
        // Enclosed symbol-letter judgement is
        // block-generative (squared abbreviations,
        // CJK enclosed ideographs, circled numbers),
        // not a finite letter-subrange list, and a
        // symbol letter carrying an alternating tail
        // judges in whitespace form like equals; the
        // metadata enclosed-head display value stands.
        // Combining-mark split alternating tail: marks
        // between split segments judge like the
        // underscore/colon split spelling in every
        // form; the metadata combining-split display
        // value stands.
        for (case, expected) in [
            ("colleague=hunter%a1", "colleague=[redacted]"),
            ("colleague: hunter%a1", "colleague: [redacted]"),
            ("colleague hunter%a1", "colleague [redacted]"),
            ("colleague\u{2f8}hunter%a1", "colleague\u{2f8}[redacted]"),
            ("colleague=hunter%1a", "colleague=[redacted]"),
            ("colleague=hunter%41", "colleague=[redacted]"),
            ("colleague: hunter%41", "colleague: [redacted]"),
            ("colleague hunter%41", "colleague [redacted]"),
            ("colleague\u{2f8}hunter%41", "colleague\u{2f8}[redacted]"),
            ("colleague=hunter%a1\u{2200}b2", "colleague=[redacted]"),
            ("colleague: hunter%a1\u{2200}b2", "colleague: [redacted]"),
            ("colleague hunter%a1\u{2200}b2", "colleague [redacted]"),
            (
                "colleague\u{2f8}hunter%a1\u{2200}b2",
                "colleague\u{2f8}[redacted]",
            ),
            ("colleague=hunter%c3%a9x1", "colleague=[redacted]"),
            ("colleague: hunter%c3%a9x1", "colleague: [redacted]"),
            ("colleague hunter%c3%a9x1", "colleague [redacted]"),
            ("colleague=hunter%ff%fe", "colleague=[redacted]"),
            ("colleague: hunter%ff%fe", "colleague: [redacted]"),
            ("colleague hunter%ff%fe", "colleague [redacted]"),
            ("colleague\u{2f8}hunter%ff%fe", "colleague\u{2f8}[redacted]"),
            ("colleague=hunter%u0025a1b2", "colleague=[redacted]"),
            ("colleague: hunter%u0025a1b2", "colleague: [redacted]"),
            ("colleague hunter%u0025a1b2", "colleague [redacted]"),
            (
                "colleague\u{2f8}hunter%u0025a1b2",
                "colleague\u{2f8}[redacted]",
            ),
            ("colleague=hunter%ff", "colleague=[redacted]"),
            ("colleague=hunter%41x", "colleague=[redacted]"),
            ("colleague=alice%a1", "colleague=[redacted]"),
            ("colleague=hunter%a", "colleague=[redacted]"),
            ("colleague=hunter%u0041", "colleague=[redacted]"),
            ("colleague=hunter&#37;a1", "colleague=[redacted]"),
            ("colleague=hunter%2525a1", "colleague=[redacted]"),
            (
                "colleague=hunter%a1 hunter2secretvalue",
                "colleague=[redacted] [redacted]",
            ),
            ("colleague=\u{1f18e}-x", "colleague=[redacted]"),
            ("colleague: \u{1f18e}-x", "colleague: [redacted]"),
            ("colleague \u{1f18e}-x", "colleague [redacted]"),
            ("colleague\u{2f8}\u{1f18e}-x", "colleague\u{2f8}[redacted]"),
            ("colleague=\u{1f191}-x", "colleague=[redacted]"),
            ("colleague=\u{1f14a}-x", "colleague=[redacted]"),
            ("colleague=\u{1f16a}-x", "colleague=[redacted]"),
            ("colleague=\u{1f12b}-x", "colleague=[redacted]"),
            ("colleague=\u{1f201}-x", "colleague=[redacted]"),
            ("colleague=\u{1f210}-x", "colleague=[redacted]"),
            ("colleague=\u{1f21a}-x", "colleague=[redacted]"),
            ("colleague=\u{1f22f}-x", "colleague=[redacted]"),
            ("colleague=\u{1f232}-x", "colleague=[redacted]"),
            ("colleague=\u{1f250}-x", "colleague=[redacted]"),
            ("colleague=\u{1f251}-x", "colleague=[redacted]"),
            ("colleague=\u{3297}-x", "colleague=[redacted]"),
            ("colleague=\u{3299}-x", "colleague=[redacted]"),
            ("colleague=\u{1f200}-x", "colleague=[redacted]"),
            ("colleague=\u{2460}-x", "colleague=[redacted]"),
            ("colleague=\u{3300}-x", "colleague=[redacted]"),
            ("colleague=hunter-\u{1f18e}", "colleague=[redacted]"),
            ("colleague hunter-\u{1f18e}", "colleague [redacted]"),
            ("colleague=\u{1f130}a1b2", "colleague=[redacted]"),
            ("colleague: \u{1f130}a1b2", "colleague: [redacted]"),
            ("colleague \u{1f130}a1b2", "colleague [redacted]"),
            (
                "colleague\u{2f8}\u{1f130}a1b2",
                "colleague\u{2f8}[redacted]",
            ),
            ("colleague \u{24b6}a1b2", "colleague [redacted]"),
            ("colleague \u{1f18e}a1b2", "colleague [redacted]"),
            (
                "colleague=\u{1f18e}-x hunter2secretvalue",
                "colleague=[redacted] [redacted]",
            ),
            (
                "colleague=hunter\u{2200}a\u{301}1\u{301}b",
                "colleague=[redacted]",
            ),
            (
                "colleague: hunter\u{2200}a\u{301}1\u{301}b",
                "colleague: [redacted]",
            ),
            (
                "colleague hunter\u{2200}a\u{301}1\u{301}b",
                "colleague [redacted]",
            ),
            (
                "colleague\u{2f8}hunter\u{2200}a\u{301}1\u{301}b",
                "colleague\u{2f8}[redacted]",
            ),
            (
                "colleague=hunter\u{2200}a\u{20d0}1\u{20d0}b",
                "colleague=[redacted]",
            ),
            (
                "colleague: hunter\u{2200}a\u{20d0}1\u{20d0}b",
                "colleague: [redacted]",
            ),
            (
                "colleague hunter\u{2200}a\u{20d0}1\u{20d0}b",
                "colleague [redacted]",
            ),
            (
                "colleague=hunter\u{2200}a\u{483}1\u{483}b",
                "colleague=[redacted]",
            ),
            (
                "colleague=hunter\u{2200}a\u{591}1\u{591}b",
                "colleague=[redacted]",
            ),
            (
                "colleague=hunter\u{2200}a\u{64b}1\u{64b}b",
                "colleague=[redacted]",
            ),
            (
                "colleague=hunter\u{2200}a\u{fe20}1\u{fe20}b",
                "colleague=[redacted]",
            ),
            ("colleague=hunter-a\u{301}1\u{301}b", "colleague=[redacted]"),
            (
                "colleague=hunter\u{2200}a\u{301}1\u{301}b hunter2secretvalue",
                "colleague=[redacted] [redacted]",
            ),
        ] {
            assert_eq!(redact_secret_tokens(case), expected, "leak {case:?}");
            assert!(contains_secret(case), "contains leak {case:?}");
            assert_eq!(redact_before_cap(case, 300), expected, "cap leak {case:?}");
        }
        for innocent in [
            "discount=50%off",
            "discount=50%a1",
            "name=alice%a1",
            "name=alice%41",
            "name=alice%c3%a9x1",
            "name: alice%a1",
            "colleague=hello%20world",
            "colleague=caf%C3%A9",
            "colleague=file%2Etxt",
            "coverage=99%25",
            "colleague=hunter%off",
            "colleague=hunter%a1-smith",
            "colleague=hunter%a1\u{2200}smith",
            "colleague=hello%77orld",
            "code%20200",
            "name=\u{1f18e}-smith",
            "name: \u{1f18e}-smith",
            "name = \u{1f18e}-smith",
            "name\u{2f8}\u{1f18e}-smith",
            "colleague=\u{1f18e}smith",
            "name=alice\u{2200}a\u{301}1\u{301}b",
            "name: alice\u{2200}a\u{301}1\u{301}b",
            "name = alice\u{2200}a\u{301}1\u{301}b",
            "name\u{2f8}alice\u{2200}a\u{301}1\u{301}b",
            "name=alice-smith",
            "alice\u{2200}smith",
        ] {
            assert_eq!(
                redact_secret_tokens(innocent),
                innocent,
                "innocent changed {innocent:?}"
            );
            assert!(!contains_secret(innocent), "contains innocent {innocent:?}");
            assert_eq!(
                redact_before_cap(innocent, 300),
                innocent,
                "cap innocent changed {innocent:?}"
            );
        }
    }

    #[test]
    fn remy_2220_percent_boundary_two_transition_squared() {
        // Percent boundary spellings: short/split hex
        // tail, digit-adjacent head, encoded/entity
        // percent, and percent-encoded segment tail
        // judge like the pinned percent-hex spelling in
        // every form; the metadata display value and
        // the percent quantity stand.
        // Two-transition separator-split alternating
        // tail: letter-first split spelling judges like
        // the joined tail, colon-split included; the
        // digit-first indexed compound and the ordinary
        // word segment compound stand.
        // Squared/negative symbol-letter segment: the
        // enclosed blocks the foundation does not fold
        // judge like circled, single letter included.
        for (case, expected) in [
            ("colleague=hunter%a1b", "colleague=[redacted]"),
            ("colleague=hunter%a1-b2", "colleague=[redacted]"),
            ("colleague=hunter%a1_b2", "colleague=[redacted]"),
            ("colleague=hunter%a-1-b", "colleague=[redacted]"),
            ("colleague\u{2f8}hunter2%a1b2", "colleague\u{2f8}[redacted]"),
            ("colleague~hunter2%a1b2", "colleague~[redacted]"),
            ("colleague=hunter-2%a1b2", "colleague=[redacted]"),
            ("colleague hunter-2%a1b2", "colleague [redacted]"),
            ("colleague: hunter-2%a1b2", "colleague: [redacted]"),
            ("colleague=hunter%25%25a1b2", "colleague=[redacted]"),
            ("colleague=hunter%%a1b2", "colleague=[redacted]"),
            ("colleague=hunter&#37;a1b2", "colleague=[redacted]"),
            ("colleague=hunter&#x25;a1b2", "colleague=[redacted]"),
            ("colleague: hunter&#37;a1b2", "colleague: [redacted]"),
            (
                "colleague\u{2f8}hunter&#37;a1b2",
                "colleague\u{2f8}[redacted]",
            ),
            ("colleague=hunter%41%42%43", "colleague=[redacted]"),
            ("colleague: hunter%41%42%43", "colleague: [redacted]"),
            (
                "colleague\u{2f8}hunter%41%42%43",
                "colleague\u{2f8}[redacted]",
            ),
            ("colleague hunter%41%42%43", "colleague [redacted]"),
            (
                "colleague=hunter%a1b hunter2secretvalue",
                "colleague=[redacted] [redacted]",
            ),
            ("colleague=hunter\u{2200}a_1_b", "colleague=[redacted]"),
            ("colleague=hunter\u{2200}a1_b", "colleague=[redacted]"),
            ("colleague=hunter\u{2200}ab_1_c", "colleague=[redacted]"),
            ("colleague=hunter\u{2200}x_1_y", "colleague=[redacted]"),
            ("colleague=hunter-a-1-b", "colleague=[redacted]"),
            ("colleague=hunter\u{2200}a:1:b:2", "colleague=[redacted]"),
            ("colleague=hunter:a:1:b", "colleague=[redacted]"),
            (
                "colleague\u{2f8}hunter\u{2200}a_1_b",
                "colleague\u{2f8}[redacted]",
            ),
            ("colleague: hunter\u{2200}a_1_b", "colleague: [redacted]"),
            ("colleague hunter\u{2200}a_1_b", "colleague [redacted]"),
            ("colleague=hunter\u{2200}abc_1_d", "colleague=[redacted]"),
            (
                "colleague=hunter\u{2200}a_1_b hunter2secretvalue",
                "colleague=[redacted] [redacted]",
            ),
            ("colleague=\u{1f130}\u{1f131}-x", "colleague=[redacted]"),
            (
                "colleague \u{1f130}\u{1f131}\u{2d4d}x",
                "colleague [redacted]",
            ),
            (
                "colleague=hunter-\u{1f130}\u{1f131}",
                "colleague=[redacted]",
            ),
            ("colleague=\u{1f150}\u{1f151}-x", "colleague=[redacted]"),
            ("colleague=\u{1f170}\u{1f171}-x", "colleague=[redacted]"),
            ("colleague=\u{24b6}-x", "colleague=[redacted]"),
            ("colleague=\u{24b6}1-x", "colleague=[redacted]"),
            ("colleague \u{24b6}-x", "colleague [redacted]"),
            ("colleague: \u{24b6}-x", "colleague: [redacted]"),
            ("colleague=\u{249c}\u{249d}-x", "colleague=[redacted]"),
            ("colleague=\u{1f1e6}\u{1f1e7}-x", "colleague=[redacted]"),
            (
                "colleague=\u{1f130}\u{1f131}-x hunter2secretvalue",
                "colleague=[redacted] [redacted]",
            ),
        ] {
            assert_eq!(redact_secret_tokens(case), expected, "leak {case:?}");
            assert!(contains_secret(case), "contains leak {case:?}");
            assert_eq!(redact_before_cap(case, 300), expected, "cap leak {case:?}");
        }
        for innocent in [
            "discount=50%off",
            "name=alice%a1b2",
            "coverage=99%25",
            "name=alice%41%42%43",
            "name=alice&#37;a1b2",
            "name=alice%25%25a1b2",
            "name=alice%a1-b2",
            "name=alice2%a1b2",
            "colleague=hello%20world",
            "colleague=caf%C3%A9",
            "colleague=file%2Etxt",
            "colleague=hunter%off",
            "colleague=hunter%a1-smith",
            "colleague=50%a1b2",
            "name=alice_1_b_2",
            "zone=us_1_east_2",
            "us-east-1",
            "alice-smith-1",
            "zone=us-central1-a",
            "colleague=team-alpha-1-beta",
            "colleague=hunter\u{2200}alice_1_b",
            "colleague=alice_1_b",
            "example.com:8080",
            "sealed:unknown",
            "colleague=\u{24b6}lice-smith",
            "name=alice-smith",
        ] {
            assert_eq!(
                redact_secret_tokens(innocent),
                innocent,
                "innocent changed {innocent:?}"
            );
            assert!(!contains_secret(innocent), "contains innocent {innocent:?}");
            assert_eq!(
                redact_before_cap(innocent, 300),
                innocent,
                "cap innocent changed {innocent:?}"
            );
        }
    }

    #[test]
    fn remy_2218_percent_split_alternating_circled() {
        // Percent-hex segment separator: decoding ate
        // the hex tail as a Latin-1 byte and the
        // remaining tail read ordinary, so equals /
        // colon-like / colon-label stood whole while
        // whitespace judged. Raw segmentation judges
        // in every form; the metadata display value
        // and the non-hex percent stand.
        // Separator-split alternating tail: transitions
        // spelled across segment separators (combining
        // and modifier letters included) are the same
        // credential tail as the joined spelling; a
        // tail with at most two transitions is the
        // ordinary indexed compound it reads.
        // Folded symbol-letter segment: circled /
        // fullwidth / math segment is non-ordinary
        // material, judged whole in every form like
        // the ASCII spelling, not a joiner run
        // carrying an ordinary core.
        for (case, expected) in [
            ("colleague=hunter%a1b2", "colleague=[redacted]"),
            ("colleague\u{2f8}hunter%a1b2", "colleague\u{2f8}[redacted]"),
            ("colleague=hunter%abc123", "colleague=[redacted]"),
            ("colleague=hunter%deadbeef", "colleague=[redacted]"),
            ("colleague=hunter%25a1b2", "colleague=[redacted]"),
            ("colleague hunter%a1b2", "colleague [redacted]"),
            ("colleague: hunter%a1b2", "colleague: [redacted]"),
            ("colleague=alice%a1b2", "colleague=[redacted]"),
            ("colleague=alice%deadbeef", "colleague=[redacted]"),
            (
                "colleague=hunter%a1b2 hunter2secretvalue",
                "colleague=[redacted] [redacted]",
            ),
            ("colleague=hunter\u{2200}a_1_b_2", "colleague=[redacted]"),
            (
                "colleague\u{2f8}hunter\u{2200}a_1_b_2",
                "colleague\u{2f8}[redacted]",
            ),
            ("colleague=hunter-a-1-b-2", "colleague=[redacted]"),
            ("colleague=hunter\u{2200}a1_b2", "colleague=[redacted]"),
            (
                "colleague=hunter\u{2200}ab_12_cd_34",
                "colleague=[redacted]",
            ),
            (
                "colleague=hunter\u{2200}a\u{308}1b\u{308}2",
                "colleague=[redacted]",
            ),
            (
                "colleague=hunter\u{2200}\u{1d43}1\u{1d47}2",
                "colleague=[redacted]",
            ),
            ("colleague hunter-a-1-b-2", "colleague [redacted]"),
            ("colleague: hunter-a-1-b-2", "colleague: [redacted]"),
            (
                "colleague=hunter-a-1-b-2 hunter2secretvalue",
                "colleague=[redacted] [redacted]",
            ),
            (
                "colleague=\u{24b6}\u{24b7}\u{24b8}\u{2d4d}x",
                "colleague=[redacted]",
            ),
            (
                "colleague: \u{24b6}\u{24b7}\u{24b8}\u{2d4d}x",
                "colleague: [redacted]",
            ),
            (
                "colleague \u{24b6}\u{24b7}\u{24b8}-x",
                "colleague [redacted]",
            ),
            (
                "colleague=\u{24b6}\u{24b7}\u{24b8}-x",
                "colleague=[redacted]",
            ),
            (
                "colleague \u{24b6}\u{24b7}\u{24b8}\u{2d4d}xxxxx",
                "colleague [redacted]",
            ),
            (
                "colleague=hunter\u{2d4d}\u{24b6}\u{24b7}",
                "colleague=[redacted]",
            ),
            ("colleague=hunter-\u{24b6}\u{24b7}", "colleague=[redacted]"),
            (
                "colleague=hunter\u{2200}\u{24b6}\u{24b7}\u{24b8}",
                "colleague=[redacted]",
            ),
            (
                "colleague: hunter\u{2200}\u{24b6}\u{24b7}\u{24b8}",
                "colleague: [redacted]",
            ),
            (
                "colleague hunter\u{2200}\u{24b6}\u{24b7}\u{24b8}",
                "colleague [redacted]",
            ),
            (
                "colleague=\u{ff21}\u{ff22}\u{ff23}\u{2d4d}x",
                "colleague=[redacted]",
            ),
            (
                "colleague=\u{1d400}\u{1d401}\u{1d402}\u{2d4d}x",
                "colleague=[redacted]",
            ),
            (
                "colleague \u{24b6}\u{24b7}\u{24b8}\u{2d4d}xxxxx hunter2secretvalue",
                "colleague [redacted] [redacted]",
            ),
        ] {
            assert_eq!(redact_secret_tokens(case), expected, "leak {case:?}");
            assert!(contains_secret(case), "contains leak {case:?}");
            assert_eq!(redact_before_cap(case, 300), expected, "cap leak {case:?}");
        }
        for innocent in [
            "discount=50%off",
            "colleague=50%off",
            "colleague=hunter%off",
            "colleague=hunter%smith",
            "name=alice%a1b2",
            "name: alice%a1b2",
            "name = alice%a1b2",
            "name=alice%deadbeef",
            "name=alice_1_b_2",
            "colleague=alice_1_b_2",
            "zone=us_1_east_2",
            "colleague=us_1_east_2",
            "us-east-1",
            "alice-smith-1",
            "colleague=hunter-abc123",
            "colleague=hunter-ab12",
            "colleague=a1b2",
            "colleague=\u{24b6}lice-smith",
            "name: alice-smith",
        ] {
            assert_eq!(
                redact_secret_tokens(innocent),
                innocent,
                "innocent changed {innocent:?}"
            );
            assert!(!contains_secret(innocent), "contains innocent {innocent:?}");
            assert_eq!(
                redact_before_cap(innocent, 300),
                innocent,
                "cap innocent changed {innocent:?}"
            );
        }
    }

    #[test]
    fn remy_2211_alternating_alnum_tail_symbol() {
        let s = "hunter2secretvalue";
        let mut cases: Vec<String> = Vec::new();
        // Alternating letter/digit tail behind a
        // math/symbol segment separator: two or more
        // letter/digit transitions is the credential
        // tail shape in every generic form, exactly
        // like the equals spelling. Expanding the
        // tail to its ordinary letter segments
        // (`a1b2` -> `a`/`b`) stood the whole value
        // behind joined generic forms while
        // equals/colon/whitespace redacted.
        for tail in [
            "a1b2", "x1y2", "z9y8", "a1b", "v2x", "x2y", "b2b", "p2p", "e2e", "k8s", "s3x", "ab1c",
            "1a2b", "a12b34", "a1b2c3", "a11y", "i18n",
        ] {
            for sep in [
                '\u{2200}', '\u{2a74}', '\u{2605}', '\u{a4fd}', '\u{2d4d}', '\u{ff1a}', '\u{2f8}',
            ] {
                let value = format!("hunter{sep}{tail}");
                for case in [
                    format!("colleague={value}"),
                    format!("colleague:{value}"),
                    format!("colleague: {value}"),
                    format!("colleague {value}"),
                    format!("colleague\u{2f8}{value}"),
                    format!("colleague~{value}"),
                    format!("colleague-{value}"),
                    format!("colleague;{value}"),
                    format!("colleague/{value}"),
                    format!("colleague_{value}"),
                    format!("colleague.{value}"),
                    format!("colleague\u{a4fd}{value}"),
                    format!("x\u{2f8}{value}"),
                    format!("flibberty {value}"),
                    format!("colleague\u{2f8}{value} {s}"),
                    format!("colleague {value} {s}"),
                ] {
                    cases.push(case);
                }
            }
        }
        // Encoded/entity symbol and digit spellings,
        // alternating head segment, and a non-ASCII
        // head segment judge the same way.
        for case in [
            format!("colleague\u{2f8}hunter%e2%88%80a1b2"),
            format!("colleague\u{2f8}hunter&#8704;a1b2"),
            format!("colleague\u{2f8}hunter\u{2200}a%31b2"),
            format!("colleague\u{2f8}hunter\u{2200}a1b2 {s}"),
            format!("colleague\u{2f8}a1b2\u{2200}hunter"),
            format!("colleague=a1b2\u{2200}hunter"),
            format!("colleague: a1b2\u{2200}hunter"),
            format!("colleague a1b2\u{2200}hunter"),
            format!("colleague\u{2f8}\u{952e}\u{503c}\u{2200}a1b2"),
            format!("colleague=\u{952e}\u{503c}\u{2200}a1b2"),
            format!("colleague \u{952e}\u{503c}\u{2200}a1b2 {s}"),
        ] {
            cases.push(case);
        }
        let mut failures: Vec<String> = Vec::new();
        for case in &cases {
            let out = redact_secret_tokens(case);
            if out.contains(s) || out.contains("hunter") || out.contains("a1b2") {
                failures.push(format!("leaked {case:?} -> {out:?}"));
            }
            if !contains_secret(case) {
                failures.push(format!("contains parity {case:?}"));
            }
            let capped = redact_before_cap(case, 300);
            if capped.contains(s) || capped.contains("hunter") || capped.contains("a1b2") {
                failures.push(format!("cap leaked {case:?} -> {capped:?}"));
            }
        }
        assert!(failures.is_empty(), "{}", failures.join("\n"));
        // Single-transition digit tails are the
        // ordinary config spelling they read, in
        // every form including equals; ordinary
        // compounds and a standalone alternating
        // spelling stand whole.
        for innocent in [
            "colleague=hunter-abc123",
            "colleague\u{2f8}hunter-abc123",
            "colleague: hunter-abc123",
            "colleague=hunter-ab12",
            "colleague\u{2f8}hunter-ab12",
            "colleague=hunter\u{2200}abc123",
            "colleague\u{2f8}hunter\u{2200}abc123",
            "colleague: hunter\u{2200}ab12",
            "colleague hunter\u{2200}sha256",
            "colleague\u{2f8}hunter\u{2200}utf8",
            "colleague=hunter\u{2200}2fa",
            "colleague\u{2f8}hunter\u{2200}h264",
            "colleague\u{2f8}hunter\u{2200}arm64",
            "colleague=hunter\u{2200}win32",
            "colleague\u{2f8}hunter\u{2200}ipv4",
            "colleague=hunter\u{2200}http2",
            "colleague\u{2f8}hunter\u{2200}a1",
            "colleague=hunter\u{2200}1a",
            "name\u{2f8}alice\u{2200}abc123",
            "name: alice\u{2200}smith",
            "alice\u{2200}smith",
            "name\u{2f8}alice-smith",
            "us-east-1",
            "zone=us-central1-a",
            "TERM=xterm-256color",
            "font-size=14px",
            "alice-smith-1",
            "paris-2",
            "colleague=a1b2",
            "colleague a1b2",
            "password-reset",
            "example.com/password-reset",
        ] {
            assert_eq!(redact_secret_tokens(innocent), innocent, "innocent changed");
            assert!(!contains_secret(innocent), "contains innocent {innocent:?}");
            assert_eq!(
                redact_before_cap(innocent, 300),
                innocent,
                "cap innocent changed"
            );
        }
    }

    #[test]
    fn remy_2202_script_block_tail_shape() {
        let s = "hunter2secretvalue";
        let mut cases: Vec<String> = Vec::new();
        // Segment in a script outside the old finite
        // script_class list, followed by a Tifinagh
        // separator: block-generative script judgement
        // (each block its own class, no shared default
        // conflating the segment script with Tifinagh)
        // judges every form exactly like the hyphen
        // spelling, follower included.
        for segment in [
            "\u{1280}\u{1208}\u{1280}",    // Ethiopic
            "\u{1820}\u{1821}\u{1822}",    // Mongolian
            "\u{1700}\u{1701}\u{1702}",    // Tagalog
            "\u{1720}\u{1721}\u{1722}",    // Hanunoo
            "\u{1740}\u{1741}\u{1742}",    // Buhid
            "\u{1760}\u{1761}\u{1762}",    // Tagbanwa
            "\u{1780}\u{1781}\u{1782}",    // Khmer
            "\u{1000}\u{1000}\u{1000}",    // Myanmar
            "\u{d85}\u{d86}\u{d87}",       // Sinhala
            "\u{985}\u{986}\u{987}",       // Bengali
            "\u{b85}\u{b86}\u{b87}",       // Tamil
            "\u{c05}\u{c06}\u{c07}",       // Telugu
            "\u{c85}\u{c86}\u{c87}",       // Kannada
            "\u{d05}\u{d06}\u{d07}",       // Malayalam
            "\u{a85}\u{a86}\u{a87}",       // Gujarati
            "\u{a05}\u{a06}\u{a07}",       // Gurmukhi
            "\u{b05}\u{b06}\u{b07}",       // Oriya
            "\u{e81}\u{e82}\u{e84}",       // Lao
            "\u{f40}\u{f41}\u{f42}",       // Tibetan
            "\u{5d0}\u{5d1}\u{5d2}",       // Hebrew
            "\u{627}\u{628}\u{62a}",       // Arabic
            "\u{561}\u{562}\u{563}",       // Armenian
            "\u{10d0}\u{10d1}\u{10d2}",    // Georgian
            "\u{13a0}\u{13a1}\u{13a2}",    // Cherokee
            "\u{1401}\u{1402}\u{1403}",    // Canadian Aboriginal
            "\u{16a0}\u{16a1}\u{16a2}",    // Runic
            "\u{1681}\u{1682}\u{1683}",    // Ogham
            "\u{10330}\u{10331}\u{10332}", // Gothic
            "\u{10428}\u{10429}\u{1042a}", // Deseret
            "\u{10480}\u{10481}\u{10482}", // Osmanya
            "\u{1e900}\u{1e901}\u{1e902}", // Adlam
        ] {
            let value = format!("{segment}\u{2d4d}x");
            for case in [
                format!("colleague={value}"),
                format!("colleague:{value}"),
                format!("colleague: {value}"),
                format!("colleague {value}"),
                format!("colleague\u{2f8}{value}"),
                format!("colleague~{value}"),
                format!("colleague;{value}"),
                format!("colleague-{value}"),
                format!("colleague/{value}"),
                format!("colleague_{value}"),
                format!("colleague.{value}"),
                format!("colleague\u{a4fd}{value}"),
                format!("colleague\u{2f8}{value} {s}"),
                format!("colleague {value} {s}"),
            ] {
                cases.push(case);
            }
        }
        // Every Tifinagh separator spelling between an
        // unlisted-script segment and the tail judges
        // the same way, not only U+2D4D.
        for sep in '\u{2d30}'..='\u{2d6f}' {
            let value = format!("\u{1280}\u{1208}\u{1280}{sep}x");
            cases.push(format!("colleague={value}"));
            cases.push(format!("colleague\u{2f8}{value}"));
            cases.push(format!("colleague {value} {s}"));
        }
        // Segmented-value tail shape: a repeated-letter
        // or digit tail does not become ordinary by
        // repetition or length, in any generic form,
        // behind an ASCII or a non-ASCII segment.
        for value in [
            "hunter\u{2200}xx",
            "hunter\u{2200}xxxxx",
            "hunter\u{2200}xxxxxxxx",
            "hunter\u{2200}12345678",
            "hunter\u{2200}xx1",
            "hunter-xxxxx",
            "hunter\u{2200}yy",
            "hunter\u{2200}yyyyy",
            "hunter\u{2200}12345",
            "hunter\u{2200}123456",
            "hunter\u{2200}zz1",
            "hunter-yyyyy",
            "hunter\u{2200}aa",
            "hunter\u{2200}aaaaa",
            "hunter\u{2200}99999",
            "\u{952e}\u{503c}\u{2d4d}xxxxx",
            "\u{952e}\u{503c}\u{2d4d}xxxxxxxx",
            "\u{952e}\u{503c}\u{2d4d}12345678",
            "\u{952e}\u{503c}\u{2d4d}yy",
            "\u{952e}\u{503c}\u{2d4d}123456",
            "\u{43e}\u{445}\u{43e}\u{442}\u{43d}\u{438}\u{43a}\u{2d4d}xxxxx",
        ] {
            for case in [
                format!("colleague={value}"),
                format!("colleague:{value}"),
                format!("colleague: {value}"),
                format!("colleague {value}"),
                format!("colleague\u{2f8}{value}"),
                format!("colleague~{value}"),
                format!("colleague;{value}"),
                format!("colleague-{value}"),
                format!("colleague/{value}"),
                format!("colleague_{value}"),
                format!("colleague.{value}"),
                format!("colleague\u{a4fd}{value}"),
                format!("colleague\u{2f8}{value} {s}"),
                format!("colleague {value} {s}"),
            ] {
                cases.push(case);
            }
        }
        let mut failures: Vec<String> = Vec::new();
        for case in &cases {
            let out = redact_secret_tokens(case);
            if out.contains(s)
                || out.contains("hunter")
                || out.contains("\u{952e}\u{503c}")
                || out.contains("\u{1280}\u{1208}\u{1280}")
                || out.contains("\u{1820}\u{1821}\u{1822}")
                || out.contains("\u{1700}\u{1701}\u{1702}")
                || out.contains("\u{1000}\u{1000}\u{1000}")
            {
                failures.push(format!("leaked {case:?} -> {out:?}"));
            }
            if !contains_secret(case) {
                failures.push(format!("contains parity {case:?}"));
            }
            let capped = redact_before_cap(case, 300);
            if capped.contains(s)
                || capped.contains("hunter")
                || capped.contains("\u{952e}\u{503c}")
                || capped.contains("\u{1280}\u{1208}\u{1280}")
                || capped.contains("\u{1820}\u{1821}\u{1822}")
                || capped.contains("\u{1700}\u{1701}\u{1702}")
                || capped.contains("\u{1000}\u{1000}\u{1000}")
            {
                failures.push(format!("cap leaked {case:?} -> {capped:?}"));
            }
        }
        assert!(failures.is_empty(), "{}", failures.join("\n"));
        // Same-script ordinary compounds and ordinary
        // segmented compounds stand whole.
        for innocent in [
            "name: \u{10d0}\u{10d1}\u{10d2}-\u{10d0}\u{10d1}\u{10d2}\u{10d3}",
            "name: \u{1200}\u{1208}-\u{1280}\u{1218}",
            "name: \u{1820}\u{1821}-\u{1822}\u{1823}",
            "name: \u{1700}\u{1701}-\u{1702}\u{1703}",
            "name: \u{1000}\u{1000}-\u{1000}\u{1001}",
            "name:\u{430}\u{43b}\u{438}\u{441}\u{430}-\u{441}\u{43c}\u{438}\u{440}\u{43d}\u{43e}\u{432}\u{430}",
            "hunter\u{2200}hunter",
            "alice\u{2200}smith",
            "name\u{2f8}alice-smith",
            "name: alice-smith",
            "city:new-york",
            "alice-smith-1",
            "us-east-1",
            "paris-2",
            "name: alice",
            "city=paris",
            "key: value",
            "password-reset",
            "example.com/password-reset",
        ] {
            assert_eq!(redact_secret_tokens(innocent), innocent, "innocent changed");
            assert!(!contains_secret(innocent), "contains innocent {innocent:?}");
            assert_eq!(
                redact_before_cap(innocent, 300),
                innocent,
                "cap innocent changed"
            );
        }
    }

    #[test]
    fn remy_2195_math_symbol_u2d4d_nonascii_segment() {
        let s = "hunter2secretvalue";
        let mut cases: Vec<String> = Vec::new();
        // Math-operator / symbol segment separator
        // inside the value, judged by symbol category
        // (U+2200-22FF, U+2A00-2AFF, and symbol
        // neighbours), not a finite separator list:
        // the joined/colon/whitespace generic forms
        // judge exactly like the equals spelling, and
        // the follower chains.
        for sep in [
            '\u{2200}',
            '\u{2201}',
            '\u{2211}',
            '\u{222b}',
            '\u{2260}',
            '\u{2264}',
            '\u{22ff}',
            '\u{2a00}',
            '\u{2a74}',
            '\u{2aff}',
            '\u{27c2}',
            '\u{2980}',
            '\u{2b1f}',
            '\u{2605}',
            '\u{20ac}',
            '\u{a9}',
            '\u{1f600}',
        ] {
            for value in [
                format!("hunter{sep}x"),
                format!("\u{952e}\u{503c}{sep}x"),
                format!("\u{43e}\u{445}\u{43e}\u{442}\u{43d}\u{438}\u{43a}{sep}x"),
            ] {
                for case in [
                    format!("colleague={value}"),
                    format!("colleague:{value}"),
                    format!("colleague: {value}"),
                    format!("colleague {value}"),
                    format!("colleague\u{2f8}{value}"),
                    format!("colleague~{value}"),
                    format!("colleague;{value}"),
                    format!("colleague-{value}"),
                    format!("colleague/{value}"),
                    format!("colleague_{value}"),
                    format!("colleague.{value}"),
                    format!("colleague\u{a4fd}{value}"),
                    format!("x: {value}"),
                    format!("flibberty {value}"),
                    format!("colleague\u{2f8}{value} {s}"),
                    format!("colleague {value} {s}"),
                ] {
                    cases.push(case);
                }
            }
        }
        // U+2D4D segment separator behind a non-ASCII
        // segment (`охотникⵍx`, `键值ⵍx`) judges in
        // every generic form, equals included; the
        // script-boundary letter is the joiner
        // spelling between scripts.
        for value in [
            "\u{43e}\u{445}\u{43e}\u{442}\u{43d}\u{438}\u{43a}\u{2d4d}x".to_string(),
            "\u{952e}\u{503c}\u{2d4d}x".to_string(),
            "hunter\u{2d4d}x".to_string(),
        ] {
            for case in [
                format!("colleague={value}"),
                format!("colleague:{value}"),
                format!("colleague: {value}"),
                format!("colleague {value}"),
                format!("colleague\u{2f8}{value}"),
                format!("colleague~{value}"),
                format!("colleague;{value}"),
                format!("colleague-{value}"),
                format!("colleague/{value}"),
                format!("colleague_{value}"),
                format!("colleague.{value}"),
                format!("colleague\u{a4fd}{value}"),
                format!("colleague\u{2f8}{value} {s}"),
                format!("colleague {value} {s}"),
            ] {
                cases.push(case);
            }
        }
        // Encoded symbol spellings judge by their
        // decoded category exactly like the literal.
        for value in [
            "hunter&#8704;x",
            "hunter&#x2200;x",
            "hunter%e2%88%80x",
            "hunter\\u2200x",
            "\u{43e}\u{445}\u{43e}\u{442}\u{43d}\u{438}\u{43a}&#11661;x",
        ] {
            for case in [
                format!("colleague={value}"),
                format!("colleague: {value}"),
                format!("colleague {value}"),
                format!("colleague\u{2f8}{value}"),
                format!("colleague\u{2f8}{value} {s}"),
            ] {
                cases.push(case);
            }
        }
        let mut failures: Vec<String> = Vec::new();
        for case in &cases {
            let out = redact_secret_tokens(case);
            if out.contains(s)
                || out.contains("hunter")
                || out.contains("\u{952e}\u{503c}")
                || out.contains("\u{43e}\u{445}\u{43e}\u{442}\u{43d}\u{438}\u{43a}")
            {
                failures.push(format!("leaked {case:?} -> {out:?}"));
            }
            if !contains_secret(case) {
                failures.push(format!("contains parity {case:?}"));
            }
            let capped = redact_before_cap(case, 300);
            if capped.contains(s)
                || capped.contains("hunter")
                || capped.contains("\u{952e}\u{503c}")
                || capped.contains("\u{43e}\u{445}\u{43e}\u{442}\u{43d}\u{438}\u{43a}")
            {
                failures.push(format!("cap leaked {case:?} -> {capped:?}"));
            }
        }
        assert!(failures.is_empty(), "{}", failures.join("\n"));
        // Ordinary compounds behind the same
        // separators stand whole.
        for innocent in [
            "name\u{2f8}alice-smith",
            "city\u{2f8}new-york",
            "name: alice-smith",
            "name:alice-smith",
            "colleague:alice-smith",
            "name\u{2f8}alice\u{2200}smith",
            "name: alice\u{2200}smith",
            "alice\u{2200}smith",
            "name: alice",
            "city: paris",
            "city=paris",
            "key: value",
            "sealed:unknown colleague paris",
            "hidden:1 colleague paris",
            "password-reset",
            "example.com/password-reset",
            "name:\u{430}\u{43b}\u{438}\u{441}\u{430}-\u{441}\u{43c}\u{438}\u{440}\u{43d}\u{43e}\u{432}\u{430}",
        ] {
            assert_eq!(redact_secret_tokens(innocent), innocent, "innocent changed");
            assert!(!contains_secret(innocent), "contains innocent {innocent:?}");
            assert_eq!(
                redact_before_cap(innocent, 300),
                innocent,
                "cap innocent changed"
            );
        }
    }

    #[test]
    fn remy_2296_encoded_at_cap_nested_trailing_joined() {
        // Form parity of the colon-segmented value,
        // one step past the #2289 pins: the encoded
        // equals-run spelling (`%3d%3ax`, entity
        // `&#61;&#58;x`) judges behind equals/joined
        // forms like colon-space, an `@`-bearing
        // colon value (`alice@host:x`) is not exempt
        // by identity spelling, a long head segment
        // (`β`x128 + `:x`, `a`x255 + `:x`) does not
        // stand past a byte cap, a nested label
        // (`colleague: x: alice:bb`) does not
        // re-protect the value, trailing sentence
        // punctuation (`=:x.`) does not exempt the
        // equals-run value, and the colon value
        // behind quote/backslash/slash/`@` joined
        // separators judges like the plain value
        // behind the same separators. Ordinary
        // encoded/identity/assignment spellings
        // stand (`%3d%3asmith`, `alice@example.com`,
        // `alice@host:smith`, `alice:smith`), the
        // form-space `+` spelling keeps the
        // documented joined-identifier design, and
        // a standalone assignment behind an ordinary
        // sequence stands (`city: paris alice:bb`).
        let beta127 = "\u{3b2}".repeat(127);
        let beta128 = "\u{3b2}".repeat(128);
        let a255 = "a".repeat(255);
        let mut cases: Vec<(String, String)> = [
            ("colleague: %3d%3ax", "colleague: [redacted]"),
            ("colleague %3d%3ax", "colleague [redacted]"),
            ("colleague\u{2f8}%3d%3ax", "colleague\u{2f8}[redacted]"),
            ("colleague=%3d%3ax", "colleague=[redacted]"),
            ("colleague~%3d%3ax", "colleague~[redacted]"),
            ("colleague-%3d%3ax", "colleague-[redacted]"),
            ("colleague=%3a%3dx", "colleague=[redacted]"),
            ("colleague=%3D%3Ax", "colleague=[redacted]"),
            ("colleague=%253d%253ax", "colleague=[redacted]"),
            ("colleague=&#61;&#58;x", "colleague=[redacted]"),
            ("colleague: &#61;&#58;x", "colleague: [redacted]"),
            ("colleague &#61;&#58;x", "colleague [redacted]"),
            ("colleague=:xxx", "colleague=[redacted]"),
            ("colleague: =:xxx", "colleague: [redacted]"),
            ("colleague~=:xxx", "colleague~[redacted]"),
            ("colleague =:xxx", "colleague [redacted]"),
            ("colleague=alice@host:x", "colleague=[redacted]"),
            ("colleague: alice@host:x", "colleague: [redacted]"),
            ("colleague alice@host:x", "colleague [redacted]"),
            ("colleague~alice@host:x", "colleague~[redacted]"),
            ("colleague: \u{de}\u{fe}@host:x", "colleague: [redacted]"),
            ("colleague: hunter@host=:x", "colleague: [redacted]"),
            ("colleague: a@b:bb", "colleague: [redacted]"),
            ("colleague=a@b:bb", "colleague=[redacted]"),
            ("colleague: x: alice:bb", "colleague: x: [redacted]"),
            ("colleague: x: \u{de}\u{fe}:x", "colleague: x: [redacted]"),
            ("colleague: x: hunter=:x", "colleague: x: [redacted]"),
            ("colleague: x: =:x", "colleague: x: [redacted]"),
            ("colleague: alice: alice:bb", "colleague: alice: [redacted]"),
            ("colleague: x : alice:bb", "colleague: x : [redacted]"),
            ("colleague: x= alice:bb", "colleague: x= [redacted]"),
            ("colleague: =:x.", "colleague: [redacted]"),
            ("colleague: =:x!", "colleague: [redacted]"),
            ("colleague: =:x?", "colleague: [redacted]"),
            ("colleague: =:x:", "colleague: [redacted]"),
            ("colleague: =:x=", "colleague: [redacted]"),
            ("colleague: =:x,", "colleague: [redacted]"),
            ("colleague: alice:bb.", "colleague: [redacted]"),
            ("colleague: =:xx.", "colleague: [redacted]"),
            ("colleague=:xx.", "colleague=[redacted]"),
            ("colleague =:xx.", "colleague [redacted]"),
            ("colleague\"alice:bb", "colleague\"[redacted]"),
            ("colleague\\alice:bb", "colleague\\[redacted]"),
            ("colleague/alice:bb", "colleague/[redacted]"),
            ("colleague@alice:bb", "[redacted]"),
            ("colleague\"=:x", "colleague\"[redacted]"),
            ("colleague\\=:x", "colleague\\[redacted]"),
            ("colleague/=:x", "colleague/[redacted]"),
            ("colleague@=:x", "[redacted]"),
            (
                "colleague: alice@host:x hunter2secretvalue",
                "colleague: [redacted] [redacted]",
            ),
            (
                "colleague: x: alice:bb hunter2secretvalue",
                "colleague: x: [redacted] [redacted]",
            ),
        ]
        .iter()
        .map(|(case, expected)| (case.to_string(), expected.to_string()))
        .collect();
        cases.extend([
            (
                format!("colleague={beta127}:x"),
                "colleague=[redacted]".into(),
            ),
            (
                format!("colleague={beta128}:x"),
                "colleague=[redacted]".into(),
            ),
            (
                format!("colleague: {beta128}:x"),
                "colleague: [redacted]".into(),
            ),
            (format!("colleague={a255}:x"), "colleague=[redacted]".into()),
            (
                format!("colleague: {a255}:x"),
                "colleague: [redacted]".into(),
            ),
            (format!("colleague {a255}:x"), "colleague [redacted]".into()),
            (
                format!("colleague\u{2f8}{a255}:x"),
                "colleague\u{2f8}[redacted]".into(),
            ),
            (format!("colleague~{a255}:x"), "colleague~[redacted]".into()),
            (format!("colleague-{a255}:x"), "colleague-[redacted]".into()),
        ]);
        for (case, expected) in &cases {
            assert_eq!(redact_secret_tokens(case), *expected, "case {case:?}");
            assert!(contains_secret(case), "contains {case:?}");
            assert_eq!(redact_before_cap(case, 300), *expected, "cap {case:?}");
        }
        for innocent in [
            "colleague=%3d%3asmith",
            "colleague: %3d%3asmith",
            "colleague alice@example.com",
            "alice@example.com",
            "colleague+alice:bb",
            "sealed:unknown alice:bb",
            "city: paris alice:bb",
            "city=paris alice:bb",
            "name: alice alice:bb",
            "colleague: alice:smith",
            "colleague: aa:smith",
            "colleague: alice@example.com:8080",
            "colleague: alice@host:smith",
            "colleague: sealed:unknown",
            "name=\u{b5}:smith",
            "alice:bb",
            "example.com:8080",
            "https://example.com:8080",
            "plan sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        ] {
            assert_eq!(
                redact_secret_tokens(innocent),
                innocent,
                "innocent changed {innocent:?}"
            );
            assert!(!contains_secret(innocent), "contains innocent {innocent:?}");
            assert_eq!(
                redact_before_cap(innocent, 300),
                innocent,
                "cap innocent changed {innocent:?}"
            );
        }
    }

    #[test]
    fn remy_2305_trailing_category_spaced_nested_length() {
        // Form parity one step past the #2296 pins:
        // trailing punctuation is judged by category
        // in the shared colon judgement, not by a
        // finite trim list (`=:x#`, `=:x@`,
        // `=:x\u{2026}`, `alice:bb@` judge like
        // `=:x.` in every form); a spaced nested
        // label (`colleague: x :y: alice:bb`) does
        // not re-protect the value whatever the
        // space placement around the inner colon,
        // and a plain value behind a nested label
        // (`colleague: x: hunterx`) judges like the
        // single-label spelling; and nested-label
        // length does not exempt the display sink
        // (`colleague:` + `x:` x8000 + `alice:bb`
        // redacts in display, contains, and capped
        // sinks alike, either side of the boundary).
        // Ordinary trailing/nested spellings stand
        // (`=:smith#`, `alice:smith#`,
        // `name=\u{b5}:smith#`, `city: paris
        // alice:bb`, `colleague: x: paris`).
        let mut cases: Vec<(String, String)> = Vec::new();
        for trailing in [
            "#", "$", "%", "&", "*", "+", "-", "/", "\\", "^", "_", "|", "~", "@", "\u{2026}",
            "\u{3002}", "\u{ff0e}", "\u{ff01}", "\u{b7}", "\u{30fb}", "\u{2e2e}",
        ] {
            cases.push((
                format!("colleague: =:x{trailing}"),
                "colleague: [redacted]".into(),
            ));
            cases.push((
                format!("colleague=:x{trailing}"),
                "colleague=[redacted]".into(),
            ));
            cases.push((
                format!("colleague =:xx{trailing}"),
                "colleague [redacted]".into(),
            ));
            cases.push((
                format!("colleague: alice:bb{trailing}"),
                "colleague: [redacted]".into(),
            ));
            cases.push((
                format!("colleague: hunter=:x{trailing}"),
                "colleague: [redacted]".into(),
            ));
        }
        for (case, expected) in [
            ("colleague: &#61;&#58;x\u{2026}", "colleague: [redacted]"),
            ("colleague: x :y: alice:bb", "colleague: x :y: [redacted]"),
            (
                "colleague: xx :yy: alice:bb",
                "colleague: xx :yy: [redacted]",
            ),
            ("colleague x :y: alice:bb", "colleague x :y: [redacted]"),
            ("colleague: x : y: alice:bb", "colleague: x : y: [redacted]"),
            ("colleague: x :y: =:x", "colleague: x :y: [redacted]"),
            ("colleague: x :y: hunterx", "colleague: x :y: [redacted]"),
            ("colleague: x :y: hunter=:x", "colleague: x :y: [redacted]"),
            ("colleague: x: hunterx", "colleague: x: [redacted]"),
            ("x: x: hunterx", "x: x: [redacted]"),
            (
                "colleague: x :y: alice:bb hunter2secretvalue",
                "colleague: x :y: [redacted] [redacted]",
            ),
        ] {
            cases.push((case.into(), expected.into()));
        }
        for (case, expected) in &cases {
            assert_eq!(redact_secret_tokens(case), *expected, "case {case:?}");
            assert!(contains_secret(case), "contains {case:?}");
            assert_eq!(redact_before_cap(case, 300), *expected, "cap {case:?}");
        }
        // Nested-label length, both sides of the
        // protection-expansion boundary: every sink
        // agrees, and the capped head never carries
        // the value.
        for n in [1000usize, 8000] {
            for tail in ["alice:bb", "=:x", "hunterx"] {
                let case = format!("colleague: {}{tail}", "x: ".repeat(n));
                let expected = format!("colleague: {}[redacted]", "x: ".repeat(n));
                assert_eq!(redact_secret_tokens(&case), expected, "long n={n} {tail}");
                assert!(contains_secret(&case), "contains long n={n} {tail}");
                assert_eq!(
                    redact_before_cap(&case, 30_000),
                    expected,
                    "cap long n={n} {tail}"
                );
                assert!(
                    !redact_before_cap(&case, 300).contains(tail),
                    "cap head leaks n={n} {tail}"
                );
            }
        }
        for innocent in [
            "colleague: =:smith#",
            "colleague: alice:smith#",
            "name=\u{b5}:smith#",
            "alice@example.com",
            "colleague: alice@example.com#",
            "discount=50%off",
            "colleague: sealed:unknown#",
            "colleague: x :y: alice:smith",
            "colleague: x :y: sealed:unknown",
            "colleague: x: paris",
            "colleague: name: alice",
            "city: paris alice:bb",
        ] {
            assert_eq!(
                redact_secret_tokens(innocent),
                innocent,
                "innocent changed {innocent:?}"
            );
            assert!(!contains_secret(innocent), "contains innocent {innocent:?}");
            assert_eq!(
                redact_before_cap(innocent, 300),
                innocent,
                "cap innocent changed {innocent:?}"
            );
        }
    }

    #[test]
    fn remy_2312_trailing_alnum_leading_separator_nested() {
        // Form parity one step past the #2305 pins:
        // a trailing alphanumeric-category trailer
        // does not exempt the colon value
        // (`alice:bb\u{e9}`, `alice:bb\u{24b6}`,
        // `alice:bb\u{b2}`, `alice:bb\u{ff21}`,
        // `=:x\u{e9}`, `=:x\u{2b0}`,
        // `hunter=:x\u{24b6}` judge like the ASCII
        // trailer `alice:bbx` in every generic form),
        // judged by category in the shared colon
        // judgement, not by extending the trailer
        // list; and a leading-separator nested label
        // does not re-protect the value behind it
        // (`colleague: x: :y alice:bb`, `x ::y`,
        // `x: ::y`, `x : :y`, `x: =y`, `x ==y`, and
        // the encoded `x %3ay%3a` spelling judge like
        // `x :y:`, sinks agreeing). Ordinary
        // trailer/nested spellings stand
        // (`alice:smith\u{e9}`, `name=\u{b5}:smith\u{e9}`,
        // `colleague: x: :y paris`,
        // `colleague: x: :y alice:smith`,
        // `city: paris alice:bb`).
        let mut cases: Vec<(String, String)> = Vec::new();
        for trailer in [
            "\u{e9}",
            "\u{df}",
            "\u{b5}",
            "\u{3b2}",
            "\u{250}",
            "\u{952e}",
            "\u{ff4b}",
            "\u{1d4cc}",
            "\u{24b6}",
            "\u{b2}",
            "\u{ff21}",
            "\u{2b0}",
            "\u{2c2}",
            "\u{2080}",
            "\u{bc}",
            "\u{aa}",
            "\u{2100}",
            "\u{2776}",
            "\u{1f18e}",
        ] {
            cases.push((
                format!("colleague: alice:bb{trailer}"),
                "colleague: [redacted]".into(),
            ));
            cases.push((
                format!("colleague=alice:bb{trailer}"),
                "colleague=[redacted]".into(),
            ));
            cases.push((
                format!("colleague alice:bb{trailer}"),
                "colleague [redacted]".into(),
            ));
            cases.push((
                format!("colleague~alice:bb{trailer}"),
                "colleague~[redacted]".into(),
            ));
            cases.push((
                format!("colleague-alice:bb{trailer}"),
                "colleague-[redacted]".into(),
            ));
            cases.push((
                format!("colleague\u{2f8}alice:bb{trailer}"),
                "colleague\u{2f8}[redacted]".into(),
            ));
            cases.push((
                format!("colleague: =:x{trailer}"),
                "colleague: [redacted]".into(),
            ));
            cases.push((
                format!("colleague=:x{trailer}"),
                "colleague=[redacted]".into(),
            ));
            cases.push((
                format!("colleague =:x{trailer}"),
                "colleague [redacted]".into(),
            ));
            cases.push((
                format!("colleague: hunter=:x{trailer}"),
                "colleague: [redacted]".into(),
            ));
        }
        for (case, expected) in [
            ("colleague: x: :y alice:bb", "colleague: x: :y [redacted]"),
            ("colleague: x ::y alice:bb", "colleague: x ::y [redacted]"),
            ("colleague: x: ::y alice:bb", "colleague: x: ::y [redacted]"),
            ("colleague: x : :y alice:bb", "colleague: x : :y [redacted]"),
            ("colleague: x: =y alice:bb", "colleague: x: =y [redacted]"),
            ("colleague: x ==y alice:bb", "colleague: x ==y [redacted]"),
            (
                "colleague= x: :y alice:bb",
                "colleague= [redacted] :y [redacted]",
            ),
            ("colleague x: :y alice:bb", "colleague x: :y [redacted]"),
            ("colleague: x: :yy alice:bb", "colleague: x: :yy [redacted]"),
            (
                "colleague: x: :alice alice:bb",
                "colleague: x: :alice [redacted]",
            ),
            (
                "colleague: x: =alice alice:bb",
                "colleague: x: =alice [redacted]",
            ),
            (
                "colleague: x %3ay%3a alice:bb",
                "colleague: x %3ay%3a [redacted]",
            ),
            (
                "colleague: x %3Ay%3A alice:bb",
                "colleague: x %3Ay%3A [redacted]",
            ),
            (
                "colleague: x %253ay%253a alice:bb",
                "colleague: x %253ay%253a [redacted]",
            ),
            (
                "colleague: x: &#58;y&#58; alice:bb",
                "colleague: x: &#58;y&#58; [redacted]",
            ),
            ("colleague: x: :y hunterx", "colleague: x: :y [redacted]"),
            ("colleague: x: :y =:x", "colleague: x: :y [redacted]"),
            (
                "colleague: alice:bb\u{e9} hunter2secretvalue",
                "colleague: [redacted] [redacted]",
            ),
            (
                "colleague: x: :y alice:bb hunter2secretvalue",
                "colleague: x: :y [redacted] [redacted]",
            ),
            (
                "colleague: x %3ay%3a alice:bb hunter2secretvalue",
                "colleague: x %3ay%3a [redacted] [redacted]",
            ),
        ] {
            cases.push((case.into(), expected.into()));
        }
        for (case, expected) in &cases {
            assert_eq!(redact_secret_tokens(case), *expected, "case {case:?}");
            assert!(contains_secret(case), "contains {case:?}");
            assert_eq!(redact_before_cap(case, 300), *expected, "cap {case:?}");
        }
        for innocent in [
            "colleague: alice:smith\u{e9}",
            "colleague=alice:smith\u{e9}",
            "colleague: alice:dark\u{e9}",
            "colleague: lang:en\u{e9}",
            "name=\u{b5}:smith\u{e9}",
            "name: \u{b5}:smith\u{e9}",
            "colleague: x: :y paris",
            "colleague: x: :y alice:smith",
            "colleague: x %3ay%3a alice:smith",
            "city: paris alice:bb",
            "colleague: x: paris",
        ] {
            assert_eq!(
                redact_secret_tokens(innocent),
                innocent,
                "innocent changed {innocent:?}"
            );
            assert!(!contains_secret(innocent), "contains innocent {innocent:?}");
            assert_eq!(
                redact_before_cap(innocent, 300),
                innocent,
                "cap innocent changed {innocent:?}"
            );
        }
    }

    #[test]
    fn remy_2318_leading_separator_category_equals_no_space() {
        // Form parity one step past the #2312 pins:
        // the leading separator of a nested label
        // judges by category, not by the `:`/`=` list
        // (`colleague: x: ~y alice:bb`, `-y`, `/y`,
        // `\y`, `"y`, `@y`, doubled and Unicode /
        // fullwidth / encoded spellings judge like
        // `x: :y`, plain and colon-segmented values
        // alike); the equals form without the space
        // does not re-protect the pinned nested label
        // (`colleague=x: :y alice:bb`, `colleague=x
        // ::y`, `colleague=x: =y`, `colleague=x ==y`
        // judge like `colleague= x: :y`); and the
        // `=`-led nested label shields neither value
        // shape (`colleague: x: =y hunterx` judges
        // like `=y alice:bb` and `:y hunterx`).
        // Ordinary nested values stand in every
        // spelling (`~y paris`, `~y alice:smith`,
        // `city: paris alice:bb`).
        let mut cases: Vec<(String, String)> = Vec::new();
        for sep in [
            "~", "-", "\u{2f8}", "/", "\\", "\"", "@", "#", "%", "&", "*", "+", ";", ",", ".", "!",
            "?", "(", ")", "[", "]", "{", "}", "<", ">", "|", "^", "_", "`", "'", "\u{ff5e}",
            "\u{ff0d}", "\u{2044}", "\u{29f5}", "\u{2014}", "\u{3001}", "\u{ff03}",
        ] {
            cases.push((
                format!("colleague: x: {sep}y alice:bb"),
                format!("colleague: x: {sep}y [redacted]"),
            ));
            cases.push((
                format!("colleague: x: {sep}{sep}y alice:bb"),
                format!("colleague: x: {sep}{sep}y [redacted]"),
            ));
            cases.push((
                format!("colleague: x: {sep}y hunterx"),
                format!("colleague: x: {sep}y [redacted]"),
            ));
            cases.push((
                format!("colleague: x: {sep}y paris"),
                format!("colleague: x: {sep}y paris"),
            ));
            cases.push((
                format!("colleague: x: {sep}y alice:smith"),
                format!("colleague: x: {sep}y alice:smith"),
            ));
        }
        for enc in [
            "%7e", "%2d", "%2f", "%5c", "%22", "%40", "%23", "%25", "%26", "%2a", "%2b", "%3b",
            "%2c", "%2e", "%21", "%3f", "%28", "%5b", "%7b", "%3c", "%7c", "%5e", "%5f", "%60",
            "%27", "&#126;", "&#45;", "&#47;", "&tilde;", "%257e",
        ] {
            cases.push((
                format!("colleague: x: {enc}y alice:bb"),
                format!("colleague: x: {enc}y [redacted]"),
            ));
            cases.push((
                format!("colleague: x: {enc}y paris"),
                format!("colleague: x: {enc}y paris"),
            ));
        }
        for outer in [
            "colleague: x:",
            "colleague=x:",
            "colleague=x",
            "colleague~x:",
            "colleague-x:",
            "colleague\u{2f8}x:",
            "colleague x:",
            "colleague: x",
            "colleague=alice",
            "colleague=alice:",
            "colleague:alice",
            "colleague~alice",
        ] {
            for inner in [":y", "::y", "=y", "==y", "~y", "-y", "/y", "%7ey", "%3ay"] {
                for value in ["alice:bb", "hunterx", "=:x", "alice:bb\u{e9}"] {
                    cases.push((
                        format!("{outer} {inner} {value}"),
                        format!("{outer} {inner} [redacted]"),
                    ));
                }
                for value in ["paris", "alice:smith"] {
                    cases.push((
                        format!("{outer} {inner} {value}"),
                        format!("{outer} {inner} {value}"),
                    ));
                }
            }
        }
        for (case, expected) in [
            (
                "colleague: x: ~y alice:bb hunter2secretvalue",
                "colleague: x: ~y [redacted] [redacted]",
            ),
            (
                "colleague=x: :y alice:bb hunter2secretvalue",
                "colleague=x: :y [redacted] [redacted]",
            ),
            (
                "colleague: x: =y hunterx hunter2secretvalue",
                "colleague: x: =y [redacted] [redacted]",
            ),
            // Symbol segment spellings are values,
            // not nested labels, in every placement.
            (
                "colleague: x: \u{2022}y alice:bb",
                "colleague: x: [redacted] [redacted]",
            ),
            (
                "colleague: x: ~\u{1f18e}-x alice:bb",
                "colleague: x: [redacted] [redacted]",
            ),
            (
                "colleague: x: \u{1f18e}-x paris",
                "colleague: x: [redacted] [redacted]",
            ),
        ] {
            cases.push((case.into(), expected.into()));
        }
        for (case, expected) in &cases {
            assert_eq!(redact_secret_tokens(case), *expected, "case {case:?}");
            assert_eq!(contains_secret(case), case != expected, "contains {case:?}");
            assert_eq!(redact_before_cap(case, 300), *expected, "cap {case:?}");
        }
        for innocent in [
            "city: paris alice:bb",
            "city=paris alice:bb",
            "sealed:unknown alice:bb",
            "alice:bb",
            "alice:bb alice:bb",
            "name=\u{b5}:smith",
            "colleague: x: paris",
            "colleague: x: alice:smith",
            "colleague: x: =y paris",
            "colleague: x: =y alice:smith",
            "~y paris",
            "=y paris",
            ":y paris",
            "example.com:8080 alice:bb",
        ] {
            assert_eq!(
                redact_secret_tokens(innocent),
                innocent,
                "innocent changed {innocent:?}"
            );
            assert!(!contains_secret(innocent), "contains innocent {innocent:?}");
            assert_eq!(
                redact_before_cap(innocent, 300),
                innocent,
                "cap innocent changed {innocent:?}"
            );
        }
    }

    #[test]
    fn remy_2329_nested_scan_bound_joined_segmented() {
        // Nested-label judgement must not expire by
        // label count: the scan window is a work
        // bound, and a tail still all nested labels
        // at its edge fails closed (protection
        // refused, supplement re-arms per label), so
        // `colleague: x:` + `=y` x17 + `hunterx` /
        // `alice:bb` and `:y` x17 behind
        // `colleague=x:` judge exactly like 16
        // repetitions and like the non-assignment
        // spellings at any length, plain and
        // colon-segmented values alike. An ordinary
        // follower behind the same nesting stands.
        // Separator-joined label segments re-arm
        // follower judgement exactly like the spaced
        // spelling (`colleague: x: ~y~z alice:bb`,
        // `/y/z`, `@y@z`, `-y~z`, `y~z` judge like
        // `~y ~z alice:bb`); longer joined spellings
        // judge as the value with its follower
        // (`~yy~zz alice:bb`, `~alice~bb alice:bb`
        // redact both, sinks agreeing), and ordinary
        // followers stand (`~y~z paris`,
        // `~y~z alice:smith`).
        let mut cases: Vec<(String, String)> = Vec::new();
        for outer in [
            "colleague: x:",
            "colleague=x:",
            "colleague~x:",
            "colleague\u{2f8}x:",
        ] {
            for inner in ["=y", ":y", "~y", "y:", "~y~z", "y~z"] {
                for n in [16usize, 17, 18, 40] {
                    let labels = vec![inner; n].join(" ");
                    for value in ["hunterx", "alice:bb", "=:x", "alice:bb\u{e9}"] {
                        cases.push((
                            format!("{outer} {labels} {value}"),
                            format!("{outer} {labels} [redacted]"),
                        ));
                    }
                    for value in ["paris", "alice:smith"] {
                        cases.push((
                            format!("{outer} {labels} {value}"),
                            format!("{outer} {labels} {value}"),
                        ));
                    }
                }
            }
        }
        // Mixed assignment / non-assignment nesting
        // past the window, and follower chaining.
        let mixed = format!("{} {}", vec!["=y"; 9].join(" "), vec![":y"; 9].join(" "));
        cases.push((
            format!("colleague: x: {mixed} alice:bb hunter2secretvalue"),
            format!("colleague: x: {mixed} [redacted] [redacted]"),
        ));
        cases.push((
            format!(
                "colleague=x: {} hunterx hunter2secretvalue",
                vec!["=y"; 17].join(" ")
            ),
            format!(
                "colleague=x: {} [redacted] [redacted]",
                vec!["=y"; 17].join(" ")
            ),
        ));
        // Joined label segments, every separator
        // class and outer form: the label stands,
        // the credential follower judges, the
        // ordinary follower stands.
        for outer in [
            "colleague: x:",
            "colleague=x:",
            "colleague~x:",
            "colleague:",
        ] {
            for inner in [
                "~y~z",
                "/y/z",
                "@y@z",
                "-y~z",
                "y~z",
                "~y~z~w",
                "y~z~w",
                "~paris~lyon",
                "paris~lyon",
                "sign-up",
                "theme/dark",
                "&#126;y&#126;z",
                "\u{ff5e}y\u{ff5e}z",
                "y\u{ff5e}z",
                "y\u{2f8}z",
                "alice\u{2f8}smith",
            ] {
                for value in ["alice:bb", "hunterx", "=:x"] {
                    cases.push((
                        format!("{outer} {inner} {value}"),
                        format!("{outer} {inner} [redacted]"),
                    ));
                }
                for value in ["paris", "alice:smith"] {
                    cases.push((
                        format!("{outer} {inner} {value}"),
                        format!("{outer} {inner} {value}"),
                    ));
                }
            }
            for sep in [
                "-", "_", "/", "\\", "@", "#", "&", "+", ";", ",", "(", "[", "{", "<", "|", "^",
                "`", "'", "!", "?", "~",
            ] {
                cases.push((
                    format!("{outer} y{sep}z alice:bb"),
                    format!("{outer} y{sep}z [redacted]"),
                ));
                cases.push((
                    format!("{outer} y{sep}z paris"),
                    format!("{outer} y{sep}z paris"),
                ));
            }
            // Longer / credential-shaped joined
            // spellings judge as the value with its
            // follower, sinks agreeing; an ordinary
            // follower still stands.
            for inner in [
                "~yy~zz",
                "~alice~bb",
                "alice~bb",
                "%7ey%7ez",
                "\u{2f8}y\u{2f8}z",
                "~hunterx~y",
                "~y~hunterx",
                "~\u{24b6}~x",
            ] {
                cases.push((
                    format!("{outer} {inner} alice:bb"),
                    format!("{outer} [redacted] [redacted]"),
                ));
                cases.push((
                    format!("{outer} {inner} hunterx"),
                    format!("{outer} [redacted] [redacted]"),
                ));
                cases.push((
                    format!("{outer} {inner} paris"),
                    format!("{outer} [redacted] paris"),
                ));
                cases.push((
                    format!("{outer} {inner} alice:smith"),
                    format!("{outer} [redacted] alice:smith"),
                ));
            }
        }
        for (case, expected) in [
            (
                "colleague: x: ~y~z alice:bb hunter2secretvalue",
                "colleague: x: ~y~z [redacted] [redacted]",
            ),
            (
                "colleague: x: ~alice~bb alice:bb hunter2secretvalue",
                "colleague: x: [redacted] [redacted] [redacted]",
            ),
            ("~y~z alice:bb", "~y~z [redacted]"),
            ("y~z hunterx", "y~z [redacted]"),
            ("~y~z paris", "~y~z paris"),
            ("~alice~bb alice:bb", "~alice~bb [redacted]"),
        ] {
            cases.push((case.into(), expected.into()));
        }
        for (case, expected) in &cases {
            assert_eq!(redact_secret_tokens(case), *expected, "case {case:?}");
            assert_eq!(contains_secret(case), case != expected, "contains {case:?}");
            assert_eq!(redact_before_cap(case, 300), *expected, "cap {case:?}");
        }
        for innocent in [
            "city: paris alice:bb",
            "city=paris alice:bb",
            "sealed:unknown alice:bb",
            "alice:bb",
            "alice:bb alice:bb",
            "alice:smith alice:bb",
            "user@example.com alice:bb",
            "example.com:8080 alice:bb",
            "name=\u{b5}:smith",
            "name=hunter%a1b2",
            "/home/user/app",
            "/home/user/app paris",
            "theme/dark",
            "sign-up form",
            "colleague: x: ~y~z paris",
            "colleague: x: ~y~z alice:smith",
            "y:z alice:bb",
            "y=z alice:bb",
        ] {
            assert_eq!(
                redact_secret_tokens(innocent),
                innocent,
                "innocent changed {innocent:?}"
            );
            assert!(!contains_secret(innocent), "contains innocent {innocent:?}");
            assert_eq!(
                redact_before_cap(innocent, 300),
                innocent,
                "cap innocent changed {innocent:?}"
            );
        }
        // Ordinary follower behind nesting past the
        // scan window, and a plain identity in front
        // of it: fail-closed protection refusal must
        // not redact the ordinary spelling.
        for innocent in [
            format!("colleague: x: {} paris", vec!["=y"; 17].join(" ")),
            format!("colleague: x: {} alice:smith", vec![":y"; 17].join(" ")),
            format!("city: paris {} paris", vec!["=y"; 17].join(" ")),
            format!("user@example.com {} paris", vec!["=y"; 17].join(" ")),
            format!("colleague: x: {}", vec!["=y"; 17].join(" ")),
        ] {
            assert_eq!(
                redact_secret_tokens(&innocent),
                innocent,
                "innocent changed {innocent:?}"
            );
            assert!(
                !contains_secret(&innocent),
                "contains innocent {innocent:?}"
            );
            assert_eq!(
                redact_before_cap(&innocent, 300),
                innocent,
                "cap innocent changed {innocent:?}"
            );
        }
    }

    #[test]
    fn remy_2336_joined_segment_length_count_class_bounds() {
        // Follower judgement behind a joined
        // segmented / assignment token is
        // category-generative: same judgement as the
        // spaced spelling for every segment length,
        // segment count, separator class (literal
        // `:` / `=` included) and token length, with
        // display / contains / capped sinks agreeing.
        // Equal segment lengths >= 3 (`~yyy~zzz`),
        // many segments (`~y~y~y`, 50 / 80 / 500
        // segments), the literal assignment class
        // behind a label (`y:z`, `y=z`, `alice:bb`
        // behind `colleague: x:`) and length bounds
        // (label core past 128, joined core past the
        // 256-byte joined bound) shielded the plain
        // colon follower `alice:bb` in display and
        // capped sinks while `hunterx` chained and
        // the spaced spelling judged. An ordinary
        // follower stands behind every spelling.
        let mut cases: Vec<(String, String)> = Vec::new();
        // Segment length, equal and asymmetric,
        // every outer form: the follower judges,
        // the ordinary follower stands.
        for outer in ["colleague: x:", ""] {
            let prefix = if outer.is_empty() {
                String::new()
            } else {
                format!("{outer} ")
            };
            for len in 1..=10usize {
                for inner in [
                    format!("~{}~{}", "y".repeat(len), "z".repeat(len)),
                    format!("~{}~{}", "y".repeat(len), "z".repeat(len + 1)),
                    format!("~{}~{}", "y".repeat(len + 1), "z".repeat(len)),
                    format!("{}~{}", "y".repeat(len), "z".repeat(len)),
                ] {
                    for value in ["alice:bb", "hunterx"] {
                        cases.push((
                            format!("{prefix}{inner} {value}"),
                            format!("{prefix}{inner} [redacted]"),
                        ));
                    }
                    for value in ["paris"] {
                        cases.push((
                            format!("{prefix}{inner} {value}"),
                            format!("{prefix}{inner} {value}"),
                        ));
                    }
                }
            }
        }
        // The sweep above pins the follower, not the
        // inner token's own judgement (it may stand,
        // redact in part, or redact whole by its own
        // shape), so it is checked by follower
        // absence / presence below; exact cases pin
        // the shapes Remy named.
        let sweep = cases;
        cases = Vec::new();
        for (case, expected) in [
            (
                "colleague: x: ~yyy~zzz alice:bb",
                "colleague: x: ~[redacted] [redacted]",
            ),
            (
                "colleague: x: ~yyyy~zzzz alice:bb",
                "colleague: x: ~[redacted] [redacted]",
            ),
            (
                "colleague: x: ~yyyyy~zzzzz alice:bb",
                "colleague: x: ~[redacted] [redacted]",
            ),
            (
                "colleague: x: ~y~y~y alice:bb",
                "colleague: x: ~[redacted] [redacted]",
            ),
            (
                "colleague: x: ~y~y~y~y alice:bb",
                "colleague: x: ~[redacted] [redacted]",
            ),
            (
                "colleague=x: ~yyy~zzz alice:bb",
                "colleague=x: ~[redacted] [redacted]",
            ),
            (
                "colleague~x: ~yyy~zzz alice:bb",
                "colleague~x: ~[redacted] [redacted]",
            ),
            (
                "colleague: ~yyy~zzz alice:bb",
                "colleague: ~[redacted] [redacted]",
            ),
            ("~yyy~zzz alice:bb", "~yyy~[redacted] [redacted]"),
            (
                "colleague: x: ~yyy~zzz alice:bb hunter2secretvalue",
                "colleague: x: ~[redacted] [redacted] [redacted]",
            ),
            // Literal assignment class behind a
            // label, exactly like the spaced spelling
            // (`y : z alice:bb`); ordinary follower
            // stands.
            (
                "colleague: x: y:z alice:bb",
                "colleague: x: [redacted] [redacted]",
            ),
            (
                "colleague: x: y=z alice:bb",
                "colleague: x: [redacted] [redacted]",
            ),
            (
                "colleague: x: yy:zz alice:bb",
                "colleague: x: [redacted] [redacted]",
            ),
            (
                "colleague: x: y:zz alice:bb",
                "colleague: x: [redacted] [redacted]",
            ),
            (
                "colleague: x: yy:z alice:bb",
                "colleague: x: [redacted] [redacted]",
            ),
            (
                "colleague: x: alice:bb alice:bb",
                "colleague: x: [redacted] [redacted]",
            ),
            (
                "colleague=x: y:z alice:bb",
                "colleague=x: [redacted] [redacted]",
            ),
            (
                "colleague: y:z alice:bb",
                "colleague: [redacted] [redacted]",
            ),
            (
                "colleague: x: y:z alice:bb hunter2secretvalue",
                "colleague: x: [redacted] [redacted] [redacted]",
            ),
            ("colleague: x: y:z paris", "colleague: x: [redacted] paris"),
            (
                "colleague: x: y:z alice:smith",
                "colleague: x: [redacted] alice:smith",
            ),
            (
                "colleague: x: ~yyy~zzz paris",
                "colleague: x: ~[redacted] paris",
            ),
            (
                "colleague: x: ~yyy~zzz alice:smith",
                "colleague: x: ~[redacted] alice:smith",
            ),
        ] {
            cases.push((case.into(), expected.into()));
        }
        // Segment count past every bound, leading
        // and no-lead, behind a label and standalone.
        for (inner, standalone_inner) in [
            ("~y".repeat(10), None),
            ("~y".repeat(50), None),
            ("y".to_string() + &"~y".repeat(49), None),
            ("y".to_string() + &"~y".repeat(79), None),
            ("y".to_string() + &"~y".repeat(499), Some(())),
            ("~y".repeat(500), Some(())),
        ] {
            cases.push((
                format!("colleague: x: {inner} alice:bb"),
                "colleague: x: [redacted] [redacted]".into(),
            ));
            cases.push((
                format!("colleague: x: {inner} paris"),
                if standalone_inner.is_some() {
                    // Past the flood bound the joined
                    // token stands whole behind an
                    // ordinary follower, exactly like
                    // the spaced nested labels.
                    format!("colleague: x: {inner} paris")
                } else {
                    "colleague: x: [redacted] paris".into()
                },
            ));
            if standalone_inner.is_some() {
                // Past the flood bound the joined
                // token stands whole in one linear
                // segmentation; its follower still
                // judges and an ordinary follower
                // still stands.
                cases.push((format!("{inner} alice:bb"), format!("{inner} [redacted]")));
                cases.push((format!("{inner} paris"), format!("{inner} paris")));
                cases.push((
                    format!("{inner} alice:smith"),
                    format!("{inner} alice:smith"),
                ));
            }
        }
        // Length bounds: label core and joined core
        // past the pinned lengths, at and past the
        // boundary.
        for n in [125usize, 126, 128, 129, 200] {
            cases.push((
                format!("colleague: x: y{}: alice:bb", "x".repeat(n)),
                "colleague: x: [redacted] [redacted]".into(),
            ));
            cases.push((
                format!("colleague: x: y{}: paris", "x".repeat(n)),
                "colleague: x: [redacted] paris".into(),
            ));
            cases.push((
                format!("colleague: x: y{}\u{2f8}z alice:bb", "x".repeat(n)),
                "colleague: x: [redacted] [redacted]".into(),
            ));
            cases.push((
                format!("colleague: x: y{}:z alice:bb", "x".repeat(n)),
                "colleague: x: [redacted] [redacted]".into(),
            ));
            cases.push((
                format!(
                    "colleague: x: y{}={} alice:bb",
                    "x".repeat(n),
                    "z".repeat(n)
                ),
                "colleague: x: [redacted] [redacted]".into(),
            ));
        }
        for (case, expected) in &cases {
            assert_eq!(redact_secret_tokens(case), *expected, "case {case:?}");
            assert_eq!(contains_secret(case), case != expected, "contains {case:?}");
            assert_eq!(redact_before_cap(case, 300), *expected, "cap {case:?}");
        }
        for (case, expected) in &sweep {
            let out = redact_secret_tokens(case);
            let follower = case.rsplit(' ').next().unwrap_or("");
            if expected.ends_with("[redacted]") {
                assert!(
                    !out.contains(follower),
                    "sweep follower leaked {case:?} => {out:?}"
                );
                assert!(contains_secret(case), "sweep contains {case:?}");
                assert!(
                    !redact_before_cap(case, 300).contains(follower),
                    "sweep cap leaked {case:?}"
                );
            } else {
                assert!(
                    out.ends_with(follower),
                    "sweep ordinary follower changed {case:?} => {out:?}"
                );
                assert!(
                    redact_before_cap(case, 300).ends_with(follower),
                    "sweep cap ordinary follower changed {case:?}"
                );
            }
        }
        // Separator-class neighbours at the pinned
        // segment length: encoded, entity, fullwidth,
        // modifier and literal spellings judge the
        // follower like the tilde spelling.
        for inner in [
            "~yyy-zzz~",
            "/yyy/zzz",
            "@yyy@zzz",
            "yyy\u{2f8}zzz",
            "yyy:zzz",
            "yyy=zzz",
            "%7eyyy%7ezzz",
            "&#126;yyy&#126;zzz",
            "\u{ff5e}yyy\u{ff5e}zzz",
            "yyy\u{ff5e}zzz",
        ] {
            // Literal assignment spellings re-arm
            // only in label context (standalone
            // `yyy:zzz alice:bb` stands like
            // `y:z alice:bb`); every other separator
            // class re-arms standalone too.
            let prefixes: &[&str] = if matches!(inner, "yyy:zzz" | "yyy=zzz") {
                &["colleague: x: "]
            } else {
                &["colleague: x: ", ""]
            };
            for prefix in prefixes {
                let case = format!("{prefix}{inner} alice:bb");
                let out = redact_secret_tokens(&case);
                assert!(
                    !out.contains("alice:bb"),
                    "neighbour follower leaked {case:?} => {out:?}"
                );
                assert!(contains_secret(&case), "neighbour contains {case:?}");
                assert!(
                    !redact_before_cap(&case, 300).contains("alice:bb"),
                    "neighbour cap leaked {case:?}"
                );
                let ordinary = format!("{prefix}{inner} paris");
                let ordinary_out = redact_secret_tokens(&ordinary);
                assert!(
                    ordinary_out.ends_with("paris"),
                    "neighbour ordinary follower changed {ordinary:?} => {ordinary_out:?}"
                );
            }
        }
        for innocent in [
            "y:z alice:bb",
            "y=z alice:bb",
            "alice:bb alice:bb",
            "alice:smith alice:bb",
            "colleague: x: alice:smith alice:bb",
            "sealed:unknown alice:bb",
            "example.com:8080 alice:bb",
            "city: paris alice:bb",
            "discount=50%off alice:bb",
            "user@example.com alice:bb",
            "theme/dark",
            "sign-up form",
        ] {
            assert_eq!(
                redact_secret_tokens(innocent),
                innocent,
                "innocent changed {innocent:?}"
            );
            assert!(!contains_secret(innocent), "contains innocent {innocent:?}");
            assert_eq!(
                redact_before_cap(innocent, 300),
                innocent,
                "cap innocent changed {innocent:?}"
            );
        }
    }

    #[test]
    fn remy_2345_short_mixed_literal_digit_tail() {
        // Follower judgement behind a joined
        // segmented / assignment token is
        // category-generative at every segment
        // length and digit-tail length. A short
        // mixed-separator joined token with a
        // literal assignment separator first or
        // second (`y:z~w`, `yy:z~w`, `y=z~w`,
        // `y:z/w`, `y:z@w`, `y:z.w`, `y:z-w`,
        // `y:z~w~v`, `a:b~c`, `ab:c~d`, `y~z=w`)
        // stood whole with its colon follower in
        // display and capped sinks, contains=false,
        // behind a label and standalone, while
        // `hunterx` chained and lengthening any
        // segment judged it: a segment-length table
        // in the mixed-literal branch. A digit-tail
        // joined token behind a label (`yyy:123`,
        // `yyy:12`, `yyy:1234`, `yy:123`,
        // `example.com:80`, `example.com:8080`,
        // `host:8080`) redacted the inner token
        // while the colon follower stood, where
        // `yyy:1` judged both and standalone
        // `example.com:8080 alice:bb` stands: the
        // all-dot-or-colon digit-tail exemption
        // expired follower judgement in label
        // context by digit-tail length. An ordinary
        // follower stands behind every spelling.
        let mut cases: Vec<(String, String)> = Vec::new();
        for (case, expected) in [
            (
                "colleague: x: y:z~w alice:bb",
                "colleague: x: [redacted] [redacted]",
            ),
            (
                "colleague: y:z~w alice:bb",
                "colleague: [redacted] [redacted]",
            ),
            (
                "colleague=x: y:z~w alice:bb",
                "colleague=x: [redacted] [redacted]",
            ),
            (
                "colleague~x: y:z~w alice:bb",
                "colleague~x: [redacted] [redacted]",
            ),
            ("y:z~w alice:bb", "[redacted] [redacted]"),
            ("yy:z~w alice:bb", "[redacted] [redacted]"),
            ("y=z~w alice:bb", "y=z~w [redacted]"),
            ("y:z/w alice:bb", "y:z/w [redacted]"),
            ("y:z@w alice:bb", "[redacted]@w [redacted]"),
            ("y:z.w alice:bb", "[redacted] [redacted]"),
            ("y:z-w alice:bb", "[redacted] [redacted]"),
            ("y:z~w~v alice:bb", "[redacted] [redacted]"),
            ("a:b~c alice:bb", "[redacted] [redacted]"),
            ("ab:c~d alice:bb", "[redacted] [redacted]"),
            ("y~z=w alice:bb", "y~z=w [redacted]"),
            ("y:zz~w alice:bb", "[redacted] [redacted]"),
            ("y:zz/w alice:bb", "y:zz/w [redacted]"),
            ("y:zz.w alice:bb", "[redacted] [redacted]"),
            ("y:z~ww alice:bb", "[redacted] [redacted]"),
            ("yyy:zzz~www alice:bb", "[redacted] [redacted]"),
            ("y:z~w hunterx", "[redacted] [redacted]"),
            ("y:z~w =:x", "[redacted] [redacted]"),
            (
                "y:z~w alice:bb hunter2secretvalue",
                "[redacted] [redacted] [redacted]",
            ),
            (
                "colleague: x: yyy:123 alice:bb",
                "colleague: x: [redacted] [redacted]",
            ),
            (
                "colleague: x: yyy:12 alice:bb",
                "colleague: x: [redacted] [redacted]",
            ),
            (
                "colleague: x: yyy:1234 alice:bb",
                "colleague: x: [redacted] [redacted]",
            ),
            (
                "colleague: x: yy:123 alice:bb",
                "colleague: x: [redacted] [redacted]",
            ),
            (
                "colleague: x: example.com:80 alice:bb",
                "colleague: x: [redacted] [redacted]",
            ),
            (
                "colleague: x: example.com:8080 alice:bb",
                "colleague: x: [redacted] [redacted]",
            ),
            (
                "colleague: x: host:8080 alice:bb",
                "colleague: x: [redacted] [redacted]",
            ),
            (
                "colleague: yyy:123 alice:bb",
                "colleague: [redacted] [redacted]",
            ),
            (
                "colleague=x: yyy:123 alice:bb",
                "colleague=x: [redacted] [redacted]",
            ),
            (
                "colleague~x: yyy:123 alice:bb",
                "colleague~x: [redacted] [redacted]",
            ),
            (
                "colleague: x: yyy:1 alice:bb",
                "colleague: x: [redacted] [redacted]",
            ),
            (
                "colleague=x: yyy:1 alice:bb",
                "colleague=x: [redacted] [redacted]",
            ),
            ("colleague=x: alice:bb", "colleague=x: [redacted]"),
            (
                "colleague: x: y:12 alice:bb",
                "colleague: x: y:12 [redacted]",
            ),
            (
                "colleague: x: a:12 alice:bb",
                "colleague: x: a:12 [redacted]",
            ),
            (
                "colleague: x: host=8080 alice:bb",
                "colleague: x: [redacted] [redacted]",
            ),
            (
                "colleague: x: example.com=8080 alice:bb",
                "colleague: x: [redacted] [redacted]",
            ),
            (
                "colleague: x: count=42 alice:bb",
                "colleague: x: [redacted] [redacted]",
            ),
            (
                "colleague: x: port=8080 alice:bb",
                "colleague: x: [redacted] [redacted]",
            ),
            (
                "colleague: x: yyy:123 alice:bb hunter2secretvalue",
                "colleague: x: [redacted] [redacted] [redacted]",
            ),
        ] {
            cases.push((case.into(), expected.into()));
        }
        for (case, expected) in &cases {
            assert_eq!(redact_secret_tokens(case), *expected, "case {case:?}");
            assert!(contains_secret(case), "contains {case:?}");
            assert_eq!(redact_before_cap(case, 300), *expected, "cap {case:?}");
        }
        // Short mixed literal-first / literal-second
        // at segment lengths 1-3, every separator
        // order and outer form: the colon follower
        // judges in every sink.
        for a in 1..=3usize {
            for b in 1..=3usize {
                for c in 1..=3usize {
                    for inner in [
                        format!("{}:{}~{}", "y".repeat(a), "z".repeat(b), "w".repeat(c)),
                        format!("{}={}~{}", "y".repeat(a), "z".repeat(b), "w".repeat(c)),
                        format!("{}~{}={}", "y".repeat(a), "z".repeat(b), "w".repeat(c)),
                        format!("{}~{}:{}", "y".repeat(a), "z".repeat(b), "w".repeat(c)),
                        format!("{}:{}/{}", "y".repeat(a), "z".repeat(b), "w".repeat(c)),
                        format!("{}:{}@{}", "y".repeat(a), "z".repeat(b), "w".repeat(c)),
                        format!("{}:{}.{}", "y".repeat(a), "z".repeat(b), "w".repeat(c)),
                        format!("{}:{}-{}", "y".repeat(a), "z".repeat(b), "w".repeat(c)),
                    ] {
                        for prefix in ["", "colleague: ", "colleague: x: ", "colleague=x: "] {
                            let case = format!("{prefix}{inner} alice:bb");
                            let out = redact_secret_tokens(&case);
                            assert!(
                                !out.contains("alice:bb"),
                                "mixed follower leaked {case:?} => {out:?}"
                            );
                            assert!(contains_secret(&case), "mixed contains {case:?}");
                            assert!(
                                !redact_before_cap(&case, 300).contains("alice:bb"),
                                "mixed cap leaked {case:?}"
                            );
                        }
                    }
                }
            }
        }
        // Digit tails 1-5 behind a label, colon and
        // equals spellings: the colon follower
        // judges and an ordinary follower stands in
        // every sink.
        for tail in 1..=5usize {
            for inner in [
                format!("yyy:{}", "1".repeat(tail)),
                format!("yy:{}", "1".repeat(tail)),
                format!("y:{}", "1".repeat(tail)),
                format!("host:{}", "8".repeat(tail)),
                format!("example.com:{}", "8".repeat(tail)),
                format!("yyy={}", "1".repeat(tail)),
                format!("host={}", "8".repeat(tail)),
                format!("example.com={}", "8".repeat(tail)),
                format!("abc:{}", "1".repeat(tail)),
            ] {
                for prefix in [
                    "colleague: ",
                    "colleague: x: ",
                    "colleague=x: ",
                    "colleague~x: ",
                ] {
                    let case = format!("{prefix}{inner} alice:bb");
                    let out = redact_secret_tokens(&case);
                    assert!(
                        !out.contains("alice:bb"),
                        "digit-tail follower leaked {case:?} => {out:?}"
                    );
                    assert!(contains_secret(&case), "digit-tail contains {case:?}");
                    assert!(
                        !redact_before_cap(&case, 300).contains("alice:bb"),
                        "digit-tail cap leaked {case:?}"
                    );
                    let ordinary = format!("{prefix}{inner} paris");
                    assert!(
                        redact_secret_tokens(&ordinary).ends_with("paris"),
                        "digit-tail ordinary follower changed {ordinary:?}"
                    );
                    assert!(
                        redact_before_cap(&ordinary, 300).ends_with("paris"),
                        "digit-tail cap ordinary follower changed {ordinary:?}"
                    );
                }
            }
        }
        for innocent in [
            "y:z~w paris",
            "y:z~w alice:smith",
            "colleague: x: y:z~w paris",
            "colleague: x: y:z~w alice:smith",
            "colleague: x: yyy:123 paris",
            "colleague: x: yyy:123 alice:smith",
            "colleague: x: host:8080 paris",
            "colleague: x: example.com:8080 paris",
            "colleague=x: paris",
            "colleague=x: yyy:123 paris",
            "colleague=x: host:8080 paris",
            "example.com:8080 alice:bb",
            "yyy:123 alice:bb",
            "host:8080 alice:bb",
            "yyy=123 alice:bb",
            "version=2 alice:bb",
            "count=42 alice:bb",
            "discount=50%off alice:bb",
            "version=1~2 alice:bb",
            "range=1~10 alice:bb",
            "x=1~2 alice:bb",
            "theme=dark alice:bb",
            "colleague: x: theme=dark alice:bb",
            "colleague: x: lang=en alice:bb",
            "colleague: x: 12:30 alice:bb",
            "12:30 alice:bb",
            "127.0.0.1:8080 alice:bb",
        ] {
            assert_eq!(
                redact_secret_tokens(innocent),
                innocent,
                "innocent changed {innocent:?}"
            );
            assert!(!contains_secret(innocent), "contains innocent {innocent:?}");
            assert_eq!(
                redact_before_cap(innocent, 300),
                innocent,
                "cap innocent changed {innocent:?}"
            );
        }
    }

    #[test]
    fn remy_2353_standalone_digit_mixed_ip_label() {
        // Follower judgement follows the inner
        // token's own judgement, never a digit-core
        // category. A standalone digit / mixed token
        // the foundation already judges (`y:1=2`,
        // `yyy:123.456`, `yyy:123a`, `yyy:a123`,
        // `yyy:12a3`) redacted while its colon
        // follower stood in display and capped sinks,
        // contains=true only via the inner token,
        // where the behind-label spelling judged both
        // and an ordinary follower stood. A digit-core
        // host spelling behind a label
        // (`127.0.0.1:8080`, `1.2.3:8080` behind
        // `colleague: x:`) stood whole, contains=false,
        // where the alphabetic host spelling
        // (`host:8080`, `example.com:8080`) judged its
        // follower there and standalone
        // `127.0.0.1:8080 alice:bb` stands: gating on
        // an alphabetic core shielded every digit host.
        for (case, expected) in [
            ("y:1=2 alice:bb", "[redacted] [redacted]"),
            ("yyy:123.456 alice:bb", "[redacted] [redacted]"),
            ("yyy:123a alice:bb", "[redacted] [redacted]"),
            ("yyy:a123 alice:bb", "[redacted] [redacted]"),
            ("yyy:12a3 alice:bb", "[redacted] [redacted]"),
            ("yyy:12a alice:bb", "[redacted] [redacted]"),
            ("yyy:123a hunterx", "[redacted] [redacted]"),
            ("y:1=2 hunterx", "[redacted] [redacted]"),
            (
                "yyy:123a alice:bb hunter2secretvalue",
                "[redacted] [redacted] [redacted]",
            ),
            (
                "colleague: x: 127.0.0.1:8080 alice:bb",
                "colleague: x: 127.0.0.1:8080 [redacted]",
            ),
            (
                "colleague: x: 1.2.3:8080 alice:bb",
                "colleague: x: 1.2.3:8080 [redacted]",
            ),
            (
                "colleague: 127.0.0.1:8080 alice:bb",
                "colleague: 127.0.0.1:8080 [redacted]",
            ),
            (
                "colleague=x: 127.0.0.1:8080 alice:bb",
                "colleague=x: 127.0.0.1:8080 [redacted]",
            ),
            (
                "colleague = 127.0.0.1:8080 alice:bb",
                "colleague = 127.0.0.1:8080 [redacted]",
            ),
            (
                "colleague: x: [::1]:8080 alice:bb",
                "colleague: x: [::1]:8080 [redacted]",
            ),
            (
                "colleague: x: ::1 alice:bb",
                "colleague: x: [redacted] [redacted]",
            ),
            (
                "colleague: x: 127.0.0.1:8080 hunterx",
                "colleague: x: 127.0.0.1:8080 [redacted]",
            ),
            (
                "colleague: x: 127.0.0.1:8080 alice:bb hunter2secretvalue",
                "colleague: x: 127.0.0.1:8080 [redacted] [redacted]",
            ),
        ] {
            assert_eq!(redact_secret_tokens(case), expected, "case {case:?}");
            assert!(contains_secret(case), "contains {case:?}");
            assert_eq!(redact_before_cap(case, 300), expected, "cap {case:?}");
        }
        // Digit / mixed segment lengths and separator
        // orders: wherever the inner token judges
        // standalone, its colon and plain followers
        // judge and ordinary followers stand, in
        // every sink.
        for inner in [
            "y:1=2",
            "yy:12=3",
            "yyy:123.456",
            "yy:123.45",
            "yyy:1.2.3",
            "yyy:123a",
            "yyy:12a",
            "yyy:a123",
            "yyy:12a3",
            "yy:1a2b",
            "a:1b2c3",
            "yyy:12345a",
            "yyy:123-45a",
            "yyy:123~45a",
        ] {
            for follower in ["alice:bb", "hunterx"] {
                let case = format!("{inner} {follower}");
                let out = redact_secret_tokens(&case);
                assert!(
                    !out.contains(follower),
                    "inner-judged follower leaked {case:?} => {out:?}"
                );
                assert!(contains_secret(&case), "inner-judged contains {case:?}");
                assert!(
                    !redact_before_cap(&case, 300).contains(follower),
                    "inner-judged cap leaked {case:?}"
                );
            }
            for follower in ["paris", "alice:smith"] {
                let case = format!("{inner} {follower}");
                assert!(
                    redact_secret_tokens(&case).ends_with(follower),
                    "inner-judged ordinary follower changed {case:?}"
                );
                assert!(
                    redact_before_cap(&case, 300).ends_with(follower),
                    "inner-judged cap ordinary follower changed {case:?}"
                );
            }
        }
        // Digit-host segment counts, separator classes
        // and outer label forms: the colon follower
        // judges behind a label and an ordinary
        // follower stands, in every sink.
        for prefix in [
            "colleague: x: ",
            "colleague: ",
            "colleague=x: ",
            "colleague~x: ",
            "colleague ",
            "colleague = ",
            "colleague : ",
        ] {
            for inner in [
                "127.0.0.1:8080",
                "1.2.3:8080",
                "1.2:8080",
                "1.2.3.4.5:6",
                "[::1]:8080",
                "::1",
                "~127.0.0.1:8080",
                "127.0.0.1.:8080",
                "1..2:8080",
                ".1.2:8080",
                "1-2-3:8080",
                "1_2_3:8080",
                "127.0.0.1=8080",
                "999.999:99999",
            ] {
                let case = format!("{prefix}{inner} alice:bb");
                let out = redact_secret_tokens(&case);
                assert!(
                    !out.contains("alice:bb"),
                    "digit-host follower leaked {case:?} => {out:?}"
                );
                assert!(contains_secret(&case), "digit-host contains {case:?}");
                assert!(
                    !redact_before_cap(&case, 300).contains("alice:bb"),
                    "digit-host cap leaked {case:?}"
                );
                let ordinary = format!("{prefix}{inner} paris");
                assert!(
                    redact_secret_tokens(&ordinary).ends_with("paris"),
                    "digit-host ordinary follower changed {ordinary:?}"
                );
                assert!(
                    redact_before_cap(&ordinary, 300).ends_with("paris"),
                    "digit-host cap ordinary follower changed {ordinary:?}"
                );
            }
        }
        for innocent in [
            "discount=50%off alice:bb",
            "version=1~2 alice:bb",
            "range=1~10 alice:bb",
            "example.com:8080 alice:bb",
            "yyy=123a alice:bb",
            "yyy:123 alice:bb",
            "host:8080 alice:bb",
            "y:a1 alice:bb",
            "123:456a alice:bb",
            "alice:bb alice:bb",
            "y:z alice:bb",
            "sealed:unknown alice:bb",
            "127.0.0.1:8080 alice:bb",
            "::1 alice:bb",
            "colleague: x: 127.0.0.1:8080 paris",
            "colleague: x: 127.0.0.1:8080 alice:smith",
            "colleague: x: 12:30 alice:bb",
            "colleague = paris alice:bb",
            "city: paris alice:bb",
        ] {
            assert_eq!(
                redact_secret_tokens(innocent),
                innocent,
                "innocent changed {innocent:?}"
            );
            assert!(!contains_secret(innocent), "contains innocent {innocent:?}");
            assert_eq!(
                redact_before_cap(innocent, 300),
                innocent,
                "cap innocent changed {innocent:?}"
            );
        }
    }

    #[test]
    fn remy_2358_equals_outer_digit_script_tail_length() {
        // Equals-joined outer label, digit script and
        // digit-tail length must not shield the colon
        // follower. `colleague=127.0.0.1:8080`,
        // `colleague=1.2.3:8080`, `colleague=fe80::1:8080`
        // and `colleague=y:1=2` stood whole while the
        // colon / spaced spellings judged the follower;
        // `yyy:\u{661}\u{662}\u{663}a` stood whole while
        // the ASCII / fullwidth spellings and the
        // behind-label spelling judged both; `y:12=34`
        // and `y=1=2` stood whole while `y:1=2` judged
        // both, the plain follower chained and the
        // behind-label spelling judged the follower.
        // Two assignment-separator groups with a digit
        // core is a nested assignment at every tail
        // length, whichever separator came first, and
        // digit judgement is numeric category in every
        // script. Ordinary followers stand, and a plain
        // ordinary assignment keeps its standalone
        // judgement.
        for (case, expected) in [
            (
                "colleague=127.0.0.1:8080 alice:bb",
                "colleague=127.0.0.1:8080 [redacted]",
            ),
            (
                "colleague=1.2.3:8080 alice:bb",
                "colleague=1.2.3:8080 [redacted]",
            ),
            ("colleague=fe80::1:8080 alice:bb", "[redacted] [redacted]"),
            ("colleague=y:1=2 alice:bb", "[redacted] [redacted]"),
            (
                "yyy:\u{661}\u{662}\u{663}a alice:bb",
                "[redacted] [redacted]",
            ),
            (
                "yyy:\u{661}\u{662}\u{663}a hunterx",
                "[redacted] [redacted]",
            ),
            ("y:12=34 alice:bb", "[redacted] [redacted]"),
            ("y=1=2 alice:bb", "y=1=2 [redacted]"),
        ] {
            assert_eq!(redact_secret_tokens(case), expected, "case {case:?}");
            assert!(contains_secret(case), "contains {case:?}");
            assert_eq!(redact_before_cap(case, 300), expected, "cap {case:?}");
        }
        // Equals-joined outer neighbours: separator
        // runs, encoded / modifier spellings and digit
        // host / digit-tail suffixes judge the colon
        // and plain followers; ordinary followers stand.
        for inner in [
            "colleague=127.0.0.1:8080",
            "colleague==127.0.0.1:8080",
            "colleague=:127.0.0.1:8080",
            "colleague:=127.0.0.1:8080",
            "colleague%3d127.0.0.1:8080",
            "colleague&#61;127.0.0.1:8080",
            "colleague\u{2f8}127.0.0.1:8080",
            "colleague=host:8080",
            "colleague=example.com:8080",
            "colleague=count=42",
            "endpoint=127.0.0.1:8080",
            "colleague=y:12=34",
            "colleague=y=1=2",
        ] {
            for follower in ["alice:bb", "hunterx"] {
                let case = format!("{inner} {follower}");
                let out = redact_secret_tokens(&case);
                assert!(
                    !out.contains(follower),
                    "equals-outer follower leaked {case:?} => {out:?}"
                );
                assert!(contains_secret(&case), "equals-outer contains {case:?}");
                assert!(
                    !redact_before_cap(&case, 300).contains(follower),
                    "equals-outer cap leaked {case:?}"
                );
            }
            for follower in ["paris", "alice:smith"] {
                let case = format!("{inner} {follower}");
                assert!(
                    redact_secret_tokens(&case).ends_with(follower),
                    "equals-outer ordinary follower changed {case:?}"
                );
                assert!(
                    redact_before_cap(&case, 300).ends_with(follower),
                    "equals-outer cap ordinary follower changed {case:?}"
                );
            }
        }
        // Digit scripts: every numeric-category
        // spelling of the segmented value judges its
        // colon and plain followers and stands an
        // ordinary follower, in every sink.
        for digits in [
            "123",
            "\u{ff11}\u{ff12}\u{ff13}",
            "\u{661}\u{662}\u{663}",
            "\u{6f1}\u{6f2}\u{6f3}",
            "\u{967}\u{968}\u{969}",
            "\u{9e7}\u{9e8}\u{9e9}",
            "\u{e51}\u{e52}\u{e53}",
            "\u{1041}\u{1042}\u{1043}",
            "\u{17e1}\u{17e2}\u{17e3}",
            "\u{1811}\u{1812}\u{1813}",
            "\u{1d7cf}\u{1d7d0}\u{1d7d1}",
            "\u{b9}\u{b2}\u{b3}",
            "\u{2460}\u{2461}\u{2462}",
        ] {
            for inner in [
                format!("yyy:{digits}a"),
                format!("yyy:a{digits}"),
                format!("yyy:{digits}"),
            ] {
                // A pure digit tail keeps the ASCII
                // judgement (`yyy:123 alice:bb` stands);
                // only the digit/letter segmented value
                // judges standalone.
                let judged = inner.ends_with('a') || inner.contains(":a");
                for follower in ["alice:bb", "hunterx"] {
                    let case = format!("{inner} {follower}");
                    let out = redact_secret_tokens(&case);
                    if judged {
                        assert!(
                            !out.contains(follower),
                            "digit-script follower leaked {case:?} => {out:?}"
                        );
                        assert!(contains_secret(&case), "digit-script contains {case:?}");
                        assert!(
                            !redact_before_cap(&case, 300).contains(follower),
                            "digit-script cap leaked {case:?}"
                        );
                    }
                }
                let ordinary = format!("{inner} paris");
                assert!(
                    redact_secret_tokens(&ordinary).ends_with("paris"),
                    "digit-script ordinary follower changed {ordinary:?}"
                );
                assert!(
                    redact_before_cap(&ordinary, 300).ends_with("paris"),
                    "digit-script cap ordinary follower changed {ordinary:?}"
                );
            }
            // Digit tail behind a label judges the
            // follower at every script, like ASCII.
            let case = format!("colleague: x: yyy:{digits} alice:bb");
            assert!(
                !redact_secret_tokens(&case).contains("alice:bb"),
                "digit-script label follower leaked {case:?}"
            );
            assert!(
                contains_secret(&case),
                "digit-script label contains {case:?}"
            );
            assert!(
                !redact_before_cap(&case, 300).contains("alice:bb"),
                "digit-script label cap leaked {case:?}"
            );
        }
        // Digit-tail lengths and assignment-separator
        // order: the colon follower judges at every
        // tail length, whichever separator came first;
        // ordinary followers stand.
        for inner in [
            "y:1=2",
            "y:12=34",
            "y:123=456",
            "y=1=2",
            "y=12=34",
            "y:1:2",
            "y=1:2",
            "y:12:34",
            "y=12:34",
            "yy:12=34",
            "yyy:123=456",
            "yyy=123:456",
            "count=42=43",
            "version=2=3",
            "y:12=34:56",
            "y=12:34=56",
            "y:a=b",
        ] {
            for follower in ["alice:bb", "hunterx"] {
                let case = format!("{inner} {follower}");
                let out = redact_secret_tokens(&case);
                assert!(
                    !out.contains(follower),
                    "tail-length follower leaked {case:?} => {out:?}"
                );
                assert!(contains_secret(&case), "tail-length contains {case:?}");
                assert!(
                    !redact_before_cap(&case, 300).contains(follower),
                    "tail-length cap leaked {case:?}"
                );
            }
            for follower in ["paris", "alice:smith"] {
                let case = format!("{inner} {follower}");
                assert!(
                    redact_secret_tokens(&case).ends_with(follower),
                    "tail-length ordinary follower changed {case:?}"
                );
                assert!(
                    redact_before_cap(&case, 300).ends_with(follower),
                    "tail-length cap ordinary follower changed {case:?}"
                );
            }
            let chained = format!("{inner} alice:bb hunter2secretvalue");
            assert!(
                !redact_secret_tokens(&chained).contains("hunter2secretvalue"),
                "tail-length chained follower leaked {chained:?}"
            );
        }
        for innocent in [
            "colleague=127.0.0.1:8080 paris",
            "colleague=127.0.0.1:8080 alice:smith",
            "colleague=paris alice:bb",
            "city=paris alice:bb",
            "colleague=alice:smith alice:bb",
            "city=paris:france alice:bb",
            "colleague=theme=dark alice:bb",
            "theme=dark=blue alice:bb",
            "name=\u{b5}:smith alice:bb",
            "discount=50%off alice:bb",
            "version=1~2 alice:bb",
            "example.com:8080 alice:bb",
            "127.0.0.1:8080 alice:bb",
            "yyy:123 alice:bb",
            "yyy:\u{661}\u{662}\u{663} alice:bb",
            "yyy=123a alice:bb",
            "yyy=\u{661}\u{662}\u{663}a alice:bb",
            "date=2026-12-28 alice:bb",
            "12:30 alice:bb",
            "12:30:45 alice:bb",
            "colleague: x: 12:30 alice:bb",
            "city: paris alice:bb",
        ] {
            assert_eq!(
                redact_secret_tokens(innocent),
                innocent,
                "innocent changed {innocent:?}"
            );
            assert!(!contains_secret(innocent), "contains innocent {innocent:?}");
            assert_eq!(
                redact_before_cap(innocent, 300),
                innocent,
                "cap innocent changed {innocent:?}"
            );
        }
    }

    #[test]
    fn remy_2363_outer_spelling_digit_tail_script_mixed_digit() {
        // Outer/inner judgement must not depend on
        // separator spelling, digit script or second
        // separator class. An equals outer with a
        // plain judged value (`colleague=hunterx`) and
        // an equals-run outer with a literal inner
        // (`colleague==y:z`) shielded the colon
        // follower while the colon / spaced spellings
        // judged both; a colon-joined / encoded-colon
        // outer shielded the IP digit tail
        // (`colleague:127.0.0.1:8080`,
        // `colleague%3a127.0.0.1:8080`) while the
        // spaced and equals spellings judged it; a
        // pure digit tail in a script the foundation
        // already judges (`yyy:\u{967}\u{968}\u{969}`)
        // redacted the inner token while the follower
        // stood, where the ASCII / Arabic-Indic tails
        // stand whole; and mixed-separator digit
        // groups standalone (`y:1~2`, `y:1/2`,
        // `y:1@2`, `y:1-2`, `y:1+2`) stood whole
        // while `y~1~2`, `y/1/2` and `y:1=2` judged
        // the follower. Follower judgement follows
        // the inner judgement and the separator
        // category, in every sink; ordinary followers
        // and plain ordinary assignments stand.
        for inner in [
            "colleague=hunterx",
            "colleague==y:z",
            "colleague===y:z",
            "colleague==y=z",
            "colleague=y:z",
            "colleague:=y:z",
            "colleague=:y:z",
            "colleague:hunterx",
            "colleague%3dhunterx",
            "colleague%3d%3dy:z",
            "x=hunterx",
            "colleague:127.0.0.1:8080",
            "colleague:1.2.3:8080",
            "colleague%3a127.0.0.1:8080",
            "colleague&#58;127.0.0.1:8080",
            "colleague:example.com:8080",
            "colleague:host:8080",
            "yyy:\u{967}\u{968}\u{969}",
            "yyy:\u{9e7}\u{9e8}\u{9e9}",
            "yyy:\u{1041}\u{1042}\u{1043}",
            "yyy:\u{17e1}\u{17e2}\u{17e3}",
            "yyy:\u{1811}\u{1812}\u{1813}",
            "y:1~2",
            "y:1/2",
            "y:1@2",
            "y:1-2",
            "y:1+2",
            "y:1;2",
            "y:1,2",
            "y:1|2",
            "y:1#2",
            "y:12~34",
            "yy:1~2",
            "y:\u{967}~\u{968}",
            "y\u{2f8}1~2",
            "y%3a1~2",
        ] {
            for follower in ["alice:bb", "hunterx"] {
                let case = format!("{inner} {follower}");
                let out = redact_secret_tokens(&case);
                assert!(
                    !out.contains(follower),
                    "outer-spelling follower leaked {case:?} => {out:?}"
                );
                assert!(contains_secret(&case), "outer-spelling contains {case:?}");
                assert!(
                    !redact_before_cap(&case, 300).contains(follower),
                    "outer-spelling cap leaked {case:?}"
                );
            }
            // The single-equals / mixed-run colon
            // inner spellings already chain any
            // follower in the supplement; the new
            // shapes judge the credential follower
            // and stand the ordinary one.
            for follower in ["paris", "alice:smith"] {
                if matches!(inner, "colleague=y:z" | "colleague:=y:z" | "colleague=:y:z") {
                    continue;
                }
                let case = format!("{inner} {follower}");
                assert!(
                    redact_secret_tokens(&case).ends_with(follower),
                    "outer-spelling ordinary follower changed {case:?}"
                );
                assert!(
                    redact_before_cap(&case, 300).ends_with(follower),
                    "outer-spelling cap ordinary follower changed {case:?}"
                );
            }
            let chained = format!("{inner} alice:bb hunter2secretvalue");
            assert!(
                !redact_secret_tokens(&chained).contains("hunter2secretvalue"),
                "outer-spelling chained follower leaked {chained:?}"
            );
            assert!(
                !redact_before_cap(&chained, 300).contains("hunter2secretvalue"),
                "outer-spelling cap chained follower leaked {chained:?}"
            );
        }
        for innocent in [
            "colleague=paris alice:bb",
            "colleague=alice:smith alice:bb",
            "colleague==paris alice:bb",
            "colleague==alice:smith alice:bb",
            "colleague==dark=blue alice:bb",
            "theme==dark=blue alice:bb",
            "city:paris:france alice:bb",
            "example.com:8080 alice:bb",
            "127.0.0.1:8080 alice:bb",
            "colleague:127.0.0.1:8080 paris",
            "yyy:123 alice:bb",
            "yyy:\u{661}\u{662}\u{663} alice:bb",
            "y=1~2 alice:bb",
            "version=1~2 alice:bb",
            "discount=50%off alice:bb",
            "range=1~10 alice:bb",
            "sealed:unknown alice:bb",
            "hidden=paris alice:bb",
            "name=\u{b5}:smith alice:bb",
            "key:value alice:bb",
            "city=paris alice:bb",
            "theme=dark alice:bb",
            "date=2026-12-28 alice:bb",
            "12:30 alice:bb",
            "name:alice alice:bb",
            "city:paris alice:bb",
            "city: paris alice:bb",
        ] {
            assert_eq!(
                redact_secret_tokens(innocent),
                innocent,
                "innocent changed {innocent:?}"
            );
            assert!(!contains_secret(innocent), "contains innocent {innocent:?}");
            assert_eq!(
                redact_before_cap(innocent, 300),
                innocent,
                "cap innocent changed {innocent:?}"
            );
        }
    }

    #[test]
    fn remy_2370_short_head_digit_script_identity_intermediate() {
        // Short-head digit-script inner and
        // identity-ordinary intermediate: follower
        // judgement must follow the inner judgement
        // regardless of head length, tail length or
        // digit script, and chained judgement must
        // not depend on the intermediate token's
        // identity shape. `y:\u{967}\u{968}\u{969}a
        // hunterx` redacted the inner token while
        // the follower stood (52 digit scripts,
        // `yy:` head too), `y:123a alice:bb` /
        // `yy:123a alice:bb` stood whole while
        // `yyy:123a alice:bb` judged both, and
        // `y:\u{967}\u{968}a hunterx` /
        // `y:\u{967}a hunterx` stood whole while
        // `y:12a hunterx` judged both: the head's
        // ordinary-word shape and the tail's
        // digit-script shape were the judgement.
        // `colleague=hunterx alice:smith alice:bb`
        // leaked the colon follower while the plain
        // intermediate (`paris`) and plain follower
        // (`hunterx`) chained: protecting the
        // identity-ordinary intermediate and its
        // follower expired the judged chain.
        // Ordinary followers and the standalone /
        // label spellings stand.
        for inner in [
            "y:123a",
            "yy:123a",
            "yyy:123a",
            "abc:123a",
            "name:123a",
            "y:12a",
            "y:1a",
            "yy:1a",
            "y:\u{967}\u{968}\u{969}a",
            "yy:\u{967}\u{968}\u{969}a",
            "abc:\u{967}\u{968}\u{969}a",
            "y:\u{967}\u{968}a",
            "y:\u{967}a",
            "abc:\u{967}a",
            "y:\u{9e7}\u{9e8}\u{9e9}a",
            "y:\u{a67}\u{a68}\u{a69}a",
            "y:\u{ae7}\u{ae8}\u{ae9}a",
            "y:\u{b67}\u{b68}\u{b69}a",
            "y:\u{be7}\u{be8}\u{be9}a",
            "y:\u{c67}\u{c68}\u{c69}a",
            "y:\u{ce7}\u{ce8}\u{ce9}a",
            "y:\u{d67}\u{d68}\u{d69}a",
            "y:\u{e51}\u{e52}\u{e53}a",
            "y:\u{1041}\u{1042}\u{1043}a",
            "y:\u{17e1}\u{17e2}\u{17e3}a",
            "y:\u{1811}\u{1812}\u{1813}a",
            "y:\u{661}\u{662}\u{663}a",
            "y:\u{ff11}\u{ff12}\u{ff13}a",
            "y%3a123a",
            "y&#58;123a",
            "y\u{2f8}123a",
            "y\u{ff1a}123a",
            "y::123a",
            "y:=123a",
        ] {
            for follower in ["alice:bb", "hunterx"] {
                let case = format!("{inner} {follower}");
                let out = redact_secret_tokens(&case);
                assert!(
                    !out.contains(follower),
                    "short-head follower leaked {case:?} => {out:?}"
                );
                assert!(contains_secret(&case), "short-head contains {case:?}");
                assert!(
                    !redact_before_cap(&case, 300).contains(follower),
                    "short-head cap leaked {case:?}"
                );
            }
            for follower in ["paris", "alice:smith"] {
                let case = format!("{inner} {follower}");
                assert!(
                    redact_secret_tokens(&case).ends_with(follower),
                    "short-head ordinary follower changed {case:?}"
                );
                assert!(
                    redact_before_cap(&case, 300).ends_with(follower),
                    "short-head cap ordinary follower changed {case:?}"
                );
            }
            let chained = format!("{inner} alice:smith alice:bb");
            assert!(
                !redact_secret_tokens(&chained).contains("alice:bb"),
                "short-head identity-intermediate leaked {chained:?}"
            );
            assert!(
                !redact_before_cap(&chained, 300).contains("alice:bb"),
                "short-head cap identity-intermediate leaked {chained:?}"
            );
        }
        for case in [
            "colleague=hunterx alice:smith alice:bb",
            "colleague: hunterx alice:smith alice:bb",
            "colleague hunterx alice:smith alice:bb",
            "colleague = hunterx alice:smith alice:bb",
            "x=hunterx alice:smith alice:bb",
            "x=hunterx bob:jones alice:bb",
            "x=hunterx city:paris alice:bb",
            "x=hunterx theme=dark alice:bb",
            "x=hunterx alice=smith alice:bb",
            "x=hunterx user@example.com alice:bb",
            "colleague=hunterx alice:smith bob:jones alice:bb",
            "colleague=hunterx paris alice:smith alice:bb",
            "colleague=hunterx alice:smith paris alice:bb",
            "y:z~w alice:smith alice:bb",
            "x=hunterx city: paris alice:bb",
        ] {
            let out = redact_secret_tokens(case);
            assert!(
                !out.contains("alice:bb"),
                "identity-intermediate follower leaked {case:?} => {out:?}"
            );
            assert!(
                contains_secret(case),
                "identity-intermediate contains {case:?}"
            );
            assert!(
                !redact_before_cap(case, 300).contains("alice:bb"),
                "identity-intermediate cap leaked {case:?}"
            );
            let chained = format!("{case} hunter2secretvalue");
            assert!(
                !redact_secret_tokens(&chained).contains("hunter2secretvalue"),
                "identity-intermediate chained leaked {chained:?}"
            );
        }
        for innocent in [
            "y:123a paris",
            "y:123a alice:smith",
            "y:\u{967}\u{968}\u{969}a paris",
            "y:a1 alice:bb",
            "yy:a1 alice:bb",
            "yyy=123a alice:bb",
            "y=123a alice:bb",
            "yyy:123 alice:bb",
            "yyy:\u{661}\u{662}\u{663} alice:bb",
            "alice:smith alice:bb",
            "colleague: alice:smith alice:bb",
            "colleague=alice:smith alice:bb",
            "sealed:unknown alice:smith alice:bb",
            "city=paris alice:smith alice:bb",
            "city: paris alice:bb",
            "colleague=hunterx alice:smith paris",
            "colleague=hunterx alice:smith alice:smith",
            "name=\u{b5}:smith alice:bb",
            "example.com:8080 alice:bb",
            "discount=50%off alice:bb",
        ] {
            // Judged outer with ordinary follower:
            // the follower stands, the inner value
            // still redacts; every other innocent
            // stands whole in every sink.
            if innocent.starts_with("colleague=hunterx") {
                assert!(
                    redact_secret_tokens(innocent).ends_with(innocent.rsplit(' ').next().unwrap()),
                    "innocent follower changed {innocent:?}"
                );
                assert!(
                    redact_before_cap(innocent, 300)
                        .ends_with(innocent.rsplit(' ').next().unwrap()),
                    "cap innocent follower changed {innocent:?}"
                );
                continue;
            }
            assert_eq!(
                redact_secret_tokens(innocent),
                innocent,
                "innocent changed {innocent:?}"
            );
            assert!(!contains_secret(innocent), "contains innocent {innocent:?}");
            assert_eq!(
                redact_before_cap(innocent, 300),
                innocent,
                "cap innocent changed {innocent:?}"
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn preflight_access_readonly_and_long_name() {
        if euid() == 0 {
            return;
        }
        use std::os::unix::fs::PermissionsExt as _;
        let root = std::env::temp_dir().join(format!("cfw-remy-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        let chmod = |p: &Path, mode: u32| {
            std::fs::set_permissions(p, std::fs::Permissions::from_mode(mode)).unwrap()
        };
        // Write without search cannot create/rename entries.
        for mode in [0o200, 0o600] {
            chmod(&root, mode);
            let result = audit_preflight(&root.join("audit.log"), &[], 0, 0, "genesis");
            chmod(&root, 0o700);
            assert!(result.is_err(), "parent mode {mode:o} passed preflight");
        }
        // Ancestor without search.
        let a = root.join("a");
        let b = a.join("b");
        std::fs::create_dir_all(&b).unwrap();
        chmod(&b, 0o700);
        chmod(&a, 0o600);
        let result = audit_preflight(&b.join("audit.log"), &[], 0, 0, "genesis");
        chmod(&a, 0o700);
        assert!(result.is_err(), "no-search ancestor passed preflight");
        // Read-only existing log.
        let path = root.join("audit.log");
        save_audit(&path, &[]).unwrap();
        chmod(&path, 0o400);
        let result = audit_preflight(&path, &[], 0, 0, "genesis");
        chmod(&path, 0o600);
        assert!(result.is_err(), "read-only log passed preflight");
        // Over-long component, including under a missing parent.
        let long = "a".repeat(256);
        assert!(audit_preflight(&root.join(&long), &[], 0, 0, "genesis").is_err());
        assert!(audit_preflight(&root.join("missing").join(&long), &[], 0, 0, "genesis").is_err());
        // Missing nested parent: created dirs get exact 0700.
        let nested = root.join("new1").join("new2").join("audit.log");
        save_audit(&nested, &[]).unwrap();
        let mode = std::fs::metadata(root.join("new1"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o700);
        let _ = std::fs::remove_dir_all(&root);
    }
}
