//! Lock preferences persistence + idle tracking with
//! inhibitors and warn-before-lock.
//!
//! The auto-lock policy existed as a model but nothing
//! persisted it, nothing tracked idle time toward it, and
//! there was no inhibitor concept (fullscreen video, a
//! presentation, an active call, a pending agent approval
//! the person is reading) or warning countdown. This module
//! adds all three, clock-injected and pure.
//!
//! SECURITY: preferences only (policy, privacy level,
//! accessibility). No credential material, no lockout state
//! (lockout must not be resettable by editing a prefs file;
//! it lives with the auth backend). Inhibitors can only
//! delay idle locking, never manual/system/suspend locking,
//! and every inhibitor carries an expiry so a stuck holder
//! cannot disable auto-lock forever.

#[cfg(not(any(target_os = "linux", target_os = "android", target_os = "macos")))]
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

/// Prefs files are tiny; anything larger is corrupt or forged.
pub const MAX_PREFS_BYTES: u64 = 64 * 1024;

// ---------- path discipline (depth-2) ----------
//
// A prefs path is caller/env supplied, so every component is
// checked against the strictest platform's aliasing rules on
// every platform: a name that would alias a different file
// on Windows/NTFS (alternate data streams `name:stream`,
// reserved device stems, trailing dots/spaces Win32 strips)
// or through a case-insensitive filesystem must refuse here
// too, not only when running on that platform — the same
// config may be synced, shared over SMB, or pointed at a
// mounted NTFS volume. The final component must additionally
// never name key material or a credential store: saving
// renames over an owned regular file, so a prefs path aimed
// at `~/.ssh/id_ed25519` or `.env` would otherwise destroy
// the private key/secret it names. Sensitive credential
// directories are refused as any component for the same
// reason (no prefs file belongs inside `.ssh`).

fn eq_ascii_ci(bytes: &[u8], lower: &str) -> bool {
    bytes.len() == lower.len()
        && bytes
            .iter()
            .zip(lower.bytes())
            .all(|(b, l)| b.to_ascii_lowercase() == l)
}

fn is_reserved_device_stem(component: &[u8]) -> bool {
    // Win32 reserves the stem before the first dot, in any
    // case, with any extension: CON, con.txt, Com1.log.
    let stem = match component.iter().position(|b| *b == b'.') {
        Some(dot) => &component[..dot],
        None => component,
    };
    if stem.is_empty() {
        return false;
    }
    ["con", "prn", "aux", "nul", "conin$", "conout$"]
        .iter()
        .any(|r| eq_ascii_ci(stem, r))
        || (stem.len() == 4
            && (eq_ascii_ci(&stem[..3], "com") || eq_ascii_ci(&stem[..3], "lpt"))
            && stem[3].is_ascii_digit())
}

fn is_sensitive_dir_component(component: &[u8]) -> bool {
    [
        ".ssh",
        ".gnupg",
        "gnupg",
        ".aws",
        ".azure",
        ".kube",
        ".docker",
        ".password-store",
        ".pki",
        "keyrings",
        "gcloud",
    ]
    .iter()
    .any(|d| eq_ascii_ci(component, d))
}

fn is_key_material_basename(component: &[u8]) -> bool {
    // Bounded by the path cap; one lowercased copy of the
    // final component only.
    let lower: Vec<u8> = component.iter().map(|b| b.to_ascii_lowercase()).collect();
    let name = lower.as_slice();
    const EXACT: &[&str] = &[
        "id_rsa",
        "id_dsa",
        "id_ecdsa",
        "id_ed25519",
        "id_ecdsa_sk",
        "id_ed25519_sk",
        "id_xmss",
        "authorized_keys",
        "authorized_keys2",
        "known_hosts",
        "known_hosts2",
        ".env",
        ".envrc",
        ".netrc",
        "_netrc",
        ".pgpass",
        ".npmrc",
        ".pypirc",
        ".git-credentials",
        "credentials",
        "credentials.json",
        "credential",
        "secrets",
        "secret",
        "token",
        "tokens",
        "private_key",
        "privatekey",
        "master.key",
        "wallet.dat",
        "keystore",
        "truststore",
        "shadow",
        "gshadow",
        "passwd",
        "sudoers",
    ];
    if EXACT.iter().any(|e| name == e.as_bytes()) {
        return true;
    }
    const PREFIXES: &[&str] = &[
        ".env.",
        "credentials.",
        "id_rsa.",
        "id_dsa.",
        "id_ecdsa.",
        "id_ed25519.",
        "authorized_keys.",
        "secret.",
        "secrets.",
        "token.",
        "sudoers.",
    ];
    if PREFIXES.iter().any(|p| name.starts_with(p.as_bytes())) {
        return true;
    }
    const SUFFIXES: &[&str] = &[
        ".pem",
        ".key",
        ".p12",
        ".pfx",
        ".pkcs12",
        ".keystore",
        ".jks",
        ".kdbx",
        ".asc",
        ".gpg",
        ".pgp",
        ".ppk",
        ".der",
        ".crt",
        ".cer",
        ".pub",
        ".keytab",
        ".env",
    ];
    if SUFFIXES.iter().any(|s| name.ends_with(s.as_bytes())) {
        return true;
    }
    const CONTAINS: &[&str] = &[
        "private-key",
        "private_key",
        "secret-key",
        "secret_key",
        "api-key",
        "api_key",
        "access-token",
        "access_token",
        "auth-token",
        "auth_token",
    ];
    CONTAINS
        .iter()
        .any(|c| name.windows(c.len()).any(|w| w == c.as_bytes()))
}

/// One path component under the discipline above.
/// `is_final` is the prefs file name itself.
fn component_disciplined(component: &[u8], is_final: bool) -> bool {
    if component.is_empty()
        || component.first() == Some(&b' ')
        || matches!(component.last(), Some(b'.') | Some(b' '))
        // Control bytes (log injection through a path that
        // reaches a log line), ADS colon, Win32-illegal
        // characters, and a backslash that is a separator
        // on Windows but a name character here.
        || component
            .iter()
            .any(|b| *b < 0x20 || *b == 0x7f || matches!(b, b':' | b'<' | b'>' | b'"' | b'|' | b'?' | b'*' | b'\\'))
        || is_reserved_device_stem(component)
        || is_sensitive_dir_component(component)
    {
        return false;
    }
    !is_final || !is_key_material_basename(component)
}

/// Where lock prefs live by default:
/// `$XDG_CONFIG_HOME/crabby/lock-prefs.txt` or
/// `~/.config/crabby/lock-prefs.txt` on Linux, Application Support
/// on macOS, `%APPDATA%\Crabby\` on Windows. Absolute bases
/// only; `None` when no usable base is known (prefs then stay
/// session-only rather than landing in the cwd).
pub fn default_path() -> Option<PathBuf> {
    default_path_from(
        std::env::var_os("XDG_CONFIG_HOME").map(PathBuf::from),
        std::env::var_os("HOME").map(PathBuf::from),
        std::env::var_os("APPDATA").map(PathBuf::from),
        std::env::consts::OS,
    )
}

/// Pure core of [`default_path`] (widgets pattern).
pub fn default_path_from(
    xdg_config_home: Option<PathBuf>,
    home: Option<PathBuf>,
    appdata: Option<PathBuf>,
    os: &str,
) -> Option<PathBuf> {
    let usable = |p: &PathBuf| {
        let text = p.to_string_lossy();
        if text.is_empty() || text.len() > MAX_PREFS_PATH_BYTES {
            return false;
        }
        // A base with a `..` segment escapes the config root
        // it names (an inherited environment is not proof the
        // session owner chose that target); refuse it and fall
        // through to the next base instead of normalising.
        // Every segment must also pass the same path
        // discipline the prefs path itself is held to
        // (depth-2): no ADS colon, reserved device stem,
        // trailing dot/space alias, control character, or
        // sensitive credential directory (`.ssh` & friends)
        // in a config base, on any platform.
        let segments: Vec<&str> = if os == "windows" {
            text.split(['/', '\\']).collect()
        } else {
            text.split('/').collect()
        };
        if segments.len() > MAX_PREFS_PATH_COMPONENTS {
            return false;
        }
        for (idx, seg) in segments.iter().enumerate() {
            if seg.is_empty() {
                continue;
            }
            // The Windows drive segment (`C:`) is the one
            // place a colon is not an ADS separator.
            if os == "windows"
                && idx == 0
                && seg.len() == 2
                && seg.as_bytes()[0].is_ascii_alphabetic()
                && seg.as_bytes()[1] == b':'
            {
                continue;
            }
            if !component_disciplined(seg.as_bytes(), false) {
                return false;
            }
        }
        if os == "windows" {
            // Local drive only (depth-2): a UNC or verbatim
            // base puts prefs on a network share whose
            // ancestor trust and rename semantics this module
            // cannot authenticate; session-only prefs are
            // the fail-closed answer there.
            let b = text.as_bytes();
            b.len() >= 3
                && b[0].is_ascii_alphabetic()
                && b[1] == b':'
                && (b[2] == b'\\' || b[2] == b'/')
        } else {
            text.starts_with('/')
        }
    };
    let dir = match os {
        "windows" => appdata.filter(|p| usable(p))?.join("Crabby"),
        "macos" => home
            .filter(|p| usable(p))?
            .join("Library/Application Support/Crabby"),
        _ => match xdg_config_home.filter(|p| usable(p)) {
            Some(x) => x.join("crabby"),
            None => home.filter(|p| usable(p))?.join(".config/crabby"),
        },
    };
    Some(dir.join("lock-prefs.txt"))
}

/// Outcome of reading the prefs file, distinguishing a
/// genuinely absent file (first run, ordinary defaults)
/// from an existing-but-refused one (secure fallback).
/// Deciding this from a separate existence check raced:
/// a file created between the check and the open could be
/// refused by the open yet still load permissive defaults.
enum PrefsRead {
    Text(String),
    Missing,
    Refused,
}

/// Caller/env-supplied paths are walked component by
/// component (creating directories on save), so absurd
/// lengths/depths are refused rather than amplified into
/// unbounded syscalls. Real config paths are far below both.
const MAX_PREFS_PATH_BYTES: usize = 64 * 1024;
const MAX_PREFS_PATH_COMPONENTS: usize = 512;

fn split_parent_file(path: &Path) -> Option<(PathBuf, std::ffi::OsString)> {
    let bytes = path.as_os_str().as_encoded_bytes();
    if bytes.len() > MAX_PREFS_PATH_BYTES || path.components().count() > MAX_PREFS_PATH_COMPONENTS {
        return None;
    }
    // A trailing separator or `/.` names a directory, but
    // `file_name` silently strips both and would alias the
    // prefs file itself (`prefs.txt/` loading/saving
    // `prefs.txt`). Refuse the alias instead of resolving it.
    let trailing_dir = bytes.last() == Some(&b'/')
        || bytes.ends_with(b"/.")
        || (cfg!(windows) && (bytes.last() == Some(&b'\\') || bytes.ends_with(b"\\.")));
    if trailing_dir {
        return None;
    }
    // Path discipline (depth-2, see component_disciplined):
    // no `..` traversal component anywhere (the default
    // path already refuses it in a base; a caller-supplied
    // path gets no weaker rule), no UNC/verbatim/device
    // prefix whose trust this module cannot authenticate,
    // and every named component must pass the ADS /
    // reserved-name / trailing-alias / key-material rules.
    // A refused path loads as the secure fallback and
    // refuses to save; it is never normalised into shape.
    let components: Vec<std::path::Component<'_>> = path.components().collect();
    let final_idx = components
        .iter()
        .rposition(|c| matches!(c, std::path::Component::Normal(_)));
    for (idx, comp) in components.iter().enumerate() {
        match comp {
            std::path::Component::Prefix(prefix) => {
                // Only a plain disk prefix (C:) is
                // authenticatable; UNC/verbatim/device
                // prefixes refuse. (PrefixKind is not
                // nameable in std, so judge the spelling.)
                let disk = prefix.as_os_str().to_str().is_some_and(|t| {
                    t.len() == 2 && t.as_bytes()[0].is_ascii_alphabetic() && t.as_bytes()[1] == b':'
                });
                if !disk {
                    return None;
                }
            }
            std::path::Component::RootDir | std::path::Component::CurDir => {}
            std::path::Component::ParentDir => return None,
            std::path::Component::Normal(name) => {
                if !component_disciplined(name.as_encoded_bytes(), Some(idx) == final_idx) {
                    return None;
                }
            }
        }
    }
    if final_idx.is_none() {
        return None;
    }
    let file = path.file_name()?.to_os_string();
    let parent = match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p.to_path_buf(),
        _ => PathBuf::from("."),
    };
    Some((parent, file))
}

#[cfg(target_os = "macos")]
fn is_macos_canonical_link(path: &Path) -> bool {
    let Ok(target) = std::fs::read_link(path) else {
        return false;
    };
    matches!(
        (path.to_str(), target.to_str()),
        (Some("/tmp"), Some("private/tmp"))
            | (Some("/var"), Some("private/var"))
            | (Some("/etc"), Some("private/etc"))
    )
}

/// macOS spells its temp/state dirs through /tmp, /var and
/// /etc links to /private/*. Rewrite exactly those canonical
/// prefixes to their target spelling so the no-follow walk
/// below does not refuse every prefs file under a runner
/// temp dir; any other symlinked component still refuses.
/// macOS only: on Linux/Android a `/tmp -> private/tmp` link
/// is an ordinary symlinked component and must refuse like
/// any other, not be rewritten past the no-follow walk.
#[cfg(not(target_os = "macos"))]
fn canonical_macos_parent(parent: &Path) -> PathBuf {
    parent.to_path_buf()
}

#[cfg(target_os = "macos")]
fn canonical_macos_parent(parent: &Path) -> PathBuf {
    for link in ["/tmp", "/var", "/etc"] {
        let link_path = Path::new(link);
        if is_macos_canonical_link(link_path) {
            if let Ok(rest) = parent.strip_prefix(link_path) {
                return Path::new("/private").join(&link[1..]).join(rest);
            }
        }
    }
    parent.to_path_buf()
}

// Fd-relative prefs IO (Linux/Android/macOS): every parent
// component is opened relative to a pinned parent fd with
// O_NOFOLLOW|O_DIRECTORY, the temp file is created and
// renamed with openat/renameat inside that pinned directory,
// and the prefs file itself is opened with openat. There is
// no check-then-use by path, so a component swapped for a
// symlink between validation and use cannot redirect the
// read or the rename into the link target. openat/mkdirat/
// renameat/unlinkat are libc (OS API) declarations, the same
// pattern core's contained extraction uses; no new dep.
#[cfg(any(target_os = "linux", target_os = "android", target_os = "macos"))]
mod fdio {
    use super::{canonical_macos_parent, PrefsRead, MAX_PREFS_BYTES};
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
        fn fchmod(fd: i32, mode: u32) -> i32;
        fn fchmodat(dirfd: i32, pathname: *const std::ffi::c_char, mode: u32, flags: i32) -> i32;
        fn fstatat(dirfd: i32, pathname: *const std::ffi::c_char, buf: *mut u8, flags: i32) -> i32;
    }

    #[cfg(any(
        all(
            any(target_os = "linux", target_os = "android"),
            any(
                target_arch = "x86_64",
                target_arch = "aarch64",
                target_arch = "riscv64"
            )
        ),
        target_os = "macos"
    ))]
    const AT_SYMLINK_NOFOLLOW: i32 = 0x100;

    fn effective_uid() -> u32 {
        // The effective uid is who the process acts as (and
        // who newly created files belong to); the real uid
        // would misjudge ownership under setuid helpers.
        foundation::fs::effective_uid()
    }

    /// Authenticate a pinned directory fd. The final prefs
    /// directory must belong to the effective user and not be
    /// group/world-writable, or another local user could
    /// plant/replace the prefs file inside it. A pre-existing
    /// group-writable final directory owned by us (a
    /// group-private umask such as 0007 creates 0770 dirs) is
    /// repaired to 0700 on the save walk (`repair`); on the
    /// read walk it is refused, so load fails closed to the
    /// secure fallback until a save repairs it. Ancestors
    /// may belong to anyone (root-owned `/`, `/home`, ...)
    /// and may be group-writable (group-private homes are
    /// legitimate; group members renaming the final
    /// directory away remains a documented residual), but a
    /// world-writable non-sticky ancestor lets any local
    /// user rename components under us; sticky ancestors
    /// (`/tmp`) are fine because only owners can rename
    /// their entries.
    fn check_dir_auth(dir: &File, is_final: bool, repair: bool) -> io::Result<()> {
        let meta = dir.metadata()?;
        let mode = meta.mode();
        if is_final
            && repair
            && meta.is_dir()
            && meta.uid() == effective_uid()
            && mode & 0o002 == 0
            && mode & 0o020 != 0
        {
            // SAFETY: dir is a live directory fd we own.
            if unsafe { fchmod(dir.as_raw_fd(), 0o700) } != 0 {
                return Err(io::Error::last_os_error());
            }
            return Ok(());
        }
        let refused = if is_final {
            !meta.is_dir() || meta.uid() != effective_uid() || mode & 0o7022 != 0
        } else {
            // Ancestor rename vector (lock6): a group- or
            // world-writable ancestor we do not own lets
            // its writers rename the final directory away
            // (load then sees Missing). Sticky ancestors
            // (/tmp) are exempt: only owners rename there.
            // Our own group-writable home stays legitimate.
            !meta.is_dir()
                || (mode & 0o002 != 0 && mode & 0o1000 == 0)
                || (mode & 0o020 != 0 && mode & 0o1000 == 0 && meta.uid() != effective_uid())
        };
        if refused {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                if is_final {
                    "prefs directory is not owned by the effective user or is group/world-writable"
                } else {
                    "prefs directory ancestor is group/world-writable, not sticky, and not owned by the effective user"
                },
            ));
        }
        Ok(())
    }

    /// `fstatat(AT_SYMLINK_NOFOLLOW)` in the pinned directory:
    /// `(mode, uid, dev, ino)` of the entry itself, `None`
    /// when absent. The stat buffer is opaque; only the
    /// fields above are read, at their libc offsets for the
    /// supported layouts. Other architectures fall back to a
    /// no-follow non-blocking open, which reports the same
    /// fields (a symlink surfaces as ELOOP).
    #[cfg(any(
        all(
            any(target_os = "linux", target_os = "android"),
            any(
                target_arch = "x86_64",
                target_arch = "aarch64",
                target_arch = "riscv64"
            )
        ),
        target_os = "macos"
    ))]
    fn stat_at(dir: &File, name: &OsStr) -> io::Result<Option<(u32, u32, u64, u64)>> {
        let cname = c_name(name)?;
        let mut buf = [0u8; 256];
        // SAFETY: cname is a valid NUL-terminated string, dir
        // is a live directory fd, and buf is larger than any
        // supported platform's struct stat.
        let rc = unsafe {
            fstatat(
                dir.as_raw_fd(),
                cname.as_ptr(),
                buf.as_mut_ptr(),
                AT_SYMLINK_NOFOLLOW,
            )
        };
        if rc != 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::NotFound {
                return Ok(None);
            }
            return Err(err);
        }
        let read_u32 = |off: usize| u32::from_ne_bytes(buf[off..off + 4].try_into().unwrap());
        let read_u64 = |off: usize| u64::from_ne_bytes(buf[off..off + 8].try_into().unwrap());
        #[cfg(target_os = "macos")]
        let fields = (
            u32::from(u16::from_ne_bytes(buf[4..6].try_into().unwrap())),
            read_u32(16),
            i32::from_ne_bytes(buf[0..4].try_into().unwrap()) as u64,
            read_u64(8),
        );
        #[cfg(all(
            any(target_os = "linux", target_os = "android"),
            target_arch = "x86_64"
        ))]
        let fields = (read_u32(24), read_u32(28), read_u64(0), read_u64(8));
        #[cfg(all(
            any(target_os = "linux", target_os = "android"),
            any(target_arch = "aarch64", target_arch = "riscv64")
        ))]
        let fields = (read_u32(16), read_u32(24), read_u64(0), read_u64(8));
        Ok(Some(fields))
    }

    #[cfg(not(any(
        all(
            any(target_os = "linux", target_os = "android"),
            any(
                target_arch = "x86_64",
                target_arch = "aarch64",
                target_arch = "riscv64"
            )
        ),
        target_os = "macos"
    )))]
    fn stat_at(dir: &File, name: &OsStr) -> io::Result<Option<(u32, u32, u64, u64)>> {
        match open_at(dir, name, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC, 0) {
            Ok(handle) => {
                let meta = handle.metadata()?;
                Ok(Some((meta.mode(), meta.uid(), meta.dev(), meta.ino())))
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
            // ELOOP (40 on Linux/Android, 62 on macOS): the
            // entry is a symlink; report it as one.
            Err(e) if matches!(e.raw_os_error(), Some(40) | Some(62)) => {
                Ok(Some((0o120_000, effective_uid(), 0, 0)))
            }
            Err(e) => Err(e),
        }
    }

    /// Before renaming over the prefs name, refuse an
    /// existing destination that is neither an owned regular
    /// file nor a symlink: renaming over a fifo/device/
    /// directory or another user's file would destroy an
    /// entry we do not own. Missing, owned-regular and
    /// symlink (the link itself is replaced, never followed)
    /// destinations are fine.
    fn check_destination(dir: &File, file: &OsStr) -> io::Result<()> {
        match stat_at(dir, file)? {
            None => Ok(()),
            Some((mode, _, _, _)) if mode & 0o170_000 == 0o120_000 => Ok(()),
            Some((mode, uid, _, _)) if mode & 0o170_000 == 0o100_000 && uid == effective_uid() => {
                Ok(())
            }
            Some(_) => Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "existing prefs destination is not an owned regular file or symlink",
            )),
        }
    }

    /// Unlink our temp entry only when the name still points
    /// at the inode we created: if it was swapped, the entry
    /// now there is someone else's and must be left alone.
    fn cleanup_temp(dir: &File, tmp: &OsStr, tmp_id: Option<(u64, u64)>) {
        let Some((dev, ino)) = tmp_id else {
            return;
        };
        if let Ok(Some((mode, _, entry_dev, entry_ino))) = stat_at(dir, tmp) {
            if mode & 0o170_000 == 0o100_000 && entry_dev == dev && entry_ino == ino {
                if let Ok(c_tmp) = c_name(tmp) {
                    // SAFETY: c_tmp is valid; unlinkat in the
                    // pinned directory names the verified entry.
                    unsafe { unlinkat(dir.as_raw_fd(), c_tmp.as_ptr(), 0) };
                }
            }
        }
    }

    fn c_name(name: &OsStr) -> io::Result<CString> {
        CString::new(name.as_bytes())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "prefs path contains NUL"))
    }

    fn open_at(dir: &File, name: &OsStr, flags: i32, mode: u32) -> io::Result<File> {
        let cname = c_name(name)?;
        // SAFETY: cname is a valid NUL-terminated string for
        // the call; dir is a live directory fd. The mode
        // argument is consumed only with O_CREAT.
        let fd = unsafe { openat(dir.as_raw_fd(), cname.as_ptr(), flags, mode) };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: fd was just returned by openat and is owned
        // by nobody else.
        Ok(unsafe { File::from_raw_fd(fd) })
    }

    /// Pin `parent` by walking each component from `/` (or
    /// `.` for a relative parent) with O_NOFOLLOW, creating
    /// missing components first when `create` is set.
    /// A symlinked or non-directory component fails the walk
    /// at the moment of use, not at an earlier check. Every
    /// directory on the walk is authenticated (see
    /// `check_dir_auth`): the final directory must be owned
    /// by the effective user and not group/world-writable,
    /// and no ancestor may be group/world-writable unless
    /// sticky. Newly created directories are fchmodded 0700
    /// so a restrictive umask cannot make them unloadable
    /// (or a permissive one group/world-writable), and the
    /// containing directory is fsynced after each creation.
    fn open_parent(parent: &Path, create: bool) -> io::Result<File> {
        let parent = canonical_macos_parent(parent);
        let components: Vec<Component<'_>> = parent.components().collect();
        // The last Normal/ParentDir component names the final
        // directory; with none (`/`, `.`) the starting fd is
        // itself the final directory.
        let final_idx = components
            .iter()
            .rposition(|c| matches!(c, Component::Normal(_) | Component::ParentDir));
        let mut cur = if parent.is_absolute() {
            File::open("/")?
        } else {
            File::open(".")?
        };
        check_dir_auth(&cur, final_idx.is_none(), create)?;
        for (idx, comp) in components.into_iter().enumerate() {
            let name = match comp {
                Component::RootDir | Component::CurDir => continue,
                Component::ParentDir => OsStr::new(".."),
                Component::Normal(name) => name,
                Component::Prefix(_) => {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "prefs path has a platform prefix",
                    ))
                }
            };
            let mut created = false;
            if create && name != ".." {
                let cname = c_name(name)?;
                // SAFETY: as open_at. EEXIST is fine: the
                // no-follow open below verifies what is there
                // is a real directory, not a planted link.
                let rc = unsafe { mkdirat(cur.as_raw_fd(), cname.as_ptr(), 0o700) };
                if rc == 0 {
                    created = true;
                    // Restrictive umask (lock6): mkdirat mode
                    // 0700 under umask 0700 creates 0000, and
                    // the open below would fail EACCES before
                    // fchmod could repair it. Pin via the
                    // parent fd first (no-follow: the entry
                    // we just created, never a swapped link).
                    let rc = unsafe {
                        // AT_SYMLINK_NOFOLLOW is 0x100 on Linux/Android/macOS.
                        fchmodat(cur.as_raw_fd(), cname.as_ptr(), 0o700, 0x100)
                    };
                    if rc != 0 {
                        return Err(io::Error::last_os_error());
                    }
                    // Make the new entry durable in its parent.
                    cur.sync_all()?;
                } else {
                    let err = io::Error::last_os_error();
                    if err.raw_os_error() != Some(17) {
                        return Err(err);
                    }
                }
            }
            let next = open_at(
                &cur,
                name,
                O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC,
                0,
            )?;
            if created {
                // mkdirat's mode is masked by umask; pin the
                // directory we just created to exactly 0700.
                // SAFETY: next is a live directory fd.
                let rc = unsafe { fchmod(next.as_raw_fd(), 0o700) };
                if rc != 0 {
                    return Err(io::Error::last_os_error());
                }
                next.sync_all()?;
            }
            check_dir_auth(&next, Some(idx) == final_idx, create)?;
            cur = next;
        }
        Ok(cur)
    }

    pub fn read_prefs(path: &Path) -> PrefsRead {
        let Some((parent, file)) = super::split_parent_file(path) else {
            return PrefsRead::Refused;
        };
        let dir = match open_parent(&parent, false) {
            Ok(dir) => dir,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return PrefsRead::Missing,
            Err(_) => return PrefsRead::Refused,
        };
        // No-follow, non-blocking: a symlinked prefs file is
        // not read through (save replaces it by rename, so
        // load must not trust a target save would never
        // write), and a fifo refuses instead of blocking.
        let file_handle = match open_at(
            &dir,
            &file,
            O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC,
            0,
        ) {
            Ok(f) => f,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return PrefsRead::Missing,
            Err(_) => return PrefsRead::Refused,
        };
        let Ok(meta) = file_handle.metadata() else {
            return PrefsRead::Refused;
        };
        // Anything but an exactly-0600, effective-user-owned,
        // single-link regular file can preselect the
        // user/session or weaken lock policy; save writes
        // exactly that, so anything else (even a merely
        // group/world-readable 0644) was not written by us.
        if !meta.is_file()
            || meta.mode() & 0o7777 != 0o600
            || meta.uid() != effective_uid()
            || meta.nlink() != 1
        {
            return PrefsRead::Refused;
        }
        // Read cap+1 bytes so oversize is proven, not
        // truncated into a parseable prefix.
        let mut buf = Vec::new();
        if (&file_handle)
            .take(MAX_PREFS_BYTES + 1)
            .read_to_end(&mut buf)
            .is_err()
            || buf.len() as u64 > MAX_PREFS_BYTES
        {
            return PrefsRead::Refused;
        }
        // The file must not have changed under the read
        // (in-place rewrite racing the metadata check could
        // otherwise pair an owner-only verdict with weakened
        // contents, or vice versa).
        let Ok(after) = file_handle.metadata() else {
            return PrefsRead::Refused;
        };
        if after.dev() != meta.dev()
            || after.ino() != meta.ino()
            || after.mode() != meta.mode()
            || after.uid() != meta.uid()
            || after.nlink() != meta.nlink()
            || after.len() != meta.len()
            || after.mtime() != meta.mtime()
            || after.mtime_nsec() != meta.mtime_nsec()
            // ctime too (depth-2): mtime can be set back by
            // the owner after an in-place rewrite, ctime
            // cannot, so a same-length rewrite with a
            // restored mtime still refuses.
            || after.ctime() != meta.ctime()
            || after.ctime_nsec() != meta.ctime_nsec()
            || buf.len() as u64 != meta.len()
        {
            return PrefsRead::Refused;
        }
        match String::from_utf8(buf) {
            Ok(text) => PrefsRead::Text(text),
            Err(_) => PrefsRead::Refused,
        }
    }

    /// Write via a fresh, exclusively-created temp file with
    /// an unpredictable short name inside the pinned parent
    /// directory, then renameat over the prefs name and
    /// fsync the directory. A pre-planted symlink at any
    /// predictable temp path is never followed, truncated,
    /// or removed. The temp is fchmodded exactly 0600 so
    /// umask cannot make the saved prefs unloadable, the
    /// existing destination is authenticated before the
    /// rename (see `check_destination`), and a failed save
    /// unlinks the temp name only while it still names the
    /// inode we created — never after a successful rename,
    /// when that name could be someone else's new entry.
    /// Renaming over a symlinked prefs name replaces the
    /// link itself.
    pub fn save_atomic(path: &Path, text: &str) -> io::Result<()> {
        let (parent, file) = super::split_parent_file(path).ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidInput, "prefs path has no file name")
        })?;
        let dir = open_parent(&parent, true)?;
        use std::sync::atomic::{AtomicU64, Ordering};
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let nonce = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let mut last_err = None;
        for attempt in 0..16u32 {
            let seq = COUNTER.fetch_add(1, Ordering::Relaxed);
            // Short fixed prefix: embedding the prefs file
            // name would push long (but legal) names past
            // NAME_MAX and make them unsaveable.
            let tmp_name = format!(
                ".crabby-lock.tmp-{}-{nonce}-{seq}-{attempt}",
                std::process::id()
            );
            let tmp = OsStr::new(&tmp_name);
            match open_at(
                &dir,
                tmp,
                O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC,
                0o600,
            ) {
                Ok(mut handle) => {
                    let tmp_id = handle.metadata().ok().map(|m| (m.dev(), m.ino()));
                    let mut renamed = false;
                    let result = (|| -> io::Result<()> {
                        // SAFETY: handle is a live file fd.
                        // Pin exactly 0600 regardless of umask.
                        let rc = unsafe { fchmod(handle.as_raw_fd(), 0o600) };
                        if rc != 0 {
                            return Err(io::Error::last_os_error());
                        }
                        handle.write_all(text.as_bytes())?;
                        handle.sync_all()?;
                        check_destination(&dir, &file)?;
                        let c_tmp = c_name(tmp)?;
                        let c_file = c_name(&file)?;
                        // SAFETY: both names are valid
                        // NUL-terminated strings; dir is the
                        // pinned parent fd for both.
                        let rc = unsafe {
                            renameat(
                                dir.as_raw_fd(),
                                c_tmp.as_ptr(),
                                dir.as_raw_fd(),
                                c_file.as_ptr(),
                            )
                        };
                        if rc != 0 {
                            return Err(io::Error::last_os_error());
                        }
                        renamed = true;
                        // A sync failure here is reported, but
                        // the rename already landed: the temp
                        // name must not be unlinked below.
                        dir.sync_all()
                    })();
                    drop(handle);
                    if let Err(e) = result {
                        if !renamed {
                            cleanup_temp(&dir, tmp, tmp_id);
                        }
                        return Err(e);
                    }
                    return Ok(());
                }
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
                    last_err = Some(e);
                    continue;
                }
                Err(e) => return Err(e),
            }
        }
        Err(last_err.unwrap_or_else(|| {
            io::Error::new(io::ErrorKind::AlreadyExists, "temp prefs file exists")
        }))
    }
}

#[cfg(any(target_os = "linux", target_os = "android", target_os = "macos"))]
fn read_prefs(path: &Path) -> PrefsRead {
    fdio::read_prefs(path)
}

#[cfg(any(target_os = "linux", target_os = "android", target_os = "macos"))]
fn save_atomic(path: &Path, text: &str) -> std::io::Result<()> {
    fdio::save_atomic(path, text)
}

// Path-based fallback for platforms without the fd-relative
// walk above (Windows and other Unix). The existence race is
// still closed by deciding Missing vs Refused from the open
// itself; component-swap TOCTOU on these platforms remains
// an honest limit (no dirfd-relative rename in std).
#[cfg(all(
    not(any(target_os = "linux", target_os = "android", target_os = "macos")),
    unix
))]
fn effective_uid() -> u32 {
    // The effective uid is who the process acts as (and who
    // newly created files belong to).
    foundation::fs::effective_uid()
}

#[cfg(not(any(target_os = "linux", target_os = "android", target_os = "macos")))]
fn read_prefs(path: &Path) -> PrefsRead {
    let Some((parent, _)) = split_parent_file(path) else {
        return PrefsRead::Refused;
    };
    if check_parent_components(&parent).is_err() {
        return PrefsRead::Refused;
    }
    // Refuse anything but a regular file before opening it:
    // on Windows a reparse point would otherwise be followed
    // (std has no no-follow open there), and save replaces
    // the link itself, so load must not trust its target; a
    // fifo/device/directory must refuse here rather than
    // block or trigger device semantics in the open on
    // fallback Unix without known O_NONBLOCK values.
    // A missing file falls through to the open, which still
    // decides Missing vs Refused without a racy pre-check.
    if let Ok(md) = std::fs::symlink_metadata(path) {
        if !md.is_file() {
            return PrefsRead::Refused;
        }
    }
    let mut options = std::fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        // Per-OS O_NOFOLLOW|O_NONBLOCK values (lock4):
        // the BSD numbers are O_CREAT|O_NDELAY on illumos,
        // which created the prefs file on a missing load.
        #[cfg(any(
            target_os = "freebsd",
            target_os = "netbsd",
            target_os = "openbsd",
            target_os = "dragonfly"
        ))]
        options.custom_flags(0x0100 | 0x0004);
        #[cfg(any(target_os = "illumos", target_os = "solaris"))]
        options.custom_flags(0x20000 | 0x0004);
        // Other fallback Unix: no guessed numeric flags;
        // the symlink pre-check above is the guard.
    }
    let file = match options.open(path) {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return PrefsRead::Missing,
        Err(_) => return PrefsRead::Refused,
    };
    let Ok(meta) = file.metadata() else {
        return PrefsRead::Refused;
    };
    if !meta.is_file() {
        return PrefsRead::Refused;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        // Exactly 0600, effective-user-owned, single link:
        // anything else was not written by save.
        if meta.mode() & 0o7777 != 0o600 || meta.uid() != effective_uid() || meta.nlink() != 1 {
            return PrefsRead::Refused;
        }
    }
    let mut buf = Vec::new();
    if (&file)
        .take(MAX_PREFS_BYTES + 1)
        .read_to_end(&mut buf)
        .is_err()
        || buf.len() as u64 > MAX_PREFS_BYTES
    {
        return PrefsRead::Refused;
    }
    // Same changed-under-read recheck as the fd-relative
    // path: an in-place rewrite racing the metadata verdict
    // must not pair it with different contents.
    let Ok(after) = file.metadata() else {
        return PrefsRead::Refused;
    };
    if after.len() != meta.len() || buf.len() as u64 != meta.len() {
        return PrefsRead::Refused;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if after.dev() != meta.dev()
            || after.ino() != meta.ino()
            || after.mode() != meta.mode()
            || after.uid() != meta.uid()
            || after.nlink() != meta.nlink()
            || after.mtime() != meta.mtime()
            || after.mtime_nsec() != meta.mtime_nsec()
            // ctime cannot be set back after a rewrite
            // (depth-2, parity with the fd-relative path).
            || after.ctime() != meta.ctime()
            || after.ctime_nsec() != meta.ctime_nsec()
        {
            return PrefsRead::Refused;
        }
    }
    match String::from_utf8(buf) {
        Ok(text) => PrefsRead::Text(text),
        Err(_) => PrefsRead::Refused,
    }
}

#[cfg(not(any(target_os = "linux", target_os = "android", target_os = "macos")))]
fn check_parent_components(parent: &Path) -> std::io::Result<()> {
    let parent = canonical_macos_parent(parent);
    let mut cur = std::path::PathBuf::new();
    for comp in parent.components() {
        cur.push(comp.as_os_str());
        // Only a genuinely missing component is skipped (the
        // caller's open/creation decides Missing); any other
        // metadata failure means the component could not be
        // authenticated, so fail closed. Error messages never
        // embed the path: it can carry the account name or
        // other private directory names into logs.
        let md = match std::fs::symlink_metadata(&cur) {
            Ok(md) => md,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(e) => return Err(e),
        };
        if md.file_type().is_symlink() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "prefs directory component is a symlink",
            ));
        }
        if !md.is_dir() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "prefs directory component is not a directory",
            ));
        }
        // Ancestor authentication (lock4/lock6 parity with
        // the fd-relative walk): a world-writable non-sticky
        // ancestor lets anyone rename the final directory
        // away (deletion-to-defaults / swap), and so does a
        // group-writable non-sticky ancestor we do not own.
        // Our own group-writable home stays legitimate;
        // sticky ancestors (`/tmp`) only let owners rename.
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            if md.mode() & 0o002 != 0 && md.mode() & 0o1000 == 0 {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    "prefs directory ancestor is world-writable and not sticky",
                ));
            }
            if md.mode() & 0o020 != 0 && md.mode() & 0o1000 == 0 && md.uid() != effective_uid() {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    "prefs directory ancestor is group-writable, not sticky, and not owned by the effective user",
                ));
            }
        }
    }
    // Authenticate the final directory where the platform
    // exposes ownership/mode: it must belong to the
    // effective user and not be group/world-writable, or
    // another local user could plant the prefs file. A
    // missing final directory is not refused here — the
    // caller's open (read) or creation (save) decides.
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        match std::fs::symlink_metadata(&parent) {
            Ok(md) => {
                if md.uid() != effective_uid() || md.mode() & 0o7022 != 0 {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::PermissionDenied,
                        "prefs directory is not owned by the effective user or is group/world-writable",
                    ));
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

/// Fallback destination authentication before rename:
/// refuse an existing entry that is neither an owned
/// regular file nor a symlink (fifo, device, directory, or
/// another user's file). Missing is fine; a symlink is
/// replaced itself, never followed.
#[cfg(not(any(target_os = "linux", target_os = "android", target_os = "macos")))]
fn check_destination(path: &Path) -> std::io::Result<()> {
    let md = match std::fs::symlink_metadata(path) {
        Ok(md) => md,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e),
    };
    if md.file_type().is_symlink() {
        return Ok(());
    }
    if !md.is_file() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "existing prefs destination is not an owned regular file or symlink",
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if md.uid() != effective_uid() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "existing prefs destination is not an owned regular file or symlink",
            ));
        }
    }
    Ok(())
}

/// Unlink our temp file only while the name still points
/// at the inode we created (Unix); never called after a
/// successful rename.
#[cfg(not(any(target_os = "linux", target_os = "android", target_os = "macos")))]
fn remove_temp_if_same(tmp: &Path, tmp_id: Option<(u64, u64)>) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let Some((dev, ino)) = tmp_id else {
            return;
        };
        if let Ok(md) = std::fs::symlink_metadata(tmp) {
            if md.dev() == dev && md.ino() == ino {
                let _ = std::fs::remove_file(tmp);
            }
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tmp_id;
        let _ = std::fs::remove_file(tmp);
    }
}

#[cfg(not(any(target_os = "linux", target_os = "android", target_os = "macos")))]
fn save_atomic(path: &Path, text: &str) -> std::io::Result<()> {
    #[cfg(unix)]
    use std::os::unix::fs::PermissionsExt;
    let (parent, _file) = split_parent_file(path).ok_or_else(|| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "prefs path has no file name",
        )
    })?;
    check_parent_components(&parent)?;
    // Remember which directories creation will add so they
    // can be pinned 0700 afterwards: create_dir_all's modes
    // are masked by umask, which must not make the prefs
    // directory unloadable or group/world-writable.
    #[cfg(unix)]
    let missing_dirs: Vec<PathBuf> = {
        let mut missing = Vec::new();
        let mut cur = PathBuf::new();
        for comp in parent.components() {
            cur.push(comp.as_os_str());
            if matches!(
                std::fs::symlink_metadata(&cur),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound
            ) {
                missing.push(cur.clone());
            }
        }
        missing
    };
    std::fs::create_dir_all(&parent)?;
    #[cfg(unix)]
    for dir in &missing_dirs {
        // Never chmod through a planted symlink (lock4):
        // recheck immediately before, refuse links and
        // non-owned dirs; the authentication below then
        // refuses the save outright.
        use std::os::unix::fs::MetadataExt;
        match std::fs::symlink_metadata(dir) {
            Ok(md)
                if md.is_dir() && !md.file_type().is_symlink() && md.uid() == effective_uid() =>
            {
                let _ = std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700));
            }
            _ => {}
        }
    }
    check_parent_components(&parent)?;
    use std::sync::atomic::{AtomicU64, Ordering};
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let nonce = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let mut last_err = None;
    for attempt in 0..16u32 {
        let seq = COUNTER.fetch_add(1, Ordering::Relaxed);
        // Short fixed prefix: embedding the prefs file name
        // would push long (but legal) names past NAME_MAX.
        let tmp_name = format!(
            ".crabby-lock.tmp-{}-{nonce}-{seq}-{attempt}",
            std::process::id()
        );
        let tmp = parent.join(&tmp_name);
        let mut options = std::fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        match options.open(&tmp) {
            Ok(mut handle) => {
                let tmp_id: Option<(u64, u64)> = {
                    #[cfg(unix)]
                    {
                        use std::os::unix::fs::MetadataExt;
                        handle.metadata().ok().map(|m| (m.dev(), m.ino()))
                    }
                    #[cfg(not(unix))]
                    {
                        None
                    }
                };
                let result = (|| -> std::io::Result<()> {
                    // Pin exactly 0600 regardless of umask so
                    // the saved prefs stay loadable.
                    #[cfg(unix)]
                    handle.set_permissions(std::fs::Permissions::from_mode(0o600))?;
                    handle.write_all(text.as_bytes())?;
                    handle.sync_all()?;
                    check_destination(path)
                })();
                drop(handle);
                if let Err(e) = result {
                    remove_temp_if_same(&tmp, tmp_id);
                    return Err(e);
                }
                if let Err(e) = std::fs::rename(&tmp, path) {
                    remove_temp_if_same(&tmp, tmp_id);
                    return Err(e);
                }
                // Renamed: never unlink the temp name now.
                #[cfg(unix)]
                if let Ok(d) = std::fs::File::open(&parent) {
                    let _ = d.sync_all();
                }
                return Ok(());
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                last_err = Some(e);
                continue;
            }
            Err(e) => return Err(e),
        }
    }
    Err(last_err.unwrap_or_else(|| {
        std::io::Error::new(std::io::ErrorKind::AlreadyExists, "temp prefs file exists")
    }))
}

/// Strict flag parse: only `0`/`1` count. Garbage keeps the
/// current (safe default) value instead of silently turning a
/// lock protection off.
/// Canonical unsigned decimal as `serialize` emits: digits
/// only, no sign, no leading zeros except `0` itself.
/// `+1`/`01`/`-5` keep the safe default instead of being
/// reinterpreted (or clamped) into a different policy.
fn parse_canonical_u32(raw: &str) -> Option<u32> {
    if raw.is_empty()
        || !raw.bytes().all(|b| b.is_ascii_digit())
        || (raw.len() > 1 && raw.starts_with('0'))
    {
        return None;
    }
    raw.parse().ok()
}

fn parse_flag(raw: &str) -> Option<bool> {
    match raw {
        "1" => Some(true),
        "0" => Some(false),
        _ => None,
    }
}

use crate::model::{
    should_lock, AccessibilitySettings, AutoLockPolicy, LockTrigger, NotificationPrivacy,
};

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LockPrefs {
    pub policy: AutoLockPolicy,
    pub accessibility: AccessibilitySettings,
}

fn flag(b: bool) -> &'static str {
    if b {
        "1"
    } else {
        "0"
    }
}

fn privacy_tag(p: NotificationPrivacy) -> &'static str {
    match p {
        NotificationPrivacy::ShowAll => "show-all",
        NotificationPrivacy::HideBody => "hide-body",
        NotificationPrivacy::HideAll => "hide-all",
    }
}

fn parse_privacy(s: &str) -> Option<NotificationPrivacy> {
    match s {
        "show-all" => Some(NotificationPrivacy::ShowAll),
        "hide-body" => Some(NotificationPrivacy::HideBody),
        "hide-all" => Some(NotificationPrivacy::HideAll),
        _ => None,
    }
}

impl LockPrefs {
    pub fn serialize(&self) -> String {
        // Write the sanitized policy, never raw public-field
        // values: an idle of u32::MAX or a grace of i64::MAX
        // assigned directly must not land in the file for a
        // later reader to reinterpret.
        let policy = self.policy.sanitized();
        let p = &policy;
        let a = &self.accessibility;
        format!(
            "crabby-lock\t1\n\
             idle\t{}\n\
             suspend\t{}\n\
             lid\t{}\n\
             grace\t{}\n\
             privacy\t{}\n\
             media\t{}\n\
             switching\t{}\n\
             a11y\t{}\t{}\t{}\t{}\t{}\n",
            p.idle_minutes
                .map(|m| m.to_string())
                .unwrap_or_else(|| "never".into()),
            flag(p.lock_on_suspend),
            flag(p.lock_on_lid_close),
            p.grace_secs,
            privacy_tag(p.privacy),
            flag(p.show_media_controls),
            flag(p.allow_user_switching),
            flag(a.large_text),
            flag(a.high_contrast),
            flag(a.reduce_motion),
            flag(a.announcements),
            flag(a.focus_credential_first)
        )
    }

    /// Fallback when an existing prefs file is refused or
    /// corrupt: stricter than first-run defaults, so
    /// corrupting the file cannot re-enable user switching
    /// or media controls the user had turned off.
    pub fn secure_fallback() -> LockPrefs {
        let mut prefs = LockPrefs::default();
        prefs.policy.show_media_controls = false;
        prefs.policy.allow_user_switching = false;
        prefs.policy.privacy = NotificationPrivacy::HideAll;
        // Every security field explicit (lock7): corrupting
        // a stricter file must not relax idle/suspend/lid/
        // grace to defaults either. Idle is the strictest
        // writer value (depth-2), not the first-run default:
        // a refused/corrupt file must not relax a 1-minute
        // user setting to 5 minutes.
        prefs.policy.idle_minutes = Some(1);
        prefs.policy.lock_on_suspend = true;
        prefs.policy.lock_on_lid_close = true;
        prefs.policy.grace_secs = 0;
        prefs
    }

    /// Exact writer grammar, fail-closed: the text must be
    /// exactly the nine LF-terminated rows `serialize` emits,
    /// in order, with writer-range values. Anything else —
    /// partial, CRLF, duplicated, reordered, padded or
    /// junk-tailed — loads [`LockPrefs::secure_fallback`]
    /// whole, never permissive first-run defaults, so
    /// weakening values (idle never, suspend/lid off,
    /// show-all) in a hand-edited or forged file never apply
    /// piecemeal and corrupting the file cannot re-enable
    /// media controls or user switching.
    pub fn deserialize(text: &str) -> LockPrefs {
        Self::deserialize_strict(text).unwrap_or_else(LockPrefs::secure_fallback)
    }

    fn deserialize_strict(text: &str) -> Option<LockPrefs> {
        if text.len() as u64 > MAX_PREFS_BYTES || !text.ends_with('\n') || text.contains('\r') {
            return None;
        }
        let lines: Vec<&str> = text[..text.len() - 1].split('\n').collect();
        if lines.len() != 9 || lines[0] != "crabby-lock\t1" {
            return None;
        }
        let row = |i: usize, key: &str| -> Option<&str> {
            lines[i].strip_prefix(key)?.strip_prefix('\t')
        };
        let flag_row = |i: usize, key: &str| row(i, key).and_then(parse_flag);
        let idle = match row(1, "idle") {
            Some("never") => None,
            Some(raw) => match parse_canonical_u32(raw) {
                Some(m @ 1..=480) => Some(m),
                _ => return None,
            },
            None => return None,
        };
        let (Some(suspend), Some(lid)) = (flag_row(2, "suspend"), flag_row(3, "lid")) else {
            return None;
        };
        let Some(grace) = row(4, "grace")
            .and_then(parse_canonical_u32)
            .filter(|g| *g <= 300)
        else {
            return None;
        };
        let Some(privacy) = row(5, "privacy").and_then(parse_privacy) else {
            return None;
        };
        let (Some(media), Some(switching)) = (flag_row(6, "media"), flag_row(7, "switching"))
        else {
            return None;
        };
        let a11y: Vec<&str> = lines[8].split('\t').collect();
        if a11y.len() != 6 || a11y[0] != "a11y" || a11y[1..].iter().any(|f| parse_flag(f).is_none())
        {
            return None;
        }
        let b = |i: usize| a11y[i] == "1";
        Some(LockPrefs {
            policy: crate::model::AutoLockPolicy {
                idle_minutes: idle,
                lock_on_suspend: suspend,
                lock_on_lid_close: lid,
                grace_secs: i64::from(grace),
                privacy,
                show_media_controls: media,
                allow_user_switching: switching,
            },
            accessibility: AccessibilitySettings {
                large_text: b(1),
                high_contrast: b(2),
                reduce_motion: b(3),
                announcements: b(4),
                focus_credential_first: b(5),
            },
        })
    }

    pub fn save_to(&self, path: &Path) -> std::io::Result<()> {
        save_atomic(path, &self.serialize())
    }

    pub fn load_from(path: &Path) -> LockPrefs {
        // Missing file = first run, ordinary defaults. An
        // existing but refused/corrupt file gets the stricter
        // secure fallback, never permissive defaults. Which
        // of the two applies is decided by the open itself
        // (see PrefsRead), not a racy existence pre-check,
        // and the read is fd-relative so a parent component
        // swapped for a symlink cannot redirect it.
        match read_prefs(path) {
            PrefsRead::Text(text) => {
                LockPrefs::deserialize_strict(&text).unwrap_or_else(LockPrefs::secure_fallback)
            }
            PrefsRead::Missing => LockPrefs::default(),
            PrefsRead::Refused => LockPrefs::secure_fallback(),
        }
    }
}

// ---------- idle tracking + inhibitors ----------

/// Why idle locking is currently inhibited. Holders must
/// renew; expiry is mandatory.
#[derive(Clone, PartialEq, Eq)]
pub struct LockInhibitor {
    pub holder: String,
    pub reason: String,
    pub expires_at: i64,
    /// When the grant was taken (lock4): an expiry alone
    /// cannot distinguish a legit long grant from one
    /// taken under a forward-jumped clock.
    pub granted_at: i64,
}

// Manual Debug: holder/reason are free text (a call title, a
// document name, an approval prompt) and must not leak into
// logs through a derived Debug. Only the timing is shown.
impl std::fmt::Debug for LockInhibitor {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LockInhibitor")
            .field("expires_at", &self.expires_at)
            .field("granted_at", &self.granted_at)
            .finish_non_exhaustive()
    }
}

pub const MAX_INHIBITOR_SECS: i64 = 4 * 3600;
pub const WARN_BEFORE_LOCK_SECS: i64 = 30;
/// Distinct inhibitor holders are capped so a buggy or hostile
/// caller cannot grow the tracker without bound.
pub const MAX_INHIBITORS: usize = 32;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IdleDecision {
    /// Not idle long enough (or auto-lock off / inhibited).
    KeepUnlocked,
    /// Locking in this many seconds; show the warning.
    Warn { in_secs: i64 },
    /// Lock now.
    LockNow,
}

/// Tracks last input, wake time and inhibitors; decides idle
/// locking with a warning window. Manual/system/suspend/lid
/// triggers bypass inhibitors entirely (see `should_lock`).
#[derive(Clone)]
pub struct IdleTracker {
    last_input_at: i64,
    woke_at: i64,
    inhibitors: Vec<LockInhibitor>,
    /// Latest inhibitor expiry seen, so idle time is credited
    /// from when inhibition actually ended even if `decide`
    /// was not called while the inhibitor was live.
    inhibited_until: i64,
}

// Manual Debug: activity timestamps and inhibitor free text
// (see LockInhibitor) must not leak into logs; count only.
impl std::fmt::Debug for IdleTracker {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("IdleTracker")
            .field("inhibitor_count", &self.inhibitors.len())
            .finish_non_exhaustive()
    }
}

/// Holder identity is exact: a name is accepted only when it
/// is already a clean label of at most 64 chars. Truncating
/// or sanitising an overlong/format-laden name into shape
/// would let two distinct holders collide into one identity
/// (renewing or releasing each other's inhibitor).
fn clean_holder(holder: &str) -> Option<String> {
    // Secret-shaped holders are refused, not redacted into
    // a colliding identity (residuals): `is_clean_label`
    // applies the canonical redactor as a predicate.
    if holder.is_empty() || !crate::shell::is_clean_label(holder, 64) {
        None
    } else {
        Some(holder.to_string())
    }
}

impl IdleTracker {
    pub fn new(now: i64) -> Self {
        IdleTracker {
            last_input_at: now,
            woke_at: now,
            inhibitors: Vec::new(),
            inhibited_until: now,
        }
    }

    pub fn note_input(&mut self, now: i64) {
        // Monotonic: a backwards clock step must not make the
        // session look freshly active forever, nor idle.
        self.last_input_at = self.last_input_at.max(now);
    }
    pub fn note_wake(&mut self, now: i64) {
        self.woke_at = self.woke_at.max(now);
        self.last_input_at = self.last_input_at.max(now);
    }
    pub fn idle_secs(&self, now: i64) -> i64 {
        now.saturating_sub(self.last_input_at).max(0)
    }

    /// Take/renew an inhibitor. Duration clamps to
    /// MAX_INHIBITOR_SECS so no holder disables auto-lock
    /// indefinitely; same holder renews in place. Returns
    /// false when refused (non-positive duration,
    /// empty/overlong/unclean holder, or the distinct-holder
    /// cap is reached).
    pub fn inhibit(&mut self, holder: &str, reason: &str, now: i64, secs: i64) -> bool {
        // A non-positive duration grants nothing and renews
        // nothing; clamping it up to a second would delay
        // locking the caller never asked to delay.
        if secs <= 0 {
            return false;
        }
        let Some(holder) = clean_holder(holder) else {
            return false;
        };
        let reason = crate::shell::sanitize_redacted(reason, 128);
        let expires_at = now.saturating_add(secs.min(MAX_INHIBITOR_SECS));
        if expires_at <= now {
            // Saturated clock (now == i64::MAX): no future
            // expiry exists to grant.
            return false;
        }
        if let Some(existing) = self.inhibitors.iter_mut().find(|i| i.holder == holder) {
            let old_expiry = existing.expires_at;
            existing.reason = reason;
            existing.expires_at = expires_at;
            existing.granted_at = now;
            if expires_at < old_expiry && self.inhibited_until == old_expiry {
                // Shortened renewal: idle credit must not extend
                // to the old, longer expiry.
                self.inhibited_until = self
                    .inhibitors
                    .iter()
                    .map(|i| i.expires_at)
                    .max()
                    .unwrap_or(self.last_input_at)
                    .max(self.last_input_at);
            }
        } else {
            // Prune expired holders before enforcing the cap.
            self.inhibitors.retain(|i| i.expires_at > now);
            if self.inhibitors.len() >= MAX_INHIBITORS {
                return false;
            }
            self.inhibitors.push(LockInhibitor {
                holder,
                reason,
                expires_at,
                granted_at: now,
            });
        }
        self.inhibited_until = self.inhibited_until.max(expires_at);
        true
    }

    pub fn release(&mut self, holder: &str) -> bool {
        let Some(holder) = clean_holder(holder) else {
            return false;
        };
        let before = self.inhibitors.len();
        self.inhibitors.retain(|i| i.holder != holder);
        let released = self.inhibitors.len() != before;
        if released {
            if self.inhibitors.is_empty() {
                // No idle credit beyond the release: without a
                // timestamp, credit stops at the last known input.
                self.inhibited_until = self.last_input_at;
            } else {
                // Credit extends only to the remaining holders'
                // latest expiry, not the released holder's.
                self.inhibited_until = self
                    .inhibitors
                    .iter()
                    .map(|i| i.expires_at)
                    .max()
                    .unwrap_or(self.last_input_at)
                    .max(self.last_input_at);
            }
        }
        // Releasing a holder that was not present changes
        // nothing — in particular it must not erase expiry
        // credit and cause an instant lock.
        released
    }

    /// Release with a timestamp: idle time counts from `now`,
    /// so a film ending early does not cause an instant lock
    /// and does not grant credit past the release either.
    pub fn release_at(&mut self, holder: &str, now: i64) -> bool {
        let released = self.release(holder);
        // Credit the release time when no LIVE inhibitor
        // remains: expired-but-unpruned holders must not make
        // idle count from their old expiry and lock instantly.
        if released && self.inhibitors.iter().all(|i| i.expires_at <= now) {
            self.inhibitors.retain(|i| i.expires_at > now);
            self.last_input_at = self.last_input_at.max(now);
            self.inhibited_until = self.last_input_at;
        }
        released
    }

    /// Live inhibitors at `now` (expired ones pruned).
    pub fn active_inhibitors(&mut self, now: i64) -> &[LockInhibitor] {
        // Same future-poison pruning as decide(): an expiry
        // implausibly far ahead is not a live inhibitor.
        let before = self.inhibitors.len();
        self.inhibitors.retain(|i| {
            i.expires_at > now
                && i.expires_at.saturating_sub(now) <= MAX_INHIBITOR_SECS + 300
                && i.granted_at.saturating_sub(now) <= 300
        });
        if self.inhibitors.len() != before && self.inhibited_until > now {
            // Future-granted credit dies with its inhibitor.
            self.inhibited_until = self
                .inhibitors
                .iter()
                .map(|i| i.expires_at)
                .max()
                .unwrap_or(self.last_input_at)
                .max(self.last_input_at);
        }
        &self.inhibitors
    }

    pub fn decide(&mut self, policy: &AutoLockPolicy, now: i64) -> IdleDecision {
        // A directly-constructed policy bypasses prefs
        // deserialisation: sanitise here so u32::MAX minutes
        // is not "never lock" and 0 is not "lock instantly".
        let policy = &policy.sanitized();
        let Some(mins) = policy.idle_minutes else {
            return IdleDecision::KeepUnlocked;
        };
        // Future-poisoned timestamps (forward clock step then
        // correction, or a forged note_input/inhibit time) must
        // not keep the session unlocked until wall time catches
        // up — with i64::MAX, forever. Beyond a small skew the
        // idle state is unknowable; fail secure and lock.
        const MAX_CLOCK_SKEW_SECS: i64 = 300;
        if self.last_input_at.saturating_sub(now) > MAX_CLOCK_SKEW_SECS
            || self.woke_at.saturating_sub(now) > MAX_CLOCK_SKEW_SECS
        {
            return IdleDecision::LockNow;
        }
        // An inhibitor expiring further out than the maximum
        // grant (+ skew) was taken under a future clock or
        // forged; it cannot legitimately still be live.
        self.inhibitors.retain(|i| {
            i.expires_at.saturating_sub(now) <= MAX_INHIBITOR_SECS + MAX_CLOCK_SKEW_SECS
                && i.granted_at.saturating_sub(now) <= MAX_CLOCK_SKEW_SECS
        });
        if self.inhibitors.is_empty() && self.inhibited_until > now {
            self.inhibited_until = self.last_input_at;
        }
        if self.inhibited_until.saturating_sub(now) > MAX_INHIBITOR_SECS + MAX_CLOCK_SKEW_SECS {
            self.inhibited_until = self.last_input_at;
        }
        if !self.active_inhibitors(now).is_empty() {
            // Inhibited time does not count as idle: pushing
            // last_input forward prevents an instant lock the
            // moment a film ends.
            self.last_input_at = self.last_input_at.max(now);
            return IdleDecision::KeepUnlocked;
        }
        // Inhibition ended since the last decision: idle counts
        // from its expiry, not from before it started.
        if self.inhibited_until > self.last_input_at && self.inhibited_until <= now {
            self.last_input_at = self.inhibited_until;
        }
        let idle = self.idle_secs(now);
        let limit = i64::from(mins) * 60;
        let since_wake = now.saturating_sub(self.woke_at);
        if should_lock(policy, LockTrigger::IdleTimeout, idle, since_wake) {
            return IdleDecision::LockNow;
        }
        // Effective lock time is max(idle limit, grace end):
        // warn 30s before that, so a long grace cannot skip
        // the warning entirely.
        let grace = policy.grace_secs.clamp(0, 300);
        let lock_in = (limit - idle).max(grace - since_wake);
        if lock_in <= WARN_BEFORE_LOCK_SECS {
            IdleDecision::Warn {
                in_secs: lock_in.max(0),
            }
        } else {
            IdleDecision::KeepUnlocked
        }
    }
}

#[cfg(test)]
mod tests {

    #[test]
    fn proof8_prefs_first_valid_wins_and_junk_prefix() {
        // Union with main's exact writer grammar (chief-call:
        // refuse-never-repair wins over proof8 first-valid):
        // a malformed-first / junk-prefixed file is not the
        // writer grammar, so the secure fallback loads whole
        // and neither the malformed nor the later value
        // applies piecemeal.
        let prefs = LockPrefs::deserialize(
            "crabby-lock\t1\nidle\tgarbage\nidle\t1\nprivacy\tgarbage\nprivacy\thide-all\n",
        );
        assert_eq!(prefs, LockPrefs::secure_fallback());
        let mut text = String::from("crabby-lock\t1\n");
        for i in 0..200 {
            text.push_str(&format!("junk{i}\tx\n"));
        }
        text.push_str("idle\t2\n");
        assert_eq!(LockPrefs::deserialize(&text), LockPrefs::secure_fallback());
    }

    #[test]
    fn proof8_grace_window_still_warns_before_lock() {
        let policy = AutoLockPolicy {
            idle_minutes: Some(1),
            grace_secs: 300,
            ..AutoLockPolicy::default()
        };
        let mut tracker = IdleTracker::new(0);
        assert_eq!(
            tracker.decide(&policy, 270),
            IdleDecision::Warn { in_secs: 30 }
        );
        assert_eq!(
            tracker.decide(&policy, 271),
            IdleDecision::Warn { in_secs: 29 }
        );
        assert_eq!(tracker.decide(&policy, 301), IdleDecision::LockNow);
    }
    use super::*;

    #[test]
    fn lock_prefs_round_trip_and_clamp() {
        let mut prefs = LockPrefs::default();
        prefs.policy.idle_minutes = None;
        prefs.policy.privacy = NotificationPrivacy::HideAll;
        prefs.accessibility.large_text = true;
        assert_eq!(LockPrefs::deserialize(&prefs.serialize()), prefs);
        // Out-of-writer-range values in a partial file are not
        // clamped into a policy: secure fallback whole
        // (proof154), never permissive first-run defaults.
        let forged =
            LockPrefs::deserialize("crabby-lock\t1\nidle\t0\ngrace\t99999\nprivacy\tbogus\n");
        assert_eq!(forged, LockPrefs::secure_fallback());
        assert_eq!(LockPrefs::deserialize("junk"), LockPrefs::secure_fallback());
        assert_ne!(LockPrefs::deserialize("junk"), LockPrefs::default());
    }

    #[test]
    fn idle_warn_then_lock() {
        let policy = AutoLockPolicy {
            idle_minutes: Some(5),
            grace_secs: 0,
            ..AutoLockPolicy::default()
        };
        let mut tracker = IdleTracker::new(1_000);
        assert_eq!(tracker.decide(&policy, 1_100), IdleDecision::KeepUnlocked);
        assert_eq!(
            tracker.decide(&policy, 1_000 + 285),
            IdleDecision::Warn { in_secs: 15 }
        );
        assert_eq!(tracker.decide(&policy, 1_000 + 300), IdleDecision::LockNow);
        tracker.note_input(1_300);
        assert_eq!(tracker.decide(&policy, 1_310), IdleDecision::KeepUnlocked);
        let never = AutoLockPolicy {
            idle_minutes: None,
            ..policy
        };
        assert_eq!(tracker.decide(&never, 999_999), IdleDecision::KeepUnlocked);
    }

    #[test]
    fn inhibitors_delay_idle_but_expire_and_never_block_manual() {
        let policy = AutoLockPolicy {
            idle_minutes: Some(1),
            grace_secs: 0,
            ..AutoLockPolicy::default()
        };
        let mut tracker = IdleTracker::new(0);
        tracker.inhibit("video-player", "fullscreen video", 0, 3600);
        assert_eq!(tracker.decide(&policy, 120), IdleDecision::KeepUnlocked);
        // Manual lock ignores inhibitors entirely.
        assert!(should_lock(&policy, LockTrigger::Manual, 0, 0));
        assert!(should_lock(&policy, LockTrigger::Suspend, 0, 0));
        // Inhibitor expiry: idle counts from last inhibited tick.
        assert_eq!(tracker.active_inhibitors(3601).len(), 0);
        tracker.inhibit("stuck", "forever", 0, i64::MAX / 2);
        assert!(tracker.active_inhibitors(MAX_INHIBITOR_SECS + 1).is_empty());
        assert!(tracker.release("stuck") == false);
    }
}

#[cfg(test)]
mod hostile_tests {
    use super::*;

    #[test]
    fn corrupt_prefs_never_weaken_locking() {
        // Regression: unparseable idle used to become None
        // ("never auto-lock") and garbage flags turned lock
        // protections off.
        let prefs = LockPrefs::deserialize(
            "crabby-lock\t1\nidle\tgarbage\nsuspend\tgarbage\nlid\tyes\ngrace\tgarbage\n",
        );
        assert_eq!(
            prefs.policy.idle_minutes,
            Some(1),
            "strictest fallback kept"
        );
        assert!(prefs.policy.lock_on_suspend);
        assert!(prefs.policy.lock_on_lid_close);
        assert_eq!(prefs.policy.grace_secs, 0);
        // Duplicated keys in a partial file apply nothing:
        // exact writer grammar or secure fallback whole
        // (proof154).
        let prefs = LockPrefs::deserialize(
            "crabby-lock\t1\nidle\tnever\nidle\t1\nsuspend\t0\nsuspend\t1\n",
        );
        assert_eq!(prefs, LockPrefs::secure_fallback());
        // Garbage a11y keeps the fallback whole (its a11y is
        // the default a11y).
        let prefs = LockPrefs::deserialize("crabby-lock\t1\na11y\t1\t1\t1\tgarbage\t1\n");
        assert_eq!(prefs, LockPrefs::secure_fallback());
        assert_eq!(prefs.accessibility, AccessibilitySettings::default());
        let huge = format!("crabby-lock\t1\nidle\tnever\n{}", "x".repeat(70_000));
        assert_eq!(LockPrefs::deserialize(&huge), LockPrefs::secure_fallback());
    }

    #[test]
    fn inhibitor_cap_monotonic_clock_and_expiry_credit() {
        let policy = AutoLockPolicy {
            idle_minutes: Some(1),
            grace_secs: 0,
            ..AutoLockPolicy::default()
        };
        // Cap on distinct holders; renewal still works.
        let mut tracker = IdleTracker::new(0);
        for i in 0..MAX_INHIBITORS {
            assert!(tracker.inhibit(&format!("holder-{i}"), "r", 0, 60));
        }
        assert!(!tracker.inhibit("one-too-many", "r", 0, 60));
        assert!(tracker.inhibit("holder-0", "renewed", 0, 60));
        assert!(!tracker.inhibit("", "r", 0, 60));
        assert!(!tracker.inhibit("\u{202e}", "r", 0, 60));
        // Expiry overflow saturates instead of panicking.
        let mut tracker = IdleTracker::new(i64::MAX - 10);
        assert!(tracker.inhibit("late", "r", i64::MAX - 10, MAX_INHIBITOR_SECS));
        // Idle counts from inhibitor expiry even when decide was
        // never called while it was live: film 0..120, idle
        // limit 60s, decision at 150 => 30s idle => warn;
        // at 180 => lock.
        let mut tracker = IdleTracker::new(0);
        assert!(tracker.inhibit("video", "film", 0, 120));
        assert_eq!(
            tracker.decide(&policy, 150),
            IdleDecision::Warn { in_secs: 30 }
        );
        assert_eq!(tracker.decide(&policy, 180), IdleDecision::LockNow);
        // Backwards clock does not rewind idle tracking.
        let mut tracker = IdleTracker::new(1_000);
        tracker.note_input(500);
        assert_eq!(tracker.idle_secs(1_000), 0);
        assert_eq!(tracker.idle_secs(1_060), 60);
        // release_at credits idle from the release moment.
        let mut tracker = IdleTracker::new(0);
        assert!(tracker.inhibit("video", "film", 0, 3600));
        assert!(tracker.release_at("video", 100));
        assert_eq!(
            tracker.decide(&policy, 130),
            IdleDecision::Warn { in_secs: 30 }
        );
    }

    #[cfg(unix)]
    #[test]
    fn save_never_follows_planted_temp_symlink() {
        let base = std::env::temp_dir().join(format!("crabby-lock-prefs-{}", std::process::id()));
        std::fs::create_dir_all(&base).unwrap();
        let victim = base.join("victim.txt");
        std::fs::write(&victim, "untouched").unwrap();
        let path = base.join("prefs.txt");
        let planted = base.join(format!(".prefs.txt.tmp{}", std::process::id()));
        let _ = std::os::unix::fs::symlink(&victim, &planted);
        let prefs = LockPrefs::default();
        prefs.save_to(&path).unwrap();
        assert_eq!(std::fs::read_to_string(&victim).unwrap(), "untouched");
        assert!(planted.symlink_metadata().unwrap().file_type().is_symlink());
        assert_eq!(LockPrefs::load_from(&path), prefs);
        let _ = std::fs::remove_dir_all(&base);
    }

    #[cfg(unix)]
    #[test]
    fn save_refuses_symlinked_parent_and_load_never_follows() {
        let base =
            std::env::temp_dir().join(format!("crabby-lock-prefs-guard-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let victim = base.join("victim");
        std::fs::create_dir_all(&victim).unwrap();
        std::fs::write(victim.join("keep.txt"), "untouched").unwrap();
        // Save through a symlinked parent component refuses and
        // creates nothing in the link target.
        let state = base.join("state");
        std::fs::create_dir_all(&state).unwrap();
        std::os::unix::fs::symlink(&victim, state.join("crabby")).unwrap();
        let prefs = LockPrefs::default();
        assert!(prefs
            .save_to(&state.join("crabby").join("prefs.txt"))
            .is_err());
        assert!(!victim.join("prefs.txt").exists());
        assert_eq!(
            std::fs::read_to_string(victim.join("keep.txt")).unwrap(),
            "untouched"
        );
        // A symlinked prefs file is not read through on load:
        // valid prefs at the target still load as the secure
        // fallback.
        let target = victim.join("real-prefs.txt");
        let mut marked = LockPrefs::default();
        marked.policy.idle_minutes = None;
        marked.save_to(&target).unwrap();
        assert_eq!(LockPrefs::load_from(&target), marked);
        let link = base.join("prefs.txt");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        assert_eq!(LockPrefs::load_from(&link), LockPrefs::secure_fallback());
        // A fifo at the prefs path refuses instead of blocking.
        let fifo = base.join("fifo-prefs.txt");
        let made = std::process::Command::new("mkfifo")
            .arg(&fifo)
            .status()
            .map(|s| s.success())
            .unwrap_or(false);
        if made {
            assert_eq!(LockPrefs::load_from(&fifo), LockPrefs::secure_fallback());
        }
        // An oversized prefs file loads as the secure
        // fallback whole,
        // never truncated into a parseable prefix; padding to
        // exactly the cap is not writer grammar either.
        let big = base.join("big-prefs.txt");
        let mut text = marked.serialize();
        text.push_str(&"#".repeat(MAX_PREFS_BYTES as usize + 1 - text.len()));
        std::fs::write(&big, &text).unwrap();
        // Owner-only like save writes: a group-writable file
        // would load as the secure fallback for that reason
        // alone.
        std::fs::set_permissions(&big, std::os::unix::fs::PermissionsExt::from_mode(0o600))
            .unwrap();
        assert_eq!(LockPrefs::load_from(&big), LockPrefs::secure_fallback());
        text.truncate(MAX_PREFS_BYTES as usize);
        std::fs::write(&big, &text).unwrap();
        assert_eq!(LockPrefs::load_from(&big), LockPrefs::secure_fallback());
        // Plain parent still saves and loads.
        let plain = base.join("plain").join("prefs.txt");
        prefs.save_to(&plain).unwrap();
        assert_eq!(LockPrefs::load_from(&plain), prefs);
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn inhibitor_zero_duration_and_holder_identity_are_strict() {
        let policy = AutoLockPolicy {
            idle_minutes: Some(1),
            grace_secs: 0,
            ..AutoLockPolicy::default()
        };
        // A zero/negative duration grants nothing and does not
        // renew an existing inhibitor.
        let mut tracker = IdleTracker::new(0);
        assert!(!tracker.inhibit("video", "film", 0, 0));
        assert!(!tracker.inhibit("video", "film", 0, -3600));
        assert!(tracker.active_inhibitors(0).is_empty());
        assert!(tracker.inhibit("video", "film", 0, 60));
        assert!(!tracker.inhibit("video", "film", 50, 0), "no renewal");
        assert!(tracker.active_inhibitors(61).is_empty());
        // Holder identity is exact: overlong or format-laden
        // names are refused instead of truncating/sanitising
        // into a collision with another holder.
        let mut tracker = IdleTracker::new(0);
        let long_a = format!("{}-a", "h".repeat(64));
        let long_b = format!("{}-b", "h".repeat(64));
        assert!(!tracker.inhibit(&long_a, "r", 0, 60));
        assert!(!tracker.inhibit(&long_b, "r", 0, 60));
        assert!(!tracker.inhibit("vid\u{202e}eo", "r", 0, 60));
        assert!(tracker.inhibit("video", "film", 0, 3600));
        assert!(!tracker.release(&format!("{}x", "video".repeat(20))));
        assert_eq!(tracker.decide(&policy, 120), IdleDecision::KeepUnlocked);
    }

    #[test]
    fn serialize_writes_sanitized_policy() {
        let mut prefs = LockPrefs::default();
        prefs.policy.idle_minutes = Some(u32::MAX);
        prefs.policy.grace_secs = i64::MAX;
        let text = prefs.serialize();
        assert!(text.contains("idle\t480\n"), "{text}");
        assert!(text.contains("grace\t300\n"), "{text}");
        let back = LockPrefs::deserialize(&text);
        assert_eq!(back.policy.idle_minutes, Some(480));
        assert_eq!(back.policy.grace_secs, 300);
        prefs.policy.idle_minutes = Some(0);
        prefs.policy.grace_secs = -5;
        let text = prefs.serialize();
        assert!(text.contains("idle\t1\n"), "{text}");
        assert!(text.contains("grace\t0\n"), "{text}");
        let back = LockPrefs::deserialize(&text);
        assert_eq!(back.policy.idle_minutes, Some(1));
        assert_eq!(back.policy.grace_secs, 0);
    }

    #[test]
    fn default_path_absolute_bases_only() {
        assert_eq!(
            default_path_from(Some(PathBuf::from("/xdg")), None, None, "linux"),
            Some(PathBuf::from("/xdg/crabby/lock-prefs.txt"))
        );
        assert_eq!(
            default_path_from(
                Some(PathBuf::from("relative")),
                Some(PathBuf::from("/home/u")),
                None,
                "linux"
            ),
            Some(PathBuf::from("/home/u/.config/crabby/lock-prefs.txt"))
        );
        assert_eq!(
            default_path_from(
                Some(PathBuf::from("relative")),
                Some(PathBuf::from("relative")),
                None,
                "linux"
            ),
            None
        );
        assert_eq!(default_path_from(None, None, None, "linux"), None);
    }

    #[cfg(unix)]
    #[test]
    fn proof5_writable_lock_prefs_load_as_safe_defaults() {
        use std::os::unix::fs::PermissionsExt;
        let dir =
            std::env::temp_dir().join(format!("crabby-lock-prefs-proof5-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("prefs.txt");
        let mut prefs = LockPrefs::default();
        prefs.policy.privacy = NotificationPrivacy::ShowAll;
        prefs.policy.idle_minutes = None;
        prefs.save_to(&path).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o666)).unwrap();
        let loaded = LockPrefs::load_from(&path);
        assert_eq!(loaded.policy.privacy, NotificationPrivacy::HideAll);
        assert_eq!(loaded.policy.idle_minutes, Some(1));
        let _ = std::fs::remove_dir_all(&dir);
    }
}

#[cfg(test)]
mod proof2_tests {
    use super::*;
    use crate::model::NotificationPrivacy;

    #[test]
    fn group_writable_prefs_load_as_defaults() {
        let dir =
            std::env::temp_dir().join(format!("crabby-lock-prefs-proof2-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("lock-prefs.txt");
        let mut prefs = LockPrefs::default();
        prefs.policy.idle_minutes = None;
        prefs.policy.privacy = NotificationPrivacy::ShowAll;
        prefs.save_to(&path).unwrap();
        assert_eq!(LockPrefs::load_from(&path), prefs);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o660)).unwrap();
            assert_eq!(
                LockPrefs::load_from(&path),
                LockPrefs::secure_fallback(),
                "group-writable prefs must not weaken lock policy"
            );
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn stale_release_and_shortened_renewal_keep_credit_honest() {
        let policy = AutoLockPolicy {
            idle_minutes: Some(1),
            grace_secs: 0,
            ..AutoLockPolicy::default()
        };
        let mut tracker = IdleTracker::new(0);
        tracker.inhibit("video", "film", 0, 600);
        // Releasing a non-holder erases nothing: after expiry
        // at 600, idle counts from 600, so at 630 only the
        // 30 s warning remains (erased credit would lock).
        assert!(!tracker.release("stale-holder"));
        assert_eq!(
            tracker.decide(&policy, 630),
            IdleDecision::Warn { in_secs: 30 }
        );
        // Shortened renewal: credit ends at the new expiry.
        let mut tracker = IdleTracker::new(0);
        tracker.inhibit("video", "film", 0, 3600);
        tracker.inhibit("video", "film", 0, 60);
        assert_eq!(
            tracker.decide(&policy, 119),
            IdleDecision::Warn { in_secs: 1 }
        );
        assert_eq!(tracker.decide(&policy, 120), IdleDecision::LockNow);
    }

    #[test]
    fn decide_sanitises_direct_policy() {
        let mut tracker = IdleTracker::new(0);
        let instant = AutoLockPolicy {
            idle_minutes: Some(0),
            grace_secs: 0,
            ..AutoLockPolicy::default()
        };
        assert_eq!(tracker.decide(&instant, 0), IdleDecision::KeepUnlocked);
        let never = AutoLockPolicy {
            idle_minutes: Some(u32::MAX),
            grace_secs: 0,
            ..AutoLockPolicy::default()
        };
        assert_eq!(tracker.decide(&never, 481 * 60), IdleDecision::LockNow);
    }
}

#[cfg(test)]
mod proof7_tests {
    use super::*;
    fn policy() -> AutoLockPolicy {
        AutoLockPolicy {
            idle_minutes: Some(1),
            grace_secs: 0,
            ..AutoLockPolicy::default()
        }
    }
    #[test]
    fn proof7_future_timestamp_does_not_poison_idle_lock() {
        let mut t = IdleTracker::new(1_000);
        t.note_input(1_000_000); // forward clock step / forged input time
                                 // Clock corrected back: must fail secure, not stay
                                 // unlocked until wall time catches up to 1_000_000.
        assert_eq!(t.decide(&policy(), 2_000), IdleDecision::LockNow);
        let mut t2 = IdleTracker::new(1_000);
        t2.note_input(i64::MAX);
        assert_eq!(t2.decide(&policy(), 2_000), IdleDecision::LockNow);
    }
    #[test]
    fn proof7_release_at_credits_when_rest_expired() {
        let mut t = IdleTracker::new(0);
        assert!(t.inhibit("a", "film", 0, 60));
        assert!(t.inhibit("b", "film", 0, 3600));
        // At t=1000, a has expired; releasing b ends inhibition
        // now, so idle counts from 1000, not from a's expiry (60).
        assert!(t.release_at("b", 1_000));
        assert_ne!(t.decide(&policy(), 1_000), IdleDecision::LockNow);
        assert_eq!(t.decide(&policy(), 1_060), IdleDecision::LockNow);
    }
    #[test]
    fn proof7_future_inhibitor_does_not_block_lock_forever() {
        let mut t = IdleTracker::new(1_000);
        assert!(t.inhibit("film", "film", 1_000_000, 3600));
        assert_eq!(t.decide(&policy(), 2_000), IdleDecision::LockNow);
    }
}

#[cfg(test)]
mod proof10_tests {
    use super::*;
    #[test]
    fn proof10_lock_prefs_canonical_numbers_only() {
        // Signed / leading-zero spellings are not what serialize
        // writes; they must not weaken idle/grace. (Exact writer
        // grammar: only a complete writer-shaped file applies.)
        let full = |idle: &str, grace: &str| {
            format!(
                "crabby-lock\t1\nidle\t{idle}\nsuspend\t1\nlid\t1\ngrace\t{grace}\nprivacy\thide-all\nmedia\t0\nswitching\t0\na11y\t0\t0\t0\t0\t0\n"
            )
        };
        let p = LockPrefs::deserialize(&full("+480", "+300"));
        assert_eq!(p, LockPrefs::secure_fallback());
        assert_eq!(p.policy.idle_minutes, Some(1));
        assert_eq!(p.policy.grace_secs, 0);
        let p = LockPrefs::deserialize(&full("0480", "0300"));
        assert_eq!(p, LockPrefs::secure_fallback());
        assert_eq!(p.policy.idle_minutes, Some(1));
        assert_eq!(p.policy.grace_secs, 0);
        let p = LockPrefs::deserialize(&full("30", "10"));
        assert_eq!(p.policy.idle_minutes, Some(30));
        assert_eq!(p.policy.grace_secs, 10);
    }
}

#[cfg(test)]
mod proof14_tests {
    use super::*;
    #[test]
    fn proof14_conflicting_duplicate_prefs_fall_back_to_safe_defaults() {
        let prefs = LockPrefs::deserialize("crabby-lock\t1\nidle\tnever\nidle\t1\nprivacy\tshow-all\nprivacy\thide-all\nsuspend\t0\nsuspend\t1\n");
        let d = LockPrefs::secure_fallback();
        // Main's exact writer grammar (proof154) supersedes
        // proof24's stricter-duplicate rule: conflicting
        // duplicates are not writer shape, the secure
        // fallback stands whole.
        assert_eq!(
            prefs.policy.idle_minutes, d.policy.idle_minutes,
            "weaker idle won"
        );
        assert_eq!(prefs.policy.privacy, d.policy.privacy, "weaker privacy won");
        assert_eq!(
            prefs.policy.lock_on_suspend, d.policy.lock_on_suspend,
            "weaker suspend won"
        );
    }
}

#[cfg(test)]
mod proof37_tests {
    use super::*;
    #[test]
    fn proof37_noncanonical_numerics_keep_defaults() {
        for bad in ["+1", "01", "-5", " 5"] {
            let prefs =
                LockPrefs::deserialize(&format!("crabby-lock\t1\nidle\t{bad}\ngrace\t{bad}\n"));
            assert_eq!(prefs, LockPrefs::secure_fallback(), "{bad:?}");
        }
    }
}

#[cfg(test)]
mod proof15_tests {
    use super::*;
    #[test]
    fn proof15_malformed_duplicate_keeps_strict_first_value() {
        // Adapted to main's exact writer grammar (proof154),
        // which supersedes proof14/15 per-key fallback: a
        // garbage duplicate makes the file non-canonical, so
        // the secure fallback loads whole. The proof15 invariant
        // retained is that a malformed duplicate never lets a
        // weaker-than-default value apply.
        let strict = "crabby-lock\t1\nidle\t1\nsuspend\t1\nlid\t1\ngrace\t0\nprivacy\thide-all\nmedia\t0\nswitching\t0\na11y\t0\t0\t0\t0\t0\n";
        let prefs = LockPrefs::deserialize(strict);
        assert_eq!(prefs.policy.idle_minutes, Some(1));
        assert_eq!(prefs.policy.privacy, NotificationPrivacy::HideAll);
        for bad in [
            format!("{strict}idle\tgarbage\n"),
            strict.replace("privacy\thide-all\n", "privacy\thide-all\nprivacy\tgarbage\n"),
            "crabby-lock\t1\nidle\t1\nidle\tgarbage\nprivacy\thide-all\nprivacy\tgarbage\nmedia\t0\nmedia\tgarbage\nswitching\t0\nswitching\tgarbage\n".to_string(),
        ] {
            assert_eq!(
                LockPrefs::deserialize(&bad),
                LockPrefs::secure_fallback(),
                "{bad:?}"
            );
        }
    }
}

#[cfg(test)]
mod proof154_tests {
    use super::*;

    fn weakened() -> String {
        // A complete writer-shaped file whose values weaken
        // locking: never idle, no suspend/lid lock, show-all.
        "crabby-lock\t1\nidle\tnever\nsuspend\t0\nlid\t0\ngrace\t300\nprivacy\tshow-all\nmedia\t1\nswitching\t1\na11y\t0\t0\t0\t0\t0\n".into()
    }

    #[test]
    fn proof154_lock_prefs_exact_writer_grammar() {
        // The canonical file itself still applies.
        let prefs = LockPrefs::deserialize(&weakened());
        assert_eq!(prefs.policy.idle_minutes, None);
        assert!(!prefs.policy.lock_on_suspend);
        // Any deviation from the writer grammar loads the
        // secure fallback whole: weakening values in a partial,
        // CRLF, duplicated, reordered, padded or junk-tailed
        // file must not apply.
        let good = weakened();
        for bad in [
            good.replace('\n', "\r\n"),
            good.trim_end_matches('\n').to_string(),
            format!("{good}\n"),
            format!("{good}idle\t1\n"),
            format!("{good}junk\n"),
            good.replace("idle\tnever\n", "idle\tnever\nidle\t1\n"),
            good.replace("suspend\t0\nlid\t0\n", "lid\t0\nsuspend\t0\n"),
            good.replace("media\t1\n", ""),
            good.replace("idle\tnever", "idle\t never"),
            good.replace("idle\tnever", "idle\tnever\t"),
            good.replace("grace\t300", "grace\t301"),
            good.replace("idle\tnever", "idle\t0"),
            good.replace("idle\tnever", "idle\t481"),
            good.replace("privacy\tshow-all", "privacy\tSHOW-ALL"),
            "crabby-lock\t1\nidle\tnever\nsuspend\t0\n".into(),
        ] {
            assert_eq!(
                LockPrefs::deserialize(&bad),
                LockPrefs::secure_fallback(),
                "{bad:?}"
            );
        }
    }
}

#[cfg(test)]
mod proof24_tests {
    use super::*;
    #[test]
    fn proof24_conflicting_duplicate_never_weakens_strict_first() {
        // Main's exact-writer-grammar contract (proof154) is
        // stricter than proof24's stricter-duplicate rule and
        // supersedes it: a file with conflicting duplicates is
        // not writer shape, so nothing in it applies and the
        // secure fallback stands whole -- a duplicate can never weaken
        // (or strengthen) any field piecemeal.
        let text = "crabby-lock\t1\nmedia\t0\nmedia\t1\nswitching\t0\nswitching\t1\
                    privacy\thide-all\nprivacy\tshow-all\nidle\t1\nidle\tnever\
                    suspend\t1\nsuspend\t0\ngrace\t0\ngrace\t60\n";
        assert_eq!(LockPrefs::deserialize(text), LockPrefs::secure_fallback());
        let text = "crabby-lock\t1\nmedia\t1\nmedia\t0\nidle\tnever\nidle\t2\n";
        assert_eq!(LockPrefs::deserialize(text), LockPrefs::secure_fallback());
    }
}

#[cfg(test)]
mod resume1_tests {
    use super::*;

    #[test]
    fn corrupt_existing_prefs_load_secure_fallback_missing_loads_default() {
        let dir = std::env::temp_dir().join(format!("crabby-lock-resume1-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        // Simulate the owner-only directory save creates
        // (a group-private umask would leave it 0770, from
        // which load fails closed instead).
        #[cfg(unix)]
        std::fs::set_permissions(&dir, std::os::unix::fs::PermissionsExt::from_mode(0o700))
            .unwrap();
        let path = dir.join("prefs");
        assert_eq!(LockPrefs::load_from(&path), LockPrefs::default());
        std::fs::write(&path, "garbage\n").unwrap();
        #[cfg(unix)]
        std::fs::set_permissions(&path, std::os::unix::fs::PermissionsExt::from_mode(0o600))
            .unwrap();
        let loaded = LockPrefs::load_from(&path);
        assert_eq!(loaded, LockPrefs::secure_fallback());
        assert!(!loaded.policy.allow_user_switching);
        assert!(!loaded.policy.show_media_controls);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn prefs_fd_io_missing_refused_hardlink_and_final_symlink() {
        use std::os::unix::fs::PermissionsExt;
        let base = std::env::temp_dir().join(format!("crabby-lock-resume2-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        // Missing parent chain = first run, ordinary defaults
        // (decided by the open, not an existence pre-check).
        let nested = base.join("a").join("b").join("prefs.txt");
        assert_eq!(LockPrefs::load_from(&nested), LockPrefs::default());
        // Save creates the chain owner-only and round-trips.
        let mut prefs = LockPrefs::default();
        prefs.policy.idle_minutes = Some(9);
        prefs.save_to(&nested).unwrap();
        assert_eq!(LockPrefs::load_from(&nested), prefs);
        let mode = std::fs::metadata(nested.parent().unwrap())
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o700, "created prefs dir is owner-only");
        let mode = std::fs::metadata(&nested).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
        // A hardlinked prefs file (second name in another
        // directory) is refused: save never creates one.
        let alias = base.join("alias.txt");
        std::fs::hard_link(&nested, &alias).unwrap();
        assert_eq!(LockPrefs::load_from(&nested), LockPrefs::secure_fallback());
        std::fs::remove_file(&alias).unwrap();
        assert_eq!(LockPrefs::load_from(&nested), prefs);
        // Save over a symlinked prefs name replaces the link
        // itself, never writes through to its target.
        let victim = base.join("victim.txt");
        std::fs::write(&victim, "untouched").unwrap();
        let link = base.join("link-prefs.txt");
        std::os::unix::fs::symlink(&victim, &link).unwrap();
        assert_eq!(LockPrefs::load_from(&link), LockPrefs::secure_fallback());
        prefs.save_to(&link).unwrap();
        assert_eq!(std::fs::read_to_string(&victim).unwrap(), "untouched");
        assert!(!link.symlink_metadata().unwrap().file_type().is_symlink());
        assert_eq!(LockPrefs::load_from(&link), prefs);
        // A parent component that is a regular file refuses
        // both ways instead of falling back to defaults.
        let under_file = victim.join("prefs.txt");
        assert_eq!(
            LockPrefs::load_from(&under_file),
            LockPrefs::secure_fallback()
        );
        assert!(prefs.save_to(&under_file).is_err());
        let _ = std::fs::remove_dir_all(&base);
    }
}

#[cfg(test)]
mod audit_tests {
    use super::*;

    #[test]
    fn deserialize_corrupt_is_secure_fallback_not_default() {
        for bad in [
            "",
            "junk",
            "crabby-lock\t1\nidle\tnever\nsuspend\t0\n",
            "crabby-lock\t1\nidle\tnever\nsuspend\t0\nlid\t0\ngrace\t0\nprivacy\tshow-all\nmedia\t1\nswitching\t1\na11y\t0\t0\t0\t0\t0\n\n",
        ] {
            let prefs = LockPrefs::deserialize(bad);
            assert_eq!(prefs, LockPrefs::secure_fallback(), "{bad:?}");
            assert_ne!(prefs, LockPrefs::default(), "{bad:?}");
            assert!(!prefs.policy.show_media_controls);
            assert!(!prefs.policy.allow_user_switching);
            assert_eq!(prefs.policy.privacy, NotificationPrivacy::HideAll);
        }
        // A writer-shaped file still parses strict, weakening
        // values and all: only strict failures fall back.
        let good = LockPrefs::deserialize(
            "crabby-lock\t1\nidle\tnever\nsuspend\t0\nlid\t0\ngrace\t0\nprivacy\tshow-all\nmedia\t1\nswitching\t1\na11y\t0\t0\t0\t0\t0\n",
        );
        assert_eq!(good.policy.idle_minutes, None);
        assert!(good.policy.allow_user_switching);
    }

    #[cfg(unix)]
    #[test]
    fn mode_0644_prefs_refused_exact_0600_required() {
        use std::os::unix::fs::PermissionsExt;
        let dir =
            std::env::temp_dir().join(format!("crabby-lock-audit-mode-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("prefs.txt");
        let mut prefs = LockPrefs::default();
        prefs.policy.idle_minutes = None;
        prefs.policy.privacy = NotificationPrivacy::ShowAll;
        prefs.save_to(&path).unwrap();
        assert_eq!(LockPrefs::load_from(&path), prefs);
        // Merely group/world-readable is still not what save
        // writes: refuse, do not load the weakening values.
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert_eq!(LockPrefs::load_from(&path), LockPrefs::secure_fallback());
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o640)).unwrap();
        assert_eq!(LockPrefs::load_from(&path), LockPrefs::secure_fallback());
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        assert_eq!(LockPrefs::load_from(&path), prefs);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn long_prefs_filename_saves_and_loads() {
        let dir =
            std::env::temp_dir().join(format!("crabby-lock-audit-long-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        // Near NAME_MAX: a temp name embedding the file name
        // would overflow it and fail with ENAMETOOLONG.
        let path = dir.join(format!("{}.txt", "p".repeat(240)));
        let mut prefs = LockPrefs::default();
        prefs.policy.idle_minutes = Some(9);
        prefs.save_to(&path).unwrap();
        assert_eq!(LockPrefs::load_from(&path), prefs);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn group_writable_final_dir_load_refused_save_repairs() {
        use std::os::unix::fs::PermissionsExt;
        let base =
            std::env::temp_dir().join(format!("crabby-lock-audit-dir-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let dir = base.join("crabby");
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("prefs.txt");
        let mut prefs = LockPrefs::default();
        prefs.policy.idle_minutes = Some(9);
        prefs.save_to(&path).unwrap();
        assert_eq!(LockPrefs::load_from(&path), prefs);
        // Another group member could replace the prefs file
        // in a group-writable final directory: load refuses
        // (secure fallback). Save repairs an owned
        // group-writable directory to 0700 (group-private
        // umasks create 0770 dirs) and then succeeds; a
        // world-writable directory is refused outright.
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o770)).unwrap();
        assert_eq!(LockPrefs::load_from(&path), LockPrefs::secure_fallback());
        prefs.save_to(&path).unwrap();
        assert_eq!(
            std::fs::metadata(&dir).unwrap().permissions().mode() & 0o777,
            0o700
        );
        assert_eq!(LockPrefs::load_from(&path), prefs);
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o777)).unwrap();
        assert_eq!(LockPrefs::load_from(&path), LockPrefs::secure_fallback());
        assert!(prefs.save_to(&path).is_err());
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        assert_eq!(LockPrefs::load_from(&path), prefs);
        let _ = std::fs::remove_dir_all(&base);
    }

    #[cfg(any(target_os = "linux", target_os = "android", target_os = "macos"))]
    #[test]
    fn world_writable_nonsticky_ancestor_refused() {
        use std::os::unix::fs::PermissionsExt;
        let base =
            std::env::temp_dir().join(format!("crabby-lock-audit-anc-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let dir = base.join("shared").join("crabby");
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("prefs.txt");
        let prefs = LockPrefs::default();
        prefs.save_to(&path).unwrap();
        assert_eq!(LockPrefs::load_from(&path), prefs);
        // The final directory stays owner-only, but a
        // world-writable non-sticky ancestor lets any local
        // user rename it away: refuse both ways. (Sticky
        // /tmp above the base is fine and exercised by
        // every test here; group-writable ancestors are
        // allowed for group-private homes.)
        std::fs::set_permissions(base.join("shared"), std::fs::Permissions::from_mode(0o777))
            .unwrap();
        assert_eq!(LockPrefs::load_from(&path), LockPrefs::secure_fallback());
        assert!(prefs.save_to(&path).is_err());
        std::fs::set_permissions(base.join("shared"), std::fs::Permissions::from_mode(0o755))
            .unwrap();
        assert_eq!(LockPrefs::load_from(&path), prefs);
        let _ = std::fs::remove_dir_all(&base);
    }

    #[cfg(unix)]
    #[test]
    fn save_refuses_fifo_destination_and_cleans_temp() {
        use std::os::unix::fs::{FileTypeExt, PermissionsExt};
        let dir =
            std::env::temp_dir().join(format!("crabby-lock-audit-fifo-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let prefs = LockPrefs::default();
        // A fifo at the destination is not an owned regular
        // file or symlink: save must refuse, leave the fifo
        // in place, and clean up its temp file.
        let fifo = dir.join("prefs.txt");
        let made = std::process::Command::new("mkfifo")
            .arg(&fifo)
            .status()
            .map(|s| s.success())
            .unwrap_or(false);
        if made {
            assert!(prefs.save_to(&fifo).is_err());
            assert!(fifo.symlink_metadata().unwrap().file_type().is_fifo());
            let entries: Vec<_> = std::fs::read_dir(&dir).unwrap().collect();
            assert_eq!(entries.len(), 1, "temp file cleaned up");
        }
        // An owned regular destination is replaced even when
        // unreadable (mode 000): authentication is by stat,
        // not by opening it.
        let locked = dir.join("locked.txt");
        std::fs::write(&locked, "old").unwrap();
        std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o000)).unwrap();
        prefs.save_to(&locked).unwrap();
        assert_eq!(LockPrefs::load_from(&locked), prefs);
        let _ = std::fs::remove_dir_all(&dir);
    }
}

#[cfg(test)]
mod lock4_tests {
    use super::*;

    #[test]
    fn future_granted_inhibitor_does_not_block() {
        let mut t = IdleTracker::new(0);
        // Granted under a forward-jumped clock.
        assert!(t.inhibit("video", "film", 4600, 60));
        let policy = AutoLockPolicy {
            idle_minutes: Some(5),
            ..AutoLockPolicy::default()
        };
        assert_eq!(t.decide(&policy, 1000), IdleDecision::LockNow);
        // Legit long grant still works.
        let mut t2 = IdleTracker::new(1000);
        assert!(t2.inhibit("video", "film", 1000, MAX_INHIBITOR_SECS));
        assert_eq!(t2.decide(&policy, 2000), IdleDecision::KeepUnlocked);
    }
}

#[cfg(test)]
mod lock_depth_tests {
    use super::*;

    #[test]
    fn default_path_dotdot_and_nul_bases_are_refused() {
        // A `..` segment escapes the named config root: the
        // XDG base is skipped for HOME, and a HOME that also
        // escapes yields no path (session-only prefs).
        assert_eq!(
            default_path_from(
                Some(PathBuf::from("/home/u/../evil")),
                Some(PathBuf::from("/home/u")),
                None,
                "linux"
            ),
            Some(PathBuf::from("/home/u/.config/crabby/lock-prefs.txt"))
        );
        assert_eq!(
            default_path_from(None, Some(PathBuf::from("/home/../evil")), None, "linux"),
            None
        );
        assert_eq!(
            default_path_from(
                None,
                None,
                Some(PathBuf::from("C:\\Users\\..\\evil")),
                "windows"
            ),
            None
        );
        assert_eq!(
            default_path_from(Some(PathBuf::from("/xdg\0evil")), None, None, "linux"),
            None
        );
        // A plain absolute base still works.
        assert_eq!(
            default_path_from(Some(PathBuf::from("/xdg")), None, None, "linux"),
            Some(PathBuf::from("/xdg/crabby/lock-prefs.txt"))
        );
    }

    #[cfg(not(target_os = "macos"))]
    #[test]
    fn canonical_macos_rewrite_is_macos_only() {
        // On Linux/Android a `/tmp -> private/tmp` link is an
        // ordinary symlinked component for the no-follow walk
        // to refuse, never rewritten past it.
        assert_eq!(
            canonical_macos_parent(Path::new("/tmp/crabby")),
            PathBuf::from("/tmp/crabby")
        );
        assert_eq!(
            canonical_macos_parent(Path::new("/var/crabby")),
            PathBuf::from("/var/crabby")
        );
    }

    #[cfg(unix)]
    #[test]
    fn trailing_separator_and_dot_do_not_alias_prefs_file() {
        let dir =
            std::env::temp_dir().join(format!("crabby-lock-depth-alias-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::set_permissions(&dir, std::os::unix::fs::PermissionsExt::from_mode(0o700))
            .unwrap();
        let path = dir.join("prefs.txt");
        let mut prefs = LockPrefs::default();
        prefs.policy.idle_minutes = None;
        prefs.save_to(&path).unwrap();
        assert_eq!(LockPrefs::load_from(&path), prefs);
        // `prefs.txt/` and `prefs.txt/.` name a directory;
        // they must not silently load/save the file itself.
        for alias in [dir.join("prefs.txt/"), dir.join("prefs.txt/.")] {
            assert_eq!(
                LockPrefs::load_from(&alias),
                LockPrefs::secure_fallback(),
                "{alias:?}"
            );
            assert!(prefs.save_to(&alias).is_err(), "{alias:?}");
        }
        assert_eq!(LockPrefs::load_from(&path), prefs, "real file untouched");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn absurd_path_depth_is_refused_not_missing() {
        // Far beyond any real config path: refused (secure
        // fallback / save error), not walked component by
        // component and not treated as a missing first run.
        let mut deep = std::env::temp_dir();
        for _ in 0..600 {
            deep.push("aa");
        }
        deep.push("prefs.txt");
        assert_eq!(LockPrefs::load_from(&deep), LockPrefs::secure_fallback());
        assert!(LockPrefs::default().save_to(&deep).is_err());
        let huge = PathBuf::from(format!("/{}/prefs.txt", "a".repeat(70_000)));
        assert_eq!(LockPrefs::load_from(&huge), LockPrefs::secure_fallback());
        assert!(LockPrefs::default().save_to(&huge).is_err());
    }

    #[test]
    fn debug_never_shows_inhibitor_free_text() {
        let mut tracker = IdleTracker::new(1_000);
        assert!(tracker.inhibit("video-player", "secret-call-title-xyz", 1_000, 600));
        let shown = format!("{tracker:?}");
        assert!(!shown.contains("video-player"), "{shown}");
        assert!(!shown.contains("secret-call-title-xyz"), "{shown}");
        assert!(shown.contains("inhibitor_count: 1"), "{shown}");
        let inhibitor = &tracker.active_inhibitors(1_000)[0];
        let shown = format!("{inhibitor:?}");
        assert!(!shown.contains("video-player"), "{shown}");
        assert!(!shown.contains("secret-call-title-xyz"), "{shown}");
        assert!(shown.contains("expires_at: 1600"), "{shown}");
    }

    #[cfg(unix)]
    #[test]
    fn save_error_never_embeds_the_prefs_path() {
        let base = std::env::temp_dir().join(format!(
            "crabby-lock-depth-secret-account-name-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&base);
        let victim = base.join("victim");
        std::fs::create_dir_all(&victim).unwrap();
        std::os::unix::fs::symlink(&victim, base.join("crabby")).unwrap();
        let err = LockPrefs::default()
            .save_to(&base.join("crabby").join("prefs.txt"))
            .unwrap_err();
        let shown = err.to_string();
        assert!(!shown.contains("secret-account-name"), "{shown}");
        assert!(!shown.contains(&base.display().to_string()), "{shown}");
        let _ = std::fs::remove_dir_all(&base);
    }
}

#[cfg(test)]
mod depth2_tests {
    use super::*;

    #[cfg(unix)]
    #[test]
    fn depth2_key_material_ads_and_reserved_paths_refused() {
        let dir = std::env::temp_dir().join(format!("crabby-lock-depth2-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::set_permissions(&dir, std::os::unix::fs::PermissionsExt::from_mode(0o700))
            .unwrap();
        let prefs = LockPrefs::default();
        // Saving must never rename over key material or a
        // credential store, in any case spelling; a
        // pre-existing victim file stays byte-identical.
        for name in [
            "id_ed25519",
            "ID_RSA",
            "id_rsa.pub",
            ".env",
            ".env.local",
            "credentials.json",
            "key.pem",
            "private-key.txt",
            "authorized_keys",
            ".netrc",
        ] {
            let victim = dir.join(name);
            std::fs::write(&victim, "untouched").unwrap();
            assert!(prefs.save_to(&victim).is_err(), "{name} saved over");
            assert_eq!(std::fs::read_to_string(&victim).unwrap(), "untouched");
            assert_eq!(
                LockPrefs::load_from(&victim),
                LockPrefs::secure_fallback(),
                "{name} loaded"
            );
        }
        // ADS, reserved-device and trailing-alias names
        // refuse on every platform, and create nothing.
        for name in [
            "prefs.txt:stream",
            "lock-prefs.txt::$DATA",
            "CON.txt",
            "con",
            "Com1.log",
            "NUL",
            "prefs.txt.",
            "prefs.txt ",
            " prefs.txt",
        ] {
            let path = dir.join(name);
            assert!(prefs.save_to(&path).is_err(), "{name:?} saved");
            assert_eq!(
                LockPrefs::load_from(&path),
                LockPrefs::secure_fallback(),
                "{name:?} loaded as missing/default"
            );
            assert!(!path.exists(), "{name:?} created");
        }
        // Sensitive credential directories and traversal
        // components refuse as parents too, creating nothing.
        for path in [
            dir.join(".ssh").join("prefs.txt"),
            dir.join(".aws").join("prefs.txt"),
            dir.join("CON").join("prefs.txt"),
            dir.join("a:b").join("prefs.txt"),
            dir.join("sub").join("..").join("prefs.txt"),
            dir.join("..").join("prefs.txt"),
        ] {
            assert!(prefs.save_to(&path).is_err(), "{path:?} saved");
            assert_eq!(LockPrefs::load_from(&path), LockPrefs::secure_fallback());
        }
        assert!(!dir.join(".ssh").exists());
        assert!(!dir.join("sub").exists());
        // Ordinary names, including a spaced directory,
        // still save and load.
        let plain = dir.join("Application Support").join("lock-prefs.txt");
        prefs.save_to(&plain).unwrap();
        assert_eq!(LockPrefs::load_from(&plain), prefs);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn depth2_default_path_discipline() {
        // UNC / verbatim Windows bases: session-only, never
        // prefs on an unauthenticated network share.
        assert_eq!(
            default_path_from(
                None,
                None,
                Some(PathBuf::from(r"\\server\share\AppData")),
                "windows"
            ),
            None
        );
        // ADS / reserved segments in a Windows base refuse.
        assert_eq!(
            default_path_from(
                None,
                None,
                Some(PathBuf::from(r"C:\Users\u:evil\AppData")),
                "windows"
            ),
            None
        );
        assert_eq!(
            default_path_from(
                None,
                None,
                Some(PathBuf::from(r"C:\Users\CON\AppData")),
                "windows"
            ),
            None
        );
        // A credential directory as the config base falls
        // through to the next base instead of landing in it.
        assert_eq!(
            default_path_from(
                Some(PathBuf::from("/home/u/.ssh")),
                Some(PathBuf::from("/home/u")),
                None,
                "linux"
            ),
            Some(PathBuf::from("/home/u/.config/crabby/lock-prefs.txt"))
        );
        assert_eq!(
            default_path_from(None, Some(PathBuf::from("/home/u/.ssh")), None, "macos"),
            None
        );
        // An ADS colon in a Unix base falls through too, so
        // the returned path is one save/load would accept.
        assert_eq!(
            default_path_from(
                Some(PathBuf::from("/home/u/a:b")),
                Some(PathBuf::from("/home/u")),
                None,
                "linux"
            ),
            Some(PathBuf::from("/home/u/.config/crabby/lock-prefs.txt"))
        );
    }

    #[test]
    fn depth2_case_variant_and_duplicate_keys_poison_whole_file() {
        let good = LockPrefs::default().serialize();
        // Case-variant, duplicated, reordered and
        // whitespace-padded keys are not writer grammar:
        // the secure fallback loads whole, and the weakened
        // values in the file never apply piecemeal.
        for bad in [
            good.replacen("idle\t5", "IDLE\tnever", 1),
            good.replacen("idle\t5", "idle\tnever\nidle\t5", 1),
            good.replacen("privacy\thide-body", "Privacy\tshow-all", 1),
            good.replacen("suspend\t1", "suspend\t0\nsuspend\t1", 1),
            good.replacen("grace\t0", "grace\t0 ", 1),
            good.replacen("media\t1", "media\tTRUE", 1),
        ] {
            assert_eq!(
                LockPrefs::deserialize(&bad),
                LockPrefs::secure_fallback(),
                "{bad:?}"
            );
        }
        // The fallback is the strictest writer policy, idle
        // included: corrupting a 1-minute file cannot relax
        // it to the 5-minute first-run default.
        assert_eq!(LockPrefs::secure_fallback().policy.idle_minutes, Some(1));
        assert_ne!(LockPrefs::secure_fallback(), LockPrefs::default());
    }
}

#[cfg(test)]
mod residuals_tests {
    use super::*;

    #[test]
    fn inhibitor_reason_redacted_holder_secret_refused() {
        let mut tracker = IdleTracker::new(1_000);
        assert!(tracker.inhibit(
            "video-player",
            "approve? Cookie: session=abcdef123456",
            1_000,
            600
        ));
        let reason = &tracker.active_inhibitors(1_000)[0].reason;
        assert!(!reason.contains("abcdef123456"), "{reason}");
        // Secret-shaped holder identity is refused outright,
        // never redacted into a colliding identity.
        assert!(!tracker.inhibit("db_password=hunter2pw", "x", 1_000, 600));
        assert!(!tracker.inhibit("alice@example.com", "x", 1_000, 600));
        assert_eq!(tracker.active_inhibitors(1_000).len(), 1);
    }
}
