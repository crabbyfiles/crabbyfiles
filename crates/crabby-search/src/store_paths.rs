//! Canonical default store locations for the Search overlay's
//! two file-backed providers: saved searches and clipboard
//! history.
//!
//! Until this module, both were opt-in only
//! (`--saved-searches PATH` / `--clipboard-store PATH`): a
//! plain `crabby-search` launch showed neither, and Ctrl+S
//! had nowhere to persist. The canonical locations mirror
//! the shared notifications store
//! (`$XDG_DATA_HOME/crabby/notifications.crabby`) and the
//! calendar app's per-OS bases:
//!
//! - Linux/other: `$XDG_DATA_HOME/crabby/<file>`, else
//!   `~/.local/share/crabby/<file>`
//! - macOS: `~/Library/Application Support/Crabby/<file>`
//! - Windows: `%APPDATA%\Crabby\<file>`
//!
//! Resolution order, highest first: explicit CLI path,
//! `--no-saved-searches` / `--no-clipboard-store` opt-out
//! (beats everything), the env override
//! (`CRABBY_SEARCH_SAVED_SEARCHES` / the Clipboard app's
//! existing `CRABBY_CLIPBOARD_STORE`, so both apps can be
//! pointed at one store), then the canonical default.
//!
//! Honesty rules, matching
//! `crabby_notifications::default_store_path`: bases must be
//! clean absolute directory spellings (relative, root-only,
//! `.`/`..` components, doubled/trailing separators, UNC,
//! control/format/Unicode-whitespace characters are refused,
//! never repaired); a refused base falls through to the next
//! candidate; there is deliberately no cwd fallback, so
//! `None` means "not wired" and callers label it as such
//! instead of writing into the working directory. An
//! explicit path or env override is honoured as given (the
//! user named it), including relative spellings.
//!
//! The Clipboard app does not yet default to the canonical
//! clipboard path (its lane owns that change); until it
//! does, the clipboard provider is live-but-empty unless
//! `CRABBY_CLIPBOARD_STORE` / `--clipboard-store` points
//! Search at the store the Clipboard app is writing, and a
//! store appearing at the canonical path goes live without
//! a restart (stamp-refresh, see `providers`).

use std::ffi::OsStr;
use std::fs::{File, FileType, Metadata};
use std::path::{Path, PathBuf};

/// Open `path` for reading only if it is a regular file,
/// without ever blocking on a FIFO/device planted (or
/// swapped in) at a store/manifest path: the open is
/// non-blocking on Unix and the opened handle is fstat-
/// checked, so a path swapped to a FIFO between any
/// caller's metadata check and this open fails fast
/// instead of hanging the overlay at startup/refresh.
/// Symlinks to regular files are followed (a user may
/// legitimately link a store); the handle check is what
/// matters.
pub fn open_regular_file(path: &Path) -> std::io::Result<std::fs::File> {
    let mut options = std::fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        // O_NONBLOCK raw value (no libc dep): Linux/Android
        // 0o4000, macOS/BSD 0x0004. The Linux value is
        // O_EXCL on macOS, so a FIFO would block the open.
        #[cfg(any(target_os = "linux", target_os = "android"))]
        let nonblock = 0o4000;
        #[cfg(not(any(target_os = "linux", target_os = "android")))]
        let nonblock = 0x0004;
        options.custom_flags(nonblock);
    }
    let file = options.open(path)?;
    if !file.metadata()?.is_file() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("{} is not a regular file", path.display()),
        ));
    }
    Ok(file)
}

/// Filesystem identity (device + inode) where the platform
/// exposes one. Used to prove the directory/file opened is
/// the one that was checked, not a symlink swapped in
/// between check and use.
pub(crate) type FsIdentity = (u64, u64);

pub(crate) fn fs_identity(meta: &Metadata) -> Option<FsIdentity> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        Some((meta.dev(), meta.ino()))
    }
    #[cfg(not(unix))]
    {
        let _ = meta;
        None
    }
}

fn invalid_data(msg: String) -> std::io::Error {
    std::io::Error::new(std::io::ErrorKind::InvalidData, msg)
}

/// A directory opened without following a final-component
/// symlink (`O_NOFOLLOW | O_DIRECTORY` on Linux/macOS) and
/// verified against the identity captured when its parent
/// listed it. Listing and child metadata go through the
/// pinned fd (`/dev/fd/N/...`) where that works, so an
/// ancestor swapped for a symlink after the parent listing
/// cannot redirect the walk into another tree; where the
/// fd path is unavailable the path is re-verified (not a
/// symlink, same identity) immediately before and after
/// use. Roots are host-chosen and may themselves be
/// symlinks: `open_root` canonicalizes once, then pins the
/// resolved directory the same way.
pub(crate) struct VerifiedDir {
    path: PathBuf,
    metadata: Metadata,
    #[cfg(unix)]
    file: Option<File>,
}

pub(crate) struct DirListing {
    pub(crate) entries: Vec<(std::ffi::OsString, Option<FileType>)>,
    /// More entries existed than the caller's limit.
    pub(crate) overflow: bool,
    /// At least one entry could not be read.
    pub(crate) had_error: bool,
}

impl VerifiedDir {
    pub(crate) fn open(path: &Path, expected: Option<FsIdentity>) -> std::io::Result<Self> {
        let before = std::fs::symlink_metadata(path)?;
        if before.file_type().is_symlink() || !before.is_dir() {
            return Err(invalid_data(format!(
                "{} is not a directory (or is a symlink); refusing to descend",
                path.display()
            )));
        }
        if let (Some(want), Some(got)) = (expected, fs_identity(&before)) {
            if want != got {
                return Err(invalid_data(format!(
                    "{} changed identity since it was listed; refusing to descend",
                    path.display()
                )));
            }
        }
        #[cfg(unix)]
        let file = {
            let mut options = std::fs::OpenOptions::new();
            options.read(true);
            #[cfg(any(target_os = "linux", target_os = "android"))]
            {
                use std::os::unix::fs::OpenOptionsExt;
                // O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC.
                options.custom_flags(0x1_0000 | 0x2_0000 | 0x8_0000);
            }
            #[cfg(target_os = "macos")]
            {
                use std::os::unix::fs::OpenOptionsExt;
                options.custom_flags(0x10_0000 | 0x100 | 0x100_0000);
            }
            // Other Unixes: no portable flag values; the
            // lstat above plus the fstat identity check
            // below still prove the opened inode is the
            // checked directory, not a swapped symlink.
            let f = options.open(path)?;
            let meta = f.metadata()?;
            if !meta.is_dir() || fs_identity(&meta) != fs_identity(&before) {
                return Err(invalid_data(format!(
                    "{} changed identity while opening; refusing to descend",
                    path.display()
                )));
            }
            Some(f)
        };
        #[cfg(unix)]
        let metadata = file.as_ref().unwrap().metadata()?;
        #[cfg(not(unix))]
        let metadata = before;
        Ok(Self {
            path: path.to_path_buf(),
            metadata,
            #[cfg(unix)]
            file,
        })
    }

    /// Pin a host-chosen root, which may legitimately be a
    /// symlink to a directory: resolve it once, then open
    /// the resolved directory with `O_NOFOLLOW` semantics.
    /// Children are addressed under the resolved path, so a
    /// later retarget of the root link cannot redirect a
    /// walk already in progress.
    pub(crate) fn open_root(path: &Path) -> std::io::Result<Self> {
        let canonical = std::fs::canonicalize(path)?;
        let meta = std::fs::metadata(&canonical)?;
        if !meta.is_dir() {
            return Err(invalid_data(format!(
                "{} is not a directory",
                path.display()
            )));
        }
        Self::open(&canonical, fs_identity(&meta))
    }

    pub(crate) fn path(&self) -> &Path {
        &self.path
    }

    pub(crate) fn metadata(&self) -> &Metadata {
        &self.metadata
    }

    pub(crate) fn identity(&self) -> Option<FsIdentity> {
        fs_identity(&self.metadata)
    }

    fn fd_child_path(&self, name: &OsStr) -> Option<PathBuf> {
        #[cfg(unix)]
        {
            use std::os::unix::io::AsRawFd;
            self.file
                .as_ref()
                .map(|f| PathBuf::from(format!("/dev/fd/{}", f.as_raw_fd())).join(name))
        }
        #[cfg(not(unix))]
        {
            let _ = name;
            None
        }
    }

    fn fd_self_path(&self) -> Option<PathBuf> {
        #[cfg(unix)]
        {
            use std::os::unix::io::AsRawFd;
            self.file
                .as_ref()
                .map(|f| PathBuf::from(format!("/dev/fd/{}", f.as_raw_fd())))
        }
        #[cfg(not(unix))]
        {
            None
        }
    }

    /// Re-verify the path still names this directory (not a
    /// symlink, same identity). Used on the path-based
    /// fallback immediately before/after a path operation.
    fn verify_path_unchanged(&self) -> std::io::Result<()> {
        let meta = std::fs::symlink_metadata(&self.path)?;
        if meta.file_type().is_symlink()
            || !meta.is_dir()
            || (self.identity().is_some() && fs_identity(&meta) != self.identity())
        {
            return Err(invalid_data(format!(
                "{} changed identity since it was opened",
                self.path.display()
            )));
        }
        Ok(())
    }

    /// Bounded listing of this directory. At most `limit`
    /// entries are retained; `overflow` reports that more
    /// existed (callers mark truncation honestly instead of
    /// allocating for a hostile directory).
    pub(crate) fn entries(&self, limit: usize) -> std::io::Result<DirListing> {
        let read = match self.fd_self_path() {
            Some(fd_path) => std::fs::read_dir(&fd_path).or_else(|_| {
                self.verify_path_unchanged()?;
                std::fs::read_dir(&self.path)
            })?,
            None => {
                self.verify_path_unchanged()?;
                std::fs::read_dir(&self.path)?
            }
        };
        let mut listing = DirListing {
            entries: Vec::new(),
            overflow: false,
            had_error: false,
        };
        for entry in read {
            match entry {
                Ok(e) => {
                    if listing.entries.len() >= limit {
                        listing.overflow = true;
                        break;
                    }
                    listing.entries.push((e.file_name(), e.file_type().ok()));
                }
                Err(_) => listing.had_error = true,
            }
        }
        // Path-based fallback: prove the directory listed
        // is still the pinned one after the fact as well.
        if self.fd_self_path().is_none() {
            self.verify_path_unchanged()?;
        }
        Ok(listing)
    }

    /// `lstat` a child through the pinned directory fd
    /// where possible: the metadata describes the child of
    /// *this* directory, never a same-named child of a
    /// tree an ancestor symlink was swapped to point at.
    pub(crate) fn child_metadata(&self, name: &OsStr) -> std::io::Result<Metadata> {
        if let Some(fd_path) = self.fd_child_path(name) {
            if let Ok(meta) = std::fs::symlink_metadata(&fd_path) {
                return Ok(meta);
            }
        }
        self.verify_path_unchanged()?;
        let meta = std::fs::symlink_metadata(self.path.join(name))?;
        self.verify_path_unchanged()?;
        Ok(meta)
    }

    /// Open a regular-file child without following a
    /// symlink (`O_NOFOLLOW | O_NONBLOCK` on Unix), through
    /// the pinned parent fd where possible, verifying the
    /// opened inode is the one `child_metadata` saw.
    pub(crate) fn child_open_regular(
        &self,
        name: &OsStr,
        expected: Option<FsIdentity>,
    ) -> std::io::Result<File> {
        let candidates: Vec<PathBuf> = [self.fd_child_path(name), Some(self.path.join(name))]
            .into_iter()
            .flatten()
            .collect();
        let mut last_err: Option<std::io::Error> = None;
        for (i, cand) in candidates.iter().enumerate() {
            if i > 0 {
                // Path fallback only while the parent path
                // still names the pinned directory.
                self.verify_path_unchanged()?;
            }
            let mut options = std::fs::OpenOptions::new();
            options.read(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                #[cfg(any(target_os = "linux", target_os = "android"))]
                options.custom_flags(0x2_0000 | 0x800 | 0x8_0000);
                #[cfg(target_os = "macos")]
                options.custom_flags(0x100 | 0x4 | 0x100_0000);
                #[cfg(not(any(target_os = "linux", target_os = "android", target_os = "macos")))]
                {
                    let _ = &options;
                }
            }
            match options.open(cand) {
                Ok(file) => {
                    let meta = file.metadata()?;
                    if !meta.is_file() {
                        return Err(invalid_data(format!(
                            "{} is not a regular file",
                            self.path.join(name).display()
                        )));
                    }
                    if let (Some(want), Some(got)) = (expected, fs_identity(&meta)) {
                        if want != got {
                            return Err(invalid_data(format!(
                                "{} changed identity since it was listed",
                                self.path.join(name).display()
                            )));
                        }
                    }
                    // A symlink swapped in on a platform
                    // without O_NOFOLLOW values is caught by
                    // the identity check above; with no
                    // expected identity, re-lstat the child.
                    if expected.is_none() {
                        let lstat = self.child_metadata(name)?;
                        if lstat.file_type().is_symlink() {
                            return Err(invalid_data(format!(
                                "{} is a symlink; refusing to open through it",
                                self.path.join(name).display()
                            )));
                        }
                    }
                    return Ok(file);
                }
                Err(e) => last_err = Some(e),
            }
        }
        Err(last_err.unwrap_or_else(|| invalid_data("no path to open".into())))
    }
}

/// Snapshot of an atomic-save destination, captured before
/// writing and re-verified immediately before the rename:
/// a destination swapped for a symlink (or another file, or
/// edited in place) during the write is never clobbered.
#[derive(Clone, Copy, PartialEq, Eq)]
enum DestSnapshot {
    Missing,
    Present {
        identity: Option<FsIdentity>,
        len: u64,
        modified: Option<std::time::SystemTime>,
        mode: u32,
    },
}

fn dest_snapshot(path: &Path, what: &str) -> std::io::Result<DestSnapshot> {
    match std::fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_symlink() || !meta.is_file() => Err(invalid_data(format!(
            "{what} path {} is not a regular file; refusing to replace it",
            path.display()
        ))),
        Ok(meta) => Ok(DestSnapshot::Present {
            identity: fs_identity(&meta),
            len: meta.len(),
            modified: meta.modified().ok(),
            #[cfg(unix)]
            mode: {
                use std::os::unix::fs::MetadataExt;
                meta.mode()
            },
            #[cfg(not(unix))]
            mode: 0,
        }),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(DestSnapshot::Missing),
        Err(e) => Err(e),
    }
}

/// Atomic save shared by the manifest and saved-searches
/// stores: unique `create_new` temp sibling (a planted
/// symlink at a predictable temp name is never written
/// through), temp created `0600` on Unix regardless of
/// umask, contents fsynced, destination identity/symlink
/// state and parent identity re-verified immediately
/// before the rename, and a pre-existing destination's
/// restrictive mode preserved (final mode is the old mode
/// masked to owner bits, never wider than `0600`; a new
/// file is `0600`). The rename itself is fsynced via the
/// parent directory on Unix.
pub(crate) fn atomic_write(path: &Path, bytes: &[u8], what: &str) -> std::io::Result<()> {
    use std::io::Write;
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)?;
        }
    }
    let parent_snapshot = match path.parent().filter(|p| !p.as_os_str().is_empty()) {
        Some(parent) => {
            let meta = std::fs::symlink_metadata(parent)?;
            // The parent may be a symlink the user chose
            // (state dir link); pin its resolved identity.
            let resolved = std::fs::metadata(parent)?;
            let _ = meta;
            fs_identity(&resolved)
        }
        None => None,
    };
    let before = dest_snapshot(path, what)?;
    static COUNTER: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
    let file_name = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "store".into());
    let mut attempt = 0u32;
    let (tmp, mut file) = loop {
        let cand = path.with_file_name(format!(
            ".{file_name}.tmp-{}-{}-{attempt}",
            std::process::id(),
            COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        ));
        let mut options = std::fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        match options.open(&cand) {
            Ok(f) => break (cand, f),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists && attempt < 100 => {
                attempt += 1;
            }
            Err(e) => return Err(e),
        }
    };
    let result = (|| -> std::io::Result<()> {
        file.write_all(bytes)?;
        file.sync_all()?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let final_mode = match before {
                DestSnapshot::Present { mode, .. } => mode & 0o600,
                DestSnapshot::Missing => 0o600,
            };
            file.set_permissions(std::fs::Permissions::from_mode(final_mode))?;
            file.sync_all()?;
        }
        drop(file);
        // Re-verify immediately before the rename: the
        // destination must be exactly what it was when the
        // save began (same inode, length, mtime, mode; still
        // not a symlink), and the parent must still resolve
        // to the same directory.
        if dest_snapshot(path, what)? != before {
            return Err(invalid_data(format!(
                "{what} path {} changed during save; refusing to replace it",
                path.display()
            )));
        }
        if let (Some(parent), Some(want)) = (
            path.parent().filter(|p| !p.as_os_str().is_empty()),
            parent_snapshot,
        ) {
            let resolved = std::fs::metadata(parent)?;
            if fs_identity(&resolved) != Some(want) {
                return Err(invalid_data(format!(
                    "{what} parent {} changed during save; refusing to replace {}",
                    parent.display(),
                    path.display()
                )));
            }
        }
        std::fs::rename(&tmp, path)?;
        #[cfg(unix)]
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::File::open(parent)?.sync_all()?;
            }
        }
        Ok(())
    })();
    if result.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    result
}

/// Env override for the saved-searches store path.
pub const SAVED_SEARCHES_ENV: &str = "CRABBY_SEARCH_SAVED_SEARCHES";
/// Env override for the clipboard store path; the same name
/// the Crabby Clipboard app already honours, so one setting
/// points both apps at one store.
pub const CLIPBOARD_STORE_ENV: &str = "CRABBY_CLIPBOARD_STORE";

const SAVED_SEARCHES_FILE: &str = "saved-searches.crabby";
const CLIPBOARD_FILE: &str = "clipboard-history.crabby";

/// Characters that disguise a path spelling: control chars,
/// Unicode whitespace other than a plain space, and format
/// (Cf) characters such as bidi overrides / zero-width marks.
fn disguising(c: char) -> bool {
    c.is_control()
        || (c.is_whitespace() && c != ' ')
        || matches!(c,
            '\u{00ad}' | '\u{061c}' | '\u{180e}' | '\u{200b}'..='\u{200f}'
            | '\u{202a}'..='\u{202e}' | '\u{2060}'..='\u{2064}'
            | '\u{2066}'..='\u{206f}' | '\u{feff}' | '\u{fff9}'..='\u{fffb}')
}

/// A base must be a clean absolute directory spelling for
/// `os`; anything else names a different (or disguised)
/// directory than the one shown, so it is refused.
fn clean_absolute_base(text: &str, os: &str) -> bool {
    if text.chars().any(disguising) {
        return false;
    }
    if os == "windows" {
        // Drive-absolute `X:\...` only: drive-relative
        // (`C:foo`), rooted-relative (`\foo`) and UNC
        // (`\\server\share`, a network location) are refused.
        let b = text.as_bytes();
        if b.len() < 4
            || !b[0].is_ascii_alphabetic()
            || b[1] != b':'
            || b[2] != b'\\'
            || text.ends_with('\\')
            || text.contains("\\\\")
            || text.contains('/')
        {
            return false;
        }
        return !text[3..]
            .split('\\')
            .any(|c| c.is_empty() || c == "." || c == "..");
    }
    if text.len() <= 1
        || !text.starts_with('/')
        || text.starts_with("//")
        || text.ends_with('/')
        || text.contains("//")
        || text.contains('\\')
    {
        return false;
    }
    !text[1..]
        .split('/')
        .any(|c| c.is_empty() || c == "." || c == "..")
}

fn clean_base(path: Option<PathBuf>, os: &str) -> Option<PathBuf> {
    path.filter(|p| p.to_str().is_some_and(|t| clean_absolute_base(t, os)))
}

/// Canonical per-user Crabby data directory for `os`, or
/// `None` when no clean absolute base is known.
fn canonical_dir(
    appdata: Option<PathBuf>,
    xdg_data_home: Option<PathBuf>,
    home: Option<PathBuf>,
    os: &str,
) -> Option<PathBuf> {
    match os {
        // Textual join: the pure core is exercised cross-OS
        // in tests, where PathBuf would use the host separator.
        "windows" => clean_base(appdata, os)
            .map(|a| PathBuf::from(format!("{}\\Crabby", a.to_string_lossy()))),
        "macos" => clean_base(home, os)
            .map(|h| h.join("Library").join("Application Support").join("Crabby")),
        _ => clean_base(xdg_data_home, os)
            .map(|x| x.join("crabby"))
            .or_else(|| clean_base(home, os).map(|h| h.join(".local/share/crabby"))),
    }
}

fn default_from(
    env_override: Option<PathBuf>,
    appdata: Option<PathBuf>,
    xdg_data_home: Option<PathBuf>,
    home: Option<PathBuf>,
    os: &str,
    file: &str,
) -> Option<PathBuf> {
    if let Some(p) = env_override.filter(|p| !p.as_os_str().is_empty()) {
        return Some(p);
    }
    canonical_dir(appdata, xdg_data_home, home, os).map(|d| {
        if os == "windows" {
            PathBuf::from(format!("{}\\{file}", d.to_string_lossy()))
        } else {
            d.join(file)
        }
    })
}

fn resolve_from(
    explicit: Option<PathBuf>,
    opt_out: bool,
    env_override: Option<PathBuf>,
    appdata: Option<PathBuf>,
    xdg_data_home: Option<PathBuf>,
    home: Option<PathBuf>,
    os: &str,
    file: &str,
) -> Option<PathBuf> {
    if opt_out {
        return None;
    }
    if let Some(p) = explicit.filter(|p| !p.as_os_str().is_empty()) {
        return Some(p);
    }
    default_from(env_override, appdata, xdg_data_home, home, os, file)
}

/// Pure core of [`default_saved_searches_path`].
pub fn default_saved_searches_path_from(
    env_override: Option<PathBuf>,
    appdata: Option<PathBuf>,
    xdg_data_home: Option<PathBuf>,
    home: Option<PathBuf>,
    os: &str,
) -> Option<PathBuf> {
    default_from(
        env_override,
        appdata,
        xdg_data_home,
        home,
        os,
        SAVED_SEARCHES_FILE,
    )
}

/// Pure core of [`default_clipboard_store_path`].
pub fn default_clipboard_store_path_from(
    env_override: Option<PathBuf>,
    appdata: Option<PathBuf>,
    xdg_data_home: Option<PathBuf>,
    home: Option<PathBuf>,
    os: &str,
) -> Option<PathBuf> {
    default_from(
        env_override,
        appdata,
        xdg_data_home,
        home,
        os,
        CLIPBOARD_FILE,
    )
}

/// Pure core of [`resolve_saved_searches_path`].
#[allow(clippy::too_many_arguments)]
pub fn resolve_saved_searches_path_from(
    explicit: Option<PathBuf>,
    opt_out: bool,
    env_override: Option<PathBuf>,
    appdata: Option<PathBuf>,
    xdg_data_home: Option<PathBuf>,
    home: Option<PathBuf>,
    os: &str,
) -> Option<PathBuf> {
    resolve_from(
        explicit,
        opt_out,
        env_override,
        appdata,
        xdg_data_home,
        home,
        os,
        SAVED_SEARCHES_FILE,
    )
}

/// Pure core of [`resolve_clipboard_store_path`].
#[allow(clippy::too_many_arguments)]
pub fn resolve_clipboard_store_path_from(
    explicit: Option<PathBuf>,
    opt_out: bool,
    env_override: Option<PathBuf>,
    appdata: Option<PathBuf>,
    xdg_data_home: Option<PathBuf>,
    home: Option<PathBuf>,
    os: &str,
) -> Option<PathBuf> {
    resolve_from(
        explicit,
        opt_out,
        env_override,
        appdata,
        xdg_data_home,
        home,
        os,
        CLIPBOARD_FILE,
    )
}

fn env_path(key: &str) -> Option<PathBuf> {
    std::env::var_os(key).map(PathBuf::from)
}

/// Default saved-searches store: `$CRABBY_SEARCH_SAVED_SEARCHES`,
/// else the canonical per-OS location. `None` = no usable
/// per-user base; callers stay honestly not wired.
pub fn default_saved_searches_path() -> Option<PathBuf> {
    default_saved_searches_path_from(
        env_path(SAVED_SEARCHES_ENV),
        env_path("APPDATA"),
        env_path("XDG_DATA_HOME"),
        env_path("HOME"),
        std::env::consts::OS,
    )
}

/// Default clipboard store: `$CRABBY_CLIPBOARD_STORE` (the
/// Clipboard app's own override), else the canonical per-OS
/// location. `None` = no usable per-user base.
pub fn default_clipboard_store_path() -> Option<PathBuf> {
    default_clipboard_store_path_from(
        env_path(CLIPBOARD_STORE_ENV),
        env_path("APPDATA"),
        env_path("XDG_DATA_HOME"),
        env_path("HOME"),
        std::env::consts::OS,
    )
}

/// Resolve the saved-searches store for a launch: explicit
/// `--saved-searches` wins, `--no-saved-searches` disables,
/// otherwise the default above.
pub fn resolve_saved_searches_path(explicit: Option<PathBuf>, opt_out: bool) -> Option<PathBuf> {
    resolve_saved_searches_path_from(
        explicit,
        opt_out,
        env_path(SAVED_SEARCHES_ENV),
        env_path("APPDATA"),
        env_path("XDG_DATA_HOME"),
        env_path("HOME"),
        std::env::consts::OS,
    )
}

/// Resolve the clipboard store for a launch: explicit
/// `--clipboard-store` wins, `--no-clipboard-store`
/// disables, otherwise the default above.
pub fn resolve_clipboard_store_path(explicit: Option<PathBuf>, opt_out: bool) -> Option<PathBuf> {
    resolve_clipboard_store_path_from(
        explicit,
        opt_out,
        env_path(CLIPBOARD_STORE_ENV),
        env_path("APPDATA"),
        env_path("XDG_DATA_HOME"),
        env_path("HOME"),
        std::env::consts::OS,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    fn p(s: &str) -> Option<PathBuf> {
        Some(PathBuf::from(s))
    }

    #[test]
    fn chief1211_linux_canonical_defaults() {
        assert_eq!(
            default_saved_searches_path_from(None, None, p("/home/u/.local/share"), None, "linux"),
            p("/home/u/.local/share/crabby/saved-searches.crabby")
        );
        assert_eq!(
            default_clipboard_store_path_from(None, None, None, p("/home/u"), "linux"),
            p("/home/u/.local/share/crabby/clipboard-history.crabby")
        );
    }

    #[test]
    fn chief1211_macos_windows_canonical_defaults() {
        assert_eq!(
            default_saved_searches_path_from(None, None, None, p("/Users/u"), "macos"),
            p("/Users/u/Library/Application Support/Crabby/saved-searches.crabby")
        );
        assert_eq!(
            default_clipboard_store_path_from(
                None,
                p(r"C:\Users\u\AppData\Roaming"),
                None,
                None,
                "windows"
            ),
            p(r"C:\Users\u\AppData\Roaming\Crabby\clipboard-history.crabby")
        );
    }

    #[test]
    fn chief1211_env_and_explicit_win_opt_out_and_no_base() {
        // Env override honoured as given; empty env is unset.
        assert_eq!(
            default_saved_searches_path_from(
                p("rel/store.crabby"),
                None,
                None,
                p("/home/u"),
                "linux"
            ),
            p("rel/store.crabby")
        );
        assert_eq!(
            default_saved_searches_path_from(p(""), None, None, None, "linux"),
            None
        );
        // Explicit flag beats env; opt-out beats both.
        assert_eq!(
            resolve_saved_searches_path_from(
                p("/tmp/explicit.crabby"),
                false,
                p("/tmp/env.crabby"),
                None,
                None,
                p("/home/u"),
                "linux"
            ),
            p("/tmp/explicit.crabby")
        );
        assert_eq!(
            resolve_clipboard_store_path_from(
                p("/tmp/explicit.crabby"),
                true,
                p("/tmp/env.crabby"),
                None,
                None,
                p("/home/u"),
                "linux"
            ),
            None
        );
        // No usable base: honest None, never a cwd fallback.
        assert_eq!(
            resolve_saved_searches_path_from(None, false, None, None, None, None, "linux"),
            None
        );
    }

    #[test]
    fn chief1211_hostile_bases_refused_not_repaired() {
        for bad in [
            "relative/share",
            "/home/u/../etc",
            "/home/u/./share",
            "/home/u//share",
            "/home/u/share/",
            "/",
            "/home/u/sha\u{202e}re",
            "/home/u/sha\u{7}re",
            "/home/u/sha\u{a0}re",
        ] {
            assert_eq!(
                default_saved_searches_path_from(None, None, p(bad), None, "linux"),
                None,
                "base {bad:?} must be refused"
            );
        }
        // A refused XDG base falls through to a clean HOME.
        assert_eq!(
            default_saved_searches_path_from(None, None, p("relative"), p("/home/u"), "linux"),
            p("/home/u/.local/share/crabby/saved-searches.crabby")
        );
        // Windows: relative, drive-relative and UNC bases refused.
        for bad in [
            r"Users\u\AppData",
            r"C:Users\u",
            r"\\server\share",
            r"C:\Users\..\etc",
        ] {
            assert_eq!(
                default_clipboard_store_path_from(None, p(bad), None, None, "windows"),
                None,
                "base {bad:?} must be refused"
            );
        }
    }
}

#[cfg(test)]
mod verified_dir_atomic_tests {
    use super::*;

    fn temp_dir(tag: &str) -> PathBuf {
        let dir =
            std::env::temp_dir().join(format!("crabby-store-paths-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[cfg(unix)]
    #[test]
    fn verified_dir_refuses_symlink_swap_and_lists_pinned() {
        let dir = temp_dir("verified");
        let real = dir.join("real");
        std::fs::create_dir_all(real.join("sub")).unwrap();
        std::fs::write(real.join("sub/f.txt"), "x").unwrap();
        let outside = dir.join("outside");
        std::fs::create_dir_all(&outside).unwrap();
        std::fs::write(outside.join("secret.txt"), "s").unwrap();
        // Root may be a symlink (host-chosen); it is pinned
        // to the resolved directory.
        let root_link = dir.join("root-link");
        std::os::unix::fs::symlink(&real, &root_link).unwrap();
        let pinned = VerifiedDir::open_root(&root_link).unwrap();
        let listing = pinned.entries(16).unwrap();
        assert!(listing.entries.iter().any(|(n, _)| n == "sub"));
        // Retargeting the root link afterwards does not
        // redirect child metadata: it still describes the
        // pinned tree.
        std::fs::remove_file(&root_link).unwrap();
        std::os::unix::fs::symlink(&outside, &root_link).unwrap();
        assert!(pinned.child_metadata(OsStr::new("sub")).unwrap().is_dir());
        assert!(pinned.child_metadata(OsStr::new("secret.txt")).is_err());
        // A child swapped for a symlink is refused at open,
        // and identity mismatch (a different real dir) too.
        let child_link = dir.join("child-link");
        std::os::unix::fs::symlink(&outside, &child_link).unwrap();
        assert!(VerifiedDir::open(&child_link, None).is_err());
        let sub_meta = pinned.child_metadata(OsStr::new("sub")).unwrap();
        assert!(VerifiedDir::open(&outside, fs_identity(&sub_meta)).is_err());
        assert!(VerifiedDir::open(&pinned.path().join("sub"), fs_identity(&sub_meta)).is_ok());
        // Child regular-file open refuses a symlink child.
        std::os::unix::fs::symlink(outside.join("secret.txt"), real.join("link.txt")).unwrap();
        let link_meta = pinned.child_metadata(OsStr::new("link.txt")).unwrap();
        assert!(link_meta.file_type().is_symlink());
        assert!(pinned
            .child_open_regular(OsStr::new("link.txt"), fs_identity(&link_meta))
            .is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn atomic_write_mode_0600_preserves_restrictive_and_refuses_symlink() {
        use std::os::unix::fs::PermissionsExt;
        let dir = temp_dir("atomic");
        let path = dir.join("store.crabby");
        atomic_write(&path, b"one", "store").unwrap();
        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "new store must not be umask-widened");
        // A restrictive pre-existing mode survives the save
        // (never widened back to a default).
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o400)).unwrap();
        atomic_write(&path, b"two", "store").unwrap();
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "two");
        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o400);
        // A world-readable destination is tightened, not kept.
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        atomic_write(&path, b"three", "store").unwrap();
        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
        // Symlink destination is refused and its target kept.
        let victim = dir.join("victim.txt");
        std::fs::write(&victim, "keep").unwrap();
        let link = dir.join("link.crabby");
        std::os::unix::fs::symlink(&victim, &link).unwrap();
        assert!(atomic_write(&link, b"evil", "store").is_err());
        assert_eq!(std::fs::read_to_string(&victim).unwrap(), "keep");
        assert!(link.symlink_metadata().unwrap().file_type().is_symlink());
        // No temp leftovers.
        let leftovers: Vec<_> = std::fs::read_dir(&dir)
            .unwrap()
            .flatten()
            .filter(|e| e.file_name().to_string_lossy().contains(".tmp-"))
            .collect();
        assert!(leftovers.is_empty(), "{leftovers:?}");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
