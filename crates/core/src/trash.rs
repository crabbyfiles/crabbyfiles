//! Freedesktop Trash specification implementation.
//!
//! Home trash at `$XDG_DATA_HOME/Trash` (default `~/.local/share/Trash`)
//! with `files/` + `info/` subdirectories; each trashed item gets a
//! `<name>.trashinfo` file recording the percent-encoded original absolute
//! path and deletion date. This interoperates with GNOME/KDE file managers:
//! items trashed here appear in their trash and vice versa.
//!
//! Names and original paths are byte-exact on Unix: a non-UTF-8
//! file name trashes, lists, restores, and deletes under its real
//! bytes (the payload/info names keep them, `Path=` percent-encodes
//! them), including items trashed by other file managers. The
//! `String` name on [`TrashItem`] is display-only (lossy);
//! `name_os` is the identity filesystem operations use.
//! `DeletionDate` is local time, as the spec requires (see
//! [`crate::grouping::local_utc_offset_minutes`]).
//!
//! Augments the plain fallback in [`crate::ops`]; new code should use this.

use std::ffi::{OsStr, OsString};
use std::fs;
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicBool;
use std::time::{SystemTime, UNIX_EPOCH};

use crate::ops::{move_path, unique_destination, ConflictPolicy};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrashItem {
    /// Display name inside the trash (unique; may differ from the
    /// original name). Lossy when the real name is not UTF-8 —
    /// use `name_os` for identity and filesystem operations.
    pub name: String,
    /// Byte-exact name inside the trash (`files/<name_os>`, info
    /// at `info/<name_os>.trashinfo`).
    pub name_os: OsString,
    /// Where the item lives now (`<trash>/files/<name>`).
    pub trashed_path: PathBuf,
    /// Original absolute path it was deleted from.
    pub original_path: PathBuf,
    /// Deletion timestamp string from the .trashinfo (ISO local time).
    pub deletion_date: String,
    pub is_dir: bool,
}

#[derive(Debug, Clone)]
pub struct Trash {
    root: PathBuf,
}

impl Trash {
    /// Trash rooted at an explicit directory (tests, per-volume trash).
    pub fn at(root: impl Into<PathBuf>) -> Self {
        Self { root: root.into() }
    }

    /// The freedesktop home trash directory. Per the XDG base
    /// directory spec a relative (or empty) `XDG_DATA_HOME` is
    /// invalid and must be ignored — honouring it would put the
    /// trash under whatever directory the app was launched from.
    pub fn home() -> Self {
        let root = if let Some(xdg) = std::env::var_os("XDG_DATA_HOME")
            .map(PathBuf::from)
            .filter(|p| p.is_absolute())
        {
            xdg.join("Trash")
        } else if let Some(home) = crate::entry::home_dir().filter(|p| p.is_absolute()) {
            home.join(".local").join("share").join("Trash")
        } else {
            PathBuf::from(".local/share/Trash")
        };
        Self { root }
    }

    pub fn root(&self) -> &Path {
        &self.root
    }
    pub(crate) fn files_dir(&self) -> PathBuf {
        self.root.join("files")
    }
    pub(crate) fn info_dir(&self) -> PathBuf {
        self.root.join("info")
    }

    pub(crate) fn ensure_dirs(&self) -> io::Result<()> {
        // Refuse planted symlinks before creating anything:
        // create_dir_all through a dangling `files -> ../x`
        // would create the target directories first.
        self.require_real_dirs()?;
        fs::create_dir_all(self.files_dir())?;
        fs::create_dir_all(self.info_dir())?;
        self.require_real_dirs()
    }

    /// `files/` and `info/` must be real directories, never
    /// symlinks: a planted per-volume trash (removable media
    /// especially) with `files -> ../Documents` would
    /// otherwise list, restore, and permanently delete the
    /// target's contents as trash payloads. Missing dirs are
    /// fine (empty trash); present-but-not-real is refused.
    pub(crate) fn require_real_dirs(&self) -> io::Result<()> {
        for dir in [self.files_dir(), self.info_dir()] {
            match fs::symlink_metadata(&dir) {
                Ok(meta) if meta.is_dir() && !meta.file_type().is_symlink() => {}
                Ok(_) => {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        format!("trash directory {} is not a real directory", dir.display()),
                    ))
                }
                Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                Err(e) => return Err(e),
            }
        }
        Ok(())
    }

    pub(crate) fn dirs_are_real(&self) -> bool {
        self.require_real_dirs().is_ok()
    }

    /// A trash name is a single bare file name, never a path: a
    /// crafted `../../x` (or `.`/`..`, or a name with a separator)
    /// must not let restore/delete/empty reach outside the trash.
    pub(crate) fn validate_name(name: &str) -> io::Result<()> {
        let path = Path::new(name);
        let ok = !name.is_empty()
            && name != "."
            && name != ".."
            && !name.contains('/')
            && !name.contains('\\')
            && !name.contains('\0')
            && path.file_name().is_some_and(|n| n == name)
            && path.components().count() == 1;
        if ok {
            Ok(())
        } else {
            Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("invalid trash item name: {name:?}"),
            ))
        }
    }

    /// Byte-exact form of [`Self::validate_name`] for names read
    /// from disk (foreign trash items): a single bare component,
    /// never `.`/`..`, no separator or NUL. A backslash is only a
    /// separator on Windows; on Unix it is a legal name byte and
    /// foreign items carrying one must still list/restore.
    pub(crate) fn validate_name_os(name: &OsStr) -> io::Result<()> {
        let bytes = os_str_bytes(name);
        let ok = !bytes.is_empty()
            && bytes.as_ref() != b"."
            && bytes.as_ref() != b".."
            && !bytes.contains(&b'/')
            && !bytes.contains(&0)
            && (!cfg!(windows) || !bytes.contains(&b'\\'));
        if ok {
            Ok(())
        } else {
            Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("invalid trash item name: {:?}", name.to_string_lossy()),
            ))
        }
    }

    pub(crate) fn occupied(path: &Path) -> bool {
        // symlink_metadata, not exists(): a broken symlink occupies
        // its name, and writing/moving through it would follow it.
        fs::symlink_metadata(path).is_ok()
    }

    /// Move `path` into the trash. Returns the resulting item.
    pub fn trash(&self, path: &Path) -> io::Result<TrashItem> {
        let cancel = AtomicBool::new(false);
        self.trash_with_progress(path, &cancel, &mut |_| {})
    }

    /// [`Self::trash`] with cancellation and progress for the
    /// underlying move (a cross-volume trash is a copy+delete, so
    /// the op queue's pause/cancel/progress must reach it). On
    /// failure the `.trashinfo` claim is removed again, so a
    /// cancelled or failed trash never leaves an orphan info
    /// file pointing at a payload that never landed.
    pub fn trash_with_progress(
        &self,
        path: &Path,
        cancel: &AtomicBool,
        progress: &mut dyn FnMut(&crate::ops::OpProgress),
    ) -> io::Result<TrashItem> {
        let original = absolute(path)?;
        if original.parent().is_none() || original.file_name().is_none() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "refusing to trash a filesystem root: {}",
                    original.display()
                ),
            ));
        }
        if fs::symlink_metadata(&original).is_err() {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                format!("{} not found", original.display()),
            ));
        }
        // Never trash the trash itself, anything already inside
        // it, or an ancestor of it: moving an ancestor into its
        // own descendant (or re-trashing a payload under a second
        // info file) corrupts both copies. Compared on
        // normalized absolute forms so `..`/symlinked parents
        // cannot smuggle the same place past the check.
        if crate::ops::is_same_or_descendant(&original, &self.root)
            || crate::ops::is_same_or_descendant(&self.root, &original)
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "refusing to trash {}: it is the trash directory, inside it, or contains it",
                    original.display()
                ),
            ));
        }
        self.ensure_dirs()?;
        let base: OsString = original
            .file_name()
            .map(|n| n.to_os_string())
            .unwrap_or_else(|| OsString::from("item"));
        let deletion_date = deletion_date_now();
        // Pick a name free in both files/ and info/, writing the
        // info file first (spec order). The exclusive create is
        // the real claim: if another process wins the same name
        // between the occupancy check and the create, take the
        // next counter instead of failing the delete. Bounded so
        // a hostile pre-planted forest of names cannot spin here.
        let mut counter = 1u64;
        let (name_os, info_path) = loop {
            let mut name_os = base.clone();
            if counter > 1 {
                name_os.push(format!(".{counter}"));
            }
            counter += 1;
            if counter > 100_000 {
                return Err(io::Error::new(
                    io::ErrorKind::AlreadyExists,
                    "no free trash name for this item",
                ));
            }
            let mut info_name = name_os.clone();
            info_name.push(".trashinfo");
            if Self::occupied(&self.files_dir().join(&name_os))
                || Self::occupied(&self.info_dir().join(&info_name))
            {
                continue;
            }
            let info_path = self.info_dir().join(&info_name);
            // Exclusive create, owner-only on Unix: a pre-planted
            // file or symlink at the info path must never be
            // truncated or written through (it records where
            // restore will write).
            let mut opts = fs::OpenOptions::new();
            opts.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                opts.mode(0o600);
            }
            match opts.open(&info_path) {
                Ok(mut info) => {
                    let written = info
                        .write_all(
                            format!(
                                "[Trash Info]\nPath={}\nDeletionDate={}\n",
                                percent_encode_path(&original),
                                deletion_date
                            )
                            .as_bytes(),
                        )
                        .and_then(|()| info.sync_all());
                    if let Err(e) = written {
                        drop(info);
                        let _ = fs::remove_file(&info_path);
                        return Err(e);
                    }
                    break (name_os, info_path);
                }
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(e) => return Err(e),
            }
        };
        let dest = self.files_dir().join(&name_os);
        match move_path(&original, &dest, ConflictPolicy::Fail, cancel, progress) {
            Ok(Some(_)) => {}
            Ok(None) => {
                let _ = fs::remove_file(&info_path);
                return Err(io::Error::new(
                    io::ErrorKind::Other,
                    "could not move item to trash",
                ));
            }
            Err(e) => {
                let _ = fs::remove_file(&info_path);
                return Err(io::Error::new(
                    io::ErrorKind::Other,
                    format!("could not move item to trash: {e}"),
                ));
            }
        }
        let is_dir =
            fs::symlink_metadata(&dest).is_ok_and(|m| m.is_dir() && !m.file_type().is_symlink());
        Ok(TrashItem {
            name: name_os.to_string_lossy().into_owned(),
            name_os,
            trashed_path: dest,
            original_path: original,
            deletion_date,
            is_dir,
        })
    }

    /// The `.trashinfo` path that belongs to a payload path of
    /// the shape `<root>/files/<name>`, or `None` when the path
    /// is not shaped like a freedesktop trash payload (flat
    /// fallback trash, agent sandbox trash, anything else).
    /// Undo/redo use this to keep info files consistent without
    /// ever touching files outside a trash root.
    pub(crate) fn info_path_for_payload(payload: &Path) -> Option<PathBuf> {
        let name = payload.file_name()?;
        Self::validate_name_os(name).ok()?;
        let files = payload.parent()?;
        if files.file_name()? != OsStr::new("files") {
            return None;
        }
        let root = files.parent()?;
        let mut info_name = name.to_os_string();
        info_name.push(".trashinfo");
        Some(root.join("info").join(info_name))
    }

    /// Info path for a trash name in this root (byte-exact).
    pub(crate) fn info_path_for_name(&self, name_os: &OsStr) -> PathBuf {
        let mut info_name = name_os.to_os_string();
        info_name.push(".trashinfo");
        self.info_dir().join(info_name)
    }

    /// Remove the `.trashinfo` belonging to `payload` (undo of a
    /// trash move: the payload is leaving, so its info must not
    /// linger as an orphan). Only a plain file is removed; a
    /// planted symlink is left for health reporting. Returns
    /// whether a file was removed.
    pub(crate) fn remove_info_for_payload(payload: &Path) -> io::Result<bool> {
        let Some(info) = Self::info_path_for_payload(payload) else {
            return Ok(false);
        };
        match fs::symlink_metadata(&info) {
            Ok(meta) if meta.is_file() && !meta.file_type().is_symlink() => {
                fs::remove_file(&info)?;
                Ok(true)
            }
            Ok(_) => Ok(false),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
            Err(e) => Err(e),
        }
    }

    /// [`Self::remove_info_for_payload`] only when the info
    /// file actually records `original` as the payload's
    /// origin — journal recovery moves are generic, so a move
    /// out of some unrelated `files/` folder must never delete
    /// a stranger's `.trashinfo`.
    pub(crate) fn remove_info_for_payload_if_original(
        payload: &Path,
        original: &Path,
    ) -> io::Result<bool> {
        let Some(info) = Self::info_path_for_payload(payload) else {
            return Ok(false);
        };
        let Ok(meta) = fs::symlink_metadata(&info) else {
            return Ok(false);
        };
        if !meta.is_file() || meta.file_type().is_symlink() {
            return Ok(false);
        }
        let mut bytes = Vec::new();
        let Ok(mut file) = foundation::fs::open_regular_nofollow(&info) else {
            return Ok(false);
        };
        if Read::by_ref(&mut file)
            .take(64 * 1024 + 1)
            .read_to_end(&mut bytes)
            .is_err()
            || bytes.len() > 64 * 1024
        {
            return Ok(false);
        }
        match parse_trashinfo(&bytes) {
            Some((recorded, _)) if recorded == original => {
                fs::remove_file(&info)?;
                Ok(true)
            }
            _ => Ok(false),
        }
    }

    /// Whether `payload` sits in a real freedesktop trash root
    /// (`<root>/files/<name>` with a sibling `info/` directory),
    /// as opposed to an unrelated folder that happens to be
    /// named `files`.
    pub(crate) fn payload_in_trash_root(payload: &Path) -> bool {
        Self::info_path_for_payload(payload)
            .and_then(|info| info.parent().map(|dir| dir.is_dir()))
            .unwrap_or(false)
    }

    /// Recreate the `.trashinfo` for `payload` recording
    /// `original` (redo of a trash move, whose undo removed the
    /// info): without it the payload would be invisible to the
    /// Trash browser. Exclusive create, owner-only on Unix; an
    /// existing info file is left exactly as it is. Returns
    /// whether a file was created.
    pub(crate) fn ensure_info_for_payload(payload: &Path, original: &Path) -> io::Result<bool> {
        let Some(info) = Self::info_path_for_payload(payload) else {
            return Ok(false);
        };
        if let Some(dir) = info.parent() {
            fs::create_dir_all(dir)?;
        }
        let mut opts = fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        match opts.open(&info) {
            Ok(mut file) => {
                let written = file
                    .write_all(
                        format!(
                            "[Trash Info]\nPath={}\nDeletionDate={}\n",
                            percent_encode_path(&absolute(original)?),
                            deletion_date_now()
                        )
                        .as_bytes(),
                    )
                    .and_then(|()| file.sync_all());
                if let Err(e) = written {
                    drop(file);
                    let _ = fs::remove_file(&info);
                    return Err(e);
                }
                Ok(true)
            }
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => Ok(false),
            Err(e) => Err(e),
        }
    }

    /// All usable items currently in the trash: a well-formed
    /// `.trashinfo` *and* its payload present in `files/`.
    /// Orphaned/malformed info files are not items (restore
    /// could only fail on them); `trash_service::health`
    /// reports them by name instead.
    pub fn list(&self) -> io::Result<Vec<TrashItem>> {
        let mut items = Vec::new();
        let entries = match fs::read_dir(self.info_dir()) {
            Ok(e) => e,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(items),
            Err(e) => return Err(e),
        };
        for entry in entries.flatten() {
            let file_name = entry.file_name();
            let Some(name_os) = strip_os_suffix(&file_name, ".trashinfo") else {
                continue;
            };
            if let Some(item) = self.read_item(&name_os) {
                items.push(item);
            }
        }
        items.sort_by(|a, b| os_str_bytes(&a.name_os).cmp(&os_str_bytes(&b.name_os)));
        Ok(items)
    }

    /// One usable item by byte-exact trash name, read live:
    /// well-formed `.trashinfo` *and* payload present, exactly
    /// the criteria [`Self::list`] applies. `None` when absent,
    /// malformed, or unreadable right now. Lets a caller
    /// revalidate a single item immediately before acting on
    /// it instead of trusting a listing snapshot.
    pub(crate) fn read_item(&self, name_os: &OsStr) -> Option<TrashItem> {
        if Self::validate_name_os(name_os).is_err() || !self.dirs_are_real() {
            return None;
        }
        let info_path = self.info_path_for_name(name_os);
        // The info file itself must be a plain file: a
        // planted symlink would let a crafted target dictate
        // where restore writes.
        match fs::symlink_metadata(&info_path) {
            Ok(meta) if meta.is_file() && !meta.file_type().is_symlink() => {}
            _ => return None,
        }
        // Bounded read: a hostile or corrupt multi-GB
        // .trashinfo must not be loaded whole. Real entries
        // are a few hundred bytes; 64 KiB is generous.
        let mut file = foundation::fs::open_regular_nofollow(&info_path).ok()?;
        let mut bytes = Vec::new();
        if std::io::Read::by_ref(&mut file)
            .take(64 * 1024 + 1)
            .read_to_end(&mut bytes)
            .is_err()
            || bytes.len() > 64 * 1024
        {
            return None;
        }
        let (original_path, date) = parse_trashinfo(&bytes)?;
        let trashed_path = self.files_dir().join(name_os);
        let payload = fs::symlink_metadata(&trashed_path).ok()?;
        Some(TrashItem {
            name: name_os.to_string_lossy().into_owned(),
            name_os: name_os.to_os_string(),
            is_dir: payload.is_dir() && !payload.file_type().is_symlink(),
            trashed_path,
            original_path,
            deletion_date: date,
        })
    }

    /// Restore an item (by trash name) to its original location.
    /// If something already exists there, restores to a unique sibling name.
    pub fn restore(&self, name: &str) -> io::Result<PathBuf> {
        // A listed item is already name-validated byte-wise, so a
        // foreign name the strict string validator would refuse
        // (backslash on Unix, non-UTF-8 shown lossy) still
        // restores; an unlisted name must pass validation before
        // it is reported missing. Ambiguous lossy display names
        // restore the first match — `restore_os` / entry keys
        // disambiguate byte-exactly.
        let item = match self
            .list()?
            .into_iter()
            .find(|i| i.name == name || i.name_os == OsStr::new(name))
        {
            Some(item) => item,
            None => {
                Self::validate_name(name)?;
                return Err(io::Error::new(
                    io::ErrorKind::NotFound,
                    format!("{name} not in trash"),
                ));
            }
        };
        self.restore_item(item)
    }

    fn restore_item(&self, item: TrashItem) -> io::Result<PathBuf> {
        let name = item.name.clone();
        // Payload vanished between listing and restore: say so
        // plainly and keep the info file for health reporting,
        // instead of recreating the original parent for nothing.
        if fs::symlink_metadata(&item.trashed_path).is_err() {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                format!("{name} payload is missing from the trash"),
            ));
        }
        if let Some(parent) = item.original_path.parent() {
            fs::create_dir_all(parent)?;
        }
        let dest = if Self::occupied(&item.original_path) {
            unique_destination(&item.original_path)
        } else {
            item.original_path.clone()
        };
        let cancel = AtomicBool::new(false);
        move_path(
            &item.trashed_path,
            &dest,
            ConflictPolicy::Fail,
            &cancel,
            &mut |_| {},
        )
        .map_err(|e| io::Error::new(io::ErrorKind::Other, e.to_string()))?
        .ok_or_else(|| io::Error::new(io::ErrorKind::Other, "restore skipped"))?;
        let _ = fs::remove_file(self.info_path_for_name(&item.name_os));
        Ok(dest)
    }

    /// [`Self::restore`] by byte-exact trash name: lossy display
    /// twins (names differing only in non-UTF-8 bytes) restore
    /// the exact item, never the first twin.
    pub fn restore_os(&self, name_os: &OsStr) -> io::Result<PathBuf> {
        Self::validate_name_os(name_os)?;
        let item = self
            .list()?
            .into_iter()
            .find(|i| i.name_os == name_os)
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::NotFound,
                    format!("{} not in trash", name_os.to_string_lossy()),
                )
            })?;
        self.restore_item(item)
    }

    /// Permanently delete one item from the trash.
    pub fn delete_item(&self, name: &str) -> io::Result<()> {
        // Listed foreign names (backslash/non-UTF-8) delete by
        // their exact bytes; unlisted names keep the strict
        // string validation (orphan payload cleanup by name).
        if let Ok(items) = self.list() {
            if let Some(item) = items
                .iter()
                .find(|i| i.name == name || i.name_os == OsStr::new(name))
            {
                return self.delete_item_os(&item.name_os.clone());
            }
        }
        Self::validate_name(name)?;
        self.delete_item_os(OsStr::new(name))
    }

    /// [`Self::delete_item`] by byte-exact trash name.
    pub fn delete_item_os(&self, name_os: &OsStr) -> io::Result<()> {
        Self::validate_name_os(name_os)?;
        self.require_real_dirs()?;
        let path = self.files_dir().join(name_os);
        // symlink_metadata: a symlink to a directory is removed
        // as a link, never recursed into its target.
        match fs::symlink_metadata(&path) {
            Ok(meta) if meta.is_dir() && !meta.file_type().is_symlink() => {
                fs::remove_dir_all(&path)?;
            }
            Ok(_) => fs::remove_file(&path)?,
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(e),
        }
        let _ = fs::remove_file(self.info_path_for_name(name_os));
        Ok(())
    }

    /// Permanently delete everything in the trash: listed
    /// items, orphaned payloads, orphaned/malformed info files
    /// and the stale `directorysizes` cache. Returns payload
    /// items removed. Every entry is attempted; failures are
    /// collected and returned as one error naming what remains
    /// — emptying must never report success over items it
    /// silently left behind.
    pub fn empty(&self) -> io::Result<usize> {
        self.require_real_dirs()?;
        // Snapshot the name sets up front: the sweeps below
        // delete only what was present when emptying started,
        // never an item trashed concurrently mid-empty.
        let snapshot_names = |dir: PathBuf| -> std::collections::HashSet<OsString> {
            fs::read_dir(dir)
                .map(|entries| entries.flatten().map(|e| e.file_name()).collect())
                .unwrap_or_default()
        };
        let payload_snapshot = snapshot_names(self.files_dir());
        let info_snapshot = snapshot_names(self.info_dir());
        let items = self.list()?;
        let mut removed = 0usize;
        let mut failures: Vec<String> = Vec::new();
        for item in &items {
            // Gate on the snapshot: an item trashed between
            // snapshot and list is not emptied.
            let info_name = {
                let mut name = item.name_os.clone();
                name.push(".trashinfo");
                name
            };
            if !payload_snapshot.contains(&item.name_os) || !info_snapshot.contains(&info_name) {
                continue;
            }
            match self.delete_item_os(&item.name_os) {
                Ok(()) => removed += 1,
                Err(e) => failures.push(format!("{}: {e}", item.name)),
            }
        }
        // Sweep orphaned payloads without usable info entries.
        if let Ok(entries) = fs::read_dir(self.files_dir()) {
            for entry in entries.flatten() {
                if !payload_snapshot.contains(&entry.file_name()) {
                    continue;
                }
                // Pairing recheck, as in purge_orphans: a
                // snapshot orphan replaced by a healthy item
                // (payload plus a .trashinfo that was not in
                // the snapshot) is left alone.
                let info_name = {
                    let mut name = entry.file_name();
                    name.push(".trashinfo");
                    name
                };
                if !info_snapshot.contains(&info_name)
                    && fs::symlink_metadata(self.info_dir().join(&info_name)).is_ok()
                {
                    continue;
                }
                let p = entry.path();
                let result = match fs::symlink_metadata(&p) {
                    Ok(meta) if meta.is_dir() && !meta.file_type().is_symlink() => {
                        fs::remove_dir_all(&p)
                    }
                    Ok(_) => fs::remove_file(&p),
                    Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
                    Err(e) => Err(e),
                };
                match result {
                    Ok(()) => removed += 1,
                    Err(e) => failures.push(format!("{}: {e}", p.display())),
                }
            }
        }
        // Sweep leftover info files (orphaned or malformed):
        // leaving them would resurrect phantom items in other
        // file managers and keep health() dirty after "empty".
        if let Ok(entries) = fs::read_dir(self.info_dir()) {
            for entry in entries.flatten() {
                let file_name = entry.file_name();
                if !info_snapshot.contains(&file_name)
                    || strip_os_suffix(&file_name, ".trashinfo").is_none()
                {
                    continue;
                }
                // A payload that appeared since the snapshot
                // pairs this info again; leave both alone.
                if let Some(stem) = strip_os_suffix(&file_name, ".trashinfo") {
                    if !payload_snapshot.contains(&stem)
                        && fs::symlink_metadata(self.files_dir().join(&stem)).is_ok()
                    {
                        continue;
                    }
                }
                // remove_file on a symlink removes the link,
                // never its target.
                if let Err(e) = fs::remove_file(entry.path()) {
                    if e.kind() != io::ErrorKind::NotFound {
                        failures.push(format!("{}: {e}", file_name.to_string_lossy()));
                    }
                }
            }
        }
        // The size cache describes items that no longer exist.
        match fs::remove_file(self.root.join("directorysizes")) {
            Ok(()) => {}
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => failures.push(format!("directorysizes: {e}")),
        }
        if failures.is_empty() {
            Ok(removed)
        } else {
            Err(io::Error::new(
                io::ErrorKind::Other,
                format!(
                    "trash not fully emptied ({} removed, {} failed): {}",
                    removed,
                    failures.len(),
                    failures.join("; ")
                ),
            ))
        }
    }
}

/// Raw bytes of an OS string: exact on Unix, the lossy UTF-8
/// spelling elsewhere (Windows names are UTF-16; unpaired
/// surrogates have no byte form and stay lossy there).
pub(crate) fn os_str_bytes(name: &OsStr) -> std::borrow::Cow<'_, [u8]> {
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt;
        std::borrow::Cow::Borrowed(name.as_bytes())
    }
    #[cfg(not(unix))]
    {
        std::borrow::Cow::Owned(name.to_string_lossy().into_owned().into_bytes())
    }
}

/// Path from raw bytes: exact on Unix; elsewhere the bytes must
/// be UTF-8 or the lossy spelling is used (callers that must
/// refuse instead validate first — see
/// `strict_percent_decode_path`).
pub(crate) fn path_from_bytes(bytes: Vec<u8>) -> PathBuf {
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStringExt;
        PathBuf::from(OsString::from_vec(bytes))
    }
    #[cfg(not(unix))]
    {
        PathBuf::from(String::from_utf8_lossy(&bytes).into_owned())
    }
}

/// Strip an ASCII suffix from an OS string byte-exactly.
pub(crate) fn strip_os_suffix(name: &OsStr, suffix: &str) -> Option<OsString> {
    let bytes = os_str_bytes(name);
    let stem = bytes.strip_suffix(suffix.as_bytes())?;
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStringExt;
        Some(OsString::from_vec(stem.to_vec()))
    }
    #[cfg(not(unix))]
    {
        Some(OsString::from(String::from_utf8_lossy(stem).into_owned()))
    }
}

fn absolute(path: &Path) -> io::Result<PathBuf> {
    if path.is_absolute() {
        Ok(path.to_path_buf())
    } else {
        Ok(std::env::current_dir()?.join(path))
    }
}

/// Strict `.trashinfo` parse: `(original_path, deletion_date)`.
/// The file decides where restore writes, so anything ambiguous
/// is malformed, never guessed: missing `[Trash Info]` header,
/// duplicate `Path=`/`DeletionDate=` keys (last-wins would let a
/// second line silently retarget restore), invalid UTF-8,
/// invalid percent escapes, a decoded path with control
/// characters (NUL/newline injection), `..` components (or the
/// Windows-normalized spellings `.. ` / `.. .`, which Win32
/// strips to the parent directory), a double-separator UNC
/// opening (`//host/share` and its mixed/backslash forms), and
/// relative/root original paths are all refused. Unknown keys
/// are ignored (the spec is extensible); a missing date stays
/// undated rather than invented. Keys only bind inside the
/// `[Trash Info]` group: a later group header (foreign or
/// malformed) ends the group, so its `Path=`/`DeletionDate=`
/// lines are extension data, never the restore target, and a
/// second `[Trash Info]` group is refused rather than merged.
fn parse_trashinfo(bytes: &[u8]) -> Option<(PathBuf, String)> {
    let content = std::str::from_utf8(bytes).ok()?;
    let mut lines = content.lines();
    if lines.next()?.trim_end_matches('\r') != "[Trash Info]" {
        return None;
    }
    let (mut original, mut date) = (None, None);
    let mut in_trash_info = true;
    for line in lines {
        let line = line.trim_end_matches('\r');
        if line.is_empty() {
            continue;
        }
        if line.starts_with('[') {
            if line == "[Trash Info]" {
                return None;
            }
            in_trash_info = false;
            continue;
        }
        if !in_trash_info {
            continue;
        }
        if let Some(v) = line.strip_prefix("Path=") {
            if original.is_some() {
                return None;
            }
            original = Some(strict_percent_decode_path(v)?);
        } else if let Some(v) = line.strip_prefix("DeletionDate=") {
            if date.is_some() {
                return None;
            }
            date = Some(v.trim().to_string());
        }
    }
    let original = original?;
    // Spec: Path is absolute. A relative or root path in a
    // crafted info file would make restore write to a
    // caller-relative (or whole-filesystem) location, and a
    // `..` component retargets it away from the recorded place.
    // Win32 strips trailing dots/spaces from each component, so
    // an all-dots/spaces component with at least two dots
    // (`.. `, `.. .`) also resolves as the parent directory
    // there even though it is not spelled `..` (the same rule
    // `folder_custom::classify_icon_path` applies); a single
    // dot is the current directory and an ordinary name ending
    // in a dot or space (`my folder.`) stays a level inside.
    // A decoded path opening with two separators (`//host/`,
    // `/\host/`, `\\host\`, however percent-spelled) is a UNC
    // remote-host form on Windows and implementation-defined
    // on POSIX: refuse rather than let restore write to a
    // network share or guess which reader's meaning wins
    // (parity with the file-URL readers).
    let raw = os_str_bytes(original.as_os_str());
    if raw.len() >= 2 && matches!(raw[0], b'/' | b'\\') && matches!(raw[1], b'/' | b'\\') {
        return None;
    }
    if !original.is_absolute()
        || original.file_name().is_none()
        || original.components().any(|c| match c {
            std::path::Component::ParentDir => true,
            std::path::Component::Normal(part) => {
                let part = os_str_bytes(part);
                part.iter().all(|b| matches!(b, b'.' | b' '))
                    && part.iter().filter(|b| **b == b'.').count() >= 2
            }
            _ => false,
        })
    {
        return None;
    }
    Some((original, date.unwrap_or_default()))
}

/// Percent-decode that refuses instead of mangling: every `%`
/// must carry two hex digits, and neither the raw value (literal
/// space/control — a real writer encodes those) nor the decoded
/// path (control bytes) may smuggle line breaks or NULs into
/// restore. Decoded bytes are the path's real bytes: a non-UTF-8
/// original path (percent-encoded by GNOME/KDE or by us) decodes
/// byte-exactly on Unix instead of being refused or lossied.
/// Off Unix there is no byte form, so non-UTF-8 decodings refuse.
fn strict_percent_decode_path(s: &str) -> Option<PathBuf> {
    if s.is_empty() || s.bytes().any(|b| b <= b' ' || b == 0x7f) {
        return None;
    }
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            let hex = s.get(i + 1..i + 3)?;
            if !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
                return None;
            }
            out.push(u8::from_str_radix(hex, 16).ok()?);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    if out.iter().any(|b| *b < 0x20 || *b == 0x7f) {
        return None;
    }
    #[cfg(not(unix))]
    {
        String::from_utf8(out.clone()).ok()?;
    }
    Some(path_from_bytes(out))
}

/// Percent-encode a path per the trash spec (keep `/` and
/// unreserved chars) over the path's raw bytes, so non-UTF-8
/// names encode byte-exactly instead of as U+FFFD.
pub fn percent_encode_path(path: &Path) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let bytes = os_str_bytes(path.as_os_str());
    let mut out = String::with_capacity(bytes.len());
    for &b in bytes.iter() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' | b'/' => {
                out.push(b as char)
            }
            _ => {
                out.push('%');
                out.push(HEX[(b >> 4) as usize] as char);
                out.push(HEX[(b & 0xF) as usize] as char);
            }
        }
    }
    out
}

pub fn percent_decode_path(s: &str) -> PathBuf {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let Ok(v) = u8::from_str_radix(&s[i + 1..i + 3], 16) {
                out.push(v);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    path_from_bytes(out)
}

/// `YYYY-MM-DDTHH:MM:SS` in local time, as the freedesktop spec
/// requires for `DeletionDate` (GNOME/KDE write local naive
/// timestamps; a UTC stamp read as local by them — and by our own
/// age/retention parsing — skews by the zone offset).
fn deletion_date_now() -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    format_local_datetime(secs, crate::grouping::local_utc_offset_minutes(secs))
}

/// `YYYY-MM-DDTHH:MM:SS` for `unix` shifted by a UTC offset in
/// minutes (the local wall-clock spelling of that instant).
pub fn format_local_datetime(unix: i64, offset_minutes: i32) -> String {
    format_datetime(unix + i64::from(offset_minutes) * 60)
}

/// `YYYY-MM-DDTHH:MM:SS` in UTC.
pub fn format_datetime(unix: i64) -> String {
    let tod = unix.rem_euclid(86_400);
    let (h, m, s) = (tod / 3600, (tod % 3600) / 60, tod % 60);
    let date = crate::entry::format_date_utc(unix);
    format!("{date}T{h:02}:{m:02}:{s:02}")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("crabby-trash-{tag}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[cfg(unix)]
    #[test]
    fn chief1441_fifo_trashinfo_is_skipped_not_hung() {
        let base = temp_dir("fifo-info");
        let trash = Trash::at(base.join("Trash"));
        fs::create_dir_all(trash.info_dir()).unwrap();
        fs::create_dir_all(trash.files_dir()).unwrap();
        fs::write(trash.files_dir().join("planted.txt"), b"x").unwrap();
        let info = trash.info_dir().join("planted.txt.trashinfo");
        let made = std::process::Command::new("mkfifo").arg(&info).status();
        if matches!(made, Ok(status) if status.success()) {
            assert!(trash.list().unwrap().is_empty());
        }
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn trash_list_restore_roundtrip() {
        let base = temp_dir("roundtrip");
        let trash = Trash::at(base.join("Trash"));
        let work = base.join("work");
        fs::create_dir_all(&work).unwrap();
        let file = work.join("my file #1.txt");
        fs::write(&file, b"hello").unwrap();

        let item = trash.trash(&file).unwrap();
        assert!(!file.exists());
        assert!(item.trashed_path.exists());
        // .trashinfo written with percent-encoded path.
        let info = fs::read_to_string(
            base.join("Trash/info")
                .join(format!("{}.trashinfo", item.name)),
        )
        .unwrap();
        assert!(info.contains("[Trash Info]"));
        assert!(info.contains("my%20file%20%231.txt"), "info: {info}");
        assert!(info.contains("DeletionDate="));

        let listed = trash.list().unwrap();
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].original_path, file);

        let restored = trash.restore(&item.name).unwrap();
        assert_eq!(restored, file);
        assert_eq!(fs::read(&file).unwrap(), b"hello");
        assert!(trash.list().unwrap().is_empty());
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn trash_name_collisions_and_empty() {
        let base = temp_dir("collide");
        let trash = Trash::at(base.join("Trash"));
        for sub in ["a", "b"] {
            let dir = base.join(sub);
            fs::create_dir_all(&dir).unwrap();
            fs::write(dir.join("same.txt"), sub.as_bytes()).unwrap();
            trash.trash(&dir.join("same.txt")).unwrap();
        }
        let listed = trash.list().unwrap();
        assert_eq!(listed.len(), 2);
        assert_ne!(listed[0].name, listed[1].name);
        assert_eq!(trash.empty().unwrap(), 2);
        assert!(trash.list().unwrap().is_empty());
        assert_eq!(fs::read_dir(base.join("Trash/files")).unwrap().count(), 0);
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn trash_directory_and_restore_conflict() {
        let base = temp_dir("dir");
        let trash = Trash::at(base.join("Trash"));
        let dir = base.join("folder");
        fs::create_dir_all(dir.join("inner")).unwrap();
        fs::write(dir.join("inner/x.txt"), b"x").unwrap();
        let item = trash.trash(&dir).unwrap();
        assert!(item.is_dir);
        // Recreate something at the original location; restore must not clobber.
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("keep.txt"), b"keep").unwrap();
        let restored = trash.restore(&item.name).unwrap();
        assert_ne!(restored, dir);
        assert!(restored.join("inner/x.txt").exists());
        assert!(dir.join("keep.txt").exists());
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn percent_codec() {
        let p = PathBuf::from("/home/user/My Docs/ünïcode #2.txt");
        let encoded = percent_encode_path(&p);
        assert!(!encoded.contains(' '));
        assert_eq!(percent_decode_path(&encoded), p);
        assert_eq!(format_datetime(0), "1970-01-01T00:00:00");
        assert_eq!(format_datetime(1_700_000_000), "2023-11-14T22:13:20");
    }

    #[test]
    fn delete_and_restore_reject_traversal_names() {
        let base = temp_dir("traversal");
        let trash = Trash::at(base.join("Trash"));
        let victim = base.join("victim.txt");
        fs::write(&victim, b"keep").unwrap();
        for bad in ["../victim.txt", "..", ".", "a/b", "", "a\\b"] {
            assert!(trash.delete_item(bad).is_err(), "{bad:?}");
            assert!(trash.restore(bad).is_err(), "{bad:?}");
        }
        assert_eq!(fs::read(&victim).unwrap(), b"keep");
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn list_skips_crafted_info_entries() {
        let base = temp_dir("crafted");
        let trash = Trash::at(base.join("Trash"));
        fs::create_dir_all(base.join("Trash/info")).unwrap();
        fs::create_dir_all(base.join("Trash/files")).unwrap();
        // Relative original path: restore would be caller-relative.
        fs::write(
            base.join("Trash/info/rel.trashinfo"),
            "[Trash Info]\nPath=relative/x.txt\nDeletionDate=2026-01-01T00:00:00\n",
        )
        .unwrap();
        // Oversized info file: bounded read skips it.
        let big = format!("[Trash Info]\nPath=/tmp/x\n{}", "A".repeat(200_000));
        fs::write(base.join("Trash/info/big.trashinfo"), big).unwrap();
        // One honest entry still lists. The original path
        // must be absolute in the host's spelling: `/tmp/...`
        // is only rooted, not absolute, on Windows.
        #[cfg(not(windows))]
        let ok_path = "/tmp/ok.txt";
        #[cfg(windows)]
        let ok_path = "C:/tmp/ok.txt";
        fs::write(
            base.join("Trash/info/ok.trashinfo"),
            format!("[Trash Info]\nPath={ok_path}\nDeletionDate=2026-01-01T00:00:00\n"),
        )
        .unwrap();
        fs::write(base.join("Trash/files/ok"), b"ok").unwrap();
        let listed = trash.list().unwrap();
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].name, "ok");
        let _ = fs::remove_dir_all(&base);
    }

    #[cfg(unix)]
    #[test]
    fn empty_removes_symlink_not_its_target() {
        let base = temp_dir("emptylink");
        let trash = Trash::at(base.join("Trash"));
        let outside = base.join("outside");
        fs::create_dir_all(&outside).unwrap();
        fs::write(outside.join("keep.txt"), b"keep").unwrap();
        fs::create_dir_all(base.join("Trash/files")).unwrap();
        fs::create_dir_all(base.join("Trash/info")).unwrap();
        std::os::unix::fs::symlink(&outside, base.join("Trash/files/link")).unwrap();
        trash.empty().unwrap();
        assert_eq!(fs::read(outside.join("keep.txt")).unwrap(), b"keep");
        assert!(fs::symlink_metadata(base.join("Trash/files/link")).is_err());
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn hostile_trashinfo_corpus_never_lists() {
        // Every entry below has a payload present, so only the
        // info-file parse can refuse it. The info file decides
        // where restore writes; ambiguity is malformed.
        #[cfg(not(windows))]
        let abs = "/tmp";
        #[cfg(windows)]
        let abs = "C:/tmp";
        let cases: Vec<(&str, Vec<u8>)> = vec![
            ("noheader", format!("Path={abs}/x.txt\n").into_bytes()),
            (
                "duppath",
                format!("[Trash Info]\nPath={abs}/a.txt\nPath={abs}/b.txt\n").into_bytes(),
            ),
            (
                "dupdate",
                format!(
                    "[Trash Info]\nPath={abs}/x.txt\nDeletionDate=2026-01-01T00:00:00\nDeletionDate=2026-01-02T00:00:00\n"
                )
                .into_bytes(),
            ),
            (
                "dotdot",
                format!("[Trash Info]\nPath={abs}/../etc/passwd\n").into_bytes(),
            ),
            (
                "encoded-dotdot",
                format!("[Trash Info]\nPath={abs}/%2e%2e/etc/passwd\n").into_bytes(),
            ),
            (
                "nul",
                format!("[Trash Info]\nPath={abs}/x%00.txt\n").into_bytes(),
            ),
            (
                "newline",
                format!("[Trash Info]\nPath={abs}/x%0ay.txt\n").into_bytes(),
            ),
            (
                "badpercent",
                format!("[Trash Info]\nPath={abs}/x%zz.txt\n").into_bytes(),
            ),
            (
                "shortpercent",
                format!("[Trash Info]\nPath={abs}/x%2\n").into_bytes(),
            ),
            (
                "literal-space",
                format!("[Trash Info]\nPath={abs}/my file.txt\n").into_bytes(),
            ),
            (
                "badutf8",
                b"[Trash Info]\nPath=/tmp/\xff\xfe.txt\n".to_vec(),
            ),
            // Percent-encoded non-UTF-8 (%ff%fe) is NOT hostile:
            // it is a real Unix name, covered positively below.
            ("nopath", b"[Trash Info]\nDeletionDate=2026-01-01T00:00:00\n".to_vec()),
            ("empty", Vec::new()),
        ];
        for (tag, info) in cases {
            let base = temp_dir(&format!("hostile-{tag}"));
            let trash = Trash::at(base.join("Trash"));
            fs::create_dir_all(base.join("Trash/info")).unwrap();
            fs::create_dir_all(base.join("Trash/files")).unwrap();
            fs::write(base.join("Trash/info/item.trashinfo"), &info).unwrap();
            fs::write(base.join("Trash/files/item"), b"payload").unwrap();
            assert!(trash.list().unwrap().is_empty(), "case {tag} must not list");
            assert!(trash.restore("item").is_err(), "case {tag}");
            // Payload survives for manual rescue / health purge.
            assert!(base.join("Trash/files/item").exists(), "case {tag}");
            let _ = fs::remove_dir_all(&base);
        }
    }

    #[test]
    fn trashinfo_windows_normalized_parent_and_unc_paths_do_not_list() {
        // The info file decides where restore writes. A literal
        // `..` component is refused, but Win32 also strips
        // trailing dots/spaces from each component, so a decoded
        // `.. ` / `.. .` component resolves as the parent
        // directory there and retargets the restore away from
        // the recorded place. Likewise a decoded path opening
        // with two separators (`//host/share`, `/\host/share`,
        // `\\host\share`) is a UNC remote-host form on Windows,
        // however it was percent-spelled. Neither may list as a
        // restore target (the same refusals the file-URL and
        // icon-path readers already make).
        #[cfg(not(windows))]
        let abs = "/tmp";
        #[cfg(windows)]
        let abs = "C:/tmp";
        let refused: Vec<(&str, String)> = vec![
            (
                "dotdot-space",
                format!("[Trash Info]\nPath={abs}/foo/..%20/..%20/evil.txt\n"),
            ),
            (
                "dotdot-space-dot",
                format!("[Trash Info]\nPath={abs}/foo/..%20./evil.txt\n"),
            ),
            (
                "dotdot-space-final",
                format!("[Trash Info]\nPath={abs}/foo/..%20\n"),
            ),
            (
                "unc-slashes",
                "[Trash Info]\nPath=//evil/share/file.txt\n".to_string(),
            ),
            (
                "unc-mixed",
                "[Trash Info]\nPath=/%5Cevil/share/file.txt\n".to_string(),
            ),
            (
                "unc-backslashes",
                "[Trash Info]\nPath=%5C%5Cevil%5Cshare%5Cfile.txt\n".to_string(),
            ),
        ];
        for (tag, info) in refused {
            let base = temp_dir(&format!("winpath-{tag}"));
            let trash = Trash::at(base.join("Trash"));
            fs::create_dir_all(base.join("Trash/info")).unwrap();
            fs::create_dir_all(base.join("Trash/files")).unwrap();
            fs::write(base.join("Trash/info/item.trashinfo"), &info).unwrap();
            fs::write(base.join("Trash/files/item"), b"payload").unwrap();
            assert!(trash.list().unwrap().is_empty(), "case {tag} must not list");
            assert!(trash.restore("item").is_err(), "case {tag}");
            assert!(base.join("Trash/files/item").exists(), "case {tag}");
            let _ = fs::remove_dir_all(&base);
        }
        // Ordinary names that merely contain dots or end in one
        // still list: only an all-dots/spaces component with at
        // least two dots is a Windows parent spelling.
        for (tag, path) in [
            ("dotfile-dir", format!("{abs}/..hidden/file.txt")),
            ("dots-inside", format!("{abs}/a..b/file.txt")),
            ("trailing-dot-dir", format!("{abs}/my%20folder./file.txt")),
            ("single-dot-space", format!("{abs}/.%20/file.txt")),
        ] {
            let base = temp_dir(&format!("winpath-ok-{tag}"));
            let trash = Trash::at(base.join("Trash"));
            fs::create_dir_all(base.join("Trash/info")).unwrap();
            fs::create_dir_all(base.join("Trash/files")).unwrap();
            fs::write(
                base.join("Trash/info/item.trashinfo"),
                format!("[Trash Info]\nPath={path}\n"),
            )
            .unwrap();
            fs::write(base.join("Trash/files/item"), b"payload").unwrap();
            assert_eq!(trash.list().unwrap().len(), 1, "case {tag} must list");
            let _ = fs::remove_dir_all(&base);
        }
    }

    #[test]
    fn trashinfo_keys_outside_trash_info_group_do_not_bind() {
        // `Path=`/`DeletionDate=` only mean anything inside the
        // `[Trash Info]` group. A key under a later foreign (or
        // malformed) group header must not decide where restore
        // writes, and a second `[Trash Info]` group is ambiguous
        // rather than a merge. An extension group after a valid
        // entry is ignored, not fatal.
        #[cfg(not(windows))]
        let abs = "/tmp";
        #[cfg(windows)]
        let abs = "C:/tmp";
        let refused: Vec<(&str, String)> = vec![
            (
                "foreign-group-path",
                format!("[Trash Info]\n[Other]\nPath={abs}/evil.txt\n"),
            ),
            (
                "malformed-group-path",
                format!("[Trash Info]\n[Trash Info\nPath={abs}/evil.txt\n"),
            ),
            (
                "duplicate-group",
                format!(
                    "[Trash Info]\nPath={abs}/x.txt\n[Trash Info]\nDeletionDate=2026-01-01T00:00:00\n"
                ),
            ),
        ];
        for (tag, info) in refused {
            let base = temp_dir(&format!("group-{tag}"));
            let trash = Trash::at(base.join("Trash"));
            fs::create_dir_all(base.join("Trash/info")).unwrap();
            fs::create_dir_all(base.join("Trash/files")).unwrap();
            fs::write(base.join("Trash/info/item.trashinfo"), &info).unwrap();
            fs::write(base.join("Trash/files/item"), b"payload").unwrap();
            assert!(trash.list().unwrap().is_empty(), "case {tag} must not list");
            assert!(trash.restore("item").is_err(), "case {tag}");
            assert!(base.join("Trash/files/item").exists(), "case {tag}");
            let _ = fs::remove_dir_all(&base);
        }
        // Extension group after a valid entry: its keys are
        // ignored, the recorded entry still lists as written.
        let base = temp_dir("group-extension");
        let trash = Trash::at(base.join("Trash"));
        fs::create_dir_all(base.join("Trash/info")).unwrap();
        fs::create_dir_all(base.join("Trash/files")).unwrap();
        fs::write(
            base.join("Trash/info/item.trashinfo"),
            format!(
                "[Trash Info]\nPath={abs}/real.txt\n[X-Extension]\nPath={abs}/evil.txt\nDeletionDate=2026-01-01T00:00:00\n"
            ),
        )
        .unwrap();
        fs::write(base.join("Trash/files/item"), b"payload").unwrap();
        let listed = trash.list().unwrap();
        assert_eq!(listed.len(), 1);
        assert_eq!(
            listed[0].original_path,
            PathBuf::from(format!("{abs}/real.txt"))
        );
        assert_eq!(listed[0].deletion_date, "");
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn orphan_info_is_not_an_item_and_empty_sweeps_it() {
        let base = temp_dir("orphaninfo");
        let trash = Trash::at(base.join("Trash"));
        fs::create_dir_all(base.join("Trash/info")).unwrap();
        fs::create_dir_all(base.join("Trash/files")).unwrap();
        #[cfg(not(windows))]
        let ok_path = "/tmp/gone.txt";
        #[cfg(windows)]
        let ok_path = "C:/tmp/gone.txt";
        fs::write(
            base.join("Trash/info/gone.trashinfo"),
            format!("[Trash Info]\nPath={ok_path}\nDeletionDate=2026-01-01T00:00:00\n"),
        )
        .unwrap();
        fs::write(
            base.join("Trash/directorysizes"),
            "1 20260101T000000 gone\n",
        )
        .unwrap();
        assert!(trash.list().unwrap().is_empty());
        assert!(trash.restore("gone").is_err());
        assert_eq!(trash.empty().unwrap(), 0);
        assert!(!base.join("Trash/info/gone.trashinfo").exists());
        assert!(!base.join("Trash/directorysizes").exists());
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn trash_refuses_itself_inside_and_ancestor() {
        let base = temp_dir("selftrash");
        let trash = Trash::at(base.join("Trash"));
        let work = base.join("work");
        fs::create_dir_all(&work).unwrap();
        fs::write(work.join("f.txt"), b"x").unwrap();
        let item = trash.trash(&work.join("f.txt")).unwrap();
        // Already-trashed payload, the trash root, and an
        // ancestor containing the trash are all refused, and
        // nothing moves.
        assert!(trash.trash(&item.trashed_path).is_err());
        assert!(trash.trash(&base.join("Trash")).is_err());
        assert!(trash.trash(&base).is_err());
        assert!(trash.trash(&base.join("Trash/files")).is_err());
        assert!(item.trashed_path.exists());
        assert_eq!(trash.list().unwrap().len(), 1);
        let _ = fs::remove_dir_all(&base);
    }

    #[cfg(unix)]
    #[test]
    fn symlinked_info_file_never_lists() {
        let base = temp_dir("infolink");
        let trash = Trash::at(base.join("Trash"));
        fs::create_dir_all(base.join("Trash/info")).unwrap();
        fs::create_dir_all(base.join("Trash/files")).unwrap();
        let target = base.join("crafted.trashinfo");
        fs::write(
            &target,
            "[Trash Info]\nPath=/tmp/elsewhere.txt\nDeletionDate=2026-01-01T00:00:00\n",
        )
        .unwrap();
        std::os::unix::fs::symlink(&target, base.join("Trash/info/item.trashinfo")).unwrap();
        fs::write(base.join("Trash/files/item"), b"payload").unwrap();
        assert!(trash.list().unwrap().is_empty());
        // Empty removes the link, never its target.
        trash.empty().unwrap();
        assert!(target.exists());
        assert!(fs::symlink_metadata(base.join("Trash/info/item.trashinfo")).is_err());
        let _ = fs::remove_dir_all(&base);
    }

    #[cfg(unix)]
    #[test]
    fn non_utf8_name_trashes_lists_restores_byte_exact() {
        use std::os::unix::ffi::{OsStrExt, OsStringExt};
        let base = temp_dir("nonutf8");
        let trash = Trash::at(base.join("Trash"));
        let work = base.join("work");
        fs::create_dir_all(&work).unwrap();
        let raw = OsString::from_vec(b"bad-\xff\xfe.txt".to_vec());
        let file = work.join(&raw);
        fs::write(&file, b"bytes").unwrap();

        let item = trash.trash(&file).unwrap();
        assert_eq!(item.name_os.as_bytes(), b"bad-\xff\xfe.txt");
        assert!(item.trashed_path.exists());
        // Info file keeps the real name bytes and percent-encodes
        // the original path byte-exactly (no U+FFFD anywhere).
        let info_path = trash.info_path_for_name(&item.name_os);
        let info = fs::read_to_string(&info_path).unwrap();
        assert!(info.contains("bad-%FF%FE.txt"), "info: {info}");
        assert!(!info.contains('\u{fffd}'), "info: {info}");

        let listed = trash.list().unwrap();
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].name_os.as_bytes(), b"bad-\xff\xfe.txt");
        assert_eq!(listed[0].original_path, file);

        let restored = trash.restore_os(&item.name_os).unwrap();
        assert_eq!(restored, file);
        assert_eq!(fs::read(&file).unwrap(), b"bytes");
        assert!(trash.list().unwrap().is_empty());
        assert!(!info_path.exists());
        let _ = fs::remove_dir_all(&base);
    }

    #[cfg(unix)]
    #[test]
    fn foreign_non_utf8_twins_restore_and_delete_exactly() {
        use std::os::unix::ffi::{OsStrExt, OsStringExt};
        // Items trashed by another manager: payload/info names
        // carry raw bytes, Path= is percent-encoded. Two names
        // differing only in invalid bytes share one lossy display
        // spelling; byte-exact operations must not cross them.
        let base = temp_dir("foreign-twins");
        let trash = Trash::at(base.join("Trash"));
        fs::create_dir_all(base.join("Trash/info")).unwrap();
        fs::create_dir_all(base.join("Trash/files")).unwrap();
        let origin = base.join("origin");
        fs::create_dir_all(&origin).unwrap();
        for (raw, tag) in [(b"a-\xff".as_slice(), "one"), (b"a-\xfe".as_slice(), "two")] {
            let name = OsString::from_vec(raw.to_vec());
            fs::write(base.join("Trash/files").join(&name), tag).unwrap();
            let mut info_name = name.clone();
            info_name.push(".trashinfo");
            let original = origin.join(&name);
            fs::write(
                base.join("Trash/info").join(&info_name),
                format!(
                    "[Trash Info]\nPath={}\nDeletionDate=2026-01-01T00:00:00\n",
                    percent_encode_path(&original)
                ),
            )
            .unwrap();
        }
        let listed = trash.list().unwrap();
        assert_eq!(listed.len(), 2);
        assert_eq!(listed[0].name, listed[1].name, "lossy twins");
        assert_ne!(listed[0].name_os, listed[1].name_os);

        // Restore the second twin byte-exactly; first stays.
        let second = OsString::from_vec(b"a-\xfe".to_vec());
        let restored = trash.restore_os(&second).unwrap();
        assert_eq!(restored.file_name().unwrap().as_bytes(), b"a-\xfe");
        assert_eq!(fs::read(&restored).unwrap(), b"two");
        let left = trash.list().unwrap();
        assert_eq!(left.len(), 1);
        assert_eq!(left[0].name_os.as_bytes(), b"a-\xff");

        // Delete the remaining twin byte-exactly (payload + info).
        trash.delete_item_os(&left[0].name_os).unwrap();
        assert!(trash.list().unwrap().is_empty());
        assert_eq!(fs::read_dir(base.join("Trash/files")).unwrap().count(), 0);
        assert_eq!(fs::read_dir(base.join("Trash/info")).unwrap().count(), 0);
        let _ = fs::remove_dir_all(&base);
    }

    #[cfg(unix)]
    #[test]
    fn foreign_backslash_name_lists_and_restores() {
        // Backslash is a legal Unix name byte; a foreign item
        // carrying one must not be stranded by the string
        // validator (which still refuses it for unlisted names).
        let base = temp_dir("backslash");
        let trash = Trash::at(base.join("Trash"));
        fs::create_dir_all(base.join("Trash/info")).unwrap();
        fs::create_dir_all(base.join("Trash/files")).unwrap();
        fs::write(base.join("Trash/files/a\\b.txt"), b"x").unwrap();
        let original = base.join("origin").join("a\\b.txt");
        fs::write(
            base.join("Trash/info/a\\b.txt.trashinfo"),
            format!(
                "[Trash Info]\nPath={}\nDeletionDate=2026-01-01T00:00:00\n",
                percent_encode_path(&original)
            ),
        )
        .unwrap();
        let listed = trash.list().unwrap();
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].original_path, original);
        let restored = trash.restore("a\\b.txt").unwrap();
        assert_eq!(restored, original);
        assert_eq!(fs::read(&restored).unwrap(), b"x");
        let _ = fs::remove_dir_all(&base);
    }

    #[cfg(unix)]
    #[test]
    fn empty_sweeps_non_utf8_orphans() {
        use std::os::unix::ffi::OsStringExt;
        let base = temp_dir("empty-nonutf8");
        let trash = Trash::at(base.join("Trash"));
        fs::create_dir_all(base.join("Trash/info")).unwrap();
        fs::create_dir_all(base.join("Trash/files")).unwrap();
        let raw = OsString::from_vec(b"orphan-\xff".to_vec());
        fs::write(base.join("Trash/files").join(&raw), b"x").unwrap();
        let mut info_name = raw.clone();
        info_name.push(".trashinfo");
        fs::write(base.join("Trash/info").join(&info_name), b"garbage").unwrap();
        trash.empty().unwrap();
        assert_eq!(fs::read_dir(base.join("Trash/files")).unwrap().count(), 0);
        assert_eq!(fs::read_dir(base.join("Trash/info")).unwrap().count(), 0);
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn local_datetime_offsets() {
        // 2023-11-14T22:13:20Z at UTC-5 / UTC+5:30 wall clocks.
        assert_eq!(
            format_local_datetime(1_700_000_000, -300),
            "2023-11-14T17:13:20"
        );
        assert_eq!(
            format_local_datetime(1_700_000_000, 330),
            "2023-11-15T03:43:20"
        );
        assert_eq!(
            format_local_datetime(1_700_000_000, 0),
            "2023-11-14T22:13:20"
        );
        // Day/month/year rollovers in both directions.
        assert_eq!(format_local_datetime(0, -60), "1969-12-31T23:00:00");
        assert_eq!(format_local_datetime(0, 60), "1970-01-01T01:00:00");
    }

    #[test]
    fn trash_refuses_root() {
        let base = temp_dir("root");
        let trash = Trash::at(base.join("Trash"));
        assert!(trash.trash(Path::new("/")).is_err());
        let _ = fs::remove_dir_all(&base);
    }

    #[cfg(unix)]
    #[test]
    fn chief1011_symlinked_files_dir_never_deleted_through() {
        // Planted trash: files/ is a symlink to a documents
        // folder with a matching .trashinfo. Listing, delete,
        // and empty must all refuse instead of treating the
        // target's contents as trash payloads.
        let base = temp_dir("chief1011-symlink-files");
        let docs = base.join("Documents");
        fs::create_dir_all(&docs).unwrap();
        fs::write(docs.join("keep.txt"), b"important").unwrap();
        let trash = Trash::at(base.join("Trash"));
        fs::create_dir_all(trash.info_dir()).unwrap();
        std::os::unix::fs::symlink(&docs, trash.files_dir()).unwrap();
        fs::write(
            trash.info_dir().join("keep.txt.trashinfo"),
            format!(
                "[Trash Info]\nPath={}\nDeletionDate=2026-01-01T00:00:00\n",
                percent_encode_path(&base.join("orig/keep.txt"))
            ),
        )
        .unwrap();
        assert!(trash.list().unwrap().is_empty());
        assert!(trash.delete_item_os(OsStr::new("keep.txt")).is_err());
        assert!(trash.empty().is_err());
        assert_eq!(fs::read(docs.join("keep.txt")).unwrap(), b"important");
        let _ = fs::remove_dir_all(&base);
    }

    #[cfg(unix)]
    #[test]
    fn chief1111_dangling_symlink_files_dir_creates_nothing() {
        // ensure_dirs must refuse a dangling planted symlink
        // without create_dir_all creating its target first.
        let base = temp_dir("chief1111-dangling-symlink");
        let target = base.join("elsewhere");
        let trash = Trash::at(base.join("Trash"));
        fs::create_dir_all(trash.root()).unwrap();
        std::os::unix::fs::symlink(&target, trash.files_dir()).unwrap();
        assert!(trash.ensure_dirs().is_err());
        assert!(!target.exists());
        let _ = fs::remove_dir_all(&base);
    }
}
