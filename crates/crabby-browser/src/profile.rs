//! Browser profile persistence: history, bookmarks, reading
//! list, downloads, privacy settings, session tabs and theme,
//! in one versioned
//! text file under the per-user data directory.
//!
//! Format (`profile.txt`, v1): one record per line, tab-separated,
//! `\t`/`\n`/`\r`/`\\` escaped in string fields:
//! `history<TAB>url<TAB>title<TAB>last_visited<TAB>visit_count`,
//! `bookmark<TAB>title<TAB>url<TAB>folder<TAB>added`,
//! `download<TAB>url<TAB>filename<TAB>total<TAB>received<TAB>state<TAB>started`,
//! `privacy<TAB><PrivacySettings config string, escaped>`,
//! `theme<TAB>light|dark|glass`, the reading-list block verbatim
//! from [`ReadingList::serialize`] between
//! `reading-begin`/`reading-end`, the site-permissions block
//! verbatim from [`SitePermissions::serialize`] between
//! `permissions-begin`/`permissions-end` (strict-parsed; a bad
//! block is skipped whole), and the session block verbatim
//! from [`Session::serialize`] between `session-begin`/`session-end`.
//! Older files simply lack the reading block (empty list);
//! older readers skip it as unknown lines.
//!
//! Saves are atomic (write `profile.txt.tmp`, fsync, rename; the
//! previous file becomes `profile.txt.bak`). Loads are tolerant:
//! unknown/corrupt lines are skipped and counted, never fatal,
//! and a missing file is a fresh profile. Active downloads are
//! restored as Paused (nothing is actually downloading after a
//! restart, and the UI must not claim otherwise). No cookies or
//! credentials exist in this engine slice, so none are stored.

use std::io::Write;
use std::path::{Path, PathBuf};

use crate::library::{
    Bookmark, Bookmarks, Download, DownloadState, Downloads, History, HistoryEntry,
};
use crate::permissions::SitePermissions;
use crate::reading_list::ReadingList;
use crate::session::{Session, SiteZoom};
use crate::tools::{PrivacySettings, ReaderPrefs};

pub const PROFILE_FILE: &str = "profile.txt";
/// Env override for the profile directory (tests, portable runs).
pub const PROFILE_ENV: &str = "CRABBY_BROWSER_PROFILE";

#[derive(Clone, Debug, Default)]
pub struct Profile {
    pub history: History,
    pub bookmarks: Bookmarks,
    pub reading_list: ReadingList,
    pub site_permissions: SitePermissions,
    pub downloads: Downloads,
    pub privacy: PrivacySettings,
    pub session: Option<Session>,
    pub theme: Option<String>,
    pub language: Option<String>,
    pub reader_prefs: ReaderPrefs,
    pub site_zoom: SiteZoom,
    /// Lines skipped as corrupt/unknown during load.
    pub skipped_lines: usize,
}

/// Per-user profile directory: `$CRABBY_BROWSER_PROFILE`, else
/// `%APPDATA%\CrabbyBrowser` (Windows), `~/Library/Application
/// Support/CrabbyBrowser` (macOS), `$XDG_DATA_HOME/crabby-browser`
/// or `~/.local/share/crabby-browser` (Linux/other).
pub fn profile_dir() -> Option<PathBuf> {
    if let Ok(dir) = std::env::var(PROFILE_ENV) {
        if !dir.trim().is_empty() {
            return Some(PathBuf::from(dir));
        }
    }
    #[cfg(windows)]
    {
        std::env::var_os("APPDATA").map(|d| PathBuf::from(d).join("CrabbyBrowser"))
    }
    #[cfg(target_os = "macos")]
    {
        std::env::var_os("HOME").map(|h| {
            PathBuf::from(h)
                .join("Library")
                .join("Application Support")
                .join("CrabbyBrowser")
        })
    }
    #[cfg(not(any(windows, target_os = "macos")))]
    {
        if let Ok(xdg) = std::env::var("XDG_DATA_HOME") {
            if !xdg.trim().is_empty() {
                return Some(PathBuf::from(xdg).join("crabby-browser"));
            }
        }
        std::env::var_os("HOME").map(|h| {
            PathBuf::from(h)
                .join(".local")
                .join("share")
                .join("crabby-browser")
        })
    }
}

fn escape(s: &str) -> String {
    s.replace('\\', "\\\\")
        .replace('\t', "\\t")
        .replace('\n', "\\n")
        .replace('\r', "\\r")
}

fn unescape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars();
    while let Some(c) = chars.next() {
        if c == '\\' {
            match chars.next() {
                Some('t') => out.push('\t'),
                Some('n') => out.push('\n'),
                Some('r') => out.push('\r'),
                Some(other) => out.push(other),
                None => out.push('\\'),
            }
        } else {
            out.push(c);
        }
    }
    out
}

fn state_name(state: DownloadState) -> &'static str {
    match state {
        DownloadState::Queued => "queued",
        DownloadState::Active => "paused", // never claim active after restart
        DownloadState::Paused => "paused",
        DownloadState::Complete => "complete",
        DownloadState::Failed => "failed",
        DownloadState::Cancelled => "cancelled",
    }
}

fn state_from_name(name: &str) -> Option<DownloadState> {
    Some(match name {
        "queued" => DownloadState::Queued,
        "active" | "paused" => DownloadState::Paused,
        "complete" => DownloadState::Complete,
        "failed" => DownloadState::Failed,
        "cancelled" => DownloadState::Cancelled,
        _ => return None,
    })
}

impl Profile {
    pub fn serialize(&self) -> String {
        let mut out = String::from("# crabby-browser profile v1\n");
        if let Some(theme) = &self.theme {
            out.push_str(&format!("theme\t{}\n", escape(theme)));
        }
        if let Some(language) = &self.language {
            out.push_str(&format!("language\t{}\n", escape(language)));
        }
        out.push_str(&format!(
            "privacy\t{}\n",
            escape(&self.privacy.to_config_string())
        ));
        for e in self.history.entries() {
            out.push_str(&format!(
                "history\t{}\t{}\t{}\t{}\n",
                escape(&e.url),
                escape(&e.title),
                e.last_visited,
                e.visit_count
            ));
        }
        for b in self.bookmarks.items() {
            out.push_str(&format!(
                "bookmark\t{}\t{}\t{}\t{}\n",
                escape(&b.title),
                escape(&b.url),
                escape(&b.folder),
                b.added
            ));
        }
        for d in self.downloads.items() {
            // Trailing fields (etag..expected_sha256) are the
            // Leap-3 resume/verification state; older readers
            // stop at saved_path, older files simply lack them.
            out.push_str(&format!(
                "download\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\n",
                escape(&d.source_url),
                escape(&d.filename),
                d.total_bytes.map(|n| n.to_string()).unwrap_or_default(),
                d.received_bytes,
                state_name(d.state),
                d.started,
                escape(d.error.as_deref().unwrap_or("")),
                escape(d.saved_path.as_deref().unwrap_or("")),
                escape(d.etag.as_deref().unwrap_or("")),
                escape(d.last_modified.as_deref().unwrap_or("")),
                d.attempts,
                escape(d.sha256.as_deref().unwrap_or("")),
                escape(d.expected_sha256.as_deref().unwrap_or(""))
            ));
        }
        out.push_str(&format!(
            "reader\t{}\n",
            escape(&self.reader_prefs.to_config_string())
        ));
        for (host, zoom) in self.site_zoom.entries() {
            out.push_str(&format!("sitezoom\t{}\t{zoom:.2}\n", escape(host)));
        }
        if !self.reading_list.is_empty() {
            out.push_str("reading-begin\n");
            out.push_str(&self.reading_list.serialize());
            out.push_str("reading-end\n");
        }
        if !self.site_permissions.is_pristine() {
            out.push_str("permissions-begin\n");
            out.push_str(&self.site_permissions.serialize());
            out.push_str("permissions-end\n");
        }
        if let Some(session) = &self.session {
            out.push_str("session-begin\n");
            out.push_str(&session.serialize());
            out.push_str("session-end\n");
        }
        out
    }

    pub fn deserialize(text: &str) -> Profile {
        // Bound the input on a char boundary (as in
        // session::deserialize): a multi-byte char straddling
        // the cap in a hostile profile must not panic.
        let mut end = text.len().min(32 * 1024 * 1024);
        while end > 0 && !text.is_char_boundary(end) {
            end -= 1;
        }
        let text = &text[..end];
        let mut profile = Profile::default();
        let mut history: Vec<HistoryEntry> = Vec::new();
        let mut bookmarks: Vec<Bookmark> = Vec::new();
        let mut downloads: Vec<Download> = Vec::new();
        let mut session_block: Option<String> = None;
        let mut reading_block: Option<String> = None;
        let mut permissions_block: Option<String> = None;
        for line in text.lines() {
            if let Some(block) = &mut reading_block {
                if line == "reading-end" {
                    profile.reading_list = ReadingList::deserialize(block);
                    reading_block = None;
                } else {
                    block.push_str(line);
                    block.push('\n');
                }
                continue;
            }
            if let Some(block) = &mut permissions_block {
                if line == "permissions-end" {
                    // Strict parse: a corrupt/planted block is
                    // skipped whole (counted), never partially
                    // applied -- a partial apply could keep a
                    // grant while dropping its expiry.
                    match SitePermissions::try_deserialize(block) {
                        Ok(store) => profile.site_permissions = store,
                        Err(_) => profile.skipped_lines += 1,
                    }
                    permissions_block = None;
                } else {
                    block.push_str(line);
                    block.push('\n');
                }
                continue;
            }
            if let Some(block) = &mut session_block {
                if line == "session-end" {
                    profile.session = Session::deserialize(block);
                    session_block = None;
                } else {
                    block.push_str(line);
                    block.push('\n');
                }
                continue;
            }
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let fields: Vec<&str> = line.split('\t').collect();
            let ok = match fields[0] {
                "theme" if fields.len() == 2 => {
                    let theme = unescape(fields[1]);
                    if matches!(theme.as_str(), "light" | "dark" | "glass") {
                        profile.theme = Some(theme);
                        true
                    } else {
                        false
                    }
                }
                "language" if fields.len() == 2 => {
                    let language = unescape(fields[1]);
                    if !language.is_empty() && language.len() <= 35 {
                        profile.language = Some(language);
                        true
                    } else {
                        false
                    }
                }
                "privacy" if fields.len() == 2 => {
                    profile.privacy = PrivacySettings::from_config_string(&unescape(fields[1]));
                    true
                }
                "history" if fields.len() == 5 => {
                    let (Ok(last), Ok(count)) =
                        (fields[3].parse::<u64>(), fields[4].parse::<u32>())
                    else {
                        profile.skipped_lines += 1;
                        continue;
                    };
                    let url = unescape(fields[1]);
                    if url.is_empty() || url.starts_with("crabby://") || history.len() >= 5_000 {
                        false
                    } else {
                        history.push(HistoryEntry {
                            url,
                            title: unescape(fields[2]),
                            last_visited: last,
                            visit_count: count.max(1),
                        });
                        true
                    }
                }
                "bookmark" if fields.len() == 5 => {
                    let url = unescape(fields[2]);
                    if url.is_empty() || bookmarks.len() >= crate::library::MAX_BOOKMARKS {
                        false
                    } else {
                        bookmarks.push(Bookmark {
                            id: (bookmarks.len() + 1) as u64,
                            title: unescape(fields[1]),
                            url,
                            folder: unescape(fields[3]),
                            added: fields[4].parse::<u64>().unwrap_or(0),
                        });
                        true
                    }
                }
                "download" if (7..=14).contains(&fields.len()) => {
                    let Some(state) = state_from_name(fields[5]) else {
                        profile.skipped_lines += 1;
                        continue;
                    };
                    if downloads.len() >= crate::library::MAX_DOWNLOADS {
                        profile.skipped_lines += 1;
                        continue;
                    }
                    downloads.push(Download {
                        id: (downloads.len() + 1) as u64,
                        source_url: unescape(fields[1]),
                        filename: unescape(fields[2]),
                        total_bytes: fields[3].parse::<u64>().ok(),
                        received_bytes: fields[4].parse::<u64>().unwrap_or(0),
                        state,
                        started: fields[6].parse::<u64>().unwrap_or(0),
                        error: fields.get(7).map(|e| unescape(e)).filter(|e| !e.is_empty()),
                        saved_path: fields.get(8).map(|e| unescape(e)).filter(|e| !e.is_empty()),
                        etag: fields.get(9).map(|e| unescape(e)).filter(|e| !e.is_empty()),
                        last_modified: fields
                            .get(10)
                            .map(|e| unescape(e))
                            .filter(|e| !e.is_empty()),
                        attempts: fields
                            .get(11)
                            .and_then(|e| e.parse::<u32>().ok())
                            .unwrap_or(1),
                        sha256: fields
                            .get(12)
                            .map(|e| unescape(e))
                            .filter(|e| !e.is_empty()),
                        expected_sha256: fields
                            .get(13)
                            .map(|e| unescape(e))
                            .filter(|e| !e.is_empty()),
                    });
                    true
                }
                "reader" if fields.len() == 2 => {
                    profile.reader_prefs = ReaderPrefs::from_config_string(&unescape(fields[1]));
                    true
                }
                "sitezoom" if fields.len() == 3 => match fields[2].parse::<f32>() {
                    Ok(z) if (0.25..=5.0).contains(&z) => {
                        let host = unescape(fields[1]);
                        let mut entries: Vec<(String, f32)> = profile.site_zoom.entries().to_vec();
                        entries.push((host, z));
                        profile.site_zoom.restore(entries);
                        true
                    }
                    _ => false,
                },
                "reading-begin" => {
                    reading_block = Some(String::new());
                    true
                }
                "permissions-begin" => {
                    permissions_block = Some(String::new());
                    true
                }
                "session-begin" => {
                    session_block = Some(String::new());
                    true
                }
                _ => false,
            };
            if !ok {
                profile.skipped_lines += 1;
            }
        }
        // History is most-recent-first; keep file order (serialize
        // writes in that order) and dedupe by URL.
        let mut seen = std::collections::HashSet::new();
        history.retain(|e| seen.insert(e.url.clone()));
        history.truncate(5_000);
        profile.history.restore(history);
        profile.bookmarks.restore(bookmarks);
        profile.downloads.restore(downloads);
        profile
    }

    /// Load from `dir/profile.txt`; missing file = fresh
    /// profile. Reads are size-bounded, and a corrupt/oversize
    /// main file falls back to `profile.txt.bak` (the previous
    /// save) instead of losing the whole profile.
    pub fn load_from(dir: &Path) -> std::io::Result<Profile> {
        fn read_bounded(path: &Path) -> std::io::Result<String> {
            use std::io::Read;
            let file = foundation::fs::open_regular_nonblocking(path, false)?;
            let mut buf = Vec::new();
            file.take(32 * 1024 * 1024 + 1).read_to_end(&mut buf)?;
            if buf.len() > 32 * 1024 * 1024 {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "profile.txt exceeds the profile size bound",
                ));
            }
            String::from_utf8(buf)
                .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))
        }
        match read_bounded(&dir.join(PROFILE_FILE)) {
            Ok(text) => Ok(Profile::deserialize(&text)),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Profile::default()),
            Err(main_err) => match read_bounded(&dir.join("profile.txt.bak")) {
                Ok(text) => Ok(Profile::deserialize(&text)),
                Err(_) => Err(main_err),
            },
        }
    }

    /// Atomically save to `dir/profile.txt` (tmp + fsync + rename,
    /// previous file kept as `.bak`).
    pub fn save_to(&self, dir: &Path) -> std::io::Result<()> {
        std::fs::create_dir_all(dir)?;
        let tmp = dir.join("profile.txt.tmp");
        let target = dir.join(PROFILE_FILE);
        {
            // History/bookmarks are private: owner-only on Unix,
            // and never write through a planted tmp symlink.
            let _ = std::fs::remove_file(&tmp);
            let mut opts = std::fs::OpenOptions::new();
            opts.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                opts.mode(0o600);
            }
            let mut file = opts.open(&tmp)?;
            file.write_all(self.serialize().as_bytes())?;
            file.sync_all()?;
        }
        if target.exists() {
            let _ = std::fs::rename(&target, dir.join("profile.txt.bak"));
        }
        std::fs::rename(&tmp, &target)?;
        #[cfg(unix)]
        {
            // fsync the directory so the rename itself is durable.
            if let Ok(d) = std::fs::File::open(dir) {
                let _ = d.sync_all();
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::session::NavEntry;

    #[test]
    fn deserialize_multibyte_straddling_size_cap_does_not_panic() {
        // Regression: `&text[..32 MiB]` panicked when a
        // multi-byte char straddled the cap. 'é' occupies
        // bytes cap-1..cap+1 here.
        let cap = 32 * 1024 * 1024;
        let mut text = "a".repeat(cap - 1);
        text.push('é');
        text.push('x');
        let profile = Profile::deserialize(&text);
        assert!(profile.history.entries().is_empty());
    }

    fn sample_profile() -> Profile {
        let mut history = History::new();
        history.record("https://example.com/", "Example\tTitle\n", 100);
        history.record("https://example.org/", "Org", 200);
        let mut bookmarks = Bookmarks::new();
        bookmarks.add("Docs", "https://example.com/docs", "Reading", 50);
        let mut reading_list = ReadingList::new();
        reading_list.save(
            "https://example.com/article",
            "Article",
            &["rust"],
            "later",
            60,
        );
        let read_id = reading_list
            .save("https://example.org/post", "Post", &[], "", 70)
            .unwrap();
        reading_list.mark_read(read_id, 80);
        let mut downloads = Downloads::new();
        let id = downloads.start("https://example.com/f.zip", Some(1000), 10);
        downloads.advance(id, 400);
        let mut site_permissions = SitePermissions::new();
        site_permissions.set_default(
            crate::permissions::PermissionKind::Notifications,
            crate::permissions::Decision::Block,
        );
        assert!(site_permissions.set(
            "https://meet.example/room",
            crate::permissions::PermissionKind::Camera,
            crate::permissions::Decision::Allow,
            90,
            Some(3600)
        ));
        let mut session = Session::new();
        session.open_tab(NavEntry::new("https://example.com/", "Example"), true);
        Profile {
            history,
            bookmarks,
            reading_list,
            site_permissions,
            downloads,
            privacy: PrivacySettings::default(),
            session: Some(session),
            theme: Some("dark".into()),
            language: Some("es".into()),
            reader_prefs: ReaderPrefs::from_config_string("font=18;width=760;theme=sepia"),
            site_zoom: {
                let mut z = SiteZoom::new();
                z.set("https://example.com/", 1.5);
                z
            },
            skipped_lines: 0,
        }
    }

    #[test]
    fn profile_roundtrip() {
        let profile = sample_profile();
        let restored = Profile::deserialize(&profile.serialize());
        assert_eq!(restored.history.len(), 2);
        assert_eq!(restored.history.entries()[0].url, "https://example.org/");
        assert_eq!(restored.bookmarks.len(), 1);
        assert_eq!(restored.bookmarks.items()[0].folder, "Reading");
        assert_eq!(restored.reading_list.len(), 2);
        assert_eq!(restored.reading_list.unread_count(), 1);
        let article = restored
            .reading_list
            .search("article")
            .into_iter()
            .next()
            .unwrap();
        assert_eq!(article.tags, vec!["rust"]);
        assert_eq!(article.note, "later");
        assert_eq!(restored.downloads.len(), 1);
        // Active at save time restores as Paused, never Active.
        assert_eq!(restored.downloads.items()[0].state, DownloadState::Paused);
        assert_eq!(restored.downloads.items()[0].received_bytes, 400);
        assert_eq!(restored.theme.as_deref(), Some("dark"));
        assert_eq!(restored.language.as_deref(), Some("es"));
        let session = restored.session.expect("session restored");
        assert_eq!(session.tabs().len(), 2);
        assert_eq!(session.active().current.url, "https://example.com/");
        assert_eq!(restored.skipped_lines, 0);
        assert_eq!(restored.reader_prefs.font_px, 18.0);
        assert_eq!(restored.site_zoom.get("https://example.com/x"), Some(1.5));
        assert_eq!(restored.site_permissions.len(), 1);
        assert_eq!(
            restored
                .site_permissions
                .default_for(crate::permissions::PermissionKind::Notifications),
            crate::permissions::Decision::Block
        );
        assert_eq!(
            restored
                .site_permissions
                .entry(
                    "https://meet.example",
                    crate::permissions::PermissionKind::Camera
                )
                .unwrap()
                .expires_unix,
            Some(90 + 3600)
        );
    }

    #[test]
    fn leap5_reading_block_old_file_and_hostile_block() {
        // Pre-Leap-5 profile: no reading block, empty list.
        let old = "# crabby-browser profile v1\n\
                   history\thttps://ok.example/\tOK\t10\t1\n";
        let profile = Profile::deserialize(old);
        assert_eq!(profile.history.len(), 1);
        assert!(profile.reading_list.is_empty());
        assert_eq!(profile.skipped_lines, 0);
        // Hostile block contents drop bad lines, keep good ones,
        // and do not leak into the rest of the profile.
        let text = "# crabby-browser profile v1\n\
                    reading-begin\n\
                    crabby-reading-list v1\n\
                    1\t10\t-\thttps://ok.example/\tOK\t\t\n\
                    2\t10\t-\tjavascript:alert(1)\tBad\t\t\n\
                    reading-end\n\
                    theme\tdark\n";
        let profile = Profile::deserialize(text);
        assert_eq!(profile.reading_list.len(), 1);
        assert_eq!(profile.theme.as_deref(), Some("dark"));
        assert_eq!(profile.skipped_lines, 0);
        // Empty list writes no block (old readers see no change).
        assert!(!Profile::default().serialize().contains("reading-begin"));
    }

    #[test]
    fn corrupt_lines_are_skipped_not_fatal() {
        let text = "# crabby-browser profile v1\n\
                    history\thttps://ok.example/\tOK\t10\t1\n\
                    history\tbroken\n\
                    wat\tis\tthis\n\
                    bookmark\tT\thttps://ok.example/\t\t5\n\
                    theme\tpurple\n";
        let profile = Profile::deserialize(text);
        assert_eq!(profile.history.len(), 1);
        assert_eq!(profile.bookmarks.len(), 1);
        assert!(profile.theme.is_none());
        assert_eq!(profile.skipped_lines, 3);
    }

    #[test]
    fn save_load_atomic_with_backup() {
        let dir = std::env::temp_dir().join(format!(
            "crabby-browser-profile-test-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let profile = sample_profile();
        profile.save_to(&dir).unwrap();
        let loaded = Profile::load_from(&dir).unwrap();
        assert_eq!(loaded.history.len(), 2);
        // Second save leaves a .bak of the first.
        profile.save_to(&dir).unwrap();
        assert!(dir.join("profile.txt.bak").exists());
        assert!(!dir.join("profile.txt.tmp").exists());
        let _ = std::fs::remove_dir_all(&dir);
        // Missing dir/file loads as fresh.
        let fresh = Profile::load_from(&dir).unwrap();
        assert!(fresh.history.is_empty());
    }

    #[test]
    fn leap2_profile_bak_fallback_and_permissions() {
        let dir =
            std::env::temp_dir().join(format!("crabby-browser-profile-bak-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let profile = sample_profile();
        profile.save_to(&dir).unwrap();
        profile.save_to(&dir).unwrap(); // creates .bak
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(dir.join(PROFILE_FILE))
                .unwrap()
                .permissions()
                .mode();
            assert_eq!(mode & 0o777, 0o600);
        }
        std::fs::write(dir.join(PROFILE_FILE), [0xff, 0xfe, 0xfd]).unwrap();
        let loaded = Profile::load_from(&dir).unwrap();
        assert_eq!(loaded.history.len(), 2);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn leap3_download_resume_state_roundtrips() {
        let mut profile = sample_profile();
        let id = profile.downloads.items()[0].id;
        profile.downloads.note_response(
            id,
            Some(1000),
            Some("\"etag-1\""),
            Some("Wed, 21 Oct 2015 07:28:00 GMT"),
        );
        let pin = crate::downloads::sha256_hex(b"abc");
        assert!(profile.downloads.set_expected_sha256(id, &pin));
        let restored = Profile::deserialize(&profile.serialize());
        let d = &restored.downloads.items()[0];
        assert_eq!(d.etag.as_deref(), Some("\"etag-1\""));
        assert_eq!(
            d.last_modified.as_deref(),
            Some("Wed, 21 Oct 2015 07:28:00 GMT")
        );
        assert_eq!(d.expected_sha256.as_deref(), Some(pin.as_str()));
        assert_eq!(d.attempts, 1);
        // Legacy 7-field download lines still load.
        let legacy = "# crabby-browser profile v1\n\
            download\thttps://example.com/f.zip\tf.zip\t1000\t400\tpaused\t10\n";
        let old = Profile::deserialize(legacy);
        assert_eq!(old.downloads.len(), 1);
        assert_eq!(old.downloads.items()[0].received_bytes, 400);
        assert!(old.downloads.items()[0].etag.is_none());
    }

    #[test]
    fn leap9_permissions_block_strict_skip() {
        // Pre-Leap-9 profile: no block, pristine defaults.
        let old = "# crabby-browser profile v1\n";
        let profile = Profile::deserialize(old);
        assert!(profile.site_permissions.is_pristine());
        assert!(!profile.serialize().contains("permissions-begin"));
        // Planted Allow on an insecure origin: whole block
        // skipped and counted, rest of profile intact.
        let hostile = "# crabby-browser profile v1\n\
                       history\thttps://ok.example/\tOK\t10\t1\n\
                       permissions-begin\n\
                       crabby-permissions v1\n\
                       site\thttp://evil.example\tcamera\tallow\t1\t-\n\
                       permissions-end\n";
        let profile = Profile::deserialize(hostile);
        assert_eq!(profile.history.len(), 1);
        assert!(profile.site_permissions.is_empty());
        assert_eq!(profile.skipped_lines, 1);
    }
}
