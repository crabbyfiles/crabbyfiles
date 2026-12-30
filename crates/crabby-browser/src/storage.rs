//! Web Storage (`localStorage`) with per-origin isolation,
//! a quota, and opt-in disk persistence under the profile
//! directory (`web-storage.txt`, atomic tmp+rename, corrupt
//! lines skipped). `sessionStorage` is separate and lives in
//! the JS runtime for one page load (see `js`).
//!
//! Origins are `scheme://host[:port]` for http/https and the
//! single `file://` origin for local files (mainstream
//! browsers partition file storage more strictly; the shared
//! file origin is the labeled simplification). Opaque origins
//! (`data:`, `crabby://`) get no persistent storage: the JS
//! layer falls back to a per-load in-memory map there.
//!
//! Nothing touches disk until [`open_web_storage`] is called
//! by the shell on a real run (never for `--render`/`--demo`),
//! matching the cookie/cache rule. Values are never exposed
//! through the agent API (counts only).

use std::collections::BTreeMap;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

/// Per-origin quota in bytes (keys + values), matching the
/// ~5 MiB mainstream-browser convention.
pub const MAX_STORAGE_BYTES_PER_ORIGIN: usize = 5 * 1024 * 1024;
/// Total cap across origins, so many subdomains cannot fill
/// the disk 5 MiB at a time.
pub const MAX_STORAGE_BYTES_TOTAL: usize = 64 * 1024 * 1024;
/// Entry-count cap (chief1111): byte quotas alone admit
/// millions of empty entries from a hostile file/page.
pub const MAX_STORAGE_ENTRIES_TOTAL: usize = 262_144;
/// Bound on the persisted file read at open.
const MAX_STORAGE_FILE_BYTES: u64 = 96 * 1024 * 1024;
pub const STORAGE_FILE: &str = "web-storage.txt";

#[derive(Default)]
struct Store {
    origins: BTreeMap<String, BTreeMap<String, String>>,
    /// Running entry count across origins, maintained on
    /// load/set/remove/clear so the entry-cap check in
    /// `storage_set` is O(1) instead of rescanning every
    /// origin per new-key insert (quadratic toward the cap
    /// after a hostile load).
    entry_count: usize,
    /// Running byte totals (all origins, and per origin),
    /// maintained on load/set/remove/clear. Recomputing
    /// them by rescanning every entry on each `storage_set`
    /// made filling storage quadratic: a page setting
    /// 100k small keys paid ~5e9 entry visits.
    total_bytes: usize,
    origin_bytes: std::collections::HashMap<String, usize>,
    dir: Option<PathBuf>,
}

fn store() -> &'static Mutex<Store> {
    static STORE: std::sync::OnceLock<Mutex<Store>> = std::sync::OnceLock::new();
    STORE.get_or_init(|| Mutex::new(Store::default()))
}

fn lock() -> std::sync::MutexGuard<'static, Store> {
    store().lock().unwrap_or_else(|e| e.into_inner())
}

/// Storage origin for a document URL, or None for opaque
/// origins that must not persist.
pub fn origin_for_url(url: &str) -> Option<String> {
    let parsed = crate::url::parse_absolute(url)?;
    match parsed.scheme.as_str() {
        // parse_absolute strips default ports; origin() brackets
        // IPv6 hosts, so storage partitions match URL origins.
        "http" | "https" => Some(parsed.origin()),
        "file" => Some("file://".to_string()),
        _ => None,
    }
}

/// Open persistent storage under `dir`, loading any existing
/// `web-storage.txt`. Replaces the in-memory state.
pub fn open_web_storage(dir: &Path) -> std::io::Result<()> {
    let mut loaded = Store {
        origins: BTreeMap::new(),
        entry_count: 0,
        total_bytes: 0,
        origin_bytes: std::collections::HashMap::new(),
        dir: Some(dir.to_path_buf()),
    };
    let read = (|| -> std::io::Result<String> {
        use std::io::Read;
        let file = foundation::fs::open_regular_nonblocking(&dir.join(STORAGE_FILE), false)?;
        let mut buf = Vec::new();
        file.take(MAX_STORAGE_FILE_BYTES + 1)
            .read_to_end(&mut buf)?;
        if buf.len() as u64 > MAX_STORAGE_FILE_BYTES {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "web-storage.txt exceeds the storage size bound",
            ));
        }
        String::from_utf8(buf).map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))
    })();
    match read {
        Ok(text) => {
            // Enforce the same quotas on load as on set: a
            // corrupt or hostile file cannot exceed them.
            // chief1111: account in O(1) per line. The old
            // load rescanned the origin's entries per line
            // (quadratic on a hostile file of tiny entries)
            // and charged duplicate keys twice, dropping
            // later legitimate entries. Replacement now
            // charges only the delta, and entry count is
            // capped so empty entries cannot grow unbounded.
            let mut total = 0usize;
            let mut entry_count = 0usize;
            let mut origin_totals: std::collections::HashMap<String, usize> =
                std::collections::HashMap::new();
            for line in text.lines() {
                let fields: Vec<&str> = line.split('\t').collect();
                if fields.len() == 3 {
                    let origin = unescape(fields[0]);
                    let key = unescape(fields[1]);
                    let value = unescape(fields[2]);
                    // Only canonical origins this browser
                    // itself mints (`origin_for_url` output)
                    // may load: a crafted file must not plant
                    // entries under spellings no page can
                    // reach, or unbounded origin strings the
                    // byte quotas never charge for.
                    if !is_canonical_origin(&origin) {
                        continue;
                    }
                    let entry_bytes = key.len() + value.len();
                    let replaced = loaded
                        .origins
                        .get(&origin)
                        .and_then(|entries| entries.get(&key))
                        .map(|old| key.len() + old.len())
                        .unwrap_or(0);
                    let origin_total = origin_totals.get(&origin).copied().unwrap_or(0);
                    if origin_total - replaced + entry_bytes > MAX_STORAGE_BYTES_PER_ORIGIN
                        || total - replaced + entry_bytes > MAX_STORAGE_BYTES_TOTAL
                        || (replaced == 0
                            && !loaded
                                .origins
                                .get(&origin)
                                .is_some_and(|entries| entries.contains_key(&key))
                            && entry_count >= MAX_STORAGE_ENTRIES_TOTAL)
                    {
                        continue;
                    }
                    if !loaded
                        .origins
                        .get(&origin)
                        .is_some_and(|entries| entries.contains_key(&key))
                    {
                        entry_count += 1;
                    }
                    total = total - replaced + entry_bytes;
                    origin_totals.insert(origin.clone(), origin_total - replaced + entry_bytes);
                    loaded.origins.entry(origin).or_default().insert(key, value);
                }
            }
            loaded.entry_count = entry_count;
            loaded.total_bytes = total;
            loaded.origin_bytes = origin_totals;
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(e),
    }
    *lock() = loaded;
    Ok(())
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

impl Store {
    fn save(&self) {
        let Some(dir) = &self.dir else { return };
        let mut text = String::new();
        for (origin, entries) in &self.origins {
            for (key, value) in entries {
                text.push_str(&format!(
                    "{}\t{}\t{}\n",
                    escape(origin),
                    escape(key),
                    escape(value)
                ));
            }
        }
        let tmp = dir.join("web-storage.txt.tmp");
        let target = dir.join(STORAGE_FILE);
        let write = (|| -> std::io::Result<()> {
            std::fs::create_dir_all(dir)?;
            // Storage can hold site tokens: owner-only on Unix,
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
            file.write_all(text.as_bytes())?;
            file.sync_all()?;
            drop(file);
            std::fs::rename(&tmp, &target)
        })();
        if write.is_err() {
            let _ = std::fs::remove_file(&tmp);
        }
    }

}

fn is_canonical_origin(origin: &str) -> bool {
    origin == "file://" || origin_for_url(origin).as_deref() == Some(origin)
}

pub fn storage_get(origin: &str, key: &str) -> Option<String> {
    lock()
        .origins
        .get(origin)
        .and_then(|entries| entries.get(key).cloned())
}

/// Set one entry. Err is the quota message the JS layer
/// surfaces as a `QuotaExceededError`.
pub fn storage_set(origin: &str, key: &str, value: &str) -> Result<(), String> {
    if !is_canonical_origin(origin) {
        return Err("localStorage origin is not a canonical origin".to_string());
    }
    let mut store = lock();
    let replaced = store
        .origins
        .get(origin)
        .and_then(|entries| entries.get(key))
        .map(|old| key.len() + old.len())
        .unwrap_or(0);
    let origin_total = store.origin_bytes.get(origin).copied().unwrap_or(0);
    let projected = origin_total - replaced + key.len() + value.len();
    if projected > MAX_STORAGE_BYTES_PER_ORIGIN {
        return Err(format!(
            "localStorage quota exceeded for {origin} (5 MiB per origin)"
        ));
    }
    if store.total_bytes - replaced + key.len() + value.len() > MAX_STORAGE_BYTES_TOTAL {
        return Err("localStorage total quota exceeded (64 MiB)".to_string());
    }
    let is_new = !store
        .origins
        .get(origin)
        .is_some_and(|entries| entries.contains_key(key));
    if is_new && store.entry_count >= MAX_STORAGE_ENTRIES_TOTAL {
        return Err("localStorage entry-count quota exceeded".to_string());
    }
    store
        .origins
        .entry(origin.to_string())
        .or_default()
        .insert(key.to_string(), value.to_string());
    store.total_bytes = store.total_bytes - replaced + key.len() + value.len();
    store.origin_bytes.insert(origin.to_string(), projected);
    if is_new {
        store.entry_count += 1;
    }
    store.save();
    Ok(())
}

pub fn storage_remove(origin: &str, key: &str) {
    let mut store = lock();
    let existed = store.origins.contains_key(origin);
    let removed_value = store
        .origins
        .get_mut(origin)
        .and_then(|entries| entries.remove(key));
    if let Some(old) = &removed_value {
        store.entry_count = store.entry_count.saturating_sub(1);
        let freed = key.len() + old.len();
        store.total_bytes = store.total_bytes.saturating_sub(freed);
        if let Some(total) = store.origin_bytes.get_mut(origin) {
            *total = total.saturating_sub(freed);
        }
    }
    if store
        .origins
        .get(origin)
        .is_some_and(|entries| entries.is_empty())
    {
        store.origins.remove(origin);
        store.origin_bytes.remove(origin);
    }
    if existed {
        store.save();
    }
}

pub fn storage_clear_origin(origin: &str) {
    let mut store = lock();
    if let Some(entries) = store.origins.remove(origin) {
        store.entry_count = store.entry_count.saturating_sub(entries.len());
        let freed = store.origin_bytes.remove(origin).unwrap_or(0);
        store.total_bytes = store.total_bytes.saturating_sub(freed);
        store.save();
    }
}

pub fn storage_keys(origin: &str) -> Vec<String> {
    lock()
        .origins
        .get(origin)
        .map(|entries| entries.keys().cloned().collect())
        .unwrap_or_default()
}

/// (origin count, entry count) for settings/clear-data/agent
/// counts. Values are never returned here.
pub fn storage_counts() -> (usize, usize) {
    let store = lock();
    (store.origins.len(), store.entry_count)
}

/// Remove all origins. Returns entries removed.
pub fn clear_web_storage() -> usize {
    let mut store = lock();
    let removed = store.entry_count;
    store.origins.clear();
    store.entry_count = 0;
    store.total_bytes = 0;
    store.origin_bytes.clear();
    store.save();
    removed
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn chief1111_load_duplicate_keys_charge_delta_only() {
        let dir = std::env::temp_dir().join(format!("chief1111-storage-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        // Same key repeated with a near-quota value, then a
        // small distinct key: double-charging duplicates
        // used to drop the distinct key.
        let big = "x".repeat(MAX_STORAGE_BYTES_PER_ORIGIN / 2);
        let text = format!(
            "https://dup.example\tk\t{big}\nhttps://dup.example\tk\t{big}\nhttps://dup.example\tsmall\tv\n"
        );
        std::fs::write(dir.join(STORAGE_FILE), text).unwrap();
        open_web_storage(&dir).unwrap();
        assert_eq!(
            storage_get("https://dup.example", "small").as_deref(),
            Some("v")
        );
        assert_eq!(
            storage_get("https://dup.example", "k").map(|v| v.len()),
            Some(big.len())
        );
        storage_clear_origin("https://dup.example");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn entry_cap_pinned_on_load_and_set_paths() {
        let dir = std::env::temp_dir().join(format!("storage-entry-cap-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let mut text = String::new();
        for i in 0..MAX_STORAGE_ENTRIES_TOTAL {
            text.push_str(&format!("https://cap.example\tk{i}\t\n"));
        }
        // One past the cap on load: dropped.
        text.push_str("https://cap.example\tover\tv\n");
        std::fs::write(dir.join(STORAGE_FILE), text).unwrap();
        open_web_storage(&dir).unwrap();
        assert_eq!(storage_counts().1, MAX_STORAGE_ENTRIES_TOTAL);
        assert_eq!(storage_get("https://cap.example", "over"), None);
        // New key at cap refused; replacing existing allowed.
        assert!(storage_set("https://cap.example", "new", "v").is_err());
        assert!(storage_set("https://other.example", "new", "v").is_err());
        storage_set("https://cap.example", "k0", "v").unwrap();
        // Removing frees exactly one slot.
        storage_remove("https://cap.example", "k0");
        storage_set("https://cap.example", "new", "v").unwrap();
        assert_eq!(storage_counts().1, MAX_STORAGE_ENTRIES_TOTAL);
        // Clearing the origin frees all its slots.
        storage_clear_origin("https://cap.example");
        assert_eq!(storage_counts().1, 0);
        storage_set("https://cap.example", "a", "1").unwrap();
        storage_clear_origin("https://cap.example");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn origins_partition_by_scheme_host_port() {
        assert_eq!(
            origin_for_url("https://example.com/a?b=1").as_deref(),
            Some("https://example.com")
        );
        assert_eq!(
            origin_for_url("https://example.com:443/a").as_deref(),
            Some("https://example.com")
        );
        assert_eq!(
            origin_for_url("http://example.com:8080/a").as_deref(),
            Some("http://example.com:8080")
        );
        assert_eq!(
            origin_for_url("file:///home/user/page.html").as_deref(),
            Some("file://")
        );
        assert_eq!(
            origin_for_url("http://[::1]:8080/a").as_deref(),
            Some("http://[::1]:8080")
        );
        assert_eq!(origin_for_url("data:text/html,hi"), None);
        assert_eq!(origin_for_url("crabby://start"), None);
    }

    #[test]
    fn set_get_remove_clear_and_quota() {
        let origin = "https://storage-test.example";
        storage_clear_origin(origin);
        storage_set(origin, "k\t1", "v\n1").unwrap();
        assert_eq!(storage_get(origin, "k\t1").as_deref(), Some("v\n1"));
        assert_eq!(storage_keys(origin), vec!["k\t1".to_string()]);
        // Other origin cannot see it.
        assert_eq!(storage_get("https://other.example", "k\t1"), None);
        let huge = "x".repeat(MAX_STORAGE_BYTES_PER_ORIGIN);
        assert!(storage_set(origin, "huge", &huge).is_err());
        storage_remove(origin, "k\t1");
        assert_eq!(storage_get(origin, "k\t1"), None);
        storage_set(origin, "a", "1").unwrap();
        storage_clear_origin(origin);
        assert!(storage_keys(origin).is_empty());
    }

    #[test]
    fn noncanonical_origins_refused_on_set_and_load() {
        for origin in [
            "https://example.com/",
            "https://EXAMPLE.com",
            "https://example.com:443",
            "null",
            "",
            "https://example.com.evil.example@attacker.example",
        ] {
            assert!(storage_set(origin, "k", "v").is_err(), "{origin}");
            assert_eq!(storage_get(origin, "k"), None);
        }
        // Canonical spellings still work, incl. file + IPv6.
        storage_set("file://", "k", "v").unwrap();
        storage_remove("file://", "k");
        storage_set("http://[::1]:8080", "k", "v").unwrap();
        storage_clear_origin("http://[::1]:8080");
        // A crafted file cannot plant non-canonical origins.
        let dir = std::env::temp_dir().join(format!("storage-origin-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(
            dir.join(STORAGE_FILE),
            "https://EXAMPLE.com\tk\tv\nnull\tk\tv\nhttps://ok.example\tk\tv\n",
        )
        .unwrap();
        open_web_storage(&dir).unwrap();
        assert_eq!(storage_get("https://ok.example", "k").as_deref(), Some("v"));
        assert_eq!(storage_counts(), (1, 1));
        storage_clear_origin("https://ok.example");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
