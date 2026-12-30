//! Store download history (Leap-46): recorded finished
//! downloads (app, version, day, size, result, verified)
//! with totals, integrity audit and prune plan, shared
//! by the Store dialog, the `--download-history` CLI and
//! the `download_history_list` / `_record` agent verbs.
//! Fresh-audit surface: the queue recorded in-flight
//! state, no finished-download history existed.
//!
//! Honest scope: local records only. Nothing is
//! downloaded, deleted or transmitted; sizes and results
//! are recorded figures and pruning is a plan.
//! Persistence is strict atomic owner-only (0600);
//! symlink / corrupt / oversized files are refused and
//! bounds refuse rather than clamp.

use std::fs;
use std::io::{Read as _, Write as _};
use std::path::{Path, PathBuf};

pub const MAX_BYTES: usize = 256 * 1024;
pub const MAX_ENTRIES: usize = 500;

fn valid_text(text: &str, what: &str, max: usize) -> Result<(), String> {
    foundation::text::valid_store_text(text, what, max)
}
fn num(text: &str, what: &str) -> Result<u64, String> {
    foundation::text::parse_canonical_u64_field(text, what)
}
fn esc(text: &str) -> String {
    foundation::text::escape_pipe_field(text)
}
fn unesc(text: &str) -> Result<String, String> {
    crate::unesc_canonical(text, false)
}
fn one_of(value: &str, allowed: &[&str], what: &str) -> Result<(), String> {
    foundation::text::one_of_field(value, allowed, what)
}
fn bounded(value: u64, max: u64, what: &str) -> Result<(), String> {
    foundation::text::bounded_field(value, max, what)
}
fn yes_no(value: &str, what: &str) -> Result<bool, String> {
    foundation::text::yes_no_field(value, what)
}

pub const RESULTS: [&str; 3] = ["completed", "failed", "cancelled"];
pub const MAX_DAY: u64 = 100_000;
pub const MAX_SIZE_MB: u64 = 1_000_000;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DownloadRecord {
    pub app: String,
    pub version: String,
    pub day: u64,
    pub size_mb: u64,
    pub result: String,
    pub verified: bool,
}
impl DownloadRecord {
    pub fn validate(&self) -> Result<(), String> {
        valid_text(&self.app, "download app", 80)?;
        valid_text(&self.version, "download version", 40)?;
        if self.app.contains(':') || self.version.contains(':') {
            return Err("download app/version holds ':'; refusing".into());
        }
        bounded(self.day, MAX_DAY, "download day")?;
        bounded(self.size_mb, MAX_SIZE_MB, "download size MB")?;
        one_of(&self.result, &RESULTS, "download result")?;
        if self.result == "completed" && self.size_mb == 0 {
            return Err(format!(
                "completed download {} {} records zero size; refusing",
                self.app, self.version
            ));
        }
        if self.result != "completed" && self.verified {
            return Err(format!(
                "{} download {} {} cannot be verified; refusing",
                self.result, self.app, self.version
            ));
        }
        Ok(())
    }
    /// Spec: `app|version|day|size-mb|result|verified yes/no`.
    pub fn parse_spec(spec: &str) -> Result<DownloadRecord, String> {
        let parts: Vec<&str> = spec.split('|').collect();
        if parts.len() != 6 {
            return Err(format!("download_history spec {spec:?} wants app|version|day|size-mb|result|verified yes/no"));
        }
        let entry = DownloadRecord {
            app: parts[0].into(),
            version: parts[1].into(),
            day: num(parts[2], "download_history day")?,
            size_mb: num(parts[3], "download_history size-mb")?,
            result: parts[4].into(),
            verified: yes_no(parts[5], "download_history verified")?,
        };
        entry.validate()?;
        Ok(entry)
    }
    pub fn spec(&self) -> String {
        format!(
            "{}|{}|{}|{}|{}|{}",
            self.app,
            self.version,
            self.day,
            self.size_mb,
            self.result,
            if self.verified { "yes" } else { "no" }
        )
    }
    pub fn line(&self) -> String {
        format!(
            "{} {} day {}, {} MB, {}, verified {}",
            self.app,
            self.version,
            self.day,
            self.size_mb,
            self.result,
            if self.verified { "yes" } else { "no" }
        )
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DownloadHistoryBook {
    pub account: String,
    pub retention_days: u64,
    pub entries: Vec<DownloadRecord>,
}
impl Default for DownloadHistoryBook {
    fn default() -> Self {
        DownloadHistoryBook {
            account: "local".into(),
            retention_days: 90,
            entries: Vec::new(),
        }
    }
}
impl DownloadHistoryBook {
    pub fn validate(&self) -> Result<(), String> {
        valid_text(&self.account, "download-history account", 120)?;
        if self.retention_days == 0 || self.retention_days > 3650 {
            return Err(format!(
                "download-history retention {} wants 1..=3650; refusing",
                self.retention_days
            ));
        }
        if self.entries.len() > MAX_ENTRIES {
            return Err(format!(
                "already {MAX_ENTRIES} download_history entries; refusing"
            ));
        }
        let mut seen: std::collections::HashSet<(&str, &str, u64)> =
            std::collections::HashSet::new();
        for e in &self.entries {
            e.validate()?;
            if !seen.insert((e.app.as_str(), e.version.as_str(), e.day)) {
                return Err(format!(
                    "download {0} {1} day {2} is recorded twice; refusing duplicate",
                    e.app, e.version, e.day
                ));
            }
        }

        Ok(())
    }
    fn header_fields(&self) -> Vec<String> {
        vec![self.account.clone(), self.retention_days.to_string()]
    }
    fn from_header(parts: Vec<String>) -> Result<DownloadHistoryBook, String> {
        if parts.len() != 2 {
            return Err("download_history book record is malformed".into());
        }
        Ok(DownloadHistoryBook {
            account: parts[0].clone(),
            retention_days: num(&parts[1], "download-history retention days")?,
            entries: Vec::new(),
        })
    }
    pub fn record_entry(&mut self, spec: &str) -> Result<String, String> {
        let entry = DownloadRecord::parse_spec(spec)?;
        if self.entries.len() >= MAX_ENTRIES {
            return Err(format!(
                "already {MAX_ENTRIES} download_history entries; refusing"
            ));
        }
        if self
            .entries
            .iter()
            .any(|e| e.app == entry.app && e.version == entry.version && e.day == entry.day)
        {
            return Err(format!(
                "download {0} {1} day {2} already recorded; refusing duplicate",
                entry.app, entry.version, entry.day
            ));
        }
        // Validate the candidate book before committing: if
        // this book is already invalid (bad account/retention,
        // a pre-existing duplicate), the error must leave it
        // exactly as it was, not with the new entry appended.
        let line = entry.line();
        let mut candidate = self.clone();
        candidate.entries.push(entry);
        candidate.validate()?;
        *self = candidate;
        Ok(line)
    }
    /// Header: download-history retention days.
    pub fn parse_spec(
        owner: &str,
        header: &str,
        entries: &str,
    ) -> Result<DownloadHistoryBook, String> {
        let mut book = DownloadHistoryBook {
            account: owner.into(),
            ..Default::default()
        };
        if !header.is_empty() {
            book.retention_days = num(header, "download-history retention days")?;
        }
        if !entries.is_empty() {
            for part in entries.split(';') {
                book.record_entry(part)?;
            }
        }
        book.validate()?;
        Ok(book)
    }
    /// Record one entry, or a step: `result:<app>:<version>:<day>:<result>` or `verify:<app>:<version>:<day>`.
    pub fn apply_record(&mut self, spec: &str) -> Result<Vec<String>, String> {
        if let Some(rest) = spec.strip_prefix("result:") {
            let parts: Vec<&str> = rest.split(':').collect();
            if parts.len() != 4 {
                return Err(
                    "download result step wants result:<app>:<version>:<day>:<result>".into(),
                );
            }
            let day = num(parts[2], "download day")?;
            let index = self
                .entries
                .iter()
                .position(|e| e.app == parts[0] && e.version == parts[1] && e.day == day)
                .ok_or_else(|| {
                    format!(
                        "no download {} {} day {day} recorded; refusing",
                        parts[0], parts[1]
                    )
                })?;
            let entry = &self.entries[index];
            let mut candidate = entry.clone();
            candidate.result = parts[3].into();
            if candidate.result != "completed" {
                candidate.verified = false;
            }
            candidate.validate()?;
            if entry.result == "completed" && candidate.result != "completed" {
                return Err(format!(
                    "completed download {} {} cannot become {}; refusing illegal transition",
                    entry.app, entry.version, candidate.result
                ));
            }
            // Candidate book validated before committing, so a
            // book-level error leaves this book unchanged.
            let line = candidate.line();
            let mut candidate_book = self.clone();
            candidate_book.entries[index] = candidate;
            candidate_book.validate()?;
            *self = candidate_book;
            return Ok(vec![
                format!("Updated {line}."),
                "Recorded download history only: nothing was downloaded or deleted.".into(),
            ]);
        }
        if let Some(rest) = spec.strip_prefix("verify:") {
            let parts: Vec<&str> = rest.split(':').collect();
            if parts.len() != 3 {
                return Err("download verify step wants verify:<app>:<version>:<day>".into());
            }
            let day = num(parts[2], "download day")?;
            let index = self
                .entries
                .iter()
                .position(|e| e.app == parts[0] && e.version == parts[1] && e.day == day)
                .ok_or_else(|| {
                    format!(
                        "no download {} {} day {day} recorded; refusing",
                        parts[0], parts[1]
                    )
                })?;
            let mut candidate = self.entries[index].clone();
            candidate.verified = true;
            candidate.validate()?;
            // Candidate book validated before committing, so a
            // book-level error leaves this book unchanged.
            let line = candidate.line();
            let mut candidate_book = self.clone();
            candidate_book.entries[index] = candidate;
            candidate_book.validate()?;
            *self = candidate_book;
            return Ok(vec![
                format!("Updated {line}."),
                "Recorded download history only: nothing was downloaded or deleted.".into(),
            ]);
        }
        // record_entry already validated the candidate book
        // before committing; no post-mutation validate here.
        let line = self.record_entry(spec)?;
        Ok(vec![
            format!("Recorded {line} in {:?}.", self.account),
            "Recorded download history only: nothing was downloaded or deleted.".into(),
        ])
    }
    pub fn ordered(&self) -> Vec<&DownloadRecord> {
        let mut v: Vec<&DownloadRecord> = self.entries.iter().collect();
        v.sort_by(|a, b| b.day.cmp(&a.day).then(a.app.cmp(&b.app)));
        v
    }
    pub fn findings(&self) -> Vec<String> {
        let mut lines = Vec::new();
        if self.entries.is_empty() {
            lines.push("empty: no downloads recorded".into());
        }
        let newest = self.entries.iter().map(|e| e.day).max().unwrap_or(0);
        for e in self.ordered() {
            if e.result == "completed" && !e.verified {
                lines.push(format!(
                    "unverified: {} {} completed without recorded verification",
                    e.app, e.version
                ));
            }
            if e.result == "failed" && newest.saturating_sub(e.day) <= 7 {
                lines.push(format!(
                    "recent-failure: {} {} failed on day {}",
                    e.app, e.version, e.day
                ));
            }
            if newest.saturating_sub(e.day) > self.retention_days {
                lines.push(format!(
                    "past-retention: {} {} day {} is over the {}-day retention",
                    e.app, e.version, e.day, self.retention_days
                ));
            }
            if e.size_mb >= 4096 {
                lines.push(format!(
                    "large: {} {} is {} MB",
                    e.app, e.version, e.size_mb
                ));
            }
        }
        if lines.is_empty() {
            lines.push(format!(
                "Download-history audit clean: {} record(s).",
                self.entries.len()
            ));
        }
        lines
    }
    pub fn plan(&self) -> Vec<String> {
        let completed: Vec<&DownloadRecord> = self
            .entries
            .iter()
            .filter(|e| e.result == "completed")
            .collect();
        let newest = self.entries.iter().map(|e| e.day).max().unwrap_or(0);
        let prunable: Vec<&DownloadRecord> = self
            .entries
            .iter()
            .filter(|e| newest.saturating_sub(e.day) > self.retention_days)
            .collect();
        let mut lines = vec![format!("Download-history plan for {:?}: {} completed, {} MB recorded, {} failed, {} cancelled.",
            self.account, completed.len(), completed.iter().fold(0u64, |acc, e| acc.saturating_add(e.size_mb)),
            self.entries.iter().filter(|e| e.result == "failed").count(),
            self.entries.iter().filter(|e| e.result == "cancelled").count())];
        for e in prunable {
            lines.push(format!("  prune candidate {}", e.line()));
        }
        lines.push("Plan only: nothing was downloaded or deleted.".into());
        lines
    }
    pub fn summary(&self) -> String {
        format!(
            "download history: {:?}, {} record(s), {} completed",
            self.account,
            self.entries.len(),
            self.entries
                .iter()
                .filter(|e| e.result == "completed")
                .count()
        )
    }
    pub fn lines(&self, max: usize) -> Vec<String> {
        let mut lines = vec![self.summary()];
        lines.extend(
            self.ordered()
                .iter()
                .take(max)
                .map(|e| format!("  {}", e.line())),
        );
        lines.extend(self.findings().into_iter().take(max));
        lines.extend(self.plan().into_iter().take(max));
        lines.push("Recorded download history only: nothing was downloaded or deleted.".into());
        lines
    }
    pub fn demo() -> DownloadHistoryBook {
        DownloadHistoryBook::parse_spec("local", "90", "crabby-notes|1.4.0|21000|48|completed|yes;crabby-media|2.0.1|21010|5120|completed|no;crabby-paint|1.1.0|21012|96|failed|no;crabby-clock|0.9.0|20800|12|completed|yes").expect("demo download_history book is valid")
    }
}

impl DownloadHistoryBook {
    pub fn encode(&self) -> String {
        let mut out = String::from("crabby-store-download-history v1\n");
        out.push_str(&format!(
            "book: {}\n",
            self.header_fields()
                .iter()
                .map(|f| esc(f))
                .collect::<Vec<_>>()
                .join("|")
        ));
        for entry in &self.entries {
            out.push_str(&format!("entry: {}\n", esc(&entry.spec())));
        }
        out
    }
    pub fn decode(text: &str) -> Result<DownloadHistoryBook, String> {
        // Refuse oversized input by name before scanning:
        // the file loader caps reads at the same bound,
        // and a direct decode of unbounded text must not
        // build (or quadratically re-scan) a huge book
        // only to refuse it in validate().
        if text.len() > MAX_BYTES {
            return Err("download_history file is too large".into());
        }
        let mut lines = text.lines();
        if lines.next() != Some("crabby-store-download-history v1") {
            return Err("download_history file has an unknown header".into());
        }
        let mut book: Option<DownloadHistoryBook> = None;
        for line in lines {
            if let Some(rest) = line.strip_prefix("book: ") {
                if book.is_some() {
                    return Err("download_history file repeats the book record".into());
                }
                let parts: Result<Vec<String>, String> = rest.split('|').map(unesc).collect();
                book = Some(DownloadHistoryBook::from_header(parts?)?);
            } else if let Some(rest) = line.strip_prefix("entry: ") {
                let book = book
                    .as_mut()
                    .ok_or("download_history entry before the book record")?;
                book.record_entry(&unesc(rest)?)?;
            } else {
                return Err(format!(
                    "download_history file has an unknown record {line:?}"
                ));
            }
        }
        let book = book.ok_or("download_history file has no book record")?;
        book.validate()?;
        Ok(book)
    }
}

pub const DOWNLOAD_HISTORY_FILE: &str = "download-history.txt";
pub fn download_history_path(dir: &Path) -> PathBuf {
    dir.join(DOWNLOAD_HISTORY_FILE)
}
pub fn load_download_history(dir: &Path) -> Result<Option<DownloadHistoryBook>, String> {
    let path = download_history_path(dir);
    let meta = match fs::symlink_metadata(&path) {
        Ok(meta) => meta,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("cannot read {}: {e}", path.display())),
    };
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(format!(
            "download_history {} is not a regular non-symlink file; refusing",
            path.display()
        ));
    }
    let file = crate::open_regular_nofollow(&path)
        .map_err(|e| format!("cannot read {}: {e}", path.display()))?;
    let mut buf = Vec::new();
    file.take(MAX_BYTES as u64 + 1)
        .read_to_end(&mut buf)
        .map_err(|e| format!("cannot read {}: {e}", path.display()))?;
    if buf.len() > MAX_BYTES {
        return Err(format!(
            "download_history file {} is too large",
            path.display()
        ));
    }
    let text = String::from_utf8(buf)
        .map_err(|_| format!("download_history file {} is not UTF-8", path.display()))?;
    DownloadHistoryBook::decode(&text).map(Some)
}
pub fn save_download_history(dir: &Path, book: &DownloadHistoryBook) -> Result<PathBuf, String> {
    book.validate()?;
    // Round-trip guard: validate() caps counts/fields, not
    // encoded length, and spec-encoded fields containing
    // '|' pass validate but fail decode. Never replace a
    // good file with one the loader would refuse.
    // Equality alone can be semantic (a version spelled
    // 1.2 vs 1.2.0), so also require the byte fixed
    // point, and write this checked `encoded` binding
    // exactly rather than re-encoding at write time.
    let encoded = book.encode();
    if encoded.len() > MAX_BYTES {
        return Err(format!(
            "encoded book is {} bytes, over the {MAX_BYTES}-byte load cap; refusing to save a file load would refuse",
            encoded.len()
        ));
    }
    match DownloadHistoryBook::decode(&encoded) {
        Ok(round_trip) if round_trip == *book && round_trip.encode() == encoded => {}
        Ok(_) => return Err("book does not round-trip; refusing to save".into()),
        Err(e) => return Err(format!("book is invalid; refusing to save: {e}")),
    }
    fs::create_dir_all(dir).map_err(|e| e.to_string())?;
    let path = download_history_path(dir);
    if let Ok(meta) = fs::symlink_metadata(&path) {
        if meta.file_type().is_symlink() || !meta.is_file() {
            return Err(format!(
                "download_history {} is not a regular non-symlink file; refusing to overwrite",
                path.display()
            ));
        }
    }
    use std::sync::atomic::{AtomicU64, Ordering};
    static SAVE_COUNTER: AtomicU64 = AtomicU64::new(0);
    let tmp = dir.join(format!(
        ".download_history.tmp-{}-{}",
        std::process::id(),
        SAVE_COUNTER.fetch_add(1, Ordering::Relaxed)
    ));
    {
        let mut options = fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut f = options.open(&tmp).map_err(|e| e.to_string())?;
        f.write_all(encoded.as_bytes()).map_err(|e| e.to_string())?;
        f.sync_all().map_err(|e| e.to_string())?;
    }
    match fs::rename(&tmp, &path) {
        Ok(()) => {
            #[cfg(unix)]
            if let Ok(d) = fs::File::open(dir) {
                let _ = d.sync_all();
            }
            Ok(path)
        }
        Err(e) => {
            let _ = fs::remove_file(&tmp);
            Err(e.to_string())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn demo_audit_plan_and_steps() {
        let mut book = DownloadHistoryBook::demo();
        let f = book.findings().join("\n");
        assert!(f.contains("unverified: crabby-media 2.0.1"), "{f}");
        assert!(f.contains("recent-failure: crabby-paint 1.1.0"), "{f}");
        assert!(f.contains("past-retention: crabby-clock 0.9.0"), "{f}");
        assert!(book
            .plan()
            .join("\n")
            .contains("prune candidate crabby-clock"));
        assert!(
            book.apply_record("result:crabby-notes:1.4.0:21000:failed")
                .is_err(),
            "completed is final"
        );
        book.apply_record("result:crabby-paint:1.1.0:21012:completed")
            .unwrap();
        book.apply_record("verify:crabby-media:2.0.1:21010")
            .unwrap();
        assert!(
            book.apply_record("crabby-notes|1.4.0|21000|48|completed|yes")
                .is_err(),
            "duplicate"
        );
    }
    #[test]
    fn plan_total_saturates_on_huge_recorded_sizes() {
        // Entries are public fields; a book built without
        // `validate` can hold sizes whose sum overflows u64.
        // The plan total must saturate, not panic or wrap.
        let rec = |app: &str| DownloadRecord {
            app: app.into(),
            version: "1.0.0".into(),
            day: 1,
            size_mb: u64::MAX,
            result: "completed".into(),
            verified: true,
        };
        let book = DownloadHistoryBook {
            account: "local".into(),
            retention_days: 365,
            entries: vec![rec("app-a"), rec("app-b")],
        };
        let plan = book.plan().join("\n");
        assert!(
            plan.contains(&format!("{} MB recorded", u64::MAX)),
            "{plan}"
        );
    }
    #[test]
    fn failed_record_and_steps_leave_book_unchanged() {
        // A book that is already invalid at book level
        // (retention 0): every mutating verb must error
        // without committing its change.
        let mut book = DownloadHistoryBook::demo();
        book.retention_days = 0;
        let before = book.clone();
        assert!(book
            .record_entry("crabby-new|1.0.0|21020|10|completed|yes")
            .is_err());
        assert_eq!(book, before, "record_entry committed on error");
        assert!(book
            .apply_record("crabby-new|1.0.0|21020|10|completed|yes")
            .is_err());
        assert_eq!(book, before, "apply_record committed on error");
        assert!(book
            .apply_record("result:crabby-paint:1.1.0:21012:completed")
            .is_err());
        assert_eq!(book, before, "result step committed on error");
        assert!(book
            .apply_record("verify:crabby-media:2.0.1:21010")
            .is_err());
        assert_eq!(book, before, "verify step committed on error");
        // A pre-existing duplicate likewise blocks a new record
        // without appending it.
        let mut book = DownloadHistoryBook::demo();
        book.entries.push(book.entries[0].clone());
        let before = book.clone();
        assert!(book
            .record_entry("crabby-new|1.0.0|21020|10|completed|yes")
            .is_err());
        assert_eq!(book, before);
        // And the valid path still commits.
        let mut book = DownloadHistoryBook::demo();
        book.record_entry("crabby-new|1.0.0|21020|10|completed|yes")
            .unwrap();
        assert!(book.entries.iter().any(|e| e.app == "crabby-new"));
    }

    #[test]
    fn bounds_refuse() {
        assert!(DownloadHistoryBook::parse_spec("L", "90", "a|1|1|0|completed|yes").is_err());
        assert!(DownloadHistoryBook::parse_spec("L", "90", "a|1|1|5|failed|yes").is_err());
        assert!(DownloadHistoryBook::parse_spec("L", "0", "").is_err());
    }

    #[test]
    fn encode_decode_corrupt_and_persistence_0600() {
        let book = DownloadHistoryBook::demo();
        assert_eq!(DownloadHistoryBook::decode(&book.encode()).unwrap(), book);
        assert!(DownloadHistoryBook::decode("nope\n").is_err());
        assert!(DownloadHistoryBook::decode(&format!("{}junk\n", book.encode())).is_err());
        assert!(DownloadHistoryBook::parse_spec("password=<redacted>", "", "").is_err());
        let dir =
            std::env::temp_dir().join(format!("crabby-download_history-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        assert_eq!(load_download_history(&dir).unwrap(), None);
        save_download_history(&dir, &book).unwrap();
        assert_eq!(load_download_history(&dir).unwrap(), Some(book.clone()));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                fs::metadata(download_history_path(&dir))
                    .unwrap()
                    .permissions()
                    .mode()
                    & 0o777,
                0o600
            );
            let target = dir.join("elsewhere.txt");
            fs::write(&target, book.encode()).unwrap();
            fs::remove_file(download_history_path(&dir)).unwrap();
            std::os::unix::fs::symlink(&target, download_history_path(&dir)).unwrap();
            assert!(load_download_history(&dir).is_err());
            assert!(save_download_history(&dir, &book).is_err());
        }
        let _ = fs::remove_dir_all(&dir);
    }
    #[test]
    fn chief1441_decode_refuses_oversized_input_by_name() {
        // One byte over the loader bound: refused by name
        // before any header/record scanning, however the
        // payload is framed.
        let over = "x".repeat(MAX_BYTES + 1);
        assert_eq!(
            DownloadHistoryBook::decode(&over).unwrap_err(),
            "download_history file is too large"
        );
        // Exactly at the bound is not a size refusal (it
        // still fails as malformed content).
        let at = "x".repeat(MAX_BYTES);
        assert_ne!(
            DownloadHistoryBook::decode(&at).unwrap_err(),
            "download_history file is too large"
        );
    }
    #[test]
    fn chief1441_validate_duplicate_entry_refuses() {
        let mut book = DownloadHistoryBook::demo();
        let dup = book.entries[0].clone();
        book.entries.push(dup);
        assert!(book.validate().unwrap_err().contains("recorded twice"));
    }
}
