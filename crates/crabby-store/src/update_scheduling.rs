//! Store update scheduling depth (Leap-45): recorded
//! per-app update windows with metered/battery rules and
//! an audit, over the existing Leap-4 schedule planner.
//! Shared by the detail dialog, the `--update-scheduling`
//! CLI and the `update_scheduling_list` / `_record`
//! agent verbs.
//!
//! Honest scope: recorded model only. Nothing is
//! downloaded or installed. Persistence is strict atomic
//! owner-only (0600); symlink / corrupt / oversized
//! files are refused and bounds refuse rather than clamp.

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

pub const METERED: [&str; 2] = ["allow", "block"];
pub const MODES: [&str; 3] = ["auto", "notify", "manual"];
pub const MAX_DAY: u64 = 1_000_000;

fn parse_window(text: &str) -> Result<(u64, u64), String> {
    let (start, end) = text
        .split_once('-')
        .ok_or_else(|| format!("update window {text:?} wants HH:MM-HH:MM; refusing"))?;
    let mins = |t: &str| -> Result<u64, String> {
        let (h, m) = t
            .split_once(':')
            .ok_or_else(|| format!("update window {text:?} wants HH:MM-HH:MM; refusing"))?;
        // HH:MM is exactly two digits each: "1:5" or "+01:05"
        // would persist verbatim as a second spelling.
        let two_digits = |v: &str| v.len() == 2 && v.bytes().all(|b| b.is_ascii_digit());
        if !two_digits(h) {
            return Err(format!("update window {text:?} has a bad hour; refusing"));
        }
        if !two_digits(m) {
            return Err(format!("update window {text:?} has a bad minute; refusing"));
        }
        let h: u64 = h
            .parse()
            .map_err(|_| format!("update window {text:?} has a bad hour; refusing"))?;
        let m: u64 = m
            .parse()
            .map_err(|_| format!("update window {text:?} has a bad minute; refusing"))?;
        if h > 23 || m > 59 {
            return Err(format!(
                "update window {text:?} is out of clock bounds; refusing"
            ));
        }
        Ok(h * 60 + m)
    };
    let (s, e) = (mins(start)?, mins(end)?);
    if s == e {
        return Err(format!("update window {text:?} is empty; refusing"));
    }
    Ok((s, e))
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UpdateSchedule {
    pub app: String,
    pub window: String,
    pub metered: String,
    pub battery_pct: u64,
    pub mode: String,
    pub next_day: u64,
}
impl UpdateSchedule {
    pub fn validate(&self) -> Result<(), String> {
        valid_text(&self.app, "update app", 120)?;
        parse_window(&self.window)?;
        one_of(&self.metered, &METERED, "update metered rule")?;
        bounded(self.battery_pct, 100, "update battery percent")?;
        one_of(&self.mode, &MODES, "update mode")?;
        bounded(self.next_day, MAX_DAY, "update next day")?;
        if self.mode == "manual" && self.next_day != 0 {
            return Err(format!(
                "app {:?} is manual but carries next day {}; refusing",
                self.app, self.next_day
            ));
        }
        if self.mode != "manual" && self.next_day == 0 {
            return Err(format!(
                "app {:?} is {} with no next day; refusing",
                self.app, self.mode
            ));
        }
        Ok(())
    }
    /// Spec: `app|window|metered|battery-pct|mode|next-day`.
    pub fn parse_spec(spec: &str) -> Result<UpdateSchedule, String> {
        let parts: Vec<&str> = spec.split('|').collect();
        if parts.len() != 6 {
            return Err(format!(
                "update schedule spec {spec:?} wants app|window|metered|battery-pct|mode|next-day"
            ));
        }
        let entry = UpdateSchedule {
            app: parts[0].into(),
            window: parts[1].into(),
            metered: parts[2].into(),
            battery_pct: num(parts[3], "update battery-pct")?,
            mode: parts[4].into(),
            next_day: num(parts[5], "update next-day")?,
        };
        entry.validate()?;
        Ok(entry)
    }
    pub fn spec(&self) -> String {
        format!(
            "{}|{}|{}|{}|{}|{}",
            self.app, self.window, self.metered, self.battery_pct, self.mode, self.next_day
        )
    }
    pub fn line(&self) -> String {
        format!(
            "{} window {} metered {} battery>={}% mode {} next day {}",
            self.app, self.window, self.metered, self.battery_pct, self.mode, self.next_day
        )
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UpdateSchedulingBook {
    pub owner: String,
    pub as_of_day: u64,
    pub entries: Vec<UpdateSchedule>,
}
impl Default for UpdateSchedulingBook {
    fn default() -> Self {
        UpdateSchedulingBook {
            owner: "store".into(),
            as_of_day: 0,
            entries: Vec::new(),
        }
    }
}
impl UpdateSchedulingBook {
    pub fn validate(&self) -> Result<(), String> {
        valid_text(&self.owner, "update scheduling owner", 120)?;
        bounded(self.as_of_day, MAX_DAY, "update scheduling as-of day")?;
        if self.entries.len() > MAX_ENTRIES {
            return Err(format!("already {MAX_ENTRIES} update schedules; refusing"));
        }
        let mut seen: std::collections::HashSet<&str> = std::collections::HashSet::new();
        for e in &self.entries {
            e.validate()?;
            if !seen.insert(e.app.as_str()) {
                return Err(format!(
                    "update schedule for {:?} is recorded twice; refusing duplicate",
                    e.app
                ));
            }
        }
        Ok(())
    }
    fn header_fields(&self) -> Vec<String> {
        vec![self.owner.clone(), self.as_of_day.to_string()]
    }
    fn from_header(parts: Vec<String>) -> Result<UpdateSchedulingBook, String> {
        if parts.len() != 2 {
            return Err("update scheduling book record is malformed".into());
        }
        Ok(UpdateSchedulingBook {
            owner: parts[0].clone(),
            as_of_day: num(&parts[1], "update scheduling as-of day")?,
            entries: Vec::new(),
        })
    }
    pub fn record_entry(&mut self, spec: &str) -> Result<String, String> {
        let entry = UpdateSchedule::parse_spec(spec)?;
        if self.entries.len() >= MAX_ENTRIES {
            return Err(format!("already {MAX_ENTRIES} update schedules; refusing"));
        }
        if self.entries.iter().any(|e| e.app == entry.app) {
            return Err(format!(
                "update schedule for {:?} already recorded; refusing duplicate",
                entry.app
            ));
        }
        let line = entry.line();
        self.entries.push(entry);
        Ok(line)
    }
    /// Header: as-of day number.
    pub fn parse_spec(
        owner: &str,
        header: &str,
        entries: &str,
    ) -> Result<UpdateSchedulingBook, String> {
        let mut book = UpdateSchedulingBook {
            owner: owner.into(),
            ..Default::default()
        };
        if !header.is_empty() {
            book.as_of_day = num(header, "update scheduling as-of day")?;
        }
        if !entries.is_empty() {
            for part in entries.split(';') {
                book.record_entry(part)?;
            }
        }
        book.validate()?;
        Ok(book)
    }
    /// Record one schedule, or `reschedule:<app>:<day>`,
    /// `mode:<app>:<mode>`, `window:<app>:<window>`.
    pub fn apply_record(&mut self, spec: &str) -> Result<Vec<String>, String> {
        for (prefix, what) in [
            ("reschedule:", "reschedule"),
            ("mode:", "mode"),
            ("window:", "window"),
        ] {
            if let Some(rest) = spec.strip_prefix(prefix) {
                let (app, value) = rest
                    .rsplit_once(':')
                    .ok_or_else(|| format!("update {what} step wants {prefix}<app>:<value>"))?;
                // Window values contain ':' themselves; split app at first ':' for window.
                let (app, value) = if what == "window" {
                    rest.split_once(':')
                        .ok_or("update window step wants window:<app>:<HH:MM-HH:MM>")?
                } else {
                    (app, value)
                };
                let entry = self
                    .entries
                    .iter_mut()
                    .find(|e| e.app == app)
                    .ok_or_else(|| format!("no update schedule for {app:?} recorded; refusing"))?;
                let mut candidate = entry.clone();
                match what {
                    "reschedule" => {
                        let day = num(value, "update next-day")?;
                        if day < self.as_of_day {
                            return Err(format!(
                                "app {app:?} rescheduled to day {day} before as-of {}; refusing",
                                self.as_of_day
                            ));
                        }
                        if candidate.mode == "manual" {
                            return Err(format!(
                                "app {app:?} is manual and cannot be rescheduled; refusing"
                            ));
                        }
                        candidate.next_day = day;
                    }
                    "mode" => {
                        candidate.mode = value.into();
                        if candidate.mode == "manual" {
                            candidate.next_day = 0;
                        }
                        if candidate.mode != "manual" && candidate.next_day == 0 {
                            candidate.next_day = self.as_of_day.max(1);
                        }
                    }
                    _ => candidate.window = value.into(),
                }
                candidate.validate()?;
                *entry = candidate;
                let line = entry.line();
                self.validate()?;
                return Ok(vec![
                    format!("Updated {line} for {:?}.", self.owner),
                    "Recorded model only: nothing was downloaded or installed.".into(),
                ]);
            }
        }
        let line = self.record_entry(spec)?;
        self.validate()?;
        Ok(vec![
            format!("Recorded {line} for {:?}.", self.owner),
            "Recorded model only: nothing was downloaded or installed.".into(),
        ])
    }
    pub fn findings(&self) -> Vec<String> {
        let mut lines = Vec::new();
        if self.entries.is_empty() {
            lines.push("empty: no per-app update schedules recorded".into());
        }
        for e in &self.entries {
            // Directly constructed malformed window: report,
            // never panic this read path.
            let Ok((start, end)) = parse_window(&e.window) else {
                lines.push(format!(
                    "invalid-window: {} window {:?} does not parse",
                    e.app, e.window
                ));
                continue;
            };
            if end < start {
                lines.push(format!(
                    "overnight-window: {} updates {} across midnight",
                    e.app, e.window
                ));
            }
            if e.mode == "auto" && e.metered == "allow" {
                lines.push(format!(
                    "metered-auto: {} auto-updates on metered connections",
                    e.app
                ));
            }
            if e.mode == "auto" && e.battery_pct == 0 {
                lines.push(format!(
                    "no-battery-floor: {} auto-updates at any battery level",
                    e.app
                ));
            }
            if e.mode != "manual" && e.next_day < self.as_of_day {
                lines.push(format!(
                    "overdue: {} was due day {} (as of {})",
                    e.app, e.next_day, self.as_of_day
                ));
            }
            if e.mode == "manual" {
                lines.push(format!(
                    "manual-only: {} never updates automatically",
                    e.app
                ));
            }
        }
        if lines.is_empty() {
            lines.push(format!(
                "Update scheduling audit clean: {} schedule(s) as of day {}.",
                self.entries.len(),
                self.as_of_day
            ));
        }
        lines
    }
    pub fn plan(&self) -> Vec<String> {
        let mut due: Vec<&UpdateSchedule> =
            self.entries.iter().filter(|e| e.mode != "manual").collect();
        due.sort_by(|a, b| a.next_day.cmp(&b.next_day).then(a.window.cmp(&b.window)));
        let mut lines = vec![format!(
            "Update schedule plan for {:?} as of day {} (due first):",
            self.owner, self.as_of_day
        )];
        for e in due {
            lines.push(format!("  {}", e.line()));
        }
        lines.push("Plan only: nothing was downloaded or installed.".into());
        lines
    }
    pub fn summary(&self) -> String {
        format!(
            "update scheduling: {:?}, {} schedule(s), as of day {}",
            self.owner,
            self.entries.len(),
            self.as_of_day
        )
    }
    pub fn lines(&self, max: usize) -> Vec<String> {
        let mut lines = vec![self.summary()];
        lines.extend(
            self.entries
                .iter()
                .take(max)
                .map(|e| format!("  {}", e.line())),
        );
        lines.extend(self.findings().into_iter().take(max));
        lines.extend(self.plan().into_iter().take(max));
        lines.push("Recorded model only: nothing was downloaded or installed.".into());
        lines
    }
    pub fn demo() -> UpdateSchedulingBook {
        UpdateSchedulingBook::parse_spec("store", "21010",
            "crabby-office|02:00-04:00|block|50|auto|21011;crabby-media|23:00-01:00|allow|0|auto|21009;crabby-paint|09:00-10:00|block|30|manual|0")
            .expect("demo update scheduling book is valid")
    }
}

impl UpdateSchedulingBook {
    pub fn encode(&self) -> String {
        let mut out = String::from("crabby-store-update-scheduling v1\n");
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
    pub fn decode(text: &str) -> Result<UpdateSchedulingBook, String> {
        // Refuse oversized input by name before scanning:
        // the file loader caps reads at the same bound,
        // and a direct decode of unbounded text must not
        // build (or quadratically re-scan) a huge book
        // only to refuse it in validate().
        if text.len() > MAX_BYTES {
            return Err("update_scheduling file is too large".into());
        }
        let mut lines = text.lines();
        if lines.next() != Some("crabby-store-update-scheduling v1") {
            return Err("update_scheduling file has an unknown header".into());
        }
        let mut book: Option<UpdateSchedulingBook> = None;
        for line in lines {
            if let Some(rest) = line.strip_prefix("book: ") {
                if book.is_some() {
                    return Err("update_scheduling file repeats the book record".into());
                }
                let parts: Result<Vec<String>, String> = rest.split('|').map(unesc).collect();
                book = Some(UpdateSchedulingBook::from_header(parts?)?);
            } else if let Some(rest) = line.strip_prefix("entry: ") {
                let book = book
                    .as_mut()
                    .ok_or("update_scheduling entry before the book record")?;
                book.record_entry(&unesc(rest)?)?;
            } else {
                return Err(format!(
                    "update_scheduling file has an unknown record {line:?}"
                ));
            }
        }
        let book = book.ok_or("update_scheduling file has no book record")?;
        book.validate()?;
        Ok(book)
    }
}

pub const UPDATE_SCHEDULING_FILE: &str = "update-scheduling.txt";
pub fn update_scheduling_path(dir: &Path) -> PathBuf {
    dir.join(UPDATE_SCHEDULING_FILE)
}
pub fn load_update_scheduling(dir: &Path) -> Result<Option<UpdateSchedulingBook>, String> {
    let path = update_scheduling_path(dir);
    let meta = match fs::symlink_metadata(&path) {
        Ok(meta) => meta,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("cannot read {}: {e}", path.display())),
    };
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(format!(
            "update_scheduling {} is not a regular non-symlink file; refusing",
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
            "update_scheduling file {} is too large",
            path.display()
        ));
    }
    let text = String::from_utf8(buf)
        .map_err(|_| format!("update_scheduling file {} is not UTF-8", path.display()))?;
    UpdateSchedulingBook::decode(&text).map(Some)
}
pub fn save_update_scheduling(dir: &Path, book: &UpdateSchedulingBook) -> Result<PathBuf, String> {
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
    match UpdateSchedulingBook::decode(&encoded) {
        Ok(round_trip) if round_trip == *book && round_trip.encode() == encoded => {}
        Ok(_) => return Err("book does not round-trip; refusing to save".into()),
        Err(e) => return Err(format!("book is invalid; refusing to save: {e}")),
    }
    fs::create_dir_all(dir).map_err(|e| e.to_string())?;
    let path = update_scheduling_path(dir);
    if let Ok(meta) = fs::symlink_metadata(&path) {
        if meta.file_type().is_symlink() || !meta.is_file() {
            return Err(format!(
                "update_scheduling {} is not a regular non-symlink file; refusing to overwrite",
                path.display()
            ));
        }
    }
    use std::sync::atomic::{AtomicU64, Ordering};
    static SAVE_COUNTER: AtomicU64 = AtomicU64::new(0);
    let tmp = dir.join(format!(
        ".update_scheduling.tmp-{}-{}",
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
        let mut book = UpdateSchedulingBook::demo();
        let f = book.findings().join("\n");
        assert!(f.contains("overnight-window: crabby-media"), "{f}");
        assert!(f.contains("metered-auto: crabby-media"), "{f}");
        assert!(f.contains("no-battery-floor: crabby-media"), "{f}");
        assert!(f.contains("overdue: crabby-media"), "{f}");
        assert!(f.contains("manual-only: crabby-paint"), "{f}");
        book.apply_record("reschedule:crabby-media:21012").unwrap();
        assert!(
            book.apply_record("reschedule:crabby-media:21001").is_err(),
            "past"
        );
        assert!(
            book.apply_record("reschedule:crabby-paint:21012").is_err(),
            "manual"
        );
        book.apply_record("window:crabby-office:03:00-05:00")
            .unwrap();
        book.apply_record("mode:crabby-paint:notify").unwrap();
        assert!(
            book.apply_record("crabby-office|02:00-04:00|block|50|auto|21011")
                .is_err(),
            "duplicate"
        );
    }
    #[test]
    fn bounds_refuse() {
        assert!(
            UpdateSchedulingBook::parse_spec("S", "1", "a|25:00-26:00|block|50|auto|2").is_err()
        );
        assert!(
            UpdateSchedulingBook::parse_spec("S", "1", "a|02:00-02:00|block|50|auto|2").is_err()
        );
        assert!(
            UpdateSchedulingBook::parse_spec("S", "1", "a|02:00-04:00|block|101|auto|2").is_err()
        );
        assert!(
            UpdateSchedulingBook::parse_spec("S", "1", "a|02:00-04:00|block|50|manual|2").is_err()
        );
    }

    #[test]
    fn encode_decode_corrupt_and_persistence_0600() {
        let book = UpdateSchedulingBook::demo();
        assert_eq!(UpdateSchedulingBook::decode(&book.encode()).unwrap(), book);
        assert!(UpdateSchedulingBook::decode("nope\n").is_err());
        assert!(UpdateSchedulingBook::decode(&format!("{}junk\n", book.encode())).is_err());
        assert!(UpdateSchedulingBook::parse_spec("password=<redacted>", "", "").is_err());
        let dir =
            std::env::temp_dir().join(format!("crabby-update_scheduling-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        assert_eq!(load_update_scheduling(&dir).unwrap(), None);
        save_update_scheduling(&dir, &book).unwrap();
        assert_eq!(load_update_scheduling(&dir).unwrap(), Some(book.clone()));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                fs::metadata(update_scheduling_path(&dir))
                    .unwrap()
                    .permissions()
                    .mode()
                    & 0o777,
                0o600
            );
            let target = dir.join("elsewhere.txt");
            fs::write(&target, book.encode()).unwrap();
            fs::remove_file(update_scheduling_path(&dir)).unwrap();
            std::os::unix::fs::symlink(&target, update_scheduling_path(&dir)).unwrap();
            assert!(load_update_scheduling(&dir).is_err());
            assert!(save_update_scheduling(&dir, &book).is_err());
        }
        let _ = fs::remove_dir_all(&dir);
    }
    #[test]
    fn chief1441_decode_refuses_oversized_input_by_name() {
        let over = "x".repeat(MAX_BYTES + 1);
        assert_eq!(
            UpdateSchedulingBook::decode(&over).unwrap_err(),
            "update_scheduling file is too large"
        );
        let at = "x".repeat(MAX_BYTES);
        assert_ne!(
            UpdateSchedulingBook::decode(&at).unwrap_err(),
            "update_scheduling file is too large"
        );
    }
    #[test]
    fn chief1111_findings_invalid_window_no_panic() {
        let mut book = UpdateSchedulingBook::demo();
        book.entries[0].window = "not-a-window".into();
        let findings = book.findings();
        assert!(
            findings.iter().any(|f| f.starts_with("invalid-window:")),
            "{findings:?}"
        );
    }

    #[test]
    fn chief1441_validate_duplicate_entry_refuses() {
        let mut book = UpdateSchedulingBook::demo();
        let dup = book.entries[0].clone();
        book.entries.push(dup);
        assert!(book.validate().unwrap_err().contains("recorded twice"));
    }
}
