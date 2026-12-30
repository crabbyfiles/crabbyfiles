//! Slides transitions (Leap-44): recorded per-slide
//! transition kind/duration with on-click or timed
//! advance, sound and loop flags, a coverage/timing
//! audit and a show-timing plan, shared by the Slides
//! panel, the `--slide-transitions` CLI and the
//! `slide_transitions` / `_record` agent verbs.
//!
//! Honest scope: recorded model only. Nothing is played or exported; the plan totals the recorded timings.
//! Persistence is strict atomic owner-only (0600);
//! symlink / corrupt / oversized files are refused and
//! bounds refuse rather than clamp.

use std::collections::HashSet;
use std::fs;
use std::io::{Read as _, Write as _};
use std::path::{Path, PathBuf};

pub const MAX_BYTES: usize = 256 * 1024;
pub const MAX_ENTRIES: usize = 500;

fn valid_text(text: &str, what: &str, max: usize) -> Result<(), String> {
    foundation::text::valid_record_text(text, what, max)
}
#[allow(dead_code)]
fn num(text: &str, what: &str) -> Result<u64, String> {
    foundation::text::parse_u64_field(text, what)
}
fn esc(text: &str) -> String {
    foundation::text::escape_pipe_field(text)
}
fn unesc(text: &str) -> Result<String, String> {
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len() {
                return Err("bad escape at end of file".into());
            }
            let hex = std::str::from_utf8(&bytes[i + 1..i + 3])
                .map_err(|_| "bad escape in file".to_string())?;
            out.push(
                u8::from_str_radix(hex, 16).map_err(|_| format!("bad escape %{hex} in file"))?,
            );
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).map_err(|_| "file is not UTF-8".to_string())
}
#[allow(dead_code)]
fn one_of(value: &str, allowed: &[&str], what: &str) -> Result<(), String> {
    foundation::text::one_of_field(value, allowed, what)
}

pub const KINDS: [&str; 7] = ["none", "fade", "push", "wipe", "zoom", "morph", "cut"];
pub const ADVANCES: [&str; 2] = ["on-click", "after"];
pub const SOUNDS: [&str; 3] = ["none", "click", "chime"];
pub const MAX_SLIDE: u64 = 10_000;
pub const MAX_MS: u64 = 600_000;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SlideTransition {
    pub slide: u64,
    pub kind: String,
    pub duration_ms: u64,
    pub advance: String,
    pub advance_ms: u64,
    pub sound: String,
    pub looping: String,
}
impl SlideTransition {
    pub fn validate(&self) -> Result<(), String> {
        if self.slide == 0 || self.slide > MAX_SLIDE {
            return Err(format!(
                "transition slide {} wants 1..={MAX_SLIDE}; refusing",
                self.slide
            ));
        }
        one_of(&self.kind, &KINDS, "transition kind")?;
        one_of(&self.advance, &ADVANCES, "transition advance")?;
        one_of(&self.sound, &SOUNDS, "transition sound")?;
        one_of(&self.looping, &["yes", "no"], "transition loop")?;
        if self.duration_ms > MAX_MS || self.advance_ms > MAX_MS {
            return Err("transition timing over 600000 ms; refusing".into());
        }
        if (self.kind == "none" || self.kind == "cut") && self.duration_ms != 0 {
            return Err(format!(
                "transition {} on slide {} must have 0 ms duration; refusing",
                self.kind, self.slide
            ));
        }
        if self.kind != "none" && self.kind != "cut" && self.duration_ms == 0 {
            return Err(format!(
                "transition {} on slide {} needs a positive duration; refusing",
                self.kind, self.slide
            ));
        }
        if self.advance == "after" && self.advance_ms == 0 {
            return Err(format!(
                "transition on slide {} advances after 0 ms; refusing",
                self.slide
            ));
        }
        if self.advance == "on-click" && self.advance_ms != 0 {
            return Err(format!(
                "transition on slide {} is on-click but carries {} ms; refusing",
                self.slide, self.advance_ms
            ));
        }
        if self.looping == "yes" && self.sound == "none" {
            return Err(format!(
                "transition on slide {} loops silence; refusing",
                self.slide
            ));
        }
        Ok(())
    }
    /// Spec: `slide|kind|duration-ms|advance|advance-ms|sound|loop`.
    pub fn parse_spec(spec: &str) -> Result<SlideTransition, String> {
        let parts: Vec<&str> = spec.split('|').collect();
        if parts.len() != 7 {
            return Err(format!(
                "slide transition spec {spec:?} wants slide|kind|duration-ms|advance|advance-ms|sound|loop"
            ));
        }
        let entry = SlideTransition {
            slide: num(parts[0], "slide transition slide")?,
            kind: parts[1].trim().into(),
            duration_ms: num(parts[2], "slide transition duration-ms")?,
            advance: parts[3].trim().into(),
            advance_ms: num(parts[4], "slide transition advance-ms")?,
            sound: parts[5].trim().into(),
            looping: parts[6].trim().into(),
        };
        entry.validate()?;
        Ok(entry)
    }
    pub fn spec(&self) -> String {
        format!(
            "{}|{}|{}|{}|{}|{}|{}",
            self.slide,
            self.kind,
            self.duration_ms,
            self.advance,
            self.advance_ms,
            self.sound,
            self.looping
        )
    }
    pub fn line(&self) -> String {
        format!(
            "slide {} {} {} ms, advance {} {} ms, sound {}, loop {}",
            self.slide,
            self.kind,
            self.duration_ms,
            self.advance,
            self.advance_ms,
            self.sound,
            self.looping
        )
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SlideTransitionsBook {
    pub deck: String,
    pub slide_count: u64,
    pub entries: Vec<SlideTransition>,
}
impl Default for SlideTransitionsBook {
    fn default() -> Self {
        SlideTransitionsBook {
            deck: "deck".into(),
            slide_count: 1,
            entries: Vec::new(),
        }
    }
}
impl SlideTransitionsBook {
    pub fn validate(&self) -> Result<(), String> {
        valid_text(&self.deck, "slide transition deck", 120)?;
        if self.slide_count == 0 || self.slide_count > MAX_SLIDE {
            return Err(format!(
                "transition slide count {} wants 1..={MAX_SLIDE}; refusing",
                self.slide_count
            ));
        }
        if self.entries.len() > MAX_ENTRIES {
            return Err(format!("already {MAX_ENTRIES} transitions; refusing"));
        }
        let mut seen_slides: HashSet<u64> = HashSet::new();
        for entry in &self.entries {
            entry.validate()?;
            if !seen_slides.insert(entry.slide) {
                return Err(format!(
                    "transition for slide {} is recorded twice; refusing duplicate",
                    entry.slide
                ));
            }
        }
        Ok(())
    }
    fn header_fields(&self) -> Vec<String> {
        vec![self.deck.clone(), self.slide_count.to_string()]
    }
    fn from_header(parts: Vec<String>) -> Result<SlideTransitionsBook, String> {
        if parts.len() != 2 {
            return Err("slide transition book record is malformed".into());
        }
        Ok(SlideTransitionsBook {
            deck: parts[0].clone(),
            slide_count: num(&parts[1], "slide transition slide-count")?,
            entries: Vec::new(),
        })
    }
    pub fn record_entry(&mut self, spec: &str) -> Result<String, String> {
        // Clone-and-commit: a directly-constructed
        // invalid/credential-bearing book refuses
        // whole-book validation and stays unchanged.
        let mut candidate = self.clone();
        let out = candidate.record_entry_candidate(spec)?;
        candidate.validate()?;
        *self = candidate;
        Ok(out)
    }

    fn record_entry_candidate(&mut self, spec: &str) -> Result<String, String> {
        let entry = SlideTransition::parse_spec(spec)?;
        if self.entries.len() >= MAX_ENTRIES {
            return Err(format!("already {MAX_ENTRIES} transitions; refusing"));
        }
        if self.entries.iter().any(|e| e.slide == entry.slide) {
            return Err(format!(
                "transition for slide {} already recorded; refusing duplicate",
                entry.slide
            ));
        }
        let line = entry.line();
        self.entries.push(entry);
        Ok(line)
    }
    /// Entries: `slide|kind|duration-ms|advance|advance-ms|sound|loop;...`.
    pub fn parse_spec(
        owner: &str,
        header: &str,
        entries: &str,
    ) -> Result<SlideTransitionsBook, String> {
        let mut book = SlideTransitionsBook {
            deck: owner.trim().into(),
            ..SlideTransitionsBook::default()
        };
        if !header.trim().is_empty() {
            book.slide_count = num(header, "transition slide count")?;
        }
        for part in entries.split(';').filter(|p| !p.trim().is_empty()) {
            book.record_entry_candidate(part.trim())?;
        }
        book.validate()?;
        Ok(book)
    }
    /// Record one entry, or a named step (see module docs).
    pub fn apply_record(&mut self, spec: &str) -> Result<Vec<String>, String> {
        // Transactional: run on a candidate clone and swap
        // in only on success, so a record or step refused by
        // book-level validation leaves the book unchanged
        // instead of sticking the pushed/updated entry.
        let mut candidate = self.clone();
        let lines = candidate.apply_record_candidate(spec)?;
        candidate.validate()?;
        *self = candidate;
        Ok(lines)
    }
    fn apply_record_candidate(&mut self, spec: &str) -> Result<Vec<String>, String> {
        let spec = spec.trim();
        if let Some(rest) = spec.strip_prefix("retime:") {
            let parts: Vec<&str> = rest.split(':').collect();
            if parts.len() != 2 {
                return Err("transition retime wants retime:<slide>:<duration-ms>".into());
            }
            let slide = num(parts[0], "transition slide")?;
            let duration_ms = num(parts[1], "transition duration-ms")?;
            let entry = self
                .entries
                .iter_mut()
                .find(|e| e.slide == slide)
                .ok_or_else(|| format!("no transition recorded for slide {slide}; refusing"))?;
            let mut candidate = entry.clone();
            candidate.duration_ms = duration_ms;
            candidate.validate()?;
            *entry = candidate;
            let line = entry.line();
            self.validate()?;
            return Ok(vec![
                format!("Retimed {line} in deck {:?}.", self.deck),
                "Recorded editor model only: nothing was played or exported.".into(),
            ]);
        }
        if let Some(rest) = spec.strip_prefix("advance:") {
            let parts: Vec<&str> = rest.split(':').collect();
            if parts.len() != 3 {
                return Err(
                    "transition advance wants advance:<slide>:<on-click|after>:<ms>".into(),
                );
            }
            let slide = num(parts[0], "transition slide")?;
            let advance_ms = num(parts[2], "transition advance-ms")?;
            let entry = self
                .entries
                .iter_mut()
                .find(|e| e.slide == slide)
                .ok_or_else(|| format!("no transition recorded for slide {slide}; refusing"))?;
            let mut candidate = entry.clone();
            candidate.advance = parts[1].trim().into();
            candidate.advance_ms = advance_ms;
            candidate.validate()?;
            *entry = candidate;
            let line = entry.line();
            self.validate()?;
            return Ok(vec![
                format!("Advance set: {line} in deck {:?}.", self.deck),
                "Recorded editor model only: nothing was played or exported.".into(),
            ]);
        }
        let line = self.record_entry_candidate(spec)?;
        self.validate()?;
        Ok(vec![
            format!("Recorded {line} in deck {:?}.", self.deck),
            "Recorded editor model only: nothing was played or exported.".into(),
        ])
    }
    pub fn ordered(&self) -> Vec<&SlideTransition> {
        let mut entries: Vec<&SlideTransition> = self.entries.iter().collect();
        entries.sort_by_key(|e| e.slide);
        entries
    }
    /// Coverage/timing audit: beyond-deck, slides with no
    /// recorded transition, long effects, timed advances
    /// that fire before the transition ends, looping sound.
    pub fn findings(&self) -> Vec<String> {
        let mut lines = Vec::new();
        if self.entries.is_empty() {
            lines.push("empty: no slide transitions recorded".into());
        }
        for e in self.ordered() {
            if e.slide > self.slide_count {
                lines.push(format!(
                    "beyond-deck: transition on slide {} of a {}-slide deck",
                    e.slide, self.slide_count
                ));
            }
            if e.duration_ms > 5_000 {
                lines.push(format!(
                    "long-transition: slide {} {} runs {} ms",
                    e.slide, e.kind, e.duration_ms
                ));
            }
            if e.advance == "after" && e.advance_ms < e.duration_ms {
                lines.push(format!(
                    "advance-overlap: slide {} advances after {} ms but its {} runs {} ms",
                    e.slide, e.advance_ms, e.kind, e.duration_ms
                ));
            }
            if e.looping == "yes" {
                lines.push(format!(
                    "looping-sound: slide {} loops {} until the next slide",
                    e.slide, e.sound
                ));
            }
        }
        // Present-slide set built once: probing every entry
        // per slide was slide_count x entries (10k x 500 at
        // the caps) when few slides were missing. The first
        // 12 missing slides, ascending, are unchanged.
        let present: HashSet<u64> = self.entries.iter().map(|e| e.slide).collect();
        let missing: Vec<String> = (1..=self.slide_count)
            .filter(|s| !present.contains(s))
            .take(12)
            .map(|s| s.to_string())
            .collect();
        if !missing.is_empty() {
            lines.push(format!(
                "missing-transition: slide(s) {} have no recorded transition",
                missing.join(", ")
            ));
        }
        if lines.is_empty() {
            lines.push(format!(
                "Transition audit clean: {} transition(s) over {} slide(s).",
                self.entries.len(),
                self.slide_count
            ));
        }
        lines
    }
    /// Show-timing plan: per-slide recorded dwell plus the
    /// timed-advance total. A plan, never a playback.
    pub fn plan(&self) -> Vec<String> {
        let mut lines = vec![format!(
            "Show-timing plan for deck {:?} ({} slide(s)):",
            self.deck, self.slide_count
        )];
        let mut timed_total = 0u64;
        let mut timed_slides = 0u64;
        for e in self.ordered() {
            if e.advance == "after" {
                timed_total += e.advance_ms;
                timed_slides += 1;
            }
            lines.push(format!("  {}", e.line()));
        }
        lines.push(format!(
            "Plan only: {timed_slides} timed slide(s) dwell {timed_total} ms in total; on-click slides wait for the presenter. Nothing was played or exported."
        ));
        lines
    }
    pub fn summary(&self) -> String {
        format!(
            "slide transitions: {:?}, {} slide(s), {} transition(s)",
            self.deck,
            self.slide_count,
            self.entries.len()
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
        lines.push("Recorded editor model only: nothing was played or exported.".into());
        lines
    }
    pub fn demo() -> SlideTransitionsBook {
        SlideTransitionsBook::parse_spec("Q1 Review", "4", "1|fade|600|on-click|0|none|no;2|push|800|after|5000|click|no;4|morph|9000|after|4000|chime|yes")
            .expect("demo slide transition book is valid")
    }
}

impl SlideTransitionsBook {
    pub fn encode(&self) -> String {
        let mut out = String::from("crabby-office-slide-transitions v1\n");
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
    pub fn decode(text: &str) -> Result<SlideTransitionsBook, String> {
        // Refuse oversized input by name before scanning:
        // the file loader caps reads at the same bound,
        // and a direct decode of unbounded text must not
        // build (or quadratically re-scan) a huge book
        // only to refuse it in validate().
        if text.len() > MAX_BYTES {
            return Err("slide-transitions file is too large".into());
        }
        let mut lines = text.lines();
        if lines.next() != Some("crabby-office-slide-transitions v1") {
            return Err("slide transition file has an unknown header".into());
        }
        let mut book: Option<SlideTransitionsBook> = None;
        for line in lines {
            if let Some(rest) = line.strip_prefix("book: ") {
                if book.is_some() {
                    return Err("slide transition file repeats the book record".into());
                }
                let parts: Result<Vec<String>, String> = rest.split('|').map(unesc).collect();
                book = Some(SlideTransitionsBook::from_header(parts?)?);
            } else if let Some(rest) = line.strip_prefix("entry: ") {
                let book = book
                    .as_mut()
                    .ok_or("slide transition entry before the book record")?;
                book.record_entry_candidate(&unesc(rest)?)?;
            } else {
                return Err(format!(
                    "slide transition file has an unknown record {line:?}"
                ));
            }
        }
        let book = book.ok_or("slide transition file has no book record")?;
        book.validate()?;
        Ok(book)
    }
}

pub const SLIDE_TRANSITIONS_FILE: &str = "slide-transitions.txt";
pub fn slide_transitions_path(dir: &Path) -> PathBuf {
    dir.join(SLIDE_TRANSITIONS_FILE)
}
pub fn load_slide_transitions(dir: &Path) -> Result<Option<SlideTransitionsBook>, String> {
    let path = slide_transitions_path(dir);
    let meta = match fs::symlink_metadata(&path) {
        Ok(meta) => meta,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("cannot read {}: {e}", path.display())),
    };
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(format!(
            "slide transition {} is not a regular non-symlink file; refusing",
            path.display()
        ));
    }
    let file = crate::open_regular_no_follow(&path)
        .map_err(|e| format!("cannot read {}: {e}", path.display()))?;
    let mut buf = Vec::new();
    file.take(MAX_BYTES as u64 + 1)
        .read_to_end(&mut buf)
        .map_err(|e| format!("cannot read {}: {e}", path.display()))?;
    if buf.len() > MAX_BYTES {
        return Err(format!(
            "slide transition file {} is too large",
            path.display()
        ));
    }
    let text = String::from_utf8(buf)
        .map_err(|_| format!("slide transition file {} is not UTF-8", path.display()))?;
    SlideTransitionsBook::decode(&text).map(Some)
}
pub fn save_slide_transitions(dir: &Path, book: &SlideTransitionsBook) -> Result<PathBuf, String> {
    book.validate()?;
    fs::create_dir_all(dir).map_err(|e| e.to_string())?;
    let path = slide_transitions_path(dir);
    if let Ok(meta) = fs::symlink_metadata(&path) {
        if meta.file_type().is_symlink() || !meta.is_file() {
            return Err(format!(
                "slide transition {} is not a regular non-symlink file; refusing to overwrite",
                path.display()
            ));
        }
    }
    use std::sync::atomic::{AtomicU64, Ordering};
    static SAVE_COUNTER: AtomicU64 = AtomicU64::new(0);
    let tmp = dir.join(format!(
        ".slide_transitions.tmp-{}-{}",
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
        f.write_all(book.encode().as_bytes())
            .map_err(|e| e.to_string())?;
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
    #[test]
    fn decode_refuses_oversized_input_before_scanning() {
        let err = SlideTransitionsBook::decode(&"x".repeat(MAX_BYTES + 1)).unwrap_err();
        assert!(err.contains("too large"), "{err}");
    }

    use super::*;
    #[test]
    fn demo_audit_and_plan() {
        let book = SlideTransitionsBook::demo();
        let findings = book.findings().join("\n");
        assert!(
            findings.contains("missing-transition: slide(s) 3"),
            "{findings}"
        );
        assert!(findings.contains("long-transition: slide 4"), "{findings}");
        assert!(findings.contains("advance-overlap: slide 4"), "{findings}");
        assert!(book.plan().join("\n").contains("9000 ms in total"));
        assert!(book.lines(50).join("\n").contains("model only"));
    }
    #[test]
    fn chief0541_missing_transitions_first_twelve_ascending() {
        let book = SlideTransitionsBook::parse_spec(
            "D",
            "30",
            "2|fade|100|on-click|0|none|no;20|fade|100|on-click|0|none|no",
        )
        .unwrap();
        let f = book.findings().join("\n");
        assert!(
            f.contains(
                "missing-transition: slide(s) 1, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13 have no recorded transition"
            ),
            "{f}"
        );
    }

    #[test]
    fn bounds_duplicates_and_secrets_refuse() {
        assert!(
            SlideTransitionsBook::parse_spec("D", "3", "1|wild|100|on-click|0|none|no").is_err()
        );
        assert!(
            SlideTransitionsBook::parse_spec("D", "3", "1|none|100|on-click|0|none|no").is_err()
        );
        assert!(SlideTransitionsBook::parse_spec("D", "3", "1|fade|0|on-click|0|none|no").is_err());
        assert!(SlideTransitionsBook::parse_spec("D", "3", "1|fade|100|after|0|none|no").is_err());
        assert!(
            SlideTransitionsBook::parse_spec("D", "3", "1|fade|100|on-click|5|none|no").is_err()
        );
        assert!(
            SlideTransitionsBook::parse_spec("D", "3", "1|fade|100|on-click|0|none|yes").is_err()
        );
        let mut book = SlideTransitionsBook::demo();
        assert!(
            book.apply_record("1|fade|600|on-click|0|none|no").is_err(),
            "duplicate"
        );
        assert!(book.apply_record("retime:9:100").is_err());
        assert!(book.apply_record("advance:1:after:0").is_err());
        book.apply_record("advance:1:after:3000").unwrap();
        book.apply_record("retime:4:900").unwrap();
        assert!(!book.findings().join("\n").contains("long-transition:"));
        assert!(SlideTransitionsBook::parse_spec(
            "password=x",
            "3",
            "1|fade|100|on-click|0|none|no"
        )
        .is_err());
    }
    #[test]
    fn refused_transition_record_on_padded_deck_leaves_book_unchanged() {
        // Seeded: book-level validation refuses (padded deck)
        // only after record_entry has pushed the new entry.
        let mut book = SlideTransitionsBook::demo();
        book.deck = " Q1 Review ".into();
        let before = book.clone();
        assert!(book.apply_record("3|wipe|500|on-click|0|none|no").is_err());
        assert_eq!(book, before, "refused record must not stick");
    }
    #[test]
    fn refused_transition_retime_on_padded_deck_leaves_book_unchanged() {
        let mut book = SlideTransitionsBook::demo();
        book.deck = " Q1 Review ".into();
        let before = book.clone();
        assert!(book.apply_record("retime:1:900").is_err());
        assert_eq!(book, before, "refused retime must not stick");
    }
    #[test]
    fn refused_transition_advance_on_padded_deck_leaves_book_unchanged() {
        let mut book = SlideTransitionsBook::demo();
        book.deck = " Q1 Review ".into();
        let before = book.clone();
        assert!(book.apply_record("advance:1:after:3000").is_err());
        assert_eq!(book, before, "refused advance must not stick");
    }
    #[test]
    fn encode_decode_corrupt_and_persistence_0600() {
        let book = SlideTransitionsBook::demo();
        assert_eq!(SlideTransitionsBook::decode(&book.encode()).unwrap(), book);
        assert!(SlideTransitionsBook::decode("nope\n").is_err());
        assert!(SlideTransitionsBook::decode(&format!("{}junk\n", book.encode())).is_err());
        let dir =
            std::env::temp_dir().join(format!("crabby-slide_transitions-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        assert_eq!(load_slide_transitions(&dir).unwrap(), None);
        save_slide_transitions(&dir, &book).unwrap();
        assert_eq!(load_slide_transitions(&dir).unwrap(), Some(book.clone()));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                fs::metadata(slide_transitions_path(&dir))
                    .unwrap()
                    .permissions()
                    .mode()
                    & 0o777,
                0o600
            );
            let target = dir.join("elsewhere.txt");
            fs::write(&target, book.encode()).unwrap();
            fs::remove_file(slide_transitions_path(&dir)).unwrap();
            std::os::unix::fs::symlink(&target, slide_transitions_path(&dir)).unwrap();
            assert!(load_slide_transitions(&dir).is_err());
            assert!(save_slide_transitions(&dir, &book).is_err());
        }
        let _ = fs::remove_dir_all(&dir);
    }
    #[test]
    fn seed_invalid_book_refuses_direct_record_and_save() {
        // Directly-constructed invalid book (padded header):
        // a fresh valid record must refuse whole-book and
        // leave the book byte-identical, and save must refuse.
        let mut book = SlideTransitionsBook::demo();
        book.deck = " Q1 Review ".into();
        let snapshot = book.clone();
        assert!(book.record_entry("3|wipe|500|on-click|0|none|no").is_err());
        assert_eq!(book, snapshot);
        let dir = std::env::temp_dir().join(format!(
            "crabby-office-slide_transitions-seed-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        assert!(save_slide_transitions(&dir, &book).is_err());
        assert!(!slide_transitions_path(&dir).exists());
        let _ = fs::remove_dir_all(&dir);
    }
    #[test]
    fn seed_spaced_fullwidth_credential_and_format_chars_refuse() {
        // Spaced/fullwidth credential spellings and invisible
        // format chars must refuse whole-book validation, not
        // slip past the plain "password=" pattern into a
        // recorded/saved book.
        for bad in [
            "password = hunter2",
            "pass\u{200b}word=hunter2",
            "\u{ff50}\u{ff41}\u{ff53}\u{ff53}\u{ff57}\u{ff4f}\u{ff52}\u{ff44}\u{ff1d}hunter2",
            "Report\u{202e}2026",
            "https://user:pass@example.invalid/x",
        ] {
            let mut book = SlideTransitionsBook::demo();
            book.deck = bad.into();
            assert!(book.validate().is_err(), "{bad:?} must refuse");
        }
    }
}
