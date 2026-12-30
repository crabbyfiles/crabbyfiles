//! Sheets data consolidation (Leap-41): combine recorded
//! source rows (source, label, value) across sources by
//! label under sum / count / average / min / max, with
//! per-label source coverage, missing-source findings and
//! a write-to-target plan, shared by the Sheets panel, the
//! `--consolidation` CLI and the `sheets_consolidation` /
//! `sheets_consolidation_record` agent verbs.
//!
//! Honest scope: recorded model over supplied rows. No
//! sheet cells are read or written; the target plan names
//! exact cells but writes nothing. Persistence is strict
//! atomic owner-only (0600); symlink / corrupt / oversized
//! files are refused and bounds refuse rather than clamp.

use std::collections::{HashMap, HashSet};
use std::fs;
use std::io::{Read as _, Write as _};
use std::path::{Path, PathBuf};

pub const CONSOLIDATION_FILE: &str = "consolidation.txt";
pub const MAX_CONSOLIDATION_BYTES: usize = 256 * 1024;
pub const MAX_ROWS: usize = 1000;
pub const MAX_SOURCES: usize = 50;

fn valid_text(text: &str, what: &str, max: usize) -> Result<(), String> {
    if text.trim().is_empty() || text.trim() != text {
        return Err(format!("consolidation {what} is empty or padded"));
    }
    if text.chars().count() > max {
        return Err(format!("consolidation {what} over {max} chars; refusing"));
    }
    // Canonical invisible/format set (incl. noncharacters):
    // a recorded identity must not visually impersonate
    // another or hide credential material from review.
    let format = |c: char| {
        (c as u32 & 0xffff) >= 0xfffe
            || matches!(c,
                '\u{00ad}' | '\u{034f}' | '\u{061c}'
                | '\u{115f}'..='\u{1160}' | '\u{17b4}'..='\u{17b5}'
                | '\u{180b}'..='\u{180f}' | '\u{13430}'..='\u{1343f}'
                | '\u{fdd0}'..='\u{fdef}' | '\u{fff0}'..='\u{fff8}'
                | '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}'
                | '\u{2060}'..='\u{206f}' | '\u{2800}' | '\u{3164}'
                | '\u{fe00}'..='\u{fe0f}' | '\u{feff}' | '\u{ffa0}'
                | '\u{fff9}'..='\u{fffb}' | '\u{fffc}'
                | '\u{1bca0}'..='\u{1bca3}' | '\u{1d173}'..='\u{1d17a}'
                | '\u{e0000}'..='\u{e007f}' | '\u{e0100}'..='\u{e01ef}')
    };
    if text
        .chars()
        .any(|c| c.is_control() || format(c) || (c.is_whitespace() && c != ' '))
    {
        return Err(format!(
            "consolidation {what} holds control or format characters"
        ));
    }
    // Credential scan on a normalized copy: fullwidth ASCII
    // folded, lowercased, whitespace removed, so
    // "password = x" and fullwidth spellings cannot slip a
    // secret into a recorded model past the plain patterns.
    let lower: String = text
        .chars()
        .map(|c| {
            let u = c as u32;
            if (0xff01..=0xff5e).contains(&u) {
                char::from_u32(u - 0xfee0).unwrap_or(c)
            } else {
                c
            }
        })
        .collect::<String>()
        .to_ascii_lowercase()
        .chars()
        .filter(|c| !c.is_whitespace())
        .collect();
    for marker in [
        "password=",
        "password:",
        "passwd=",
        "passwd:",
        "pwd=",
        "pwd:",
        "token=",
        "token:",
        "secret=",
        "secret:",
        "api_key=",
        "api_key:",
        "apikey=",
        "apikey:",
        "api-key=",
        "api-key:",
        "access_token",
        "refresh_token",
        "client_secret",
        "authorization:",
        "cookie:",
        "privatekey",
        "private_key",
        "-----begin",
        "bearer",
    ] {
        if lower.contains(marker) {
            return Err(format!(
                "consolidation {what} carries credential-shaped material; refusing to store secrets"
            ));
        }
    }
    // URL credentials, with or without a scheme: an authority
    // carrying '@' (or an encoded separator) before the path.
    for marker in ["://", "//"] {
        if let Some(pos) = lower.find(marker) {
            let authority = lower[pos + marker.len()..].split('/').next().unwrap_or("");
            if authority.contains('@') || authority.contains("%40") {
                return Err(format!(
                    "consolidation {what} carries URL credentials; refusing to store secrets"
                ));
            }
        }
    }
    Ok(())
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConsolidateFn {
    Sum,
    Count,
    Average,
    Min,
    Max,
}

impl ConsolidateFn {
    pub fn parse(text: &str) -> Result<ConsolidateFn, String> {
        match text.trim().to_ascii_lowercase().as_str() {
            "sum" => Ok(ConsolidateFn::Sum),
            "count" => Ok(ConsolidateFn::Count),
            "average" | "avg" => Ok(ConsolidateFn::Average),
            "min" => Ok(ConsolidateFn::Min),
            "max" => Ok(ConsolidateFn::Max),
            other => Err(format!(
                "consolidation function wants sum|count|average|min|max, got {other:?}"
            )),
        }
    }
    pub fn key(&self) -> &'static str {
        match self {
            ConsolidateFn::Sum => "sum",
            ConsolidateFn::Count => "count",
            ConsolidateFn::Average => "average",
            ConsolidateFn::Min => "min",
            ConsolidateFn::Max => "max",
        }
    }
    pub fn apply(&self, values: &[f64]) -> f64 {
        match self {
            ConsolidateFn::Sum => values.iter().sum(),
            ConsolidateFn::Count => values.len() as f64,
            ConsolidateFn::Average => {
                if values.is_empty() {
                    0.0
                } else {
                    values.iter().sum::<f64>() / values.len() as f64
                }
            }
            ConsolidateFn::Min => values.iter().copied().fold(f64::INFINITY, f64::min),
            ConsolidateFn::Max => values.iter().copied().fold(f64::NEG_INFINITY, f64::max),
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct SourceRow {
    pub source: String,
    pub label: String,
    pub value: f64,
}

impl SourceRow {
    pub fn validate(&self) -> Result<(), String> {
        valid_text(&self.source, "source", 80)?;
        valid_text(&self.label, "label", 120)?;
        if !self.value.is_finite() || self.value.abs() > 1e15 {
            return Err(format!(
                "consolidation row {:?}/{:?} value {} is not a bounded finite number; refusing",
                self.source, self.label, self.value
            ));
        }
        Ok(())
    }
    /// Spec: `source|label|value`.
    pub fn parse_spec(spec: &str) -> Result<SourceRow, String> {
        let parts: Vec<&str> = spec.split('|').collect();
        if parts.len() != 3 {
            return Err(format!(
                "consolidation row spec {spec:?} wants source|label|value"
            ));
        }
        let row = SourceRow {
            source: parts[0].trim().into(),
            label: parts[1].trim().into(),
            value: parts[2]
                .trim()
                .parse()
                .map_err(|_| format!("consolidation value wants a number, got {:?}", parts[2]))?,
        };
        row.validate()?;
        Ok(row)
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct ConsolidationBook {
    pub target: String,
    pub function: ConsolidateFn,
    pub rows: Vec<SourceRow>,
}

impl Default for ConsolidationBook {
    fn default() -> Self {
        ConsolidationBook {
            target: "target".into(),
            function: ConsolidateFn::Sum,
            rows: Vec::new(),
        }
    }
}

impl ConsolidationBook {
    pub fn validate(&self) -> Result<(), String> {
        valid_text(&self.target, "target", 120)?;
        if self.rows.len() > MAX_ROWS {
            return Err(format!("already {MAX_ROWS} rows; refusing"));
        }
        if self.sources().len() > MAX_SOURCES {
            return Err(format!("already {MAX_SOURCES} sources; refusing"));
        }
        let mut seen: HashSet<String> = HashSet::new();
        for row in &self.rows {
            row.validate()?;
            let key = format!(
                "{}|{}",
                row.source.to_ascii_lowercase(),
                row.label.to_ascii_lowercase()
            );
            if !seen.insert(key) {
                return Err(format!("consolidation row {:?}/{:?} repeats; refusing a duplicate (combine it in the source first)", row.source, row.label));
            }
        }
        Ok(())
    }

    /// Specs: rows `source|label|value;...`.
    pub fn parse_spec(
        target: &str,
        function: &str,
        rows: &str,
    ) -> Result<ConsolidationBook, String> {
        let mut book = ConsolidationBook {
            target: target.trim().into(),
            function: if function.trim().is_empty() {
                ConsolidateFn::Sum
            } else {
                ConsolidateFn::parse(function)?
            },
            rows: Vec::new(),
        };
        for part in rows.split(';').filter(|p| !p.trim().is_empty()) {
            book.record_candidate(SourceRow::parse_spec(part.trim())?)?;
        }
        book.validate()?;
        Ok(book)
    }

    pub fn sources(&self) -> Vec<String> {
        // First-seen order and first spelling win, as
        // before; the folded set replaces the linear
        // case-insensitive rescan per row.
        let mut out: Vec<String> = Vec::new();
        let mut seen: HashSet<String> = HashSet::new();
        for row in &self.rows {
            if seen.insert(row.source.to_ascii_lowercase()) {
                out.push(row.source.clone());
            }
        }
        out
    }

    pub fn record(&mut self, row: SourceRow) -> Result<String, String> {
        // Clone-and-commit: a directly-constructed
        // invalid/credential-bearing book refuses
        // whole-book validation and stays unchanged.
        let mut candidate = self.clone();
        let out = candidate.record_candidate(row)?;
        candidate.validate()?;
        *self = candidate;
        Ok(out)
    }

    fn record_candidate(&mut self, row: SourceRow) -> Result<String, String> {
        row.validate()?;
        if self.rows.len() >= MAX_ROWS {
            return Err(format!("already {MAX_ROWS} rows; refusing"));
        }
        if self.rows.iter().any(|r| {
            r.source.eq_ignore_ascii_case(&row.source) && r.label.eq_ignore_ascii_case(&row.label)
        }) {
            return Err(format!(
                "consolidation row {:?}/{:?} is already recorded; refusing a duplicate",
                row.source, row.label
            ));
        }
        let sources = self.sources();
        if !sources.iter().any(|s| s.eq_ignore_ascii_case(&row.source))
            && sources.len() >= MAX_SOURCES
        {
            return Err(format!("already {MAX_SOURCES} sources; refusing"));
        }
        let line = format!("{} / {} = {}", row.source, row.label, fmt_num(row.value));
        self.rows.push(row);
        Ok(line)
    }

    pub fn apply_record(&mut self, spec: &str) -> Result<Vec<String>, String> {
        // Transactional: run on a candidate clone and swap
        // in only on success, so a record refused by
        // book-level validation leaves the book unchanged
        // instead of sticking the pushed row.
        let mut candidate = self.clone();
        let lines = candidate.apply_record_candidate(spec)?;
        candidate.validate()?;
        *self = candidate;
        Ok(lines)
    }

    fn apply_record_candidate(&mut self, spec: &str) -> Result<Vec<String>, String> {
        let row = SourceRow::parse_spec(spec)?;
        let line = self.record_candidate(row)?;
        self.validate()?;
        Ok(vec![
            format!("Recorded {line} for target {:?}.", self.target),
            "Recorded model only: no sheet cells were read or written.".into(),
        ])
    }

    /// Consolidated (label, sources present, value) in
    /// first-appearance label order.
    pub fn consolidated(&self) -> Vec<(String, usize, f64)> {
        // One pass grouping values by ASCII-folded label:
        // first-appearance label order and first spelling
        // win, and each label's values stay in row order,
        // exactly as the old label rescan + per-label row
        // rescan produced (quadratic at the row cap).
        let mut labels: Vec<String> = Vec::new();
        let mut values_by_label: Vec<Vec<f64>> = Vec::new();
        let mut index: HashMap<String, usize> = HashMap::new();
        for row in &self.rows {
            let at = match index.get(&row.label.to_ascii_lowercase()) {
                Some(&at) => at,
                None => {
                    let at = labels.len();
                    index.insert(row.label.to_ascii_lowercase(), at);
                    labels.push(row.label.clone());
                    values_by_label.push(Vec::new());
                    at
                }
            };
            values_by_label[at].push(row.value);
        }
        labels
            .into_iter()
            .zip(values_by_label)
            .map(|(label, values)| {
                let n = values.len();
                (label, n, self.function.apply(&values))
            })
            .collect()
    }

    /// Labels missing from at least one source.
    pub fn coverage_lines(&self) -> Vec<String> {
        let sources = self.sources();
        // Folded (source, label) presence set built once:
        // probing every row per (label, source) pair was
        // cubic at the row/source caps. Membership is the
        // same ASCII-case-insensitive pair test.
        let present_pairs: HashSet<(String, String)> = self
            .rows
            .iter()
            .map(|r| (r.source.to_ascii_lowercase(), r.label.to_ascii_lowercase()))
            .collect();
        let mut lines = Vec::new();
        for (label, present, _) in self.consolidated() {
            if present < sources.len() {
                let folded_label = label.to_ascii_lowercase();
                let missing: Vec<&str> = sources
                    .iter()
                    .map(|s| s.as_str())
                    .filter(|s| {
                        !present_pairs.contains(&(s.to_ascii_lowercase(), folded_label.clone()))
                    })
                    .collect();
                lines.push(format!(
                    "partial: {label} present in {present}/{} source(s), missing from {}",
                    sources.len(),
                    missing.join(", ")
                ));
            }
        }
        if lines.is_empty() && !self.rows.is_empty() {
            lines.push(format!(
                "Coverage complete: every label appears in all {} source(s).",
                sources.len()
            ));
        }
        lines
    }

    /// Write-to-target plan naming exact cells. Plan only.
    pub fn write_plan(&self) -> Vec<String> {
        let mut lines = vec![
            format!(
                "Write plan for target {:?} ({} by label):",
                self.target,
                self.function.key()
            ),
            "  A1 = Label, B1 = Consolidated value, C1 = Sources".into(),
        ];
        for (i, (label, present, value)) in self.consolidated().iter().enumerate() {
            lines.push(format!(
                "  A{} = {:?}, B{} = {}, C{} = {present}",
                i + 2,
                label,
                i + 2,
                fmt_num(*value),
                i + 2
            ));
        }
        lines.push("Plan only: no sheet cells were read or written.".into());
        lines
    }

    pub fn summary(&self) -> String {
        format!(
            "consolidation: {:?} {} over {} row(s), {} source(s), {} label(s)",
            self.target,
            self.function.key(),
            self.rows.len(),
            self.sources().len(),
            self.consolidated().len()
        )
    }

    pub fn lines(&self, max: usize) -> Vec<String> {
        let mut lines = vec![self.summary()];
        if self.rows.is_empty() {
            lines.push("No source rows recorded yet.".into());
        }
        for (label, present, value) in self.consolidated().into_iter().take(max) {
            lines.push(format!(
                "{label} {} = {} ({present} source(s))",
                self.function.key(),
                fmt_num(value)
            ));
        }
        lines.extend(self.coverage_lines().into_iter().take(max));
        lines.push("Recorded model only: no sheet cells were read or written.".into());
        lines
    }

    pub fn demo() -> ConsolidationBook {
        ConsolidationBook::parse_spec(
            "Q1 Summary",
            "sum",
            "North|Revenue|1200;North|Costs|700;South|Revenue|900;South|Costs|500;West|Revenue|640",
        )
        .expect("demo consolidation book is valid")
    }

    pub fn encode(&self) -> String {
        let mut out = String::from("crabby-office-consolidation v1\n");
        out.push_str(&format!(
            "book: {}|{}\n",
            esc(&self.target),
            self.function.key()
        ));
        for r in &self.rows {
            out.push_str(&format!(
                "row: {}|{}|{}\n",
                esc(&r.source),
                esc(&r.label),
                r.value
            ));
        }
        out
    }

    pub fn decode(text: &str) -> Result<ConsolidationBook, String> {
        // Refuse oversized input by name before scanning:
        // the file loader caps reads at the same bound,
        // and a direct decode of unbounded text must not
        // build (or quadratically re-scan) a huge book
        // only to refuse it in validate().
        if text.len() > MAX_CONSOLIDATION_BYTES {
            return Err("consolidation file is too large".into());
        }
        let mut lines = text.lines();
        if lines.next() != Some("crabby-office-consolidation v1") {
            return Err("consolidation file has an unknown header".into());
        }
        let mut book: Option<ConsolidationBook> = None;
        for line in lines {
            if let Some(rest) = line.strip_prefix("book: ") {
                if book.is_some() {
                    return Err("consolidation file repeats the book record".into());
                }
                let parts: Vec<&str> = rest.split('|').collect();
                if parts.len() != 2 {
                    return Err(format!("consolidation record {line:?} is malformed"));
                }
                book = Some(ConsolidationBook {
                    target: unesc(parts[0])?,
                    function: ConsolidateFn::parse(parts[1])?,
                    rows: Vec::new(),
                });
            } else if let Some(rest) = line.strip_prefix("row: ") {
                let book = book
                    .as_mut()
                    .ok_or("consolidation row before the book record")?;
                let parts: Vec<&str> = rest.split('|').collect();
                if parts.len() != 3 {
                    return Err(format!("consolidation record {line:?} is malformed"));
                }
                book.record_candidate(SourceRow {
                    source: unesc(parts[0])?,
                    label: unesc(parts[1])?,
                    value: parts[2]
                        .parse()
                        .map_err(|_| "consolidation row value is malformed".to_string())?,
                })?;
            } else {
                return Err(format!("consolidation file has an unknown record {line:?}"));
            }
        }
        let book = book.ok_or("consolidation file has no book record")?;
        book.validate()?;
        Ok(book)
    }
}

pub fn fmt_num(value: f64) -> String {
    if value == value.trunc() && value.abs() < 1e15 {
        format!("{}", value as i64)
    } else {
        format!("{value:.2}")
    }
}

fn esc(text: &str) -> String {
    foundation::text::escape_pipe_comma_field(text)
}

fn unesc(text: &str) -> Result<String, String> {
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len() {
                return Err("bad escape at end of consolidation file".into());
            }
            let hex = std::str::from_utf8(&bytes[i + 1..i + 3])
                .map_err(|_| "bad escape in consolidation file".to_string())?;
            out.push(
                u8::from_str_radix(hex, 16)
                    .map_err(|_| format!("bad escape %{hex} in consolidation file"))?,
            );
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).map_err(|_| "consolidation file is not UTF-8".to_string())
}

pub fn consolidation_path(dir: &Path) -> PathBuf {
    dir.join(CONSOLIDATION_FILE)
}

pub fn load_consolidation(dir: &Path) -> Result<Option<ConsolidationBook>, String> {
    let path = consolidation_path(dir);
    let meta = match fs::symlink_metadata(&path) {
        Ok(meta) => meta,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("cannot read {}: {e}", path.display())),
    };
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(format!(
            "consolidation {} is not a regular non-symlink file; refusing",
            path.display()
        ));
    }
    let file = crate::open_regular_no_follow(&path)
        .map_err(|e| format!("cannot read {}: {e}", path.display()))?;
    let mut buf = Vec::new();
    file.take(MAX_CONSOLIDATION_BYTES as u64 + 1)
        .read_to_end(&mut buf)
        .map_err(|e| format!("cannot read {}: {e}", path.display()))?;
    if buf.len() > MAX_CONSOLIDATION_BYTES {
        return Err(format!(
            "consolidation file {} is too large",
            path.display()
        ));
    }
    let text = String::from_utf8(buf)
        .map_err(|_| format!("consolidation file {} is not UTF-8", path.display()))?;
    ConsolidationBook::decode(&text).map(Some)
}

pub fn save_consolidation(dir: &Path, book: &ConsolidationBook) -> Result<PathBuf, String> {
    book.validate()?;
    // Encode and size-check before touching disk: a
    // cap-legal book can encode past the load cap
    // (escape expansion / multibyte text), and saving it
    // would brick the sidecar -- load would refuse the
    // file save just wrote.
    let encoded = book.encode();
    if encoded.len() > MAX_CONSOLIDATION_BYTES {
        return Err(format!(
            "encoded book is {} bytes, over the {MAX_CONSOLIDATION_BYTES}-byte file cap; refusing to save a file load would refuse",
            encoded.len()
        ));
    }
    fs::create_dir_all(dir).map_err(|e| e.to_string())?;
    let path = consolidation_path(dir);
    if let Ok(meta) = fs::symlink_metadata(&path) {
        if meta.file_type().is_symlink() || !meta.is_file() {
            return Err(format!(
                "consolidation {} is not a regular non-symlink file; refusing to overwrite",
                path.display()
            ));
        }
    }
    use std::sync::atomic::{AtomicU64, Ordering};
    static SAVE_COUNTER: AtomicU64 = AtomicU64::new(0);
    let tmp = dir.join(format!(
        ".consolidation.tmp-{}-{}",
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
    #[test]
    fn decode_refuses_oversized_input_before_scanning() {
        let err = ConsolidationBook::decode(&"x".repeat(MAX_CONSOLIDATION_BYTES + 1)).unwrap_err();
        assert!(err.contains("too large"), "{err}");
    }

    use super::*;

    #[test]
    fn consolidation_sums_and_flags_partial_coverage() {
        let book = ConsolidationBook::demo();
        let rows = book.consolidated();
        assert_eq!(rows[0], ("Revenue".to_string(), 3, 2740.0));
        assert_eq!(rows[1], ("Costs".to_string(), 2, 1200.0));
        let coverage = book.coverage_lines().join("\n");
        assert!(
            coverage.contains("partial: Costs present in 2/3"),
            "{coverage}"
        );
        assert!(coverage.contains("missing from West"), "{coverage}");
        let plan = book.write_plan().join("\n");
        assert!(plan.contains("B2 = 2740"), "{plan}");
        assert!(plan.contains("Plan only"), "{plan}");
        let avg = ConsolidationBook::parse_spec("T", "average", "A|X|10;B|X|20").unwrap();
        assert_eq!(avg.consolidated()[0].2, 15.0);
    }

    #[test]
    fn consolidated_groups_case_variants_under_first_spelling() {
        // Pinning for the one-pass grouping: ASCII case
        // variants of a label fold together under the first
        // spelling, in first-appearance order, and coverage
        // names the missing source by its first spelling.
        let book = ConsolidationBook::parse_spec(
            "T",
            "sum",
            "North|Revenue|10;south|REVENUE|20;NORTH|Costs|5",
        )
        .unwrap();
        assert_eq!(
            book.consolidated(),
            vec![
                ("Revenue".to_string(), 2, 30.0),
                ("Costs".to_string(), 1, 5.0),
            ]
        );
        let coverage = book.coverage_lines().join("\n");
        assert!(
            coverage.contains("partial: Costs present in 1/2 source(s), missing from south"),
            "{coverage}"
        );
        assert!(!coverage.contains("partial: Revenue"), "{coverage}");
    }

    #[test]
    fn consolidated_non_ascii_variants_stay_separate() {
        // Remy #2219 note pin: grouping folds ASCII case only,
        // so labels differing in a non-ASCII letter's case
        // (É vs é) stay separate groups, while their ASCII
        // letters still fold (CAFÉ groups with cafÉ).
        let book =
            ConsolidationBook::parse_spec("T", "sum", "North|CAFÉ|10;south|cafÉ|20;East|café|5")
                .unwrap();
        assert_eq!(
            book.consolidated(),
            vec![("CAFÉ".to_string(), 2, 30.0), ("café".to_string(), 1, 5.0),]
        );
    }

    #[test]
    fn duplicates_and_bad_values_refuse() {
        let mut book = ConsolidationBook::demo();
        assert!(book.apply_record("North|Revenue|5").is_err());
        assert!(book.apply_record("East|Revenue|notanumber").is_err());
        assert!(ConsolidateFn::parse("median").is_err());
        assert!(SourceRow::parse_spec("token=abc|X|1").is_err());
        book.apply_record("West|Costs|300").unwrap();
        assert!(book
            .coverage_lines()
            .join("\n")
            .contains("Coverage complete"));
    }

    #[test]
    fn encode_decode_corrupt_and_persistence_0600() {
        let book = ConsolidationBook::demo();
        assert_eq!(ConsolidationBook::decode(&book.encode()).unwrap(), book);
        assert!(ConsolidationBook::decode("nope\n").is_err());
        assert!(ConsolidationBook::decode(&format!("{}junk\n", book.encode())).is_err());
        let dir = std::env::temp_dir().join(format!(
            "crabby-office-consolidation-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        assert_eq!(load_consolidation(&dir).unwrap(), None);
        save_consolidation(&dir, &book).unwrap();
        assert_eq!(load_consolidation(&dir).unwrap(), Some(book.clone()));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(consolidation_path(&dir))
                .unwrap()
                .permissions()
                .mode();
            assert_eq!(mode & 0o777, 0o600);
            let target = dir.join("elsewhere.txt");
            fs::write(&target, book.encode()).unwrap();
            fs::remove_file(consolidation_path(&dir)).unwrap();
            std::os::unix::fs::symlink(&target, consolidation_path(&dir)).unwrap();
            assert!(load_consolidation(&dir).is_err());
            assert!(save_consolidation(&dir, &book).is_err());
        }
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn refused_record_on_padded_target_leaves_book_unchanged() {
        let mut book = ConsolidationBook::demo();
        book.target = " Q1 Summary".into();
        let before = book.clone();
        assert!(book.apply_record("East|Revenue|10").is_err());
        assert_eq!(book, before);
    }

    #[test]
    fn refused_record_on_duplicate_book_leaves_book_unchanged() {
        let mut book = ConsolidationBook::demo();
        let duplicate = book.rows[0].clone();
        book.rows.push(duplicate);
        let before = book.clone();
        assert!(book.apply_record("East|Revenue|10").is_err());
        assert_eq!(book, before);
    }

    #[test]
    fn refused_record_on_invalid_existing_row_leaves_book_unchanged() {
        let mut book = ConsolidationBook::demo();
        book.rows[0].value = 2e15;
        let before = book.clone();
        assert!(book.apply_record("East|Revenue|10").is_err());
        assert_eq!(book, before);
    }

    #[test]
    fn refused_record_on_over_source_book_leaves_book_unchanged() {
        let mut book = ConsolidationBook::default();
        for i in 0..=MAX_SOURCES {
            book.rows.push(SourceRow {
                source: format!("S{i}"),
                label: "Revenue".into(),
                value: 1.0,
            });
        }
        let before = book.clone();
        assert!(book.apply_record("S0|Costs|5").is_err());
        assert_eq!(book, before);
    }
    #[test]
    fn seed_invalid_book_refuses_direct_record_and_save() {
        // Directly-constructed invalid book (padded header):
        // a fresh valid record must refuse whole-book and
        // leave the book byte-identical, and save must refuse.
        let mut book = ConsolidationBook::demo();
        book.target = " Q1 Summary ".into();
        let snapshot = book.clone();
        assert!(book
            .record(SourceRow {
                source: "East".into(),
                label: "Revenue".into(),
                value: 100.0
            })
            .is_err());
        assert_eq!(book, snapshot);
        let dir = std::env::temp_dir().join(format!(
            "crabby-office-consolidation-seed-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        assert!(save_consolidation(&dir, &book).is_err());
        assert!(!consolidation_path(&dir).exists());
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
            let mut book = ConsolidationBook::demo();
            book.target = bad.into();
            assert!(book.validate().is_err(), "{bad:?} must refuse");
        }
    }
}

#[cfg(test)]
mod lane3_pinning_tests {
    use super::*;

    #[test]
    fn sources_keep_first_spelling_and_order() {
        let book =
            ConsolidationBook::parse_spec("target", "sum", "Sales|a|1;sales|b|2;OPS|c|3;Sales|d|4")
                .unwrap();
        assert_eq!(book.sources(), vec!["Sales", "OPS"]);
    }
}
