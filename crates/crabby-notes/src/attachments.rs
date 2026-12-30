//! Attachment integrity and housekeeping: content hashing,
//! verification, dedupe, body-reference scanning, orphan/missing
//! detection and storage accounting.
//!
//! Attachments are metadata on the note plus a file under the
//! store's attachment folder (see [`crate::model::Attachment`]).
//! This module is the layer that keeps the two honest: a file
//! whose bytes no longer match its recorded SHA-256 is reported,
//! identical content attached twice is one dedupe group, an
//! attachment no note body references is an orphan candidate, and
//! a body that embeds `![x](attachments/gone.png)` with no such
//! attachment is a broken reference — all computed from the store
//! plus a caller-supplied byte reader, so it is testable without
//! touching a real filesystem.

use crate::markdown::{parse_markdown, Block};
use crate::model::{Attachment, Id, Store};
use std::collections::{BTreeMap, HashMap, HashSet};

/// Lowercase hex SHA-256 of `bytes` (foundation's audited
/// implementation; no new dependency).
pub fn sha256_hex(bytes: &[u8]) -> String {
    foundation::crypto::sha256(bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// Verify attachment bytes against the recorded hash/size.
/// `Unknown` when no hash was recorded (legacy attachments) —
/// never reported as verified.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Integrity {
    Verified,
    SizeMismatch { recorded: u64, actual: u64 },
    HashMismatch,
    Unknown,
}

pub fn verify(att: &Attachment, bytes: &[u8]) -> Integrity {
    if bytes.len() as u64 != att.size_bytes {
        return Integrity::SizeMismatch {
            recorded: att.size_bytes,
            actual: bytes.len() as u64,
        };
    }
    match &att.sha256_hex {
        Some(expected) if expected.eq_ignore_ascii_case(&sha256_hex(bytes)) => Integrity::Verified,
        Some(_) => Integrity::HashMismatch,
        None => Integrity::Unknown,
    }
}

/// Fill in a missing hash from the actual bytes (first-open
/// backfill for legacy attachments). Returns true if recorded.
pub fn backfill_hash(att: &mut Attachment, bytes: &[u8]) -> bool {
    if att.sha256_hex.is_some() || bytes.len() as u64 != att.size_bytes {
        return false;
    }
    att.sha256_hex = Some(sha256_hex(bytes));
    true
}

/// A safe on-disk file name for an attachment: strips path
/// separators and traversal, keeps a readable stem + extension,
/// never empty, never a dotfile. Collisions are the caller's to
/// resolve with [`dedupe_file_name`].
pub fn safe_file_name(raw: &str) -> String {
    let base = raw
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or(raw)
        .trim()
        .trim_start_matches('.');
    let cleaned: String = base
        .chars()
        .map(|c| {
            if c.is_alphanumeric() || matches!(c, '.' | '-' | '_' | ' ') {
                c
            } else {
                '-'
            }
        })
        .collect();
    let cleaned = cleaned.trim().trim_matches('.').trim().to_string();
    if cleaned.is_empty() {
        return "attachment".to_string();
    }
    // Windows reserved device names, with or without extension:
    // `CON.txt` names the console, not a file, and ENEX import
    // writing it fails (or targets the device) mid-import.
    // Windows strips trailing spaces/dots from the stem and
    // treats superscript digits as digits for device names.
    // Same treatment as Mail's attachment sanitizer.
    let stem: String = cleaned
        .split('.')
        .next()
        .unwrap_or("")
        .trim_end_matches([' ', '.'])
        .chars()
        .map(|c| match c {
            '\u{b9}' => '1',
            '\u{b2}' => '2',
            '\u{b3}' => '3',
            c => c.to_ascii_uppercase(),
        })
        .collect();
    let cleaned = if matches!(
        stem.as_str(),
        "CON" | "PRN" | "AUX" | "NUL" | "CONIN$" | "CONOUT$" | "CLOCK$"
    ) || (stem.len() == 4
        && (stem.starts_with("COM") || stem.starts_with("LPT"))
        && stem.as_bytes()[3].is_ascii_digit())
    {
        format!("_{cleaned}")
    } else {
        cleaned
    };
    // Bound the component in bytes (not chars: multibyte names
    // hit the 255-byte filesystem limit far sooner), leaving
    // headroom for `dedupe_file_name`'s ` (n)` suffix. A hostile
    // ENEX `<file-name>` must import under a truncated name,
    // not abort the import part-way with ENAMETOOLONG.
    const MAX_SAFE_NAME_BYTES: usize = 200;
    if cleaned.len() <= MAX_SAFE_NAME_BYTES {
        return cleaned;
    }
    let (stem, ext) = match cleaned.rsplit_once('.') {
        Some((stem, ext)) if !stem.is_empty() && !ext.is_empty() && ext.len() <= 16 => {
            (stem.to_string(), format!(".{ext}"))
        }
        _ => (cleaned, String::new()),
    };
    let budget = MAX_SAFE_NAME_BYTES.saturating_sub(ext.len());
    let mut keep = budget.min(stem.len());
    while keep > 0 && !stem.is_char_boundary(keep) {
        keep -= 1;
    }
    let stem = stem[..keep].trim_end_matches(['.', ' ']);
    if stem.is_empty() {
        "attachment".to_string()
    } else {
        format!("{stem}{ext}")
    }
}

/// Split `name` into the stem a ` (n)` suffix attaches to and
/// the extension (dot included) that follows it: `a.tar.gz` ->
/// (`a.tar`, `.gz`), `README` -> (`README`, ``), `.png` ->
/// (`.png`, ``). Stem + ext always reconstructs `name`, so the
/// pair identifies one base name.
fn split_stem_ext(name: &str) -> (&str, &str) {
    match name.rsplit_once('.') {
        Some((stem, _)) if !stem.is_empty() => (stem, &name[stem.len()..]),
        _ => (name, ""),
    }
}

/// `name.png` -> `name.png`, `name (2).png`, `name (3).png`, ...
/// against the set of names already taken in the folder. A set,
/// not a slice: ENEX import checks every resource (up to
/// 10,000 notes x 256) against every name already in the
/// attachment folder, and a linear scan per candidate made
/// that quadratic in the folder size.
///
/// One-shot form: probing restarts at ` (2)` on every call, so
/// allocating k same-name entries this way is O(k^2) probes.
/// Batch callers use [`FileNameDeduper`], which keeps the
/// probing position between allocations.
pub fn dedupe_file_name(name: &str, taken: &HashSet<String>) -> String {
    if !taken.contains(name) {
        return name.to_string();
    }
    let (stem, ext) = split_stem_ext(name);
    for n in 2.. {
        let candidate = format!("{stem} ({n}){ext}");
        if !taken.contains(&candidate) {
            return candidate;
        }
    }
    unreachable!()
}

/// Batch form of [`dedupe_file_name`] with identical naming
/// semantics: the first free name wins, gaps in the suffix
/// sequence are filled before extending it, and a literal
/// pre-suffixed name (`a (2).png`) is taken as-is when free.
///
/// A per-base next-suffix counter makes allocation amortized
/// O(1) per name instead of O(k) probes for the k-th same-name
/// entry: the counter only moves forward, and every suffix
/// below it was taken when the counter passed it (names are
/// only ever added), so each candidate is probed at most once
/// per base across the whole batch — including pre-existing
/// suffixed names, which are skipped once, not on every call.
#[derive(Clone, Debug, Default)]
pub struct FileNameDeduper {
    taken: HashSet<String>,
    next_suffix: HashMap<(String, String), usize>,
}

impl FileNameDeduper {
    pub fn new() -> Self {
        Self::default()
    }

    /// Seed with names already present (e.g. a folder listing);
    /// they count as taken exactly as in [`dedupe_file_name`].
    pub fn from_taken(taken: HashSet<String>) -> Self {
        Self {
            taken,
            next_suffix: HashMap::new(),
        }
    }

    /// Allocate the deduped form of `name` and record it as
    /// taken, so the caller does not insert it separately.
    pub fn allocate(&mut self, name: &str) -> String {
        if self.taken.insert(name.to_string()) {
            return name.to_string();
        }
        let (stem, ext) = split_stem_ext(name);
        let key = (stem.to_string(), ext.to_string());
        let mut n = self.next_suffix.get(&key).copied().unwrap_or(2);
        let candidate = loop {
            let candidate = format!("{stem} ({n}){ext}");
            if !self.taken.contains(&candidate) {
                break candidate;
            }
            n += 1;
        };
        self.taken.insert(candidate.clone());
        // Every suffix up to n is now taken for this base.
        self.next_suffix.insert(key, n + 1);
        candidate
    }
}

/// Markdown link destination for a store-relative path. Paths
/// with spaces or parens (every deduped name: `map (2).png`)
/// use the angle-bracket form so Notes' own parser — and any
/// CommonMark reader — recovers the exact path instead of
/// truncating at the first space. Characters that would break
/// even the angle form are percent-encoded.
pub(crate) fn markdown_destination(path: &str) -> String {
    if path
        .chars()
        .any(|c| c.is_whitespace() || matches!(c, '(' | ')' | '[' | ']' | '<' | '>' | '\\'))
    {
        let encoded = path
            .replace('\\', "%5C")
            .replace('<', "%3C")
            .replace('>', "%3E")
            .replace('\n', "%0A")
            .replace('\r', "%0D");
        format!("<{encoded}>")
    } else {
        path.to_string()
    }
}

/// Markdown embed for an attachment: image syntax for images,
/// a plain link otherwise. Path is the store-relative path.
pub fn embed_markdown(att: &Attachment) -> String {
    let label: String = att
        .file_name
        .chars()
        .flat_map(|c| {
            if matches!(c, '\\' | '[' | ']') {
                vec!['\\', c]
            } else {
                vec![c]
            }
        })
        .collect();
    let dest = markdown_destination(&att.relative_path);
    if att.is_image() {
        format!("![{label}]({dest})")
    } else {
        format!("[{label}]({dest})")
    }
}

/// Attachment paths a note body references (image blocks, inline
/// images and links whose target looks like an attachment path).
pub fn referenced_paths(body: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    // Membership via a set, not a scan of `out`: a hostile or
    // imported body (well under the 16 MiB cap) can carry tens
    // of thousands of distinct embeds, and scanning every
    // collected path per new one made this — and `audit`, which
    // calls it per note on the Library panel — quadratic.
    // `out` keeps first-occurrence order.
    let mut seen: HashSet<String> = HashSet::new();
    let mut push = |src: &str| {
        let src = src.trim();
        if (src.starts_with("attachments/") || !src.contains("://"))
            && !src.starts_with("note:")
            && !src.starts_with('#')
            && !src.is_empty()
            && seen.insert(src.to_string())
        {
            out.push(src.to_string());
        }
    };
    for block in parse_markdown(body) {
        match block {
            Block::Image { src, .. } => push(&src),
            Block::Heading { spans, .. }
            | Block::Paragraph { spans }
            | Block::Bullet { spans, .. }
            | Block::Ordered { spans, .. }
            | Block::Checkbox { spans, .. }
            | Block::Quote { spans } => {
                for span in spans {
                    if let Some(link) = &span.link {
                        if span.image || link.starts_with("attachments/") {
                            push(link);
                        }
                    }
                }
            }
            Block::Table { header, rows, .. } => {
                for cell in header.iter().chain(rows.iter().flatten()) {
                    for span in cell {
                        if let Some(link) = &span.link {
                            if span.image || link.starts_with("attachments/") {
                                push(link);
                            }
                        }
                    }
                }
            }
            Block::Code { .. } | Block::Rule => {}
        }
    }
    out
}

/// Most missing-reference entries an audit retains.
pub const MAX_MISSING_REFERENCES: usize = 10_000;

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AttachmentReport {
    pub total_attachments: usize,
    pub total_bytes: u64,
    /// Bytes saved if each dedupe group kept one copy.
    pub duplicate_bytes: u64,
    /// Groups of attachment ids with identical recorded hashes.
    pub duplicate_groups: Vec<Vec<Id>>,
    /// Attachments no note body references (safe-to-review list;
    /// never auto-deleted).
    pub orphans: Vec<Id>,
    /// `(note_id, path)` body references with no attachment,
    /// capped at [`MAX_MISSING_REFERENCES`] retained entries.
    pub missing_references: Vec<(Id, String)>,
    /// Missing references past the retained cap (counted,
    /// not retained: a hostile body can mint millions).
    pub missing_references_truncated: usize,
    /// Attachments without a recorded hash (cannot verify).
    pub unverifiable: Vec<Id>,
}

impl AttachmentReport {
    pub fn summary(&self) -> String {
        format!(
            "{} attachments, {} ({} duplicate, {} orphan, {} missing, {} unverifiable)",
            self.total_attachments,
            crate::model::human_size(self.total_bytes),
            self.duplicate_groups.len(),
            self.orphans.len(),
            self.missing_references.len(),
            self.unverifiable.len(),
        )
    }
}

/// Audit every attachment in the store (all notes, including
/// archived/trashed — their files still occupy disk).
pub fn audit(store: &Store) -> AttachmentReport {
    let mut report = AttachmentReport::default();
    let mut by_hash: BTreeMap<String, Vec<(Id, u64)>> = BTreeMap::new();
    for note in &store.notes {
        let referenced = referenced_paths(&note.body);
        // Set lookups both ways: scanning `referenced` per
        // attachment (and attachments per reference) is
        // O(refs x attachments) on a hostile body.
        let referenced_set: HashSet<&str> = referenced.iter().map(String::as_str).collect();
        let attachment_paths: HashSet<&str> = note
            .attachments
            .iter()
            .map(|a| a.relative_path.as_str())
            .collect();
        for att in &note.attachments {
            report.total_attachments += 1;
            // Saturating: `size_bytes` is a recorded figure a
            // caller can set past any real file (public
            // `add_attachment` takes it verbatim), so two huge
            // records must saturate the total, not overflow.
            report.total_bytes = report.total_bytes.saturating_add(att.size_bytes);
            match &att.sha256_hex {
                Some(hash) => {
                    // Clone-on-miss: entry(to_ascii_lowercase)
                    // cloned every hash even when the group
                    // already existed.
                    if hash.bytes().all(|b| !b.is_ascii_uppercase()) {
                        if !by_hash.contains_key(hash.as_str()) {
                            by_hash.insert(hash.clone(), Vec::new());
                        }
                        by_hash
                            .get_mut(hash.as_str())
                            .expect("group present")
                            .push((att.id, att.size_bytes));
                    } else {
                        by_hash
                            .entry(hash.to_ascii_lowercase())
                            .or_default()
                            .push((att.id, att.size_bytes));
                    }
                }
                None => report.unverifiable.push(att.id),
            }
            if !referenced_set.contains(att.relative_path.as_str()) {
                report.orphans.push(att.id);
            }
        }
        for path in referenced {
            if !attachment_paths.contains(path.as_str()) {
                if report.missing_references.len() < MAX_MISSING_REFERENCES {
                    report.missing_references.push((note.id, path));
                } else {
                    report.missing_references_truncated += 1;
                }
            }
        }
    }
    for group in by_hash.values() {
        if group.len() > 1 {
            report.duplicate_bytes = group[1..]
                .iter()
                .fold(report.duplicate_bytes, |acc, (_, size)| {
                    acc.saturating_add(*size)
                });
            report
                .duplicate_groups
                .push(group.iter().map(|(id, _)| *id).collect());
        }
    }
    report
}

/// Per-notebook / unfiled storage accounting, largest first.
pub fn storage_by_notebook(store: &Store) -> Vec<(Option<Id>, u64, usize)> {
    let mut map: BTreeMap<Option<Id>, (u64, usize)> = BTreeMap::new();
    for note in &store.notes {
        let entry = map.entry(note.notebook_id).or_default();
        for att in &note.attachments {
            entry.0 = entry.0.saturating_add(att.size_bytes);
            entry.1 += 1;
        }
    }
    let mut out: Vec<(Option<Id>, u64, usize)> =
        map.into_iter().map(|(k, (b, n))| (k, b, n)).collect();
    out.sort_by(|a, b| b.1.cmp(&a.1));
    out
}

/// Would adding `incoming_bytes` exceed `quota_bytes`?
/// `None` quota = unlimited.
pub fn quota_exceeded(store: &Store, quota_bytes: Option<u64>, incoming_bytes: u64) -> bool {
    match quota_bytes {
        None => false,
        // Subtract form: a saturating-add compare would call
        // total=u64::MAX + 1 "within" a u64::MAX quota.
        // Direct saturating sum: routing through audit()
        // parsed every note body to answer a totals
        // question.
        Some(quota) => {
            let total = store
                .notes
                .iter()
                .flat_map(|note| note.attachments.iter())
                .fold(0u64, |total, att| total.saturating_add(att.size_bytes));
            incoming_bytes > quota.saturating_sub(total)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn att(id: Id, name: &str, bytes: &[u8], path: &str) -> Attachment {
        Attachment {
            id,
            file_name: name.into(),
            mime: Attachment::guess_mime(name).into(),
            size_bytes: bytes.len() as u64,
            sha256_hex: Some(sha256_hex(bytes)),
            relative_path: path.into(),
        }
    }

    #[test]
    fn verify_and_backfill() {
        let a = att(1, "x.png", b"hello", "attachments/x.png");
        assert_eq!(verify(&a, b"hello"), Integrity::Verified);
        assert_eq!(verify(&a, b"hellx"), Integrity::HashMismatch);
        assert!(matches!(verify(&a, b"hi"), Integrity::SizeMismatch { .. }));
        let mut legacy = a.clone();
        legacy.sha256_hex = None;
        assert_eq!(verify(&legacy, b"hello"), Integrity::Unknown);
        assert!(backfill_hash(&mut legacy, b"hello"));
        assert_eq!(verify(&legacy, b"hello"), Integrity::Verified);
        // Known SHA-256 test vector.
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn safe_names_and_dedupe() {
        assert_eq!(safe_file_name("../../etc/passwd"), "passwd");
        assert_eq!(safe_file_name("C:\\Users\\x\\a b?.png"), "a b-.png");
        assert_eq!(safe_file_name("..."), "attachment");
        assert_eq!(safe_file_name(".hidden"), "hidden");
        // Windows device names are neutralized, extension or not.
        assert_eq!(safe_file_name("CON.txt"), "_CON.txt");
        assert_eq!(safe_file_name("nul"), "_nul");
        assert_eq!(safe_file_name("Com1.png"), "_Com1.png");
        assert_eq!(safe_file_name("CON .txt"), "_CON .txt");
        assert_eq!(safe_file_name("COM\u{b9}.txt"), "_COM\u{b9}.txt");
        // `$` is already neutralized to `-`, so CLOCK$ cannot
        // reach the stem check as a device name.
        assert_eq!(safe_file_name("CLOCK$.txt"), "CLOCK-.txt");
        assert_eq!(safe_file_name("COM0.txt"), "_COM0.txt");
        assert_eq!(safe_file_name("console.txt"), "console.txt");
        // Over-long names truncate in bytes, keeping the extension.
        let long = safe_file_name(&format!("{}.png", "a".repeat(300)));
        assert!(long.len() <= 200 && long.ends_with(".png"), "{long}");
        let wide = safe_file_name(&format!("{}.png", "\u{e9}".repeat(200)));
        assert!(wide.len() <= 200 && wide.ends_with(".png"), "{wide}");
        let taken: HashSet<String> = ["a.png".to_string(), "a (2).png".to_string()].into();
        assert_eq!(dedupe_file_name("a.png", &taken), "a (3).png");
        assert_eq!(dedupe_file_name("b.png", &taken), "b.png");
        assert_eq!(
            dedupe_file_name("README", &["README".to_string()].into()),
            "README (2)"
        );
    }

    #[test]
    fn deduper_fills_gaps_and_skips_preexisting_suffixes() {
        // Gaps fill before the sequence extends, pre-existing
        // suffixed names are skipped, and a literal suffixed
        // name is taken as-is when free — the exact semantics
        // of probing from ` (2)` on every call.
        let taken: HashSet<String> = [
            "a.png".to_string(),
            "a (3).png".to_string(),
            "a (5).png".to_string(),
            "README".to_string(),
            "README (2)".to_string(),
        ]
        .into();
        let mut d = FileNameDeduper::from_taken(taken);
        assert_eq!(d.allocate("a.png"), "a (2).png");
        assert_eq!(d.allocate("a.png"), "a (4).png");
        assert_eq!(d.allocate("a.png"), "a (6).png");
        assert_eq!(d.allocate("a.png"), "a (7).png");
        assert_eq!(d.allocate("README"), "README (3)");
        assert_eq!(d.allocate("b (2).png"), "b (2).png");
        assert_eq!(d.allocate("b.png"), "b.png");
        assert_eq!(d.allocate("b.png"), "b (3).png");
        // A taken literal suffixed name suffixes its own stem.
        assert_eq!(d.allocate("a (3).png"), "a (3) (2).png");
        assert_eq!(d.allocate("a (3).png"), "a (3) (3).png");
    }

    #[test]
    fn deduper_matches_one_shot_probing_on_mixed_sequence() {
        // Equivalence pin: a deterministic pseudo-random stream
        // over a small pool (so collisions, gaps, literal
        // suffixed names, multi-dot and dotfile names all recur)
        // must allocate exactly what repeated one-shot
        // `dedupe_file_name` + insert allocates.
        const POOL: &[&str] = &[
            "a.png",
            "a (2).png",
            "a (3).png",
            "b.png",
            "README",
            "README (2)",
            ".png",
            "a.tar.gz",
            "a.",
            "map (10).png",
            "map.png",
        ];
        let seed: HashSet<String> = [
            "a.png".to_string(),
            "a (4).png".to_string(),
            "map.png".to_string(),
        ]
        .into();
        let mut deduper = FileNameDeduper::from_taken(seed.clone());
        let mut taken = seed;
        let mut state: u64 = 0x9e37_79b9_7f4a_7c15;
        for _ in 0..2_000 {
            // xorshift64*: deterministic, no new dependency.
            let drawn = foundation::checksum::xorshift64star_next(&mut state);
            let name = POOL[(drawn >> 59) as usize % POOL.len()];
            let expected = dedupe_file_name(name, &taken);
            taken.insert(expected.clone());
            assert_eq!(deduper.allocate(name), expected, "allocating {name:?}");
        }
    }

    #[test]
    fn deduper_many_same_name_stays_linear() {
        // ENEX import can carry up to 10,000 notes x 256
        // resources into one folder; a hostile export naming
        // every resource alike made suffix probing O(k^2)
        // (~1.25 billion probes at this size). The counter
        // makes each allocation amortized O(1), so this
        // completes instantly and names stay sequential.
        const N: usize = 50_000;
        let mut d = FileNameDeduper::new();
        assert_eq!(d.allocate("map.png"), "map.png");
        let mut last = String::new();
        for n in 2..=N {
            last = d.allocate("map.png");
            if n == 2 || n == 3 || n == N {
                assert_eq!(last, format!("map ({n}).png"));
            }
        }
        assert_eq!(last, format!("map ({N}).png"));
        // A folder pre-filled with a long suffixed run is
        // skipped once, then allocation continues past it.
        let mut taken: HashSet<String> = ["map.png".to_string()].into();
        for n in 2..=20_000 {
            taken.insert(format!("map ({n}).png"));
        }
        let mut d = FileNameDeduper::from_taken(taken);
        assert_eq!(d.allocate("map.png"), "map (20001).png");
        assert_eq!(d.allocate("map.png"), "map (20002).png");
    }

    #[test]
    fn audit_finds_dupes_orphans_missing() {
        let mut s = Store::new();
        let nb = s.create_notebook("Work", 0);
        let n1 = s.create_note(
            "One",
            "![chart](attachments/chart.png)\n\n[spec](attachments/spec.pdf)\n\n![gone](attachments/gone.png)\n",
            Some(nb),
            100,
        );
        let chart = att(0, "chart.png", b"chart-bytes", "attachments/chart.png");
        let id1 = s
            .add_attachment(
                n1,
                "chart.png",
                chart.size_bytes,
                chart.sha256_hex.clone(),
                "attachments/chart.png",
                100,
            )
            .unwrap();
        let id2 = s
            .add_attachment(
                n1,
                "spec.pdf",
                4,
                Some(sha256_hex(b"spec")),
                "attachments/spec.pdf",
                100,
            )
            .unwrap();
        // Same bytes as chart, different note, unreferenced.
        let n2 = s.create_note("Two", "no embeds", None, 200);
        let id3 = s
            .add_attachment(
                n2,
                "chart-copy.png",
                chart.size_bytes,
                chart.sha256_hex.clone(),
                "attachments/chart-copy.png",
                200,
            )
            .unwrap();
        let id4 = s
            .add_attachment(n2, "legacy.bin", 10, None, "attachments/legacy.bin", 200)
            .unwrap();
        let report = audit(&s);
        assert_eq!(report.total_attachments, 4);
        assert_eq!(report.duplicate_groups, vec![vec![id1, id3]]);
        assert_eq!(report.duplicate_bytes, chart.size_bytes);
        assert!(report.orphans.contains(&id3));
        assert!(report.orphans.contains(&id4));
        assert!(!report.orphans.contains(&id1));
        assert!(!report.orphans.contains(&id2));
        assert_eq!(
            report.missing_references,
            vec![(n1, "attachments/gone.png".to_string())]
        );
        assert_eq!(report.unverifiable, vec![id4]);
        assert!(quota_exceeded(&s, Some(report.total_bytes), 1));
        assert!(!quota_exceeded(&s, None, u64::MAX / 2));
        let storage = storage_by_notebook(&s);
        // Largest first: unfiled (chart copy + legacy) beats Work.
        assert_eq!(storage[0].0, None);
        assert!(storage
            .iter()
            .any(|(nb_id, bytes, n)| *nb_id == Some(nb) && *bytes == 15 && *n == 2));
        assert_eq!(
            embed_markdown(&chart),
            "![chart.png](attachments/chart.png)"
        );
    }

    #[test]
    fn huge_recorded_sizes_saturate_instead_of_overflowing() {
        // `add_attachment` records `size_bytes` verbatim, so a
        // caller (or a hand-edited store that bypassed the
        // persist caps) can hold figures whose sum overflows
        // u64. Totals must saturate, never panic or wrap.
        let mut s = Store::new();
        let n = s.create_note("T", "", None, 100);
        let hash = sha256_hex(b"same");
        s.add_attachment(
            n,
            "a.bin",
            u64::MAX,
            Some(hash.clone()),
            "attachments/a.bin",
            100,
        );
        s.add_attachment(n, "b.bin", u64::MAX, Some(hash), "attachments/b.bin", 100);
        let report = audit(&s);
        assert_eq!(report.total_bytes, u64::MAX);
        assert_eq!(report.duplicate_bytes, u64::MAX);
        assert_eq!(storage_by_notebook(&s)[0].1, u64::MAX);
        assert!(quota_exceeded(&s, Some(u64::MAX), 1));
        assert_eq!(s.stats().attachment_bytes, u64::MAX);
    }

    #[test]
    fn referenced_paths_many_distinct_refs_stays_linear() {
        // A hostile/imported body well under the 16 MiB body cap
        // can carry tens of thousands of distinct attachment
        // embeds. Deduping each new path by scanning every path
        // already collected made this quadratic (and `audit`,
        // which calls this per note, runs on the Library panel),
        // so a ~2.5 MB body hung the audit. First-occurrence
        // order and dedup must be preserved.
        const N: usize = 80_000;
        let mut body = String::new();
        for i in 0..N {
            body.push_str(&format!("![x](attachments/a{i}.png)\n\n"));
        }
        // Duplicates of the first/last refs add nothing.
        body.push_str("![x](attachments/a0.png)\n\n![x](attachments/a79999.png)\n");
        let paths = referenced_paths(&body);
        assert_eq!(paths.len(), N);
        assert_eq!(
            paths.first().map(String::as_str),
            Some("attachments/a0.png")
        );
        assert_eq!(
            paths.last().map(String::as_str),
            Some("attachments/a79999.png")
        );
    }
}
