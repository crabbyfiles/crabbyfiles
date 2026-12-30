//! Writer text boxes manager (Leap-47): recorded model shared by GUI, CLI and agent verbs.
//! Partial-base audit: base existed, this manager layer was absent.
//! Honest scope: recorded model only; no document was read and no box was placed. Strict atomic 0600 sidecar; bounds/duplicates refuse, never clamp; secret-shaped refused.

use std::collections::HashSet;
use std::fs;
use std::io::{Read as _, Write as _};
use std::path::{Path, PathBuf};
pub const MAX_BYTES: usize = 256 * 1024;
pub const MAX_ENTRIES: usize = 500;
fn valid_text(t: &str, w: &str, m: usize) -> Result<(), String> {
    foundation::text::valid_record_text_short(t, w, m)
}
fn num(t: &str, w: &str) -> Result<u64, String> {
    foundation::text::parse_trimmed_canonical_u64_field(t, w)
}
#[allow(dead_code)]
fn inum(t: &str, w: &str) -> Result<i64, String> {
    foundation::text::parse_trimmed_canonical_i64_field(t, w)
}
fn esc(t: &str) -> String {
    foundation::text::escape_pipe_field(t)
}
fn unesc(t: &str) -> Result<String, String> {
    // Only the escapes `esc` emits, in canonical uppercase:
    // a percent-escape of an ordinary byte (%50 = 'P') or a
    // lowercase/foreign escape is a spliced file, not ours.
    let b = t.as_bytes();
    let mut o = Vec::new();
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' {
            let code = t.get(i + 1..i + 3).ok_or("bad escape")?;
            o.push(match code {
                "25" => b'%',
                "7C" => b'|',
                "0A" => b'\n',
                "0D" => b'\r',
                _ => return Err("bad escape".into()),
            });
            i += 3
        } else {
            o.push(b[i]);
            i += 1
        }
    }
    String::from_utf8(o).map_err(|_| "not UTF-8".into())
}
fn one_of(v: &str, a: &[&str], w: &str) -> Result<(), String> {
    foundation::text::one_of_field(v, a, w)
}
fn bounded(v: u64, m: u64, w: &str) -> Result<(), String> {
    foundation::text::bounded_field(v, m, w)
}
#[allow(dead_code)]
fn yes_no(v: &str, w: &str) -> Result<bool, String> {
    foundation::text::yes_no_field(v, w)
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TextBox {
    pub name: String,
    pub page: u64,
    pub anchor: String,
    pub width: u64,
    pub height: u64,
    pub wrap: String,
    pub state: String,
}
impl TextBox {
    pub fn validate(&self) -> Result<(), String> {
        valid_text(&self.name, "text box name", 80)?;
        valid_text(&self.anchor, "text box anchor", 80)?;
        one_of(&self.wrap, &["square", "tight", "none"], "text box wrap")?;
        one_of(
            &self.state,
            &["placed", "draft", "overflow"],
            "text box state",
        )?;
        bounded(self.page, 100000, "text box page")?;
        if self.page == 0 || self.width == 0 || self.height == 0 {
            return Err("text box page/width/height must be positive; refusing".into());
        }
        bounded(self.width, 10000, "text box width")?;
        bounded(self.height, 10000, "text box height")?;
        Ok(())
    }
    pub fn parse_spec(spec: &str) -> Result<Self, String> {
        let p: Vec<&str> = spec.split('|').collect();
        if p.len() != 7 {
            return Err(format!("text_boxes spec {spec:?} wants name|page|anchor|width|height|wrap(square|tight|none)|state(placed|draft|overflow)"));
        }
        let e = Self {
            name: p[0].trim().into(),
            page: num(p[1], "text box page")?,
            anchor: p[2].trim().into(),
            width: num(p[3], "text box width")?,
            height: num(p[4], "text box height")?,
            wrap: p[5].trim().into(),
            state: p[6].trim().into(),
        };
        e.validate()?;
        Ok(e)
    }
    pub fn spec(&self) -> String {
        format!(
            "{}|{}|{}|{}|{}|{}|{}",
            self.name, self.page, self.anchor, self.width, self.height, self.wrap, self.state
        )
    }
    pub fn line(&self) -> String {
        format!(
            "{} page {} anchored {} {}x{} wrap {}, {}",
            self.name, self.page, self.anchor, self.width, self.height, self.wrap, self.state
        )
    }
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TextBoxesBook {
    pub owner: String,
    pub header: u64,
    pub entries: Vec<TextBox>,
}
impl Default for TextBoxesBook {
    fn default() -> Self {
        Self {
            owner: "document".into(),
            header: 0,
            entries: Vec::new(),
        }
    }
}
impl TextBoxesBook {
    pub fn validate(&self) -> Result<(), String> {
        valid_text(&self.owner, "text_boxes owner", 120)?;
        bounded(self.header, 10000, "page_width")?;
        if self.entries.len() > MAX_ENTRIES {
            return Err("too many entries; refusing".into());
        }
        let mut seen_entries_name: HashSet<String> = HashSet::new();
        for e in &self.entries {
            e.validate()?;
            if !seen_entries_name.insert(e.name.to_lowercase()) {
                return Err(format!(
                    "text_boxes {} recorded twice; refusing duplicate",
                    e.name
                ));
            }
        }
        Ok(())
    }
    pub fn record_entry(&mut self, spec: &str) -> Result<String, String> {
        let e = TextBox::parse_spec(spec)?;
        if self.entries.len() >= MAX_ENTRIES {
            return Err("too many entries; refusing".into());
        }
        if self
            .entries
            .iter()
            .any(|x| x.name.to_lowercase() == e.name.to_lowercase())
        {
            return Err(format!(
                "text_boxes {} already recorded; refusing duplicate",
                e.name
            ));
        }
        self.validate()?;
        let l = e.line();
        self.entries.push(e);
        if let Err(err) = self.validate() {
            self.entries.pop();
            return Err(err);
        }
        Ok(l)
    }
    pub fn parse_spec(owner: &str, header: &str, entries: &str) -> Result<Self, String> {
        let mut b = Self {
            owner: owner.trim().into(),
            ..Default::default()
        };
        if !header.trim().is_empty() {
            b.header = num(header, "page_width")?
        }
        for p in entries.split(';').filter(|p| !p.trim().is_empty()) {
            b.record_entry(p.trim())?;
        }
        b.validate()?;
        Ok(b)
    }
    pub fn apply_record(&mut self, spec: &str) -> Result<Vec<String>, String> {
        let spec = spec.trim();
        if let Some(rest) = spec.strip_prefix("state:") {
            let (k, v) = rest
                .rsplit_once(':')
                .ok_or("state step wants state:<key>:<state>")?;
            self.validate()?;
            let e = self
                .entries
                .iter_mut()
                .find(|e| e.name == k)
                .ok_or_else(|| format!("no text_boxes {k} recorded; refusing"))?;
            let original = e.clone();
            let mut c = e.clone();
            c.state = v.trim().into();
            c.validate()?;
            *e = c;
            let l = e.line();
            if let Err(err) = self.validate() {
                if let Some(e) = self.entries.iter_mut().find(|e| e.name == k) {
                    *e = original;
                }
                return Err(err);
            }
            return Ok(vec![
                format!("Updated {l} in {:?}.", self.owner),
                "Recorded model only: no document was read and no box was placed.".into(),
            ]);
        }
        let l = self.record_entry(spec)?;
        self.validate()?;
        Ok(vec![
            format!("Recorded {l} in {:?}.", self.owner),
            "Recorded model only: no document was read and no box was placed.".into(),
        ])
    }
    pub fn ordered(&self) -> Vec<&TextBox> {
        let mut v: Vec<_> = self.entries.iter().collect();
        v.sort_by(|a, b| a.name.cmp(&b.name));
        v
    }
    pub fn findings(&self) -> Vec<String> {
        let mut l = Vec::new();
        if self.entries.is_empty() {
            l.push("empty: no text_boxes entries recorded".into())
        }
        for e in self.ordered() {
            if e.state == "overflow" {
                l.push(format!("overflow: text box {} spills its frame", e.name))
            }
            if e.state == "draft" {
                l.push(format!("draft: text box {} is unplaced", e.name))
            }
            if self.header == 0 && e.state == "placed" {
                l.push(format!(
                    "too-wide: text box {} placed with no page width recorded",
                    e.name
                ))
            }
            if self.header > 0 && e.width > self.header {
                l.push(format!(
                    "too-wide: text box {} width {} over page width {}",
                    e.name, e.width, self.header
                ))
            }
            if e.wrap == "none" && e.width > 400 {
                l.push(format!(
                    "no-wrap: wide text box {} overlaps body text",
                    e.name
                ))
            }
        }
        if l.is_empty() {
            l.push(format!(
                "Writer text boxes manager audit clean: {} entr(ies).",
                self.entries.len()
            ))
        }
        l
    }
    pub fn plan(&self) -> Vec<String> {
        let mut l = vec![format!(
            "Writer text boxes manager plan for {:?}:",
            self.owner
        )];
        for e in self.ordered() {
            l.push(format!(
                "  place {} on page {} at {} ({}x{}, wrap {})",
                e.name, e.page, e.anchor, e.width, e.height, e.wrap
            ))
        }
        l.push("Plan only: no document was read and no box was placed.".into());
        l
    }
    pub fn summary(&self) -> String {
        format!(
            "text_boxes: {:?}, {} entr(ies), page_width {}",
            self.owner,
            self.entries.len(),
            self.header
        )
    }
    pub fn lines(&self, max: usize) -> Vec<String> {
        let mut l = vec![self.summary()];
        l.extend(
            self.ordered()
                .iter()
                .take(max)
                .map(|e| format!("  {}", e.line())),
        );
        l.extend(self.findings().into_iter().take(max));
        l.extend(self.plan().into_iter().take(max));
        l.push("Recorded model only: no document was read and no box was placed.".into());
        l
    }
    pub fn demo() -> Self {
        Self::parse_spec("Report","600","Callout|2|intro|300|120|square|placed;Sidebar|3|results|700|200|none|overflow;Note|4|appendix|200|80|tight|draft").expect("demo text_boxes valid")
    }
    pub fn encode(&self) -> String {
        let mut o = String::from("crabby-office-text_boxes v1\n");
        o.push_str(&format!("book: {}|{}\n", esc(&self.owner), self.header));
        for e in &self.entries {
            o.push_str(&format!("entry: {}\n", esc(&e.spec())))
        }
        o
    }
    pub fn decode(text: &str) -> Result<Self, String> {
        // Refuse oversized input by name before scanning:
        // the file loader caps reads at the same bound,
        // and a direct decode of unbounded text must not
        // build (or quadratically re-scan) a huge book
        // only to refuse it in validate().
        if text.len() > MAX_BYTES {
            return Err("text-boxes file is too large".into());
        }
        let mut lines = text.lines();
        if lines.next() != Some("crabby-office-text_boxes v1") {
            return Err("text_boxes file has an unknown header".into());
        }
        let mut book: Option<Self> = None;
        for line in lines {
            if let Some(r) = line.strip_prefix("book: ") {
                if book.is_some() {
                    return Err("repeated book record".into());
                }
                let p: Vec<&str> = r.split('|').collect();
                if p.len() != 2 {
                    return Err("malformed book record".into());
                }
                book = Some(Self {
                    owner: unesc(p[0])?,
                    header: num(p[1], "page_width")?,
                    entries: Vec::new(),
                })
            } else if let Some(r) = line.strip_prefix("entry: ") {
                book.as_mut()
                    .ok_or("entry before book")?
                    .record_entry(&unesc(r)?)?;
            } else {
                return Err(format!("unknown record {line:?}"));
            }
        }
        let b = book.ok_or("no book record")?;
        b.validate()?;
        if !text.ends_with('\n') || text.contains('\r') || b.encode() != text {
            return Err("non-canonical file shape; refusing".into());
        }
        Ok(b)
    }
}
pub const FILE: &str = "text-boxes.txt";
pub fn path(dir: &Path) -> PathBuf {
    dir.join(FILE)
}
pub fn load(dir: &Path) -> Result<Option<TextBoxesBook>, String> {
    let p = path(dir);
    let m = match fs::symlink_metadata(&p) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("cannot read {}: {e}", p.display())),
    };
    if m.file_type().is_symlink() || !m.is_file() {
        return Err(format!(
            "{} is not a regular non-symlink file; refusing",
            p.display()
        ));
    }
    let f = crate::open_regular_no_follow(&p).map_err(|e| e.to_string())?;
    let mut buf = Vec::new();
    f.take(MAX_BYTES as u64 + 1)
        .read_to_end(&mut buf)
        .map_err(|e| e.to_string())?;
    if buf.len() > MAX_BYTES {
        return Err("file too large".into());
    }
    TextBoxesBook::decode(&String::from_utf8(buf).map_err(|_| "not UTF-8".to_string())?).map(Some)
}
pub fn save(dir: &Path, book: &TextBoxesBook) -> Result<PathBuf, String> {
    book.validate()?;
    fs::create_dir_all(dir).map_err(|e| e.to_string())?;
    let p = path(dir);
    if let Ok(m) = fs::symlink_metadata(&p) {
        if m.file_type().is_symlink() || !m.is_file() {
            return Err("refusing to overwrite non-regular file".into());
        }
    }
    use std::sync::atomic::{AtomicU64, Ordering};
    static C: AtomicU64 = AtomicU64::new(0);
    let tmp = dir.join(format!(
        ".text_boxes.tmp-{}-{}",
        std::process::id(),
        C.fetch_add(1, Ordering::Relaxed)
    ));
    {
        let mut o = fs::OpenOptions::new();
        o.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            o.mode(0o600);
        }
        let mut f = o.open(&tmp).map_err(|e| e.to_string())?;
        f.write_all(book.encode().as_bytes())
            .map_err(|e| e.to_string())?;
        f.sync_all().map_err(|e| e.to_string())?;
    }
    match fs::rename(&tmp, &p) {
        Ok(()) => {
            #[cfg(unix)]
            if let Ok(d) = fs::File::open(dir) {
                let _ = d.sync_all();
            }
            Ok(p)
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
        let err = TextBoxesBook::decode(&"x".repeat(MAX_BYTES + 1)).unwrap_err();
        assert!(err.contains("too large"), "{err}");
    }

    use super::*;
    #[test]
    fn demo_audit_plan_steps() {
        let mut b = TextBoxesBook::demo();
        let f = b.findings().join("\n");
        assert!(f.contains("too-wide: text box Sidebar"), "{f}");
        assert!(b.plan().len() > 2);
        let k = b.entries[0].name.clone();
        let st = b.entries[0].state.clone();
        b.apply_record(&format!("state:{k}:{st}")).unwrap();
        assert!(b.apply_record(&b.entries[0].spec()).is_err());
    }
    #[test]
    fn bounds_refuse() {
        assert!(TextBoxesBook::parse_spec("S", "0", "X|0|a|10|10|square|placed").is_err());
        assert!(TextBoxesBook::parse_spec("password=x", "", "").is_err());
    }
    #[test]
    fn persistence_0600() {
        let b = TextBoxesBook::demo();
        assert_eq!(TextBoxesBook::decode(&b.encode()).unwrap(), b);
        assert!(TextBoxesBook::decode("nope\n").is_err());
        let dir = std::env::temp_dir().join(format!("crabby-text_boxes-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        assert_eq!(load(&dir).unwrap(), None);
        save(&dir, &b).unwrap();
        assert_eq!(load(&dir).unwrap(), Some(b));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                fs::metadata(path(&dir)).unwrap().permissions().mode() & 0o777,
                0o600
            );
            let t = dir.join("else.txt");
            fs::write(&t, "x").unwrap();
            fs::remove_file(path(&dir)).unwrap();
            std::os::unix::fs::symlink(&t, path(&dir)).unwrap();
            assert!(load(&dir).is_err());
            assert!(save(&dir, &TextBoxesBook::demo()).is_err());
        }
        let _ = fs::remove_dir_all(&dir);
    }
}
