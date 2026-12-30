//! Store ratings histogram (Leap-47): recorded model shared by GUI, CLI and agent verbs.
//! Partial-base audit: base existed, this manager layer was absent.
//! Honest scope: recorded model only; no store server was contacted and no rating was fetched. Strict atomic 0600 sidecar; bounds/duplicates refuse, never clamp; secret-shaped refused.

use std::fs;
use std::io::{Read as _, Write as _};
use std::path::{Path, PathBuf};
pub const MAX_BYTES: usize = 256 * 1024;
pub const MAX_ENTRIES: usize = 500;
fn valid_text(t: &str, w: &str, m: usize) -> Result<(), String> {
    if t.trim().is_empty() || t.trim() != t {
        return Err(format!("{w} is empty or padded"));
    }
    if t.chars().count() > m {
        return Err(format!("{w} over {m} chars; refusing"));
    }
    if t.chars()
        .any(|c| c.is_control() || crate::is_format_char(c) || c == '|' || c == ';')
    {
        return Err(format!("{w} holds control or separator characters"));
    }
    let l = t.to_ascii_lowercase();
    for x in [
        "password=",
        "password:",
        "token=",
        "secret=",
        "api_key=",
        "apikey=",
        "private key",
        "bearer ",
    ] {
        if l.contains(x) {
            return Err(format!(
                "{w} carries credential-shaped material; refusing to store secrets"
            ));
        }
    }
    if let Some(p) = l.find("://") {
        let a = l[p + 3..].split('/').next().unwrap_or("");
        if a.contains('@') {
            return Err(format!("{w} carries URL credentials; refusing"));
        }
    }
    Ok(())
}
fn num(t: &str, w: &str) -> Result<u64, String> {
    foundation::text::parse_canonical_u64_field(t, w)
}
#[allow(dead_code)]
fn inum(t: &str, w: &str) -> Result<i64, String> {
    crate::parse_canonical_i64(t)
        .ok_or_else(|| format!("{w} wants a canonical whole number, got {t:?}"))
}
fn esc(t: &str) -> String {
    foundation::text::escape_pipe_field(t)
}
fn unesc(t: &str) -> Result<String, String> {
    crate::unesc_canonical(t, false)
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
pub struct RatingsHistogram {
    pub app: String,
    pub one: u64,
    pub two: u64,
    pub three: u64,
    pub four: u64,
    pub five: u64,
    pub state: String,
}
impl RatingsHistogram {
    pub fn validate(&self) -> Result<(), String> {
        valid_text(&self.app, "ratings app", 80)?;
        one_of(
            &self.state,
            &["current", "stale", "hidden"],
            "ratings state",
        )?;
        for v in [self.one, self.two, self.three, self.four, self.five] {
            bounded(v, 10000000, "ratings bucket")?
        }
        Ok(())
    }
    pub fn parse_spec(spec: &str) -> Result<Self, String> {
        let p: Vec<&str> = spec.split('|').collect();
        if p.len() != 7 {
            return Err(format!("ratings_histogram spec {spec:?} wants app|one|two|three|four|five|state(current|stale|hidden)"));
        }
        let e = Self {
            app: p[0].into(),
            one: num(p[1], "one-star")?,
            two: num(p[2], "two-star")?,
            three: num(p[3], "three-star")?,
            four: num(p[4], "four-star")?,
            five: num(p[5], "five-star")?,
            state: p[6].into(),
        };
        e.validate()?;
        Ok(e)
    }
    pub fn spec(&self) -> String {
        format!(
            "{}|{}|{}|{}|{}|{}|{}",
            self.app, self.one, self.two, self.three, self.four, self.five, self.state
        )
    }
    pub fn line(&self) -> String {
        format!(
            "{} {} rating(s), average {}.{:02}, buckets {}/{}/{}/{}/{}, {}",
            self.app,
            self.total(),
            self.avg100() / 100,
            self.avg100() % 100,
            self.one,
            self.two,
            self.three,
            self.four,
            self.five,
            self.state
        )
    }
    pub fn total(&self) -> u64 {
        // Pub buckets may bypass validate()'s bound; saturate
        // rather than panic/wrap in display math.
        [self.one, self.two, self.three, self.four, self.five]
            .into_iter()
            .fold(0u64, u64::saturating_add)
    }
    pub fn avg100(&self) -> u64 {
        // u128 keeps the weighted average exact even for
        // unvalidated u64::MAX buckets.
        let total: u128 = [self.one, self.two, self.three, self.four, self.five]
            .into_iter()
            .map(u128::from)
            .sum();
        if total == 0 {
            0
        } else {
            let weighted: u128 = u128::from(self.one)
                + 2 * u128::from(self.two)
                + 3 * u128::from(self.three)
                + 4 * u128::from(self.four)
                + 5 * u128::from(self.five);
            (weighted * 100 / total) as u64
        }
    }
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RatingsHistogramBook {
    pub owner: String,
    pub header: u64,
    pub entries: Vec<RatingsHistogram>,
}
impl Default for RatingsHistogramBook {
    fn default() -> Self {
        Self {
            owner: "store".into(),
            header: 0,
            entries: Vec::new(),
        }
    }
}
impl RatingsHistogramBook {
    pub fn validate(&self) -> Result<(), String> {
        valid_text(&self.owner, "ratings_histogram owner", 120)?;
        bounded(self.header, 1000000, "min_reviews")?;
        if self.entries.len() > MAX_ENTRIES {
            return Err("too many entries; refusing".into());
        }
        let mut seen: std::collections::HashSet<&str> = std::collections::HashSet::new();
        for e in &self.entries {
            e.validate()?;
            if !seen.insert(e.app.as_str()) {
                return Err(format!(
                    "ratings_histogram {} recorded twice; refusing duplicate",
                    e.app
                ));
            }
        }
        Ok(())
    }
    pub fn record_entry(&mut self, spec: &str) -> Result<String, String> {
        self.record_entry_inner(spec, false)
    }

    fn record_entry_inner(&mut self, spec: &str, historical: bool) -> Result<String, String> {
        let e = RatingsHistogram::parse_spec(spec)?;
        if !historical && e.state != "current" {
            return Err(format!(
                "ratings_histogram {} is new; record it current first (refusing born-{})",
                e.app, e.state
            ));
        }
        if self.entries.len() >= MAX_ENTRIES {
            return Err("too many entries; refusing".into());
        }
        if self.entries.iter().any(|x| x.app == e.app) {
            return Err(format!(
                "ratings_histogram {} already recorded; refusing duplicate",
                e.app
            ));
        }
        let l = e.line();
        self.entries.push(e);
        self.validate()?;
        Ok(l)
    }
    pub fn parse_spec(owner: &str, header: &str, entries: &str) -> Result<Self, String> {
        let mut b = Self {
            owner: owner.into(),
            ..Default::default()
        };
        if !header.is_empty() {
            b.header = num(header, "min_reviews")?
        }
        if !entries.is_empty() {
            for p in entries.split(';') {
                b.record_entry_inner(p, true)?;
            }
        }
        b.validate()?;
        Ok(b)
    }
    pub fn apply_record(&mut self, spec: &str) -> Result<Vec<String>, String> {
        if let Some(rest) = spec.strip_prefix("state:") {
            let (k, v) = rest
                .rsplit_once(':')
                .ok_or("state step wants state:<key>:<state>")?;
            let e = self
                .entries
                .iter_mut()
                .find(|e| e.app == k)
                .ok_or_else(|| format!("no ratings_histogram {k} recorded; refusing"))?;
            let mut c = e.clone();
            c.state = v.into();
            c.validate()?;
            *e = c;
            let l = e.line();
            self.validate()?;
            return Ok(vec![
                format!("Updated {l} in {:?}.", self.owner),
                "Recorded model only: no store server was contacted and no rating was fetched."
                    .into(),
            ]);
        }
        let l = self.record_entry(spec)?;
        self.validate()?;
        Ok(vec![
            format!("Recorded {l} in {:?}.", self.owner),
            "Recorded model only: no store server was contacted and no rating was fetched.".into(),
        ])
    }
    pub fn ordered(&self) -> Vec<&RatingsHistogram> {
        let mut v: Vec<_> = self.entries.iter().collect();
        v.sort_by(|a, b| a.app.cmp(&b.app));
        v
    }
    pub fn findings(&self) -> Vec<String> {
        let mut l = Vec::new();
        if self.entries.is_empty() {
            l.push("empty: no ratings_histogram entries recorded".into())
        }
        for e in self.ordered() {
            if e.state == "stale" {
                l.push(format!("stale: ratings for {} need refresh", e.app))
            }
            if e.state == "hidden" {
                l.push(format!("hidden: ratings for {} are not shown", e.app))
            }
            if self.header > 0 && e.total() < self.header {
                l.push(format!(
                    "low-sample: {} has {} rating(s) under {}",
                    e.app,
                    e.total(),
                    self.header
                ))
            }
            // u128: unvalidated pub buckets can hold
            // u64::MAX / 1<<63, where e.one * 2 panics
            // in debug and wraps (suppressing the
            // skewed finding) in release.
            if e.total() > 0 && (e.one as u128) * 2 > e.total() as u128 {
                l.push(format!(
                    "skewed: over half of {} ratings are one star",
                    e.app
                ))
            }
            if e.total() == 0 {
                l.push(format!("unrated: {} has no ratings", e.app))
            }
        }
        if l.is_empty() {
            l.push(format!(
                "Store ratings histogram audit clean: {} entr(ies).",
                self.entries.len()
            ))
        }
        l
    }
    pub fn plan(&self) -> Vec<String> {
        let mut l = vec![format!(
            "Store ratings histogram plan for {:?}:",
            self.owner
        )];
        for e in self.ordered() {
            l.push(format!(
                "  show {} histogram ({} rating(s), average {}.{:02})",
                e.app,
                e.total(),
                e.avg100() / 100,
                e.avg100() % 100
            ))
        }
        l.push("Plan only: no store server was contacted and no rating was fetched.".into());
        l
    }
    pub fn summary(&self) -> String {
        format!(
            "ratings_histogram: {:?}, {} entr(ies), min_reviews {}",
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
        l.push(
            "Recorded model only: no store server was contacted and no rating was fetched.".into(),
        );
        l
    }
    pub fn demo() -> Self {
        Self::parse_spec("local","10","crabby-notes|2|3|10|40|120|current;crabby-media|90|10|5|5|20|current;crabby-paint|0|0|1|2|3|stale").expect("demo ratings_histogram valid")
    }
    pub fn encode(&self) -> String {
        let mut o = String::from("crabby-store-ratings_histogram v1\n");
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
            return Err("ratings_histogram file is too large".into());
        }
        let mut lines = text.lines();
        if lines.next() != Some("crabby-store-ratings_histogram v1") {
            return Err("ratings_histogram file has an unknown header".into());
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
                    header: num(p[1], "min_reviews")?,
                    entries: Vec::new(),
                })
            } else if let Some(r) = line.strip_prefix("entry: ") {
                book.as_mut()
                    .ok_or("entry before book")?
                    .record_entry_inner(&unesc(r)?, true)?;
            } else {
                return Err(format!("unknown record {line:?}"));
            }
        }
        let b = book.ok_or("no book record")?;
        b.validate()?;
        Ok(b)
    }
}
pub const FILE: &str = "ratings-histogram.txt";
pub fn path(dir: &Path) -> PathBuf {
    dir.join(FILE)
}
pub fn load(dir: &Path) -> Result<Option<RatingsHistogramBook>, String> {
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
    let f = crate::open_regular_nofollow(&p).map_err(|e| e.to_string())?;
    let mut buf = Vec::new();
    f.take(MAX_BYTES as u64 + 1)
        .read_to_end(&mut buf)
        .map_err(|e| e.to_string())?;
    if buf.len() > MAX_BYTES {
        return Err("file too large".into());
    }
    RatingsHistogramBook::decode(&String::from_utf8(buf).map_err(|_| "not UTF-8".to_string())?)
        .map(Some)
}
pub fn save(dir: &Path, book: &RatingsHistogramBook) -> Result<PathBuf, String> {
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
        ".ratings_histogram.tmp-{}-{}",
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
    use super::*;
    #[test]
    fn demo_audit_plan_steps() {
        let mut b = RatingsHistogramBook::demo();
        let f = b.findings().join("\n");
        assert!(f.contains("skewed: over half of crabby-media"), "{f}");
        assert!(b.plan().len() > 2);
        let k = b.entries[0].app.clone();
        let st = b.entries[0].state.clone();
        b.apply_record(&format!("state:{k}:{st}")).unwrap();
        assert!(b.apply_record(&b.entries[0].spec()).is_err());
    }
    #[test]
    fn unvalidated_pub_buckets_do_not_overflow() {
        // Pub fields can be set without validate(); display
        // math must saturate, never panic/wrap.
        let h = RatingsHistogram {
            app: "x".into(),
            one: u64::MAX,
            two: u64::MAX,
            three: u64::MAX,
            four: u64::MAX,
            five: u64::MAX,
            state: "current".into(),
        };
        assert_eq!(h.total(), u64::MAX);
        assert_eq!(h.avg100(), 300);
        assert!(h.line().contains("average 3.00"));
    }
    #[test]
    fn skewed_finding_survives_extreme_one_star() {
        // findings()/lines() must report skewed for
        // all-MAX and 1<<63 one-star buckets instead
        // of panicking or wrapping the comparison.
        for one in [u64::MAX, 1u64 << 63] {
            let book = RatingsHistogramBook {
                owner: "store".into(),
                header: 0,
                entries: vec![RatingsHistogram {
                    app: "x".into(),
                    one,
                    two: 0,
                    three: 0,
                    four: 0,
                    five: 0,
                    state: "current".into(),
                }],
            };
            let f = book.findings().join("\n");
            assert!(f.contains("skewed: over half of x"), "{one}: {f}");
            assert!(book.lines(10).join("\n").contains("skewed"), "{one}");
        }
    }
    #[test]
    fn bounds_refuse() {
        assert!(RatingsHistogramBook::parse_spec("S", "0", "x|99999999|0|0|0|0|current").is_err());
        assert!(RatingsHistogramBook::parse_spec("password=x", "", "").is_err());
    }
    #[test]
    fn persistence_0600() {
        let b = RatingsHistogramBook::demo();
        assert_eq!(RatingsHistogramBook::decode(&b.encode()).unwrap(), b);
        assert!(RatingsHistogramBook::decode("nope\n").is_err());
        let dir =
            std::env::temp_dir().join(format!("crabby-ratings_histogram-{}", std::process::id()));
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
            assert!(save(&dir, &RatingsHistogramBook::demo()).is_err());
        }
        let _ = fs::remove_dir_all(&dir);
    }
    #[test]
    fn chief1441_decode_refuses_oversized_input_by_name() {
        let over = "x".repeat(MAX_BYTES + 1);
        assert_eq!(
            RatingsHistogramBook::decode(&over).unwrap_err(),
            "ratings_histogram file is too large"
        );
        let at = "x".repeat(MAX_BYTES);
        assert_ne!(
            RatingsHistogramBook::decode(&at).unwrap_err(),
            "ratings_histogram file is too large"
        );
    }
    #[test]
    fn chief1441_validate_duplicate_entry_refuses() {
        let mut book = RatingsHistogramBook::demo();
        let dup = book.entries[0].clone();
        book.entries.push(dup);
        assert!(book.validate().unwrap_err().contains("recorded twice"));
    }
}

pub use load as load_ratings_histogram;
pub use path as ratings_histogram_path;
pub use save as save_ratings_histogram;
