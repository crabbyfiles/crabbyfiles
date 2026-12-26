//! Office theme variants (Leap-43): recorded theme
//! colour/font/effects variants over the existing slide
//! master and document styles, with a variant audit
//! (missing slots, contrast) and an apply-theme plan,
//! shared by the Slides panel, the `--theme-variants` CLI
//! and the `theme_variants` / `_record` agent verbs.
//!
//! Honest scope: recorded editor model only. Nothing is
//! rendered or exported beyond the existing paths; the
//! plan says what applying a variant would change.
//! Persistence is strict atomic owner-only (0600);
//! symlink / corrupt / oversized files are refused and
//! bounds refuse rather than clamp.

use std::fs;
use std::io::{Read as _, Write as _};
use std::path::{Path, PathBuf};

pub const MAX_BYTES: usize = 256 * 1024;
pub const MAX_ENTRIES: usize = 500;

fn valid_text(text: &str, what: &str, max: usize) -> Result<(), String> {
    if text.trim().is_empty() || text.trim() != text {
        return Err(format!("{what} is empty or padded"));
    }
    if text.chars().count() > max {
        return Err(format!("{what} over {max} chars; refusing"));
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
    if text.chars().any(|c| {
        c.is_control() || c == '|' || c == ';' || format(c) || (c.is_whitespace() && c != ' ')
    }) {
        return Err(format!("{what} holds control or format characters"));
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
                "{what} carries credential-shaped material; refusing to store secrets"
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
                    "{what} carries URL credentials; refusing to store secrets"
                ));
            }
        }
    }
    Ok(())
}
fn esc(text: &str) -> String {
    text.replace('%', "%25")
        .replace('|', "%7C")
        .replace('\n', "%0A")
        .replace('\r', "%0D")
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

pub const VARIANT_KINDS: [&str; 4] = ["light", "dark", "high-contrast", "custom"];
pub const EFFECTS: [&str; 4] = ["none", "subtle", "moderate", "intense"];
pub const SLOTS: [&str; 6] = [
    "background",
    "ink",
    "accent",
    "heading-font",
    "body-font",
    "effects",
];

fn valid_colour(text: &str, what: &str) -> Result<(), String> {
    let hex = text.strip_prefix('#').unwrap_or("");
    if hex.len() != 6 || !hex.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err(format!(
            "theme variant {what} colour {text:?} wants #RRGGBB or -; refusing"
        ));
    }
    Ok(())
}
fn luminance(colour: &str) -> f64 {
    let h = colour.trim_start_matches('#');
    let ch = |i: usize| u8::from_str_radix(&h[i..i + 2], 16).unwrap_or(0) as f64 / 255.0;
    let lin = |v: f64| {
        if v <= 0.03928 {
            v / 12.92
        } else {
            ((v + 0.055) / 1.055).powf(2.4)
        }
    };
    0.2126 * lin(ch(0)) + 0.7152 * lin(ch(2)) + 0.0722 * lin(ch(4))
}
pub fn contrast_ratio(a: &str, b: &str) -> f64 {
    let (la, lb) = (luminance(a), luminance(b));
    let (hi, lo) = if la > lb { (la, lb) } else { (lb, la) };
    (hi + 0.05) / (lo + 0.05)
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ThemeVariant {
    pub name: String,
    pub kind: String,
    /// Colour/font/effects slots; "-" records a missing
    /// slot the audit flags (never silently filled).
    pub background: String,
    pub ink: String,
    pub accent: String,
    pub heading_font: String,
    pub body_font: String,
    pub effects: String,
}
impl ThemeVariant {
    pub fn validate(&self) -> Result<(), String> {
        valid_text(&self.name, "theme variant name", 80)?;
        if !VARIANT_KINDS.contains(&self.kind.as_str()) {
            return Err(format!(
                "theme variant kind {:?} wants one of {}; refusing",
                self.kind,
                VARIANT_KINDS.join("|")
            ));
        }
        for (value, what) in [
            (&self.background, "background"),
            (&self.ink, "ink"),
            (&self.accent, "accent"),
        ] {
            if value != "-" {
                valid_colour(value, what)?;
            }
        }
        for (value, what) in [
            (&self.heading_font, "heading font"),
            (&self.body_font, "body font"),
        ] {
            if value != "-" {
                valid_text(value, &format!("theme variant {what}"), 60)?;
            }
        }
        if self.effects != "-" && !EFFECTS.contains(&self.effects.as_str()) {
            return Err(format!(
                "theme variant effects {:?} wants one of {} or -; refusing",
                self.effects,
                EFFECTS.join("|")
            ));
        }
        Ok(())
    }
    pub fn missing_slots(&self) -> Vec<&'static str> {
        let values = [
            &self.background,
            &self.ink,
            &self.accent,
            &self.heading_font,
            &self.body_font,
            &self.effects,
        ];
        SLOTS
            .iter()
            .zip(values)
            .filter(|(_, v)| *v == "-")
            .map(|(slot, _)| *slot)
            .collect()
    }
    /// Spec: `name|kind|background|ink|accent|heading|body|effects`
    /// (any slot may be `-` for missing).
    pub fn parse_spec(spec: &str) -> Result<ThemeVariant, String> {
        let parts: Vec<&str> = spec.split('|').collect();
        if parts.len() != 8 {
            return Err(format!(
                "theme variant spec {spec:?} wants name|kind|background|ink|accent|heading-font|body-font|effects"
            ));
        }
        let variant = ThemeVariant {
            name: parts[0].trim().into(),
            kind: parts[1].trim().into(),
            background: parts[2].trim().into(),
            ink: parts[3].trim().into(),
            accent: parts[4].trim().into(),
            heading_font: parts[5].trim().into(),
            body_font: parts[6].trim().into(),
            effects: parts[7].trim().into(),
        };
        variant.validate()?;
        Ok(variant)
    }
    pub fn spec(&self) -> String {
        format!(
            "{}|{}|{}|{}|{}|{}|{}|{}",
            self.name,
            self.kind,
            self.background,
            self.ink,
            self.accent,
            self.heading_font,
            self.body_font,
            self.effects
        )
    }
    pub fn line(&self) -> String {
        format!(
            "variant {:?} ({}) {} on {}, accent {}, fonts {}/{}, effects {}",
            self.name,
            self.kind,
            self.ink,
            self.background,
            self.accent,
            self.heading_font,
            self.body_font,
            self.effects
        )
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ThemeVariantsBook {
    pub document: String,
    pub base_theme: String,
    pub active: String,
    pub variants: Vec<ThemeVariant>,
}
impl Default for ThemeVariantsBook {
    fn default() -> Self {
        ThemeVariantsBook {
            document: "document".into(),
            base_theme: "Crabby".into(),
            active: "-".into(),
            variants: Vec::new(),
        }
    }
}
impl ThemeVariantsBook {
    pub fn validate(&self) -> Result<(), String> {
        valid_text(&self.document, "theme variants document", 120)?;
        valid_text(&self.base_theme, "theme variants base theme", 80)?;
        if self.active != "-" {
            valid_text(&self.active, "theme variants active variant", 80)?;
            if !self
                .variants
                .iter()
                .any(|v| v.name.eq_ignore_ascii_case(&self.active))
            {
                return Err(format!(
                    "theme variants active {:?} is not a recorded variant; refusing",
                    self.active
                ));
            }
        }
        if self.variants.len() > MAX_ENTRIES {
            return Err(format!("already {MAX_ENTRIES} variants; refusing"));
        }
        for (i, variant) in self.variants.iter().enumerate() {
            variant.validate()?;
            if self.variants[..i]
                .iter()
                .any(|v| v.name.eq_ignore_ascii_case(&variant.name))
            {
                return Err(format!(
                    "theme variant {:?} is recorded twice; refusing",
                    variant.name
                ));
            }
        }
        Ok(())
    }
    fn header_fields(&self) -> Vec<String> {
        vec![
            self.document.clone(),
            self.base_theme.clone(),
            self.active.clone(),
        ]
    }
    fn from_header(parts: Vec<String>) -> Result<ThemeVariantsBook, String> {
        if parts.len() != 3 {
            return Err("theme variants book record is malformed".into());
        }
        Ok(ThemeVariantsBook {
            document: parts[0].clone(),
            base_theme: parts[1].clone(),
            active: parts[2].clone(),
            variants: Vec::new(),
        })
    }
    fn entry_specs(&self) -> Vec<String> {
        self.variants.iter().map(|v| v.spec()).collect()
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
        let variant = ThemeVariant::parse_spec(spec)?;
        if self.variants.len() >= MAX_ENTRIES {
            return Err(format!("already {MAX_ENTRIES} variants; refusing"));
        }
        if self
            .variants
            .iter()
            .any(|v| v.name.eq_ignore_ascii_case(&variant.name))
        {
            return Err(format!(
                "theme variant {:?} already recorded; refusing duplicate",
                variant.name
            ));
        }
        let line = variant.line();
        self.variants.push(variant);
        Ok(line)
    }
    /// Header: `base-theme|active` (either may be empty);
    /// variants: `name|kind|bg|ink|accent|heading|body|effects;...`.
    pub fn parse_spec(
        document: &str,
        header: &str,
        variants: &str,
    ) -> Result<ThemeVariantsBook, String> {
        let mut book = ThemeVariantsBook {
            document: document.trim().into(),
            ..ThemeVariantsBook::default()
        };
        if !header.trim().is_empty() {
            let parts: Vec<&str> = header.split('|').collect();
            if parts.len() != 2 {
                return Err(format!(
                    "theme variants header {header:?} wants base-theme|active"
                ));
            }
            if !parts[0].trim().is_empty() {
                book.base_theme = parts[0].trim().into();
            }
            if !parts[1].trim().is_empty() {
                book.active = parts[1].trim().into();
            }
        }
        for part in variants.split(';').filter(|p| !p.trim().is_empty()) {
            book.record_entry_candidate(part.trim())?;
        }
        book.validate()?;
        Ok(book)
    }
    /// Record one variant, or `apply:<name>` to mark the
    /// recorded variant active in the model. Applying a
    /// variant with missing slots refuses: the audit gap
    /// must be filled first, never silently defaulted.
    pub fn apply_record(&mut self, spec: &str) -> Result<Vec<String>, String> {
        let mut candidate = self.clone();
        let lines = candidate.apply_record_candidate(spec)?;
        candidate.validate()?;
        *self = candidate;
        Ok(lines)
    }

    fn apply_record_candidate(&mut self, spec: &str) -> Result<Vec<String>, String> {
        if let Some(name) = spec.trim().strip_prefix("apply:") {
            let name = name.trim();
            let variant = self
                .variants
                .iter()
                .find(|v| v.name.eq_ignore_ascii_case(name))
                .ok_or_else(|| format!("theme variant {name:?} is not recorded; refusing"))?;
            let missing = variant.missing_slots();
            if !missing.is_empty() {
                return Err(format!(
                    "theme variant {:?} is missing slot(s) {}; refusing to apply",
                    variant.name,
                    missing.join(", ")
                ));
            }
            self.active = variant.name.clone();
            self.validate()?;
            return Ok(vec![
                format!(
                    "Marked variant {:?} active for document {:?} in the model.",
                    self.active, self.document
                ),
                "Editor model only: nothing was rendered or exported.".into(),
            ]);
        }
        let line = self.record_entry_candidate(spec)?;
        self.validate()?;
        Ok(vec![
            format!("Recorded {line} for document {:?}.", self.document),
            "Editor model only: nothing was rendered or exported.".into(),
        ])
    }
    /// Variant audit: missing slots, contrast, kind cover.
    pub fn findings(&self) -> Vec<String> {
        let mut lines = Vec::new();
        if self.variants.is_empty() {
            lines.push("empty: no theme variants recorded".into());
        }
        for variant in &self.variants {
            let missing = variant.missing_slots();
            if !missing.is_empty() {
                lines.push(format!(
                    "missing-slot: variant {:?} has no {} recorded",
                    variant.name,
                    missing.join(", ")
                ));
            }
            if variant.background != "-" && variant.ink != "-" {
                let ratio = contrast_ratio(&variant.background, &variant.ink);
                if ratio < 4.5 {
                    lines.push(format!(
                        "contrast: variant {:?} ink {} on background {} is {ratio:.2}:1, under the 4.5:1 text floor",
                        variant.name, variant.ink, variant.background
                    ));
                }
            }
            if variant.accent != "-"
                && variant.background != "-"
                && variant.accent.eq_ignore_ascii_case(&variant.background)
            {
                lines.push(format!(
                    "contrast: variant {:?} accent equals its background, accents would be invisible",
                    variant.name
                ));
            }
        }
        for kind in ["light", "dark"] {
            if !self.variants.is_empty() && !self.variants.iter().any(|v| v.kind == kind) {
                lines.push(format!("missing-kind: no {kind} variant recorded"));
            }
        }
        if self.active == "-" && !self.variants.is_empty() {
            lines.push("inactive: no variant is marked active".into());
        }
        if lines.is_empty() {
            lines.push(format!(
                "Variant audit clean: {} variant(s), slots complete, contrast at or over 4.5:1.",
                self.variants.len()
            ));
        }
        lines
    }
    /// What applying the active (or first complete) variant
    /// would change, slot by slot.
    pub fn plan(&self) -> Vec<String> {
        let chosen = self
            .variants
            .iter()
            .find(|v| v.name.eq_ignore_ascii_case(&self.active))
            .or_else(|| self.variants.iter().find(|v| v.missing_slots().is_empty()));
        let mut lines = vec![format!(
            "Apply-theme plan for document {:?} (base theme {:?}, active {:?}):",
            self.document, self.base_theme, self.active
        )];
        match chosen {
            Some(v) => {
                lines.push(format!(
                    "  background {} / ink {} / accent {} would replace the base colours",
                    v.background, v.ink, v.accent
                ));
                lines.push(format!(
                    "  heading font {:?} / body font {:?} / effects {} would replace the base fonts and effects",
                    v.heading_font, v.body_font, v.effects
                ));
            }
            None => lines.push(
                "  no complete variant recorded; fill the missing slots before applying".into(),
            ),
        }
        lines.push(
            "Plan only: no document was changed, rendered or exported beyond the existing paths."
                .into(),
        );
        lines
    }
    pub fn summary(&self) -> String {
        format!(
            "theme variants: {:?} base {:?}, {} variant(s), active {:?}",
            self.document,
            self.base_theme,
            self.variants.len(),
            self.active
        )
    }
    pub fn lines(&self, max: usize) -> Vec<String> {
        let mut lines = vec![self.summary()];
        lines.extend(
            self.variants
                .iter()
                .take(max)
                .map(|v| format!("  {}", v.line())),
        );
        lines.extend(self.findings().into_iter().take(max));
        lines.extend(self.plan().into_iter().take(max));
        lines.push("Recorded editor model only: nothing was rendered or exported.".into());
        lines
    }
    pub fn demo() -> ThemeVariantsBook {
        ThemeVariantsBook::parse_spec(
            "Q1 Review",
            "Crabby|Crabby Light",
            "Crabby Light|light|#FFFFFF|#1A1A1A|#C2410C|Sans Bold|Sans|subtle;\
             Crabby Dark|dark|#171717|#F5F0E8|#FB923C|Sans Bold|Sans|subtle;\
             Draft Contrast|custom|#FFFFFF|#EEEEEE|-|Sans|-|-",
        )
        .expect("demo theme variants book is valid")
    }
}

impl ThemeVariantsBook {
    pub fn encode(&self) -> String {
        let mut out = String::from("crabby-office-theme-variants v1\n");
        out.push_str(&format!(
            "book: {}\n",
            self.header_fields()
                .iter()
                .map(|f| esc(f))
                .collect::<Vec<_>>()
                .join("|")
        ));
        for spec in self.entry_specs() {
            out.push_str(&format!("entry: {}\n", esc(&spec)));
        }
        out
    }
    pub fn decode(text: &str) -> Result<ThemeVariantsBook, String> {
        let mut lines = text.lines();
        if lines.next() != Some("crabby-office-theme-variants v1") {
            return Err("theme-variants file has an unknown header".into());
        }
        let mut book: Option<ThemeVariantsBook> = None;
        for line in lines {
            if let Some(rest) = line.strip_prefix("book: ") {
                if book.is_some() {
                    return Err("theme-variants file repeats the book record".into());
                }
                let parts: Result<Vec<String>, String> = rest.split('|').map(unesc).collect();
                book = Some(ThemeVariantsBook::from_header(parts?)?);
            } else if let Some(rest) = line.strip_prefix("entry: ") {
                let book = book
                    .as_mut()
                    .ok_or("theme-variants entry before the book record")?;
                book.record_entry_candidate(&unesc(rest)?)?;
            } else {
                return Err(format!(
                    "theme-variants file has an unknown record {line:?}"
                ));
            }
        }
        let book = book.ok_or("theme-variants file has no book record")?;
        book.validate()?;
        Ok(book)
    }
}

pub const THEME_VARIANTS_FILE: &str = "theme-variants.txt";
pub fn theme_variants_path(dir: &Path) -> PathBuf {
    dir.join(THEME_VARIANTS_FILE)
}
pub fn load_theme_variants(dir: &Path) -> Result<Option<ThemeVariantsBook>, String> {
    let path = theme_variants_path(dir);
    let meta = match fs::symlink_metadata(&path) {
        Ok(meta) => meta,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("cannot read {}: {e}", path.display())),
    };
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(format!(
            "theme-variants {} is not a regular non-symlink file; refusing",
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
            "theme-variants file {} is too large",
            path.display()
        ));
    }
    let text = String::from_utf8(buf)
        .map_err(|_| format!("theme-variants file {} is not UTF-8", path.display()))?;
    ThemeVariantsBook::decode(&text).map(Some)
}
pub fn save_theme_variants(dir: &Path, book: &ThemeVariantsBook) -> Result<PathBuf, String> {
    book.validate()?;
    fs::create_dir_all(dir).map_err(|e| e.to_string())?;
    let path = theme_variants_path(dir);
    if let Ok(meta) = fs::symlink_metadata(&path) {
        if meta.file_type().is_symlink() || !meta.is_file() {
            return Err(format!(
                "theme-variants {} is not a regular non-symlink file; refusing to overwrite",
                path.display()
            ));
        }
    }
    use std::sync::atomic::{AtomicU64, Ordering};
    static SAVE_COUNTER: AtomicU64 = AtomicU64::new(0);
    let tmp = dir.join(format!(
        ".theme-variants.tmp-{}-{}",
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
    use super::*;
    #[test]
    fn demo_audit_and_plan() {
        let book = ThemeVariantsBook::demo();
        let findings = book.findings().join("\n");
        assert!(findings.contains("missing-slot: variant"), "{findings}");
        assert!(!book.plan().is_empty());
        assert!(book.lines(50).join("\n").contains("model only"));
    }
    #[test]
    fn bounds_duplicates_and_secrets_refuse() {
        assert!(ThemeVariantsBook::parse_spec(
            "D",
            "",
            "A|weird|#FFFFFF|#000000|#111111|Sans|Sans|none"
        )
        .is_err());
        assert!(ThemeVariantsBook::parse_spec(
            "D",
            "",
            "A|light|red|#000000|#111111|Sans|Sans|none"
        )
        .is_err());
        assert!(ThemeVariantsBook::parse_spec(
            "D",
            "",
            "A|light|#FFFFFF|#000000|#111111|Sans|Sans|wild"
        )
        .is_err());
        let mut book = ThemeVariantsBook::demo();
        assert!(
            book.apply_record("Crabby Light|light|#FFFFFF|#000000|#111111|Sans|Sans|none")
                .is_err(),
            "duplicate"
        );
        assert!(
            book.apply_record("apply:Draft Contrast").is_err(),
            "missing slots refuse apply"
        );
        assert!(book.apply_record("apply:Nope").is_err());
        book.apply_record("apply:Crabby Dark").unwrap();
        assert_eq!(book.active, "Crabby Dark");
        assert!(ThemeVariantsBook::parse_spec(
            "password=x",
            "",
            "A|light|#FFFFFF|#000000|#111111|Sans|Sans|none"
        )
        .is_err());
    }
    #[test]
    fn encode_decode_corrupt_and_persistence_0600() {
        let book = ThemeVariantsBook::demo();
        assert_eq!(ThemeVariantsBook::decode(&book.encode()).unwrap(), book);
        assert!(ThemeVariantsBook::decode("nope\n").is_err());
        assert!(ThemeVariantsBook::decode(&format!("{}junk\n", book.encode())).is_err());
        let dir =
            std::env::temp_dir().join(format!("crabby-theme-variants-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        assert_eq!(load_theme_variants(&dir).unwrap(), None);
        save_theme_variants(&dir, &book).unwrap();
        assert_eq!(load_theme_variants(&dir).unwrap(), Some(book.clone()));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                fs::metadata(theme_variants_path(&dir))
                    .unwrap()
                    .permissions()
                    .mode()
                    & 0o777,
                0o600
            );
            let target = dir.join("elsewhere.txt");
            fs::write(&target, book.encode()).unwrap();
            fs::remove_file(theme_variants_path(&dir)).unwrap();
            std::os::unix::fs::symlink(&target, theme_variants_path(&dir)).unwrap();
            assert!(load_theme_variants(&dir).is_err());
            assert!(save_theme_variants(&dir, &book).is_err());
        }
        let _ = fs::remove_dir_all(&dir);
    }
    #[test]
    fn refused_apply_record_leaves_book_unchanged() {
        let mut book = ThemeVariantsBook::demo();
        book.document = " Q1 Review ".into();
        let snapshot = book.clone();
        assert!(book
            .apply_record("Extra|light|#FFFFFF|#000000|#111111|Sans|Sans|none")
            .is_err());
        assert_eq!(book, snapshot);
        assert!(book.apply_record("apply:Crabby Dark").is_err());
        assert_eq!(book, snapshot);
    }
    #[test]
    fn seed_invalid_book_refuses_direct_record_and_save() {
        // Directly-constructed invalid book (padded header):
        // a fresh valid record must refuse whole-book and
        // leave the book byte-identical, and save must refuse.
        let mut book = ThemeVariantsBook::demo();
        book.document = " Q1 Review ".into();
        let snapshot = book.clone();
        assert!(book
            .record_entry("Fresh|light|#FFFFFF|#1A1A1A|#C2410C|Sans|Sans|subtle")
            .is_err());
        assert_eq!(book, snapshot);
        let dir = std::env::temp_dir().join(format!(
            "crabby-office-theme_variants-seed-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        assert!(save_theme_variants(&dir, &book).is_err());
        assert!(!theme_variants_path(&dir).exists());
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
            let mut book = ThemeVariantsBook::demo();
            book.document = bad.into();
            assert!(book.validate().is_err(), "{bad:?} must refuse");
        }
    }
}
