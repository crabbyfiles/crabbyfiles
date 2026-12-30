//! Print model + Save-as-PDF: pagination of the reader-extracted
//! page text and an own minimal PDF 1.4 writer (no dependencies).
//!
//! Honest scope: this prints the readable text extraction (title +
//! paragraphs), not the laid-out page — images, backgrounds and
//! CSS layout are not reproduced, and the preview UI labels that.
//! There is no OS print spooler integration yet; "Save as PDF"
//! writes a real PDF file the user can print from any viewer.
//! Text is encoded WinAnsi-ish: characters outside Latin-1 are
//! replaced with `?` in the PDF (counted, and surfaced in the UI
//! status), never silently dropped without a trace.

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PageSize {
    A4,
    Letter,
    Legal,
}

impl PageSize {
    pub fn label(self) -> &'static str {
        match self {
            PageSize::A4 => "A4",
            PageSize::Letter => "Letter",
            PageSize::Legal => "Legal",
        }
    }
    /// (width, height) in PostScript points, portrait.
    pub fn points(self) -> (f32, f32) {
        match self {
            PageSize::A4 => (595.28, 841.89),
            PageSize::Letter => (612.0, 792.0),
            PageSize::Legal => (612.0, 1008.0),
        }
    }
    pub fn next(self) -> Self {
        match self {
            PageSize::A4 => PageSize::Letter,
            PageSize::Letter => PageSize::Legal,
            PageSize::Legal => PageSize::A4,
        }
    }
    pub fn from_name(name: &str) -> Option<Self> {
        match name {
            "a4" => Some(PageSize::A4),
            "letter" => Some(PageSize::Letter),
            "legal" => Some(PageSize::Legal),
            _ => None,
        }
    }
    pub fn name(self) -> &'static str {
        match self {
            PageSize::A4 => "a4",
            PageSize::Letter => "letter",
            PageSize::Legal => "legal",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Orientation {
    Portrait,
    Landscape,
}

impl Orientation {
    pub fn label(self) -> &'static str {
        match self {
            Orientation::Portrait => "Portrait",
            Orientation::Landscape => "Landscape",
        }
    }
    pub fn toggled(self) -> Self {
        match self {
            Orientation::Portrait => Orientation::Landscape,
            Orientation::Landscape => Orientation::Portrait,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Margins {
    None,
    Narrow,
    Default,
    Wide,
}

impl Margins {
    pub fn label(self) -> &'static str {
        match self {
            Margins::None => "None",
            Margins::Narrow => "Narrow",
            Margins::Default => "Default",
            Margins::Wide => "Wide",
        }
    }
    /// Margin on every side, points.
    pub fn points(self) -> f32 {
        match self {
            Margins::None => 18.0, // printer-safe minimum, labeled
            Margins::Narrow => 36.0,
            Margins::Default => 54.0,
            Margins::Wide => 90.0,
        }
    }
    pub fn next(self) -> Self {
        match self {
            Margins::None => Margins::Narrow,
            Margins::Narrow => Margins::Default,
            Margins::Default => Margins::Wide,
            Margins::Wide => Margins::None,
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct PrintSettings {
    pub size: PageSize,
    pub orientation: Orientation,
    pub margins: Margins,
    /// 10..=200 percent.
    pub scale_pct: u16,
    pub headers_footers: bool,
    /// Page range text as typed ("1-3, 5"); empty = all pages.
    pub range_text: String,
}

impl Default for PrintSettings {
    fn default() -> Self {
        Self {
            size: PageSize::A4,
            orientation: Orientation::Portrait,
            margins: Margins::Default,
            scale_pct: 100,
            headers_footers: true,
            range_text: String::new(),
        }
    }
}

impl PrintSettings {
    pub fn page_points(&self) -> (f32, f32) {
        let (w, h) = self.size.points();
        match self.orientation {
            Orientation::Portrait => (w, h),
            Orientation::Landscape => (h, w),
        }
    }
    pub fn body_font_pt(&self) -> f32 {
        11.0 * self.scale_pct as f32 / 100.0
    }
    /// Average glyph advance for Helvetica at body size; used for
    /// wrapping so preview and PDF agree.
    fn char_width_pt(&self) -> f32 {
        self.body_font_pt() * 0.5
    }
    pub fn chars_per_line(&self) -> usize {
        let (w, _) = self.page_points();
        let usable = (w - 2.0 * self.margins.points()).max(72.0);
        ((usable / self.char_width_pt()) as usize).clamp(20, 220)
    }
    pub fn lines_per_page(&self) -> usize {
        let (_, h) = self.page_points();
        let header = if self.headers_footers { 28.0 } else { 0.0 };
        let usable = (h - 2.0 * self.margins.points() - header).max(72.0);
        let leading = self.body_font_pt() * 1.45;
        ((usable / leading) as usize).clamp(5, 120)
    }
    pub fn adjust_scale(&mut self, delta: i16) {
        self.scale_pct = (self.scale_pct as i16 + delta).clamp(10, 200) as u16;
    }
}

/// Parse a 1-based page range ("1-3, 5, 8-") against `total`.
/// Returns sorted unique page numbers; Err carries a user message.
pub fn parse_page_range(text: &str, total: usize) -> Result<Vec<usize>, String> {
    let text = text.trim();
    if text.is_empty() {
        return Ok((1..=total).collect());
    }
    // Collect clipped intervals first, then sort/merge and
    // expand only the merged coverage. Expanding every part
    // (even behind a seen-set) made a list repeating a wide
    // range ("1-100000" x 100000) iterate pages x repeats;
    // merging first bounds expansion by `total` and the rest
    // by the part count. Validation below still runs per
    // part in author order, so error precedence is unchanged.
    let mut intervals: Vec<(usize, usize)> = Vec::new();
    for part in text.split(',') {
        let part = part.trim();
        if part.is_empty() {
            return Err(format!("Empty item in page range \"{text}\""));
        }
        let (lo, hi) = match part.split_once('-') {
            Some((a, b)) => {
                let lo: usize = a
                    .trim()
                    .parse()
                    .map_err(|_| format!("Bad page number in \"{part}\""))?;
                let hi = if b.trim().is_empty() {
                    total
                } else {
                    b.trim()
                        .parse()
                        .map_err(|_| format!("Bad page number in \"{part}\""))?
                };
                (lo, hi)
            }
            None => {
                let n: usize = part
                    .parse()
                    .map_err(|_| format!("Bad page number in \"{part}\""))?;
                (n, n)
            }
        };
        if lo == 0 || hi == 0 {
            return Err("Pages are numbered from 1".into());
        }
        if lo > hi {
            return Err(format!("Range \"{part}\" runs backwards"));
        }
        if lo > total {
            return Err(format!("Page {lo} is past the end ({total} pages)"));
        }
        intervals.push((lo, hi.min(total)));
    }
    intervals.sort_unstable();
    let mut pages: Vec<usize> = Vec::new();
    let mut covered_to = 0usize;
    for (lo, hi) in intervals {
        // Skip the already-covered prefix of this interval;
        // a fully covered repeat expands nothing at all.
        let start = lo.max(covered_to.saturating_add(1));
        if start <= hi {
            pages.extend(start..=hi);
            covered_to = hi;
        }
    }
    if pages.is_empty() {
        return Err("No pages selected".into());
    }
    Ok(pages)
}

#[derive(Clone, Debug, PartialEq)]
pub struct PrintLine {
    pub text: String,
    /// Title/heading line (larger, bold in the PDF).
    pub heading: bool,
}

#[derive(Clone, Debug, PartialEq)]
pub struct PrintPage {
    pub lines: Vec<PrintLine>,
}

/// Wrap one paragraph to `width` columns on word boundaries;
/// words longer than the line are hard-split (URLs).
pub fn wrap_text(text: &str, width: usize) -> Vec<String> {
    let width = width.max(8);
    let mut lines = Vec::new();
    let mut cur = String::new();
    let mut cur_chars = 0usize;
    for word in text.split_whitespace() {
        let mut word = word;
        // Hard-split overlong words; the (width+1)-th char's
        // byte index is the cut, found in one scan per chunk
        // instead of recounting the whole remainder each time.
        while let Some((cut, _)) = word.char_indices().nth(width) {
            if !cur.is_empty() {
                lines.push(std::mem::take(&mut cur));
                cur_chars = 0;
            }
            lines.push(word[..cut].to_string());
            word = &word[cut..];
        }
        let word_chars = word.chars().count();
        if cur.is_empty() {
            cur = word.to_string();
            cur_chars = word_chars;
        } else if cur_chars + 1 + word_chars <= width {
            cur.push(' ');
            cur.push_str(word);
            cur_chars += 1 + word_chars;
        } else {
            lines.push(std::mem::take(&mut cur));
            cur = word.to_string();
            cur_chars = word_chars;
        }
    }
    if !cur.is_empty() {
        lines.push(cur);
    }
    if lines.is_empty() {
        lines.push(String::new());
    }
    lines
}

/// Paginate title + paragraphs. A blank line separates paragraphs
/// and is dropped at page tops (no orphan blank first line).
pub fn paginate(settings: &PrintSettings, title: &str, paragraphs: &[String]) -> Vec<PrintPage> {
    let width = settings.chars_per_line();
    let per_page = settings.lines_per_page();
    let mut all: Vec<PrintLine> = Vec::new();
    // Trimmed once: re-trimming (and re-comparing against)
    // a long title for every paragraph is quadratic in
    // paragraphs x title length.
    let title_trimmed = title.trim();
    if !title_trimmed.is_empty() {
        for line in wrap_text(title_trimmed, width.saturating_sub(8).max(16)) {
            all.push(PrintLine {
                text: line,
                heading: true,
            });
        }
        all.push(PrintLine {
            text: String::new(),
            heading: false,
        });
    }
    for para in paragraphs {
        if para.trim() == title_trimmed {
            continue;
        }
        for line in wrap_text(para, width) {
            all.push(PrintLine {
                text: line,
                heading: false,
            });
        }
        all.push(PrintLine {
            text: String::new(),
            heading: false,
        });
    }
    while all.last().map(|l| l.text.is_empty()).unwrap_or(false) {
        all.pop();
    }
    if all.is_empty() {
        all.push(PrintLine {
            text: "(This page has no readable text to print.)".into(),
            heading: false,
        });
    }
    let mut pages = Vec::new();
    let mut i = 0;
    while i < all.len() {
        // Skip blank lines that would head a page.
        while i < all.len() && all[i].text.is_empty() && !pages.is_empty() {
            i += 1;
        }
        if i >= all.len() {
            break;
        }
        let end = (i + per_page).min(all.len());
        pages.push(PrintPage {
            lines: all[i..end].to_vec(),
        });
        i = end;
    }
    if pages.is_empty() {
        pages.push(PrintPage { lines: Vec::new() });
    }
    pages
}

fn pdf_escape(text: &str, replaced: &mut usize) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        match c {
            '(' | ')' | '\\' => {
                out.push('\\');
                out.push(c);
            }
            c if (' '..='~').contains(&c) => out.push(c),
            c if ('\u{a0}'..='\u{ff}').contains(&c) => {
                // Latin-1 supplement maps onto WinAnsi codes here.
                out.push_str(&format!("\\{:03o}", c as u32));
            }
            _ => {
                *replaced += 1;
                out.push('?');
            }
        }
    }
    out
}

pub struct PdfOutput {
    pub bytes: Vec<u8>,
    pub pages_written: usize,
    /// Characters outside Latin-1 replaced with `?`.
    pub replaced_chars: usize,
}

/// Render selected pages to a minimal, valid PDF 1.4 document
/// (core Helvetica / Helvetica-Bold, uncompressed content streams
/// so the file is inspectable; correct xref offsets).
pub fn render_pdf(
    settings: &PrintSettings,
    title: &str,
    url: &str,
    pages: &[PrintPage],
    selected: &[usize],
) -> PdfOutput {
    let (pw, ph) = settings.page_points();
    let margin = settings.margins.points();
    let body = settings.body_font_pt();
    let leading = body * 1.45;
    let mut replaced = 0usize;

    // Object layout: 1 catalog, 2 pages, 3/4 fonts, then per page
    // a page object + content object.
    // Keep each page paired with its 1-based number: a
    // selected 0 underflowed `n - 1` (panic in debug), and
    // an out-of-range selection shifted every later footer
    // onto the wrong page number.
    let chosen: Vec<(usize, &PrintPage)> = selected
        .iter()
        .filter_map(|n| n.checked_sub(1).and_then(|i| pages.get(i)).map(|p| (*n, p)))
        .collect();
    let total = pages.len();
    let mut objects: Vec<Vec<u8>> = Vec::new();
    let page_obj = |i: usize| 5 + i * 2;
    let kids: Vec<String> = (0..chosen.len())
        .map(|i| format!("{} 0 R", page_obj(i)))
        .collect();
    objects.push(b"<< /Type /Catalog /Pages 2 0 R >>".to_vec());
    objects.push(
        format!(
            "<< /Type /Pages /Kids [{}] /Count {} >>",
            kids.join(" "),
            chosen.len()
        )
        .into_bytes(),
    );
    objects.push(
        b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>"
            .to_vec(),
    );
    objects.push(
        b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold /Encoding /WinAnsiEncoding >>"
            .to_vec(),
    );

    // Header/footer escapes are page-invariant except the
    // page number; escaping a long title/URL once instead
    // of per page avoids pages x title work. The replaced
    // count still accrues per page, as before.
    let mut head_replaced = 0usize;
    let mut url_replaced = 0usize;
    let (head, foot_url) = if settings.headers_footers {
        (
            pdf_escape(title, &mut head_replaced),
            pdf_escape(url, &mut url_replaced),
        )
    } else {
        (String::new(), String::new())
    };
    for (i, (page_number, page)) in chosen.iter().enumerate() {
        let content_obj = page_obj(i) + 1;
        objects.push(
            format!(
                "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 {pw:.2} {ph:.2}] \
                 /Resources << /Font << /F1 3 0 R /F2 4 0 R >> >> \
                 /Contents {content_obj} 0 R >>"
            )
            .into_bytes(),
        );
        let mut stream = String::new();
        let mut y = ph - margin;
        if settings.headers_footers {
            replaced += head_replaced + url_replaced;
            stream.push_str(&format!(
                "BT /F1 8 Tf 0.45 g {margin:.1} {:.1} Td ({head}) Tj ET\n",
                ph - margin + 14.0
            ));
            let foot = format!("{foot_url}   -   Page {page_number} of {total}");
            stream.push_str(&format!(
                "BT /F1 8 Tf 0.45 g {margin:.1} {:.1} Td ({foot}) Tj ET\n",
                margin - 18.0
            ));
            y -= 6.0;
        }
        for line in &page.lines {
            if line.text.is_empty() {
                y -= leading;
                continue;
            }
            let (font, size) = if line.heading {
                ("F2", body * 1.6)
            } else {
                ("F1", body)
            };
            let esc = pdf_escape(&line.text, &mut replaced);
            stream.push_str(&format!(
                "BT /{font} {size:.1} Tf 0 g {margin:.1} {y:.1} Td ({esc}) Tj ET\n"
            ));
            y -= if line.heading { leading * 1.5 } else { leading };
        }
        let mut content = format!("<< /Length {} >>\nstream\n", stream.len()).into_bytes();
        content.extend_from_slice(stream.as_bytes());
        content.extend_from_slice(b"endstream");
        objects.push(content);
    }

    let mut pdf: Vec<u8> = Vec::new();
    pdf.extend_from_slice(b"%PDF-1.4\n%\xe2\xe3\xcf\xd3\n");
    let mut offsets = Vec::with_capacity(objects.len());
    for (i, obj) in objects.iter().enumerate() {
        offsets.push(pdf.len());
        pdf.extend_from_slice(format!("{} 0 obj\n", i + 1).as_bytes());
        pdf.extend_from_slice(obj);
        pdf.extend_from_slice(b"\nendobj\n");
    }
    let xref_at = pdf.len();
    pdf.extend_from_slice(
        format!("xref\n0 {}\n0000000000 65535 f \n", objects.len() + 1).as_bytes(),
    );
    for off in &offsets {
        pdf.extend_from_slice(format!("{off:010} 00000 n \n").as_bytes());
    }
    pdf.extend_from_slice(
        format!(
            "trailer\n<< /Size {} /Root 1 0 R >>\nstartxref\n{xref_at}\n%%EOF\n",
            objects.len() + 1
        )
        .as_bytes(),
    );
    PdfOutput {
        bytes: pdf,
        pages_written: chosen.len(),
        replaced_chars: replaced,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wrap_text_long_words_and_exact_width_pin() {
        let long = "x".repeat(25);
        assert_eq!(
            wrap_text(&long, 10),
            vec!["x".repeat(10), "x".repeat(10), "x".repeat(5)]
        );
        assert_eq!(wrap_text("1234567890", 10), vec!["1234567890"]);
        assert_eq!(wrap_text("aaa bbb cc", 8), vec!["aaa bbb", "cc"]);
        assert_eq!(wrap_text("", 10), vec![""]);
        // Multi-byte chars split on char boundaries.
        assert_eq!(wrap_text(&"é".repeat(12), 10).len(), 2);
    }

    #[test]
    fn range_parsing() {
        assert_eq!(parse_page_range("", 4).unwrap(), vec![1, 2, 3, 4]);
        assert_eq!(parse_page_range("1-2, 4", 4).unwrap(), vec![1, 2, 4]);
        assert_eq!(parse_page_range("3-", 5).unwrap(), vec![3, 4, 5]);
        assert_eq!(parse_page_range("2,2,1", 3).unwrap(), vec![1, 2]);
        assert!(parse_page_range("0", 3).is_err());
        assert!(parse_page_range("3-1", 3).is_err());
        assert!(parse_page_range("9", 3).is_err());
        assert!(parse_page_range("a", 3).is_err());
        // Over-long end clamps, like mainstream print dialogs.
        assert_eq!(parse_page_range("2-99", 3).unwrap(), vec![2, 3]);
    }

    #[test]
    fn wrap_and_paginate() {
        let lines = wrap_text("one two three four five", 11);
        assert_eq!(lines, vec!["one two", "three four", "five"]);
        let long = wrap_text(&"x".repeat(30), 10);
        assert_eq!(long.len(), 3);
        let mut s = PrintSettings::default();
        s.scale_pct = 200; // fewer lines per page
        let paras: Vec<String> = (0..40)
            .map(|i| format!("Paragraph {i} with some readable words in it."))
            .collect();
        let pages = paginate(&s, "Title", &paras);
        assert!(pages.len() > 1);
        assert!(pages[0].lines[0].heading);
        // No page starts with a blank line after the first.
        for page in &pages[1..] {
            assert!(!page.lines[0].text.is_empty());
        }
        // Landscape fits more chars per line than portrait.
        let mut land = PrintSettings::default();
        land.orientation = Orientation::Landscape;
        assert!(land.chars_per_line() > PrintSettings::default().chars_per_line());
    }

    #[test]
    fn pdf_is_structurally_valid() {
        let s = PrintSettings::default();
        let paras = vec![
            "Hello (world) \\ test.".to_string(),
            "Café — naïve 🦀 crab.".to_string(),
        ];
        let pages = paginate(&s, "My Title", &paras);
        let out = render_pdf(&s, "My Title", "https://example.com/", &pages, &[1]);
        let text = String::from_utf8_lossy(&out.bytes);
        assert!(text.starts_with("%PDF-1.4"));
        assert!(text.trim_end().ends_with("%%EOF"));
        assert_eq!(out.pages_written, 1);
        assert!(out.replaced_chars >= 2, "em dash + crab replaced");
        assert!(text.contains("\\(world\\)"));
        assert!(text.contains("/Count 1"));
        // Every xref offset points at its object header (byte
        // offsets into the raw file, not the lossy string).
        let raw = &out.bytes;
        let xref = raw.windows(6).rposition(|w| w == b"\nxref\n").unwrap() + 1;
        let tail = String::from_utf8_lossy(&raw[xref..]).into_owned();
        let mut lines = tail.lines();
        lines.next();
        let count: usize = lines
            .next()
            .unwrap()
            .split_whitespace()
            .nth(1)
            .unwrap()
            .parse()
            .unwrap();
        lines.next(); // free entry
        for i in 1..count {
            let off: usize = lines.next().unwrap()[..10].parse().unwrap();
            assert!(
                raw[off..].starts_with(format!("{i} 0 obj").as_bytes()),
                "offset for object {i}"
            );
        }
    }

    #[test]
    fn chief0641b_page_range_repeated_wide_ranges_and_pdf_selection() {
        // Repeated wide ranges dedupe exactly (seen-set,
        // not a contains rescan per page).
        let text = vec!["1-2000"; 50].join(",");
        let pages = parse_page_range(&text, 2000).unwrap();
        assert_eq!(pages.len(), 2000);
        assert_eq!(pages.first(), Some(&1));
        assert_eq!(pages.last(), Some(&2000));
        assert_eq!(parse_page_range("3,1,3,2-3", 5).unwrap(), vec![1, 2, 3]);

        // Selected 0 / out-of-range must not panic or shift
        // footer page numbers onto the wrong page.
        let settings = PrintSettings::default();
        let mk = |t: &str| PrintPage {
            lines: vec![PrintLine {
                text: t.into(),
                heading: false,
            }],
        };
        let doc = vec![mk("one"), mk("two"), mk("three")];
        let out = render_pdf(
            &settings,
            "T\u{20ac}",
            "https://e.com/\u{20ac}",
            &doc,
            &[0, 3, 99, 1],
        );
        assert_eq!(out.pages_written, 2);
        let text = String::from_utf8_lossy(&out.bytes);
        let p3 = text.find("Page 3 of 3").expect("footer for page 3");
        let p1 = text.find("Page 1 of 3").expect("footer for page 1");
        assert!(p3 < p1, "selection order preserved");
        // Replaced-char count accrues per written page
        // (title + URL euro signs, 2 pages).
        assert_eq!(out.replaced_chars, 4);
    }

    #[test]
    fn chief0711_page_range_repeated_wide_ranges_skip_covered() {
        // 100k repeats of a 100k-wide range: expanding every
        // repeat (even behind a seen-set) is 10^10 iterations
        // and infeasible; merged-interval expansion returns
        // the 100k covered pages directly.
        let text = vec!["1-100000"; 100_000].join(",");
        let pages = parse_page_range(&text, 100_000).unwrap();
        assert_eq!(pages.len(), 100_000);
        assert_eq!(pages.first(), Some(&1));
        assert_eq!(pages.last(), Some(&100_000));
        // Partial overlaps / contained / adjacent intervals
        // merge exactly, in sorted order.
        assert_eq!(
            parse_page_range("2-5,1-3,4-10,7,12,11", 20).unwrap(),
            vec![1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12]
        );
        assert_eq!(parse_page_range("5-6,1-2", 6).unwrap(), vec![1, 2, 5, 6]);
        // Validation still runs for covered repeats.
        assert!(parse_page_range("1-5,9-3", 10).is_err());
        assert!(parse_page_range("1-5,99", 10).is_err());
    }
}
