//! CBDL1 display-list rendering for the Android shell.
//!
//! This is the layout/paint slice: the *desktop* engine does
//! the work (`crabby_browser::engine`: HTML DOM, CSS cascade
//! with external + `<style>` + inline sheets, block/inline/
//! flex/grid/table layout, text wrapping, link hit regions)
//! and this module converts its paint list into the flat
//! CBDL1 op list the Kotlin `PageView` paints on Canvas.
//! Protocol: `android/browser/DISPLAY_LIST.md` (shell side).
//! No WebView, no Servo, no Boa, no new dependencies.
//!
//! Pipeline, mirroring the reader path so both modes agree:
//! parse HTML, apply response security headers (CSP etc.),
//! fetch external stylesheets through the engine's own
//! subresource fetch (CSP style-src, mixed-content and
//! private-host guards inside; 16 sheets / 512 KiB each /
//! `@import` depth caps in the engine, plus an 8 s total
//! deadline here), run the bounded mobile JS slice (DOM
//! mutations are laid out), refresh inline sheets the scripts
//! touched, set the `@media` environment from the shell's
//! viewport width / DPR / dark flag, lay out at zoom 1 in
//! CSS px, convert paint to ops.
//!
//! Known approximations (honest limits, see RENDERING.md):
//! - Font metrics: layout measures text with Roboto's
//!   per-character advances plus a small safety factor
//!   (`measure_text`), matching the shell's sans paint font;
//!   serif runs share that table (the measure callback
//!   carries no family) and monospace measures at its exact
//!   0.6em advance in the engine. Wrapping is close but not
//!   pixel-exact for serif/custom fonts; the safety factor
//!   biases toward wrapping early rather than overlapping
//!   the next run.
//! - Images are not decoded in Rust: `ImageUrl` ops carry the
//!   resolved URL and the laid-out box (CSS/attribute size,
//!   else a 240x135 default box because intrinsic size is
//!   unknown until the shell decodes). `data:` images become
//!   `ImageBytes`. The shell owns fetch/decode/cache policy.
//! - Form controls paint as a bordered box + label/value
//!   text; they are not interactive in rendered mode v1
//!   (reader mode / future control ops own interaction).
//! - `position: fixed` boxes are placed at scroll 0 and
//!   scroll with the document (engine display-list limit).
//! - No 980px legacy viewport scaling: pages lay out at the
//!   device CSS width, so non-responsive desktop layouts
//!   reflow/clip instead of shrinking.
//! - Caps mirror the shell parser and are enforced here by
//!   truncation, never by emitting a list the shell rejects:
//!   at most 20,000 ops, 2,000 link regions, 200,000 CSS px
//!   document height (ops past the cap are dropped), text
//!   runs split at 4,000 chars. A page that yields no paint
//!   at all returns `None` so the shell shows reader mode.

use crabby_browser::engine::{
    base64_decode, layout_document_viewport, parse_html, ControlKind, CssColor, Document,
    FormState, Layout, Paint,
};
use crabby_browser::js::{run_document_scripts_mobile, MobileExternalScript, MobileScriptLimits};
use std::time::{Duration, Instant};

/// Shell parser caps (DISPLAY_LIST.md); stay strictly inside.
pub const MAX_OPS: usize = 20_000;
pub const MAX_LINKS: usize = 2_000;
pub const MAX_DOC_CSS: f32 = 200_000.0;
const MAX_TEXT_CHARS: usize = 4_000;
const MAX_INLINE_IMAGE_BYTES: usize = 2 * 1024 * 1024;
const MAX_TOTAL_INLINE_IMAGE_BYTES: usize = 8 * 1024 * 1024;
const MAX_LIST_BYTES: usize = 8 * 1024 * 1024;
/// Total budget for external stylesheet fetches in one load.
const CSS_DEADLINE: Duration = Duration::from_secs(8);

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Viewport {
    pub css_width: f32,
    pub dpr: f32,
    pub dark: bool,
}

impl Viewport {
    /// Validate shell-supplied values; anything outside a
    /// plausible phone/tablet range refuses (reader fallback)
    /// instead of laying out at a hostile width.
    pub fn new(css_width: f32, dpr: f32, dark: bool) -> Option<Viewport> {
        if !css_width.is_finite() || !(120.0..=4_000.0).contains(&css_width) {
            return None;
        }
        if !dpr.is_finite() || !(0.5..=8.0).contains(&dpr) {
            return None;
        }
        Some(Viewport {
            css_width,
            dpr,
            dark,
        })
    }
}

/// Per-character advance approximation (em fractions) for
/// the shell's paint fonts, used as the engine's measure
/// callback. The shell paints `Typeface.SANS_SERIF` (Roboto
/// on stock Android), `SERIF` (Noto Serif) and `MONOSPACE`;
/// the measure callback carries no family, so this table is
/// Roboto's advance widths (rounded to 0.01em) with a 1.5%
/// safety factor: layout then wraps a hair early instead of
/// painting past the laid-out box, and the factor also
/// covers most of Noto Serif's extra width. Bold Roboto is
/// ~2% wider than regular. Monospace is handled in the
/// engine's `measure_str` (exact 0.6em advance), which knows
/// the style. Combining marks measure zero; wide (CJK /
/// emoji) codepoints measure 1em.
pub fn measure_text(text: &str, size: f32, bold: bool) -> f32 {
    let mut em = 0.0f32;
    for c in text.chars() {
        em += char_advance_em(c);
    }
    em * size * 1.015 * if bold { 1.02 } else { 1.0 }
}

fn char_advance_em(c: char) -> f32 {
    match c {
        ' ' | '\u{00a0}' => 0.25,
        // Roboto lowercase advances.
        'a' => 0.53,
        'b' | 'd' | 'h' | 'n' | 'o' | 'p' | 'q' | 'u' => 0.56,
        'c' | 'v' | 'x' | 'y' => 0.50,
        'e' => 0.54,
        'f' => 0.30,
        'g' => 0.55,
        'i' | 'j' | 'l' => 0.26,
        'k' => 0.52,
        'm' => 0.86,
        'r' | 't' => 0.36,
        's' | 'z' => 0.48,
        'w' => 0.72,
        // Roboto uppercase advances (I/J are narrow; the old
        // flat 0.68em cap width badly over-measured them).
        'A' => 0.67,
        'B' => 0.65,
        'C' => 0.71,
        'D' | 'H' | 'N' => 0.72,
        'E' | 'T' => 0.61,
        'F' => 0.57,
        'G' => 0.74,
        'I' => 0.28,
        'J' => 0.53,
        'K' => 0.67,
        'L' => 0.55,
        'M' => 0.86,
        'O' | 'Q' => 0.78,
        'P' => 0.65,
        'R' => 0.68,
        'S' => 0.62,
        'U' => 0.72,
        'V' => 0.67,
        'W' => 0.94,
        'X' => 0.65,
        'Y' => 0.63,
        'Z' => 0.62,
        '0'..='9' => 0.56,
        '.' | ',' | ':' | ';' | '!' | '|' => 0.28,
        '\'' | '`' => 0.24,
        '"' => 0.36,
        '?' => 0.53,
        '-' | '/' | '\\' | '{' | '}' => 0.36,
        '(' | ')' | '[' | ']' => 0.33,
        '<' | '>' | '=' | '+' | '#' | '~' => 0.56,
        '*' => 0.39,
        '%' => 0.89,
        '@' => 0.92,
        '&' => 0.78,
        '$' | '€' | '£' | '¥' => 0.56,
        '_' => 0.50,
        '–' => 0.50,
        '—' => 1.0,
        '‘' | '’' => 0.24,
        '“' | '”' => 0.36,
        '…' => 0.75,
        '•' | '·' => 0.35,
        // Combining marks and joiners add no advance.
        c if (0x0300..=0x036f).contains(&(c as u32))
            || matches!(c, '\u{200b}'..='\u{200f}' | '\u{feff}') =>
        {
            0.0
        }
        // Wide scripts and emoji.
        c if (c as u32) >= 0x1100 => 1.0,
        // Accented Latin / Greek / Cyrillic and the rest:
        // close to the lowercase average.
        _ => 0.55,
    }
}

fn argb(c: CssColor) -> u32 {
    ((c.a as u32) << 24) | ((c.r as u32) << 16) | ((c.g as u32) << 8) | c.b as u32
}

/// Truncate to at most `max_bytes` on a char boundary (the
/// shell caps title/alt/href in bytes, not chars).
fn trunc_bytes(s: &str, max_bytes: usize) -> &str {
    if s.len() <= max_bytes {
        return s;
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

fn finite(v: f32) -> bool {
    v.is_finite() && v.abs() <= 1_000_000.0
}

struct Writer {
    ops: Vec<u8>,
    count: usize,
    links: usize,
    inline_image_bytes: usize,
}

impl Writer {
    fn new() -> Writer {
        Writer {
            ops: Vec::new(),
            count: 0,
            links: 0,
            inline_image_bytes: 0,
        }
    }
    fn room(&self, reserve: usize) -> bool {
        self.count + reserve <= MAX_OPS && self.ops.len() < MAX_LIST_BYTES - 64 * 1024
    }
    fn f32(&mut self, v: f32) {
        self.ops.extend_from_slice(&v.to_be_bytes());
    }
    fn u32(&mut self, v: u32) {
        self.ops.extend_from_slice(&v.to_be_bytes());
    }
    fn lp(&mut self, bytes: &[u8]) {
        self.u32(bytes.len() as u32);
        self.ops.extend_from_slice(bytes);
    }
    fn rect(
        &mut self,
        x: f32,
        y: f32,
        w: f32,
        h: f32,
        radius: f32,
        fill: u32,
        stroke: u32,
        sw: f32,
    ) {
        if !self.room(1) || w <= 0.0 || h <= 0.0 {
            return;
        }
        if fill >> 24 == 0 && stroke >> 24 == 0 {
            return;
        }
        self.ops.push(1);
        for v in [x, y, w, h, radius.max(0.0)] {
            self.f32(v);
        }
        self.u32(fill);
        self.u32(stroke);
        self.f32(sw.max(0.0));
        self.count += 1;
    }
    #[allow(clippy::too_many_arguments)]
    fn text(
        &mut self,
        x: f32,
        baseline_y: f32,
        size: f32,
        color: u32,
        family: u8,
        weight: u16,
        flags: u8,
        link_index: i32,
        text: &str,
    ) {
        if text.is_empty() || color >> 24 == 0 {
            return;
        }
        let size = size.clamp(1.0, 512.0);
        // Split over-long runs (shell cap 4,096 chars); each
        // continuation advances by the measured width so it
        // paints where the previous chunk ended.
        let mut rest = text;
        let mut cx = x;
        while !rest.is_empty() {
            if !self.room(1) {
                return;
            }
            let chunk: &str = if rest.chars().count() <= MAX_TEXT_CHARS {
                rest
            } else {
                let end = rest
                    .char_indices()
                    .nth(MAX_TEXT_CHARS)
                    .map(|(i, _)| i)
                    .unwrap_or(rest.len());
                &rest[..end]
            };
            self.ops.push(2);
            self.f32(cx);
            self.f32(baseline_y);
            self.f32(size);
            self.u32(color);
            self.ops.push(family);
            self.ops.extend_from_slice(&weight.to_be_bytes());
            self.ops.push(flags);
            self.u32(link_index as u32);
            self.lp(chunk.as_bytes());
            self.count += 1;
            cx += measure_text(chunk, size, weight >= 600);
            rest = &rest[chunk.len()..];
        }
    }
    fn image_url(&mut self, x: f32, y: f32, w: f32, h: f32, url: &str, alt: &str) {
        if !self.room(1) || w <= 0.0 || h <= 0.0 {
            return;
        }
        self.ops.push(3);
        for v in [x, y, w, h] {
            self.f32(v);
        }
        self.lp(trunc_bytes(url, 8192).as_bytes());
        self.lp(trunc_bytes(alt, 1024).as_bytes());
        self.count += 1;
    }
    fn image_bytes(&mut self, x: f32, y: f32, w: f32, h: f32, bytes: &[u8], alt: &str) {
        if !self.room(1)
            || w <= 0.0
            || h <= 0.0
            || bytes.len() > MAX_INLINE_IMAGE_BYTES
            || self.inline_image_bytes + bytes.len() > MAX_TOTAL_INLINE_IMAGE_BYTES
        {
            return;
        }
        self.inline_image_bytes += bytes.len();
        self.ops.push(4);
        for v in [x, y, w, h] {
            self.f32(v);
        }
        self.lp(bytes);
        self.lp(trunc_bytes(alt, 1024).as_bytes());
        self.count += 1;
    }
    fn link_region(&mut self, x: f32, y: f32, w: f32, h: f32, href: &str) {
        if !self.room(1) || self.links >= MAX_LINKS || w <= 0.0 || h <= 0.0 || href.is_empty() {
            return;
        }
        self.ops.push(5);
        for v in [x, y, w, h] {
            self.f32(v);
        }
        self.lp(trunc_bytes(href, 8192).as_bytes());
        self.count += 1;
        self.links += 1;
    }
    fn clip_push(&mut self, x: f32, y: f32, w: f32, h: f32) {
        if !self.room(2) {
            return;
        }
        self.ops.push(6);
        for v in [x, y, w.max(0.0), h.max(0.0)] {
            self.f32(v);
        }
        self.count += 1;
    }
    fn clip_pop(&mut self) {
        self.ops.push(7);
        self.count += 1;
    }
}

fn family_code(monospace: bool, font_family: &[String]) -> u8 {
    if monospace {
        return 2;
    }
    for name in font_family {
        let n = name.to_ascii_lowercase();
        if n.contains("mono") || n.contains("courier") || n.contains("consolas") {
            return 2;
        }
        if n.contains("serif") && !n.contains("sans")
            || n.contains("georgia")
            || n.contains("times")
            || n.contains("garamond")
            || n.contains("charter")
        {
            return 1;
        }
        if n.contains("sans")
            || n.contains("roboto")
            || n.contains("arial")
            || n.contains("helvetica")
            || n.contains("system-ui")
        {
            return 0;
        }
    }
    0
}

/// Decode a `data:image/...` URL to bytes for ImageBytes.
/// Base64 and percent-encoded forms; anything else refuses.
fn data_image_bytes(url: &str) -> Option<Vec<u8>> {
    let rest = url.get(5..)?;
    let (meta, data) = rest.split_once(',')?;
    let meta = meta.to_ascii_lowercase();
    if !meta.starts_with("image/") {
        return None;
    }
    if meta.ends_with(";base64") {
        // Engine decoder is strict about alphabet/padding.
        let cleaned: String = data.chars().filter(|c| !c.is_whitespace()).collect();
        base64_decode(&cleaned)
    } else {
        Some(crabby_browser::engine::percent_decode_bytes(data))
    }
}

/// Convert a finished layout into CBDL1 bytes. `title` /
/// `final_url` go in the header verbatim (byte-truncated to
/// the shell caps). Returns None when there is nothing to
/// paint, so the shell falls back to reader mode.
pub fn layout_to_cbdl1(
    layout: &Layout,
    title: &str,
    final_url: &str,
    viewport: Viewport,
) -> Option<Vec<u8>> {
    // Link regions first (indices are what Text.linkIndex
    // refers to), deduped, in layout order so later regions
    // win hit-testing exactly as the engine stacked them.
    let mut regions: Vec<(f32, f32, f32, f32, String)> = Vec::new();
    for link in layout.links.iter().take(20_000) {
        if !finite(link.x) || !finite(link.y) || link.w <= 0.0 || link.h <= 0.0 {
            continue;
        }
        if link.y > MAX_DOC_CSS {
            continue;
        }
        let lower = link.url.to_ascii_lowercase();
        if !(lower.starts_with("https://") || lower.starts_with("http://")) {
            continue;
        }
        // The engine emits one hit fragment per word; merge
        // same-href fragments on a line into one region so
        // linkIndex is stable across a link's words (which
        // also lets text coalescing join them) and the
        // shell's pressed flash covers the whole link.
        let merged = regions.iter_mut().find(|(rx, ry, rw, _rh, href)| {
            href == &link.url
                && (*ry - link.y).abs() < 1.0
                && link.x >= *rx - 24.0
                && link.x <= *rx + *rw + 24.0
        });
        match merged {
            Some((rx, ry, rw, rh, _)) => {
                let right = (*rx + *rw).max(link.x + link.w);
                let bottom = (*ry + *rh).max(link.y + link.h);
                *rx = rx.min(link.x);
                *ry = ry.min(link.y);
                *rw = right - *rx;
                *rh = bottom - *ry;
            }
            None => {
                if regions.len() < MAX_LINKS {
                    regions.push((link.x, link.y, link.w, link.h, link.url.clone()));
                }
            }
        }
    }
    let link_index_for = |url: &str, x: f32, baseline_y: f32| -> i32 {
        // Prefer the region containing the run; fall back to
        // the first region with the same href.
        let mut first_same: Option<i32> = None;
        for (i, (rx, ry, rw, rh, href)) in regions.iter().enumerate() {
            if href == url {
                if first_same.is_none() {
                    first_same = Some(i as i32);
                }
                if x >= *rx && x < rx + rw && baseline_y >= *ry && baseline_y < ry + rh + 4.0 {
                    return i as i32;
                }
            }
        }
        first_same.unwrap_or(-1)
    };

    let mut w = Writer::new();
    // Reserve room for link regions + final clip pop so paint
    // truncation can never starve hit regions entirely.
    let paint_budget = MAX_OPS.saturating_sub(regions.len() + 2);
    let mut current_clip: Option<(f32, f32, f32, f32)> = None;
    let mut painted_any = false;
    // The engine paints one run per word; coalesce adjacent
    // same-style words on a baseline into one run (joined
    // with single spaces) so op count tracks lines, not
    // words, and the shell's real font owns word spacing.
    struct PendingText {
        x: f32,
        y: f32,
        size: f32,
        color: u32,
        family: u8,
        weight: u16,
        flags: u8,
        link: i32,
        text: String,
        end_x: f32,
    }
    let mut pending: Option<PendingText> = None;
    macro_rules! flush_text {
        () => {
            if let Some(t) = pending.take() {
                w.text(
                    t.x, t.y, t.size, t.color, t.family, t.weight, t.flags, t.link, &t.text,
                );
            }
        };
    }

    for item in &layout.items {
        if w.count >= paint_budget {
            break;
        }
        let clip = item.clip().map(|c| (c.x, c.y, c.w, c.h));
        if clip != current_clip {
            flush_text!();
            if current_clip.is_some() {
                w.clip_pop();
            }
            if let Some((cx, cy, cw, ch)) = clip {
                if finite(cx) && finite(cy) && finite(cw) && finite(ch) {
                    w.clip_push(cx, cy, cw, ch);
                }
            }
            current_clip = clip;
        }
        match item {
            Paint::Fill {
                x,
                y,
                w: fw,
                h,
                color,
                radii,
                ..
            } => {
                flush_text!();
                if finite(*x) && finite(*y) && *y <= MAX_DOC_CSS {
                    let radius = radii.corners[0].0.max(radii.corners[0].1);
                    w.rect(*x, *y, *fw, *h, radius, argb(*color), 0, 0.0);
                    painted_any = true;
                }
            }
            Paint::Border {
                x,
                y,
                w: bw,
                h,
                width,
                color,
                radii,
                ..
            } => {
                flush_text!();
                if finite(*x) && finite(*y) && *y <= MAX_DOC_CSS {
                    let radius = radii.corners[0].0.max(radii.corners[0].1);
                    w.rect(*x, *y, *bw, *h, radius, 0, argb(*color), *width);
                    painted_any = true;
                }
            }
            Paint::Text {
                x,
                y,
                text,
                size,
                color,
                bold,
                italic,
                underline,
                monospace,
                font_family,
                link,
                ..
            } => {
                if finite(*x) && finite(*y) && *y <= MAX_DOC_CSS && !text.trim().is_empty() {
                    let flags = (*italic as u8) | ((*underline as u8) << 1);
                    let idx = link
                        .as_deref()
                        .map(|url| link_index_for(url, *x, *y))
                        .unwrap_or(-1);
                    let family = family_code(*monospace, font_family);
                    let weight = if *bold { 700 } else { 400 };
                    let color = argb(*color);
                    let word = text.trim();
                    // Coalesce only across a plausible single
                    // space gap. The old bound (up to 1.6em)
                    // joined words across cell padding, flex
                    // gaps and justified spacing into one run
                    // painted from the first word's x, so every
                    // later word painted left of its laid-out
                    // position and could overlap the next
                    // column. A real inter-word gap is one
                    // space advance (~0.25em) plus measure
                    // drift; anything wider keeps its own run
                    // at its exact layout x.
                    let gap = pending.as_ref().map(|t| *x - t.end_x);
                    let merged = match pending.as_mut() {
                        Some(t)
                            if t.y == *y
                                && t.size == *size
                                && t.color == color
                                && t.family == family
                                && t.weight == weight
                                && t.flags == flags
                                && t.link == idx
                                && gap.is_some_and(|g| (-2.0..=size * 0.55).contains(&g))
                                && t.text.chars().count() + word.chars().count()
                                    < MAX_TEXT_CHARS =>
                        {
                            // No space before closing
                            // punctuation or after opening
                            // punctuation: the engine splits
                            // inline elements into words, so
                            // `<a>crabs</a>.` arrives as two
                            // words that paint as "crabs ." if
                            // joined naively.
                            let no_space = word.starts_with(|c: char| {
                                matches!(
                                    c,
                                    '.' | ','
                                        | ';'
                                        | ':'
                                        | '!'
                                        | '?'
                                        | '%'
                                        | ')'
                                        | ']'
                                        | '}'
                                        | '…'
                                        | '’'
                                        | '”'
                                )
                            }) || t
                                .text
                                .ends_with(|c: char| matches!(c, '(' | '[' | '{' | '‘' | '“'));
                            if !no_space {
                                t.text.push(' ');
                            }
                            t.text.push_str(word);
                            t.end_x = *x + measure_text(word, *size, *bold);
                            true
                        }
                        _ => false,
                    };
                    if !merged {
                        flush_text!();
                        pending = Some(PendingText {
                            x: *x,
                            y: *y,
                            size: *size,
                            color,
                            family,
                            weight,
                            flags,
                            link: idx,
                            text: word.to_string(),
                            end_x: *x + measure_text(word, *size, *bold),
                        });
                    }
                    painted_any = true;
                }
            }
            Paint::Image {
                x,
                y,
                w: iw,
                h,
                alt,
                url,
                ..
            } => {
                flush_text!();
                if !(finite(*x) && finite(*y) && *y <= MAX_DOC_CSS && *iw > 0.0 && *h > 0.0) {
                    continue;
                }
                painted_any = true;
                match url.as_deref() {
                    Some(u)
                        if u.to_ascii_lowercase().starts_with("https://")
                            || u.to_ascii_lowercase().starts_with("http://") =>
                    {
                        w.image_url(*x, *y, *iw, *h, u, alt);
                    }
                    Some(u) if u.to_ascii_lowercase().starts_with("data:image/") => {
                        match data_image_bytes(u) {
                            Some(bytes) if !bytes.is_empty() => {
                                w.image_bytes(*x, *y, *iw, *h, &bytes, alt)
                            }
                            _ => placeholder(&mut w, *x, *y, *iw, *h, alt, viewport.dark),
                        }
                    }
                    _ => placeholder(&mut w, *x, *y, *iw, *h, alt, viewport.dark),
                }
            }
            Paint::Control {
                x,
                y,
                w: cw,
                h,
                kind,
                label,
                value,
                checked,
                disabled,
                ..
            } => {
                flush_text!();
                if finite(*x) && finite(*y) && *y <= MAX_DOC_CSS && *cw > 0.0 && *h > 0.0 {
                    painted_any = true;
                    paint_control(
                        &mut w,
                        *x,
                        *y,
                        *cw,
                        *h,
                        kind,
                        label,
                        value,
                        *checked,
                        *disabled,
                        viewport.dark,
                    );
                }
            }
        }
    }
    flush_text!();
    if current_clip.is_some() {
        w.clip_pop();
    }
    if !painted_any || w.count == 0 {
        return None;
    }
    for (x, y, rw, rh, href) in &regions {
        w.link_region(*x, *y, *rw, *rh, href);
    }

    // Canvas default is white even on a dark device: a page
    // that set no body background is a light page (black
    // default text), and painting it on a dark canvas made
    // real pages black-on-black on the Razr. Dark-aware
    // pages set a background via prefers-color-scheme,
    // which propagates through layout.background.
    let background = layout
        .background
        .map(argb)
        .filter(|bg| bg >> 24 != 0)
        .unwrap_or(0xFFFF_FFFF);
    let doc_height = layout.height.clamp(1.0, MAX_DOC_CSS);
    let mut out = Vec::with_capacity(w.ops.len() + 64);
    out.extend_from_slice(b"CBDL1");
    out.extend_from_slice(&1u32.to_be_bytes());
    out.extend_from_slice(&viewport.css_width.to_be_bytes());
    out.extend_from_slice(&doc_height.to_be_bytes());
    out.extend_from_slice(&background.to_be_bytes());
    out.extend_from_slice(&(w.count as u32).to_be_bytes());
    let title = trunc_bytes(title.trim(), 1024);
    out.extend_from_slice(&(title.len() as u32).to_be_bytes());
    out.extend_from_slice(title.as_bytes());
    let url = trunc_bytes(final_url, 8192);
    out.extend_from_slice(&(url.len() as u32).to_be_bytes());
    out.extend_from_slice(url.as_bytes());
    out.extend_from_slice(&w.ops);
    if out.len() > MAX_LIST_BYTES {
        return None;
    }
    Some(out)
}

fn placeholder(w: &mut Writer, x: f32, y: f32, iw: f32, h: f32, alt: &str, dark: bool) {
    let fill = if dark { 0xFF2A_2A2A } else { 0xFFE8_E8E8 };
    let stroke = if dark { 0xFF55_5555 } else { 0xFFBB_BBBB };
    w.rect(x, y, iw, h, 2.0, fill, stroke, 1.0);
    if !alt.is_empty() && iw >= 48.0 && h >= 20.0 {
        let color = if dark { 0xFFBB_BBBB } else { 0xFF55_5555 };
        let shown = trunc_bytes(alt, 80);
        w.text(x + 6.0, y + 16.0, 12.0, color, 0, 400, 0, -1, shown);
    }
}

#[allow(clippy::too_many_arguments)]
fn paint_control(
    w: &mut Writer,
    x: f32,
    y: f32,
    cw: f32,
    h: f32,
    kind: &ControlKind,
    label: &str,
    value: &str,
    checked: bool,
    disabled: bool,
    dark: bool,
) {
    let fill = if dark { 0xFF1E_1E1E } else { 0xFFFF_FFFF };
    let stroke = if dark { 0xFF66_6666 } else { 0xFF88_8888 };
    let text_color = if disabled {
        0xFF88_8888
    } else if dark {
        0xFFEE_EEEE
    } else {
        0xFF11_1111
    };
    match kind {
        ControlKind::Checkbox | ControlKind::Radio => {
            let s = cw.min(h).clamp(10.0, 24.0);
            let radius = if matches!(kind, ControlKind::Radio) {
                s / 2.0
            } else {
                3.0
            };
            w.rect(x, y, s, s, radius, fill, stroke, 1.5);
            if checked {
                w.rect(
                    x + 3.0,
                    y + 3.0,
                    s - 6.0,
                    s - 6.0,
                    radius,
                    0xFF1A_73E8,
                    0,
                    0.0,
                );
            }
            if !label.is_empty() {
                w.text(
                    x + s + 6.0,
                    y + s * 0.8,
                    14.0,
                    text_color,
                    0,
                    400,
                    0,
                    -1,
                    label,
                );
            }
        }
        ControlKind::Progress { max } | ControlKind::Meter { max, .. } => {
            w.rect(x, y, cw, h, h / 2.0, fill, stroke, 1.0);
            let frac = value
                .parse::<f32>()
                .ok()
                .map(|v| (v / max.max(0.001)).clamp(0.0, 1.0))
                .unwrap_or(0.0);
            if frac > 0.0 {
                w.rect(x, y, cw * frac, h, h / 2.0, 0xFF1A_73E8, 0, 0.0);
            }
        }
        _ => {
            let is_button = matches!(kind, ControlKind::Button { .. });
            let bg = if is_button && !dark {
                0xFFF0_F0F0
            } else if is_button {
                0xFF33_3333
            } else {
                fill
            };
            w.rect(x, y, cw, h, 4.0, bg, stroke, 1.0);
            let shown = if !value.is_empty() {
                value
            } else if !label.is_empty() {
                label
            } else {
                match kind {
                    ControlKind::Text { placeholder, .. } => placeholder.as_str(),
                    ControlKind::TextArea { placeholder, .. } => placeholder.as_str(),
                    ControlKind::Select {
                        options, selected, ..
                    } => options
                        .get(*selected)
                        .map(|o| o.label.as_str())
                        .unwrap_or(""),
                    ControlKind::File { .. } => "Choose file",
                    ControlKind::Color => "",
                    _ => "",
                }
            };
            if !shown.is_empty() {
                let first_line = shown.lines().next().unwrap_or("");
                let size = 14.0f32.min((h * 0.6).max(10.0));
                let tx = if is_button {
                    let tw = measure_text(first_line, size, false);
                    x + ((cw - tw) / 2.0).max(6.0)
                } else {
                    x + 8.0
                };
                w.text(
                    tx,
                    y + h / 2.0 + size * 0.35,
                    size,
                    text_color,
                    0,
                    if is_button { 600 } else { 400 },
                    0,
                    -1,
                    trunc_bytes(first_line, 200),
                );
            }
            if matches!(kind, ControlKind::Select { .. }) {
                w.text(
                    x + cw - 18.0,
                    y + h / 2.0 + 5.0,
                    12.0,
                    text_color,
                    0,
                    400,
                    0,
                    -1,
                    "▾",
                );
            }
        }
    }
}

/// Full rendered-mode pipeline over already-fetched inputs.
/// `fetch_external_css` is true in production; tests pass
/// false and inject sheets directly so fixtures stay offline
/// and deterministic.
pub fn display_list_from_html(
    html: &str,
    url: &str,
    headers: &[(String, String)],
    external_scripts: &[MobileExternalScript],
    viewport: Viewport,
    fetch_external_css: bool,
) -> Option<Vec<u8>> {
    let mut doc = parse_html(html, url);
    doc.apply_response_security_headers(headers);
    // Engine JS/layout recurse with DOM depth (parser caps
    // nesting at 256, script-built DOM can go deeper; depth
    // is also bounded in prepare_and_render). The caller's
    // stack is not ours to size — a JNI thread overflow is
    // a process abort catch_unwind cannot catch — so the
    // pipeline runs on a dedicated 32 MiB-stack thread.
    let url = url.to_string();
    let external_scripts = external_scripts.to_vec();
    let worker = std::thread::Builder::new()
        .name("crabby-render".into())
        .stack_size(32 * 1024 * 1024)
        .spawn(move || {
            prepare_and_render(
                &mut doc,
                &url,
                &external_scripts,
                viewport,
                fetch_external_css,
            )
        })
        .ok()?;
    worker.join().ok()?
}

/// Shared tail: external CSS, mobile JS, media env, layout,
/// conversion. Split out so tests can pre-populate
/// `doc.stylesheets` with an "external" sheet.
pub fn prepare_and_render(
    doc: &mut Document,
    url: &str,
    external_scripts: &[MobileExternalScript],
    viewport: Viewport,
    fetch_external_css: bool,
) -> Option<Vec<u8>> {
    // Guard before CSS/JS/layout recursion, and dismantle
    // iteratively: dropping a pathologically deep tree
    // recurses too.
    if !dom_within_bounds(doc) {
        dismantle(doc);
        return None;
    }
    let lower = url.to_ascii_lowercase();
    if fetch_external_css && (lower.starts_with("https://") || lower.starts_with("http://")) {
        doc.subresource_deadline = Some(Instant::now() + CSS_DEADLINE);
        doc.load_external_stylesheets();
        doc.subresource_deadline = None;
    }
    let _report = run_document_scripts_mobile(doc, external_scripts, MobileScriptLimits::default());
    // Scripts may have inserted/mutated <style>; external
    // sheets already fetched are preserved by the refresh.
    doc.refresh_inline_stylesheets();
    render_document(doc, url, viewport)
}

/// DOM bounds for rendered mode. Engine layout recurses per
/// nesting level, so a hostile page nested thousands deep
/// would overflow the JNI thread stack (an abort
/// catch_unwind cannot catch). Refuse past these bounds;
/// the shell shows reader mode, whose walk is iterative.
/// Real pages nest tens of levels and carry far fewer nodes.
pub const MAX_DOM_DEPTH: usize = 512;
pub const MAX_DOM_NODES: usize = 150_000;

fn dismantle(doc: &mut Document) {
    use crabby_browser::engine::Node;
    let mut stack: Vec<Node> = std::mem::take(&mut doc.root.children);
    while let Some(node) = stack.pop() {
        if let Node::Element(mut el) = node {
            stack.append(&mut el.children);
            // el drops here with no children: no recursion.
        }
    }
}

fn dom_within_bounds(doc: &Document) -> bool {
    use crabby_browser::engine::Node;
    let mut nodes = 0usize;
    let mut stack: Vec<(&Node, usize)> = doc.root.children.iter().map(|c| (c, 1usize)).collect();
    while let Some((node, depth)) = stack.pop() {
        if depth > MAX_DOM_DEPTH {
            return false;
        }
        nodes += 1;
        if nodes > MAX_DOM_NODES {
            return false;
        }
        if let Node::Element(el) = node {
            for child in &el.children {
                stack.push((child, depth + 1));
            }
        }
    }
    true
}

/// Layout + convert only (no CSS fetch, no scripts).
pub fn render_document(doc: &mut Document, url: &str, viewport: Viewport) -> Option<Vec<u8>> {
    if !dom_within_bounds(doc) {
        return None;
    }
    // Nominal viewport height for vh/fixed resolution: the
    // protocol carries width only in v1, so assume a tall
    // phone aspect. Documented gap in RENDERING.md.
    doc.set_media_env(viewport.css_width, viewport.css_width * 1.9, viewport.dark);
    doc.set_media_resolution(viewport.dpr);
    // Same nominal height for layout as for the media env,
    // so `vh` units and `position: fixed` bottom offsets
    // resolve against one consistent viewport instead of
    // the engine's 800px default. Fixed boxes still paint
    // at their scroll-0 viewport position and scroll with
    // the document (CBDL1 has no fixed layer; see
    // DISPLAY_LIST.md).
    let layout = layout_document_viewport(
        doc,
        viewport.css_width,
        viewport.css_width * 1.9,
        1.0,
        &|text: &str, size: f32, bold: bool, _webfont| measure_text(text, size, bold),
        &FormState::default(),
    );
    let title = if doc.title.trim().is_empty() {
        url
    } else {
        doc.title.trim()
    };
    layout_to_cbdl1(&layout, title, url, viewport)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crabby_browser::engine::parse_css;

    // ---- minimal CBDL1 reader mirroring the Kotlin parser --
    #[derive(Debug, Clone, PartialEq)]
    enum Op {
        Rect {
            x: f32,
            y: f32,
            w: f32,
            h: f32,
            fill: u32,
            stroke: u32,
        },
        Text {
            x: f32,
            y: f32,
            size: f32,
            color: u32,
            family: u8,
            weight: u16,
            flags: u8,
            link: i32,
            text: String,
        },
        ImageUrl {
            x: f32,
            y: f32,
            w: f32,
            h: f32,
            url: String,
            alt: String,
        },
        ImageBytes {
            w: f32,
            h: f32,
            len: usize,
            alt: String,
        },
        Link {
            x: f32,
            y: f32,
            w: f32,
            h: f32,
            href: String,
        },
        ClipPush,
        ClipPop,
    }
    struct Parsed {
        doc_w: f32,
        doc_h: f32,
        bg: u32,
        title: String,
        url: String,
        ops: Vec<Op>,
    }
    fn parse(bytes: &[u8]) -> Parsed {
        let mut pos = 0usize;
        let mut take = |n: usize| {
            let s = &bytes[pos..pos + n];
            pos += n;
            s.to_vec()
        };
        assert_eq!(&take(5), b"CBDL1");
        let u32r = |take: &mut dyn FnMut(usize) -> Vec<u8>| {
            let b = take(4);
            u32::from_be_bytes([b[0], b[1], b[2], b[3]])
        };
        assert_eq!(u32r(&mut take), 1);
        let f32r = |take: &mut dyn FnMut(usize) -> Vec<u8>| f32::from_bits(u32r(take));
        let doc_w = f32r(&mut take);
        let doc_h = f32r(&mut take);
        let bg = u32r(&mut take);
        let count = u32r(&mut take) as usize;
        let lp = |take: &mut dyn FnMut(usize) -> Vec<u8>| {
            let n = u32r(take) as usize;
            take(n)
        };
        let title = String::from_utf8(lp(&mut take)).unwrap();
        let url = String::from_utf8(lp(&mut take)).unwrap();
        let mut ops = Vec::new();
        let mut clip_depth = 0i32;
        for _ in 0..count {
            let tag = take(1)[0];
            match tag {
                1 => {
                    let (x, y, w, h) = (
                        f32r(&mut take),
                        f32r(&mut take),
                        f32r(&mut take),
                        f32r(&mut take),
                    );
                    let _radius = f32r(&mut take);
                    let fill = u32r(&mut take);
                    let stroke = u32r(&mut take);
                    let _sw = f32r(&mut take);
                    ops.push(Op::Rect {
                        x,
                        y,
                        w,
                        h,
                        fill,
                        stroke,
                    });
                }
                2 => {
                    let (x, y, size) = (f32r(&mut take), f32r(&mut take), f32r(&mut take));
                    let color = u32r(&mut take);
                    let family = take(1)[0];
                    let wb = take(2);
                    let weight = u16::from_be_bytes([wb[0], wb[1]]);
                    let flags = take(1)[0];
                    let link = u32r(&mut take) as i32;
                    let text = String::from_utf8(lp(&mut take)).unwrap();
                    assert!(text.chars().count() <= 4096);
                    assert!((100..=900).contains(&weight));
                    ops.push(Op::Text {
                        x,
                        y,
                        size,
                        color,
                        family,
                        weight,
                        flags,
                        link,
                        text,
                    });
                }
                3 => {
                    let (x, y, w, h) = (
                        f32r(&mut take),
                        f32r(&mut take),
                        f32r(&mut take),
                        f32r(&mut take),
                    );
                    let url = String::from_utf8(lp(&mut take)).unwrap();
                    let alt = String::from_utf8(lp(&mut take)).unwrap();
                    assert!(url.starts_with("https://") || url.starts_with("http://"));
                    ops.push(Op::ImageUrl {
                        x,
                        y,
                        w,
                        h,
                        url,
                        alt,
                    });
                }
                4 => {
                    let (_x, _y, w, h) = (
                        f32r(&mut take),
                        f32r(&mut take),
                        f32r(&mut take),
                        f32r(&mut take),
                    );
                    let data = lp(&mut take);
                    let alt = String::from_utf8(lp(&mut take)).unwrap();
                    ops.push(Op::ImageBytes {
                        w,
                        h,
                        len: data.len(),
                        alt,
                    });
                }
                5 => {
                    let (x, y, w, h) = (
                        f32r(&mut take),
                        f32r(&mut take),
                        f32r(&mut take),
                        f32r(&mut take),
                    );
                    let href = String::from_utf8(lp(&mut take)).unwrap();
                    assert!(!href.is_empty());
                    ops.push(Op::Link { x, y, w, h, href });
                }
                6 => {
                    clip_depth += 1;
                    for _ in 0..4 {
                        f32r(&mut take);
                    }
                    ops.push(Op::ClipPush);
                }
                7 => {
                    clip_depth -= 1;
                    assert!(clip_depth >= 0);
                    ops.push(Op::ClipPop);
                }
                other => panic!("unknown tag {other}"),
            }
        }
        assert_eq!(clip_depth, 0, "balanced clips");
        assert_eq!(pos, bytes.len(), "no trailing bytes");
        Parsed {
            doc_w,
            doc_h,
            bg,
            title,
            url,
            ops,
        }
    }
    fn texts(p: &Parsed) -> Vec<&str> {
        p.ops
            .iter()
            .filter_map(|op| match op {
                Op::Text { text, .. } => Some(text.as_str()),
                _ => None,
            })
            .collect()
    }
    fn render(html: &str, url: &str) -> Parsed {
        let vp = Viewport::new(390.0, 2.625, false).unwrap();
        let bytes = display_list_from_html(html, url, &[], &[], vp, false).expect("display list");
        parse(&bytes)
    }

    #[test]
    fn example_like_page() {
        // example.com shape: centered column, h1, paragraphs,
        // one link, inline <style> only.
        let html = r#"<!doctype html><html><head><title>Example Domain</title>
        <style>body{background:#f0f0f2;margin:0;padding:0;font-family:system-ui,sans-serif}
        div{width:600px;margin:5em auto;padding:2em;background:#fdfdff;border-radius:.5em}
        h1{font-size:1.5em} a:link,a:visited{color:#348}</style></head>
        <body><div><h1>Example Domain</h1>
        <p>This domain is for use in illustrative examples in documents. You may use this
        domain in literature without prior coordination or asking for permission.</p>
        <p><a href="https://www.iana.org/domains/example">More information...</a></p>
        </div></body></html>"#;
        let p = render(html, "https://example.com/");
        assert_eq!(p.title, "Example Domain");
        assert_eq!(p.url, "https://example.com/");
        assert_eq!(p.doc_w, 390.0);
        assert!(p.doc_h > 200.0, "doc_h {}", p.doc_h);
        let t = texts(&p);
        assert!(t.iter().any(|s| s.contains("Example Domain")), "{t:?}");
        assert!(t.iter().any(|s| s.contains("illustrative")), "{t:?}");
        // h1 larger than body text.
        let h1 = p.ops.iter().find_map(|op| match op {
            Op::Text { text, size, .. } if text.contains("Example Domain") => Some(*size),
            _ => None,
        });
        assert!(h1.unwrap() >= 22.0);
        // Body background from CSS, link region + linked text.
        assert_eq!(p.bg, 0xFFF0_F0F2);
        let link = p.ops.iter().find_map(|op| match op {
            Op::Link { href, .. } => Some(href.as_str()),
            _ => None,
        });
        assert_eq!(link, Some("https://www.iana.org/domains/example"));
        let linked = p.ops.iter().any(
            |op| matches!(op, Op::Text { link, text, .. } if *link >= 0 && text.contains("More")),
        );
        assert!(linked, "link text carries linkIndex");
    }

    #[test]
    fn hn_like_table_page() {
        // Hacker News shape: nested tables, bgcolor, small
        // verdana text, rank/title/subtext rows, relative links.
        let mut rows = String::new();
        for i in 1..=5 {
            rows.push_str(&format!(
                "<tr><td align=right>{i}.</td><td><a href=\"https://example.org/story{i}\">Story number {i} headline here</a> <span class=site>(example.org)</span></td></tr>\
                 <tr><td></td><td class=subtext>42 points by <a href=\"user?id=alice\">alice</a> 2 hours ago | <a href=\"item?id={i}\">17 comments</a></td></tr>"
            ));
        }
        let html = format!(
            r##"<html><head><title>Hacker News</title>
            <style>body{{font-family:Verdana,sans-serif;font-size:10pt;color:#828282}}
            .title a{{color:#000000;text-decoration:none}} .subtext{{font-size:7pt}}</style></head>
            <body><center><table bgcolor="#f6f6ef" width="85%" cellpadding="0" cellspacing="0">
            <tr><td bgcolor="#ff6600"><b><a href="news">Hacker News</a></b></td></tr>
            {rows}</table></center></body></html>"##
        );
        let p = render(&html, "https://news.ycombinator.com/");
        let t = texts(&p);
        assert!(t.iter().any(|s| s.contains("Hacker News")), "{t:?}");
        assert!(t.iter().any(|s| s.contains("Story number")), "{t:?}");
        assert!(t.iter().any(|s| s.contains("points by")), "{t:?}");
        // Orange header bar painted as a rect.
        assert!(
            p.ops
                .iter()
                .any(|op| matches!(op, Op::Rect { fill, .. } if *fill == 0xFFFF_6600)),
            "orange header rect"
        );
        // Relative links resolved absolute.
        let hrefs: Vec<&str> = p
            .ops
            .iter()
            .filter_map(|op| match op {
                Op::Link { href, .. } => Some(href.as_str()),
                _ => None,
            })
            .collect();
        assert!(
            hrefs.contains(&"https://news.ycombinator.com/item?id=3"),
            "{hrefs:?}"
        );
        assert!(hrefs.contains(&"https://example.org/story1"));
        // Rows stack downward.
        let y1 = p
            .ops
            .iter()
            .find_map(|op| match op {
                Op::Text { y, text, .. } if text.contains("Story number 1") => Some(*y),
                _ => None,
            })
            .unwrap();
        let y5 = p
            .ops
            .iter()
            .find_map(|op| match op {
                Op::Text { y, text, .. } if text.contains("Story number 5") => Some(*y),
                _ => None,
            })
            .unwrap();
        assert!(y5 > y1 + 40.0, "{y1} -> {y5}");
    }

    #[test]
    fn wikipedia_like_article() {
        // Wikipedia/Minerva shape: serif headings, external
        // sheet (injected as fetched), infobox table floated,
        // thumbnail image, TOC list, references.
        let html = r#"<html><head><title>Crab - Wikipedia</title>
        <link rel="stylesheet" href="/w/load.php?modules=site.styles"></head>
        <body><h1 id="firstHeading">Crab</h1>
        <div class="mw-body-content">
        <table class="infobox"><tr><th colspan="2">Crab</th></tr>
        <tr><td colspan="2"><img src="//upload.wikimedia.org/crab.jpg" width="220" height="165" alt="A shore crab"></td></tr>
        <tr><th>Kingdom</th><td>Animalia</td></tr>
        <tr><th>Phylum</th><td>Arthropoda</td></tr></table>
        <p><b>Crabs</b> are decapod crustaceans of the infraorder <i>Brachyura</i>,
        which typically have a very short projecting "tail" and a thick exoskeleton.
        They live in all the world's oceans, in fresh water, and on land.</p>
        <h2>Anatomy</h2>
        <ul><li>Carapace</li><li>Claws (chelae)</li><li>Walking legs</li></ul>
        <p>See also <a href="/wiki/Hermit_crab">hermit crabs</a> and
        <a href="https://en.wikipedia.org/wiki/Lobster">lobsters</a>.</p>
        </div></body></html>"#;
        let mut doc = parse_html(html, "https://en.wikipedia.org/wiki/Crab");
        // Simulate the fetched external sheet (fetch itself is
        // engine load_external_stylesheets, exercised on
        // device; cascade order: external after inline here).
        let mut sheet = parse_css(
            "body{font-family:sans-serif;color:#202122;background:#ffffff}\
             h1{font-family:Georgia,serif;font-size:28px;border-bottom:1px solid #a2a9b1}\
             h2{font-family:Georgia,serif;font-size:22px}\
             .infobox{background:#f8f9fa;border:1px solid #a2a9b1;font-size:13px}\
             a{color:#0645ad;text-decoration:none}",
        );
        sheet.base_url = Some("https://en.wikipedia.org/w/load.php".into());
        doc.stylesheets.push(sheet);
        let vp = Viewport::new(390.0, 2.625, false).unwrap();
        let bytes = prepare_and_render(
            &mut doc,
            "https://en.wikipedia.org/wiki/Crab",
            &[],
            vp,
            false,
        )
        .expect("display list");
        let p = parse(&bytes);
        assert_eq!(p.title, "Crab - Wikipedia");
        let t = texts(&p);
        assert!(t.iter().any(|s| s.contains("decapod")), "{t:?}");
        assert!(t.iter().any(|s| s.contains("Animalia")));
        assert!(t.iter().any(|s| s.contains("Carapace")));
        // Serif heading at external-sheet size.
        let h1 = p
            .ops
            .iter()
            .find_map(|op| match op {
                Op::Text {
                    text, size, family, ..
                } if text.trim() == "Crab" => Some((*size, *family)),
                _ => None,
            })
            .expect("h1 text");
        assert!(h1.0 >= 26.0 && h1.1 == 1, "h1 size/family {h1:?}");
        // Infobox background + image op with resolved URL/box.
        assert!(p
            .ops
            .iter()
            .any(|op| matches!(op, Op::Rect { fill, .. } if *fill == 0xFFF8_F9FA)));
        let img = p
            .ops
            .iter()
            .find_map(|op| match op {
                Op::ImageUrl { w, h, url, alt, .. } => Some((*w, *h, url.clone(), alt.clone())),
                _ => None,
            })
            .expect("image url op");
        assert_eq!(img.2, "https://upload.wikimedia.org/crab.jpg");
        assert_eq!(img.3, "A shore crab");
        assert!(img.0 > 100.0 && img.1 > 50.0, "image box {img:?}");
        // Link color from external sheet.
        assert!(p.ops.iter().any(|op| matches!(op, Op::Text { color, text, .. } if *color == 0xFF06_45AD && text.contains("hermit"))));
    }

    #[test]
    fn css_subset_selectors_cascade_inline() {
        // type/class/id/descendant, specificity, inheritance,
        // inline style wins, display:none, text-align, borders.
        let html = r#"<html><head><title>t</title><style>
        body{color:#111111;font-size:16px}
        p{color:#222222}
        .note{color:#333333}
        #special{color:#444444}
        div p{color:#555555}
        .hidden{display:none}
        .center{text-align:center}
        .box{border:2px solid #ff0000;background:#00ff00;width:200px}
        </style></head><body>
        <p>plain</p><p class="note">classed</p><p id="special" class="note">ided</p>
        <div><p>nested</p></div>
        <p class="note" style="color:#666666">inlined</p>
        <p class="hidden">invisible</p>
        <p class="center">centered</p>
        <div class="box">boxed</div>
        </body></html>"#;
        let p = render(html, "https://example.com/");
        let color_of = |needle: &str| {
            p.ops.iter().find_map(|op| match op {
                Op::Text { color, text, .. } if text.contains(needle) => Some(*color),
                _ => None,
            })
        };
        assert_eq!(color_of("plain"), Some(0xFF22_2222));
        assert_eq!(color_of("classed"), Some(0xFF33_3333));
        assert_eq!(color_of("ided"), Some(0xFF44_4444));
        assert_eq!(color_of("nested"), Some(0xFF55_5555));
        assert_eq!(color_of("inlined"), Some(0xFF66_6666));
        assert_eq!(color_of("invisible"), None);
        assert!(p
            .ops
            .iter()
            .any(|op| matches!(op, Op::Rect { fill, .. } if *fill == 0xFF00_FF00)));
        // Centered text starts right of left-aligned text.
        let x_of = |needle: &str| {
            p.ops
                .iter()
                .find_map(|op| match op {
                    Op::Text { x, text, .. } if text.contains(needle) => Some(*x),
                    _ => None,
                })
                .unwrap()
        };
        assert!(x_of("centered") > x_of("plain") + 50.0);
    }

    #[test]
    fn js_mutation_and_data_image_and_controls() {
        let html = r#"<html><head><title>Before</title></head><body>
        <h1 id="h">before</h1>
        <img src="data:image/png;base64,iVBORw0KGgo=" width="40" height="30" alt="dot">
        <form><input type="text" placeholder="Search">
        <button>Go</button><input type="checkbox" checked></form>
        <script>document.getElementById('h').textContent = 'after js';</script>
        </body></html>"#;
        let p = render(html, "https://example.com/");
        let t = texts(&p);
        assert!(t.iter().any(|s| s.contains("after js")), "{t:?}");
        assert!(!t.iter().any(|s| s.trim() == "before"));
        assert!(p
            .ops
            .iter()
            .any(|op| matches!(op, Op::ImageBytes { len, alt, .. } if *len == 8 && alt == "dot")));
        assert!(t.iter().any(|s| s.contains("Search")));
        assert!(t.iter().any(|s| s.contains("Go")));
    }

    #[test]
    fn dark_mode_and_media_query() {
        let html = r#"<html><head><title>t</title><style>
        body{background:#ffffff;color:#000000}
        @media (prefers-color-scheme: dark){body{background:#101010;color:#eeeeee}}
        @media (max-width: 500px){h1{font-size:20px}}
        </style></head><body><h1>Heading</h1><p>body text</p></body></html>"#;
        let vp = Viewport::new(390.0, 2.0, true).unwrap();
        let bytes =
            display_list_from_html(html, "https://example.com/", &[], &[], vp, false).unwrap();
        let p = parse(&bytes);
        assert_eq!(p.bg, 0xFF10_1010);
        let h1 = p
            .ops
            .iter()
            .find_map(|op| match op {
                Op::Text { text, size, .. } if text.contains("Heading") => Some(*size),
                _ => None,
            })
            .unwrap();
        assert!((h1 - 20.0).abs() < 0.5, "media max-width h1 {h1}");
    }

    #[test]
    fn hostile_and_empty_pages_refuse_or_stay_in_caps() {
        // Empty page: no paint -> None (reader fallback).
        assert!(display_list_from_html(
            "<html><head><title></title></head><body></body></html>",
            "https://example.com/",
            &[],
            &[],
            Viewport::new(390.0, 2.0, false).unwrap(),
            false
        )
        .is_none());
        // Bad viewport refuses.
        assert!(Viewport::new(f32::NAN, 2.0, false).is_none());
        assert!(Viewport::new(10.0, 2.0, false).is_none());
        assert!(Viewport::new(390.0, 0.0, false).is_none());
        // Huge page stays inside shell caps.
        let mut html = String::from("<title>big</title>");
        for i in 0..3000 {
            html.push_str(&format!("<p>Paragraph {i} with <a href=\"/x{i}\">link {i}</a> and enough words to wrap onto another line of text here.</p>"));
        }
        let p = render(&html, "https://example.com/");
        assert!(p.ops.len() <= MAX_OPS, "ops {}", p.ops.len());
        assert!(p.doc_h <= MAX_DOC_CSS);
        let links = p
            .ops
            .iter()
            .filter(|op| matches!(op, Op::Link { .. }))
            .count();
        assert!(links <= MAX_LINKS);
        // Deep nesting does not overflow.
        let mut deep = String::from("<title>t</title>");
        for _ in 0..2000 {
            deep.push_str("<div>");
        }
        deep.push_str("<p>deep text</p>");
        let _ = display_list_from_html(
            &deep,
            "https://example.com/",
            &[],
            &[],
            Viewport::new(390.0, 2.0, false).unwrap(),
            false,
        );
    }

    #[test]
    fn bgcolor_presentational_hints_paint() {
        let p = render(
            "<title>t</title><div bgcolor=\"#112233\">divbg</div>             <table bgcolor=\"#445566\"><tr><td bgcolor=\"#ff6600\">cellbg</td><td>plain</td></tr></table>",
            "https://example.com/",
        );
        let fills: Vec<u32> = p
            .ops
            .iter()
            .filter_map(|op| match op {
                Op::Rect { fill, .. } => Some(*fill),
                _ => None,
            })
            .collect();
        assert!(fills.contains(&0xFF11_2233), "{fills:08x?}");
        assert!(fills.contains(&0xFFFF_6600), "{fills:08x?}");
    }

    #[test]
    fn dark_device_light_page_keeps_white_canvas() {
        // No author background + default black text on a dark
        // device must stay on a white canvas (Razr proof:
        // example.com/Wikipedia rendered black-on-black).
        let html = "<title>t</title><h1>Example Domain</h1><p>body text</p>";
        let vp = Viewport::new(393.0, 2.75, true).unwrap();
        let bytes =
            display_list_from_html(html, "https://example.com/", &[], &[], vp, false).unwrap();
        let p = parse(&bytes);
        assert_eq!(p.bg, 0xFFFF_FFFF);
        assert!(texts(&p).iter().any(|t| t.contains("Example Domain")));
        // Author body background still wins on a dark device.
        let html = "<html><head><title>t</title><style>body{background:#f0f0f2}</style></head><body><p>x</p></body></html>";
        let vp = Viewport::new(393.0, 2.75, true).unwrap();
        let bytes =
            display_list_from_html(html, "https://example.com/", &[], &[], vp, false).unwrap();
        assert_eq!(parse(&bytes).bg, 0xFFF0_F0F2);
    }

    fn text_pos(p: &Parsed, needle: &str) -> Option<(f32, f32, String)> {
        p.ops.iter().find_map(|op| match op {
            Op::Text { x, y, text, .. } if text.contains(needle) => Some((*x, *y, text.clone())),
            _ => None,
        })
    }

    #[test]
    fn hn_table_columns_content_sized() {
        // Rank column must stay narrow and the title column
        // take the rest; equal columns squeezed titles to
        // half the table. cellpadding=0 removes UA padding.
        let html = r##"<html><head><title>Hacker News</title>
        <style>body{margin:0;font-family:Verdana,sans-serif;font-size:10pt}
        .subtext{font-size:7pt}</style></head>
        <body><center><table bgcolor="#f6f6ef" width="85%" cellpadding="0" cellspacing="0">
        <tr><td bgcolor="#ff6600" colspan="2"><b>Hacker News</b></td></tr>
        <tr><td align="right">1.</td><td><a href="https://example.org/a">A reasonably long story headline for testing</a></td></tr>
        <tr><td></td><td class="subtext">42 points by alice 2 hours ago</td></tr>
        </table></center></body></html>"##;
        let p = render(html, "https://news.ycombinator.com/");
        let (rank_x, _, _) = text_pos(&p, "1.").expect("rank");
        let (title_x, title_y, _) = text_pos(&p, "reasonably").expect("title");
        // Table is 85% of 390 = 331.5, centered: left ~29.
        // Rank sits at the left edge, title starts just after
        // the narrow rank column, far left of mid-table.
        assert!(rank_x < 70.0, "rank x {rank_x}");
        assert!(title_x > rank_x, "title after rank {rank_x} -> {title_x}");
        assert!(title_x < 110.0, "title column not squeezed: x {title_x}");
        // Headline fits on at most two lines: subtext follows
        // within ~45px.
        let (_, sub_y, _) = text_pos(&p, "points by").expect("subtext");
        assert!(sub_y - title_y < 50.0, "title lines {title_y} -> {sub_y}");
        // Orange header spans both columns.
        let header = p.ops.iter().find_map(|op| match op {
            Op::Rect { w, fill, .. } if *fill == 0xFFFF_6600 => Some(*w),
            _ => None,
        });
        assert!(header.unwrap() > 300.0, "colspan header width {header:?}");
    }

    #[test]
    fn wikipedia_nav_flex_and_hidden_drawer() {
        // Header flex row with a hidden drawer full of links:
        // hidden content must not inflate flex bases and stack
        // the visible nav one item per line.
        let html = r#"<html><head><title>Crab - Wikipedia</title><style>
        body{margin:0;font-size:16px}
        header{display:flex;gap:12px;align-items:center}
        .drawer{display:none}
        nav{display:flex;gap:10px}
        </style></head><body>
        <header><div class="logo">Wikipedia</div>
        <nav><a href="/wiki/Main">Main</a><a href="/wiki/Talk">Talk</a><a href="/wiki/Read">Read</a><a href="/wiki/Edit">Edit</a></nav>
        <div class="drawer"><a href="/x">Hidden menu item one</a><a href="/y">Hidden menu item two with a very long label</a><a href="/z">Hidden three</a></div>
        </header>
        <h1>Crab</h1><p>Article body text here.</p>
        </body></html>"#;
        let p = render(html, "https://en.wikipedia.org/wiki/Crab");
        let t = texts(&p);
        assert!(!t.iter().any(|s| s.contains("Hidden")), "{t:?}");
        let logo = text_pos(&p, "Wikipedia").expect("logo");
        let main = text_pos(&p, "Main").expect("main link");
        let edit = text_pos(&p, "Edit").expect("edit link");
        assert!(
            (main.1 - logo.1).abs() < 24.0,
            "nav on header line: logo y {} main y {}",
            logo.1,
            main.1
        );
        assert!(
            edit.0 > main.0 + 60.0,
            "nav spreads: {} -> {}",
            main.0,
            edit.0
        );
        assert!(edit.0 < 390.0, "edit inside viewport: {}", edit.0);
    }

    #[test]
    fn example_domain_heading_and_link_paint() {
        // The real page shape incl. the max-width media query
        // that makes the 600px column fluid on phones.
        let html = r#"<!doctype html><html><head><title>Example Domain</title>
        <meta name="viewport" content="width=device-width, initial-scale=1">
        <style>body{background:#f0f0f2;margin:0;padding:0;font-family:system-ui,sans-serif}
        div{width:600px;margin:5em auto;padding:2em;background:#fdfdff;border-radius:.5em}
        h1{font-size:1.5em;margin:0 0 .5em}
        a:link,a:visited{color:#348;text-decoration:none}
        @media (max-width:700px){div{margin:0 auto;width:auto}}</style></head>
        <body><div><h1>Example Domain</h1>
        <p>This domain is for use in illustrative examples in documents.</p>
        <p><a href="https://www.iana.org/domains/example">More information...</a></p>
        </div></body></html>"#;
        let p = render(html, "https://example.com/");
        let (hx, hy, _) = text_pos(&p, "Example Domain")
            .unwrap_or_else(|| panic!("heading paints: {:?}", texts(&p)));
        assert!(hx >= 0.0 && hx < 120.0, "heading x {hx}");
        assert!(hy > 0.0 && hy < 200.0, "heading y {hy}");
        // h1{font-size:1.5em} is 24px against the 16px
        // parent, not 1.5x the UA 32px heading size (48px
        // wrapped the heading one word per line).
        let hsize = p.ops.iter().find_map(|op| match op {
            Op::Text { size, text, .. } if text.contains("Example Domain") => Some(*size),
            _ => None,
        });
        assert_eq!(hsize, Some(24.0), "heading size {hsize:?}");
        let link = p.ops.iter().find_map(|op| match op {
            Op::Text {
                x,
                y,
                color,
                link,
                text,
                ..
            } if text.contains("More information") => Some((*x, *y, *color, *link)),
            _ => None,
        });
        let (lx, ly, color, link_idx) = link.expect("link text paints");
        assert!(lx >= 0.0 && lx < 120.0 && ly > hy, "link at {lx},{ly}");
        assert_eq!(color, 0xFF33_4488, "link color #348");
        assert!(link_idx >= 0, "link text carries linkIndex");
        // No text run starts off-viewport to the right.
        for op in &p.ops {
            if let Op::Text { x, text, .. } = op {
                assert!(*x < 390.0, "run {text:?} starts at {x}");
            }
        }
    }

    #[test]
    fn image_sizing_css_percent_and_attr_ratio() {
        let html = r#"<html><head><title>t</title><style>
        body{margin:0} .full{width:100%} .half{width:50%}
        </style></head><body>
        <img class="full" src="https://example.com/a.jpg" width="800" height="400" alt="a">
        <img class="half" src="https://example.com/b.jpg" width="400" height="100" alt="b">
        <img src="https://example.com/c.jpg" width="200" alt="c">
        </body></html>"#;
        let p = render(html, "https://example.com/");
        let img = |alt: &str| {
            p.ops.iter().find_map(|op| match op {
                Op::ImageUrl { w, h, alt: a, .. } if a == alt => Some((*w, *h)),
                _ => None,
            })
        };
        let a = img("a").expect("full image");
        assert!(
            a.0 > 380.0 && (a.1 - a.0 / 2.0).abs() < 3.0,
            "100% + ratio {a:?}"
        );
        let b = img("b").expect("half image");
        assert!(
            (b.0 - 195.0).abs() < 4.0 && (b.1 - b.0 / 4.0).abs() < 3.0,
            "50% + ratio {b:?}"
        );
        let c = img("c").expect("attr image");
        assert!(
            (c.0 - 200.0).abs() < 2.0 && (c.1 - 112.5).abs() < 3.0,
            "width attr only, 16:9 default {c:?}"
        );
    }

    #[test]
    fn long_word_and_monospace_do_not_overlap() {
        let token = "https://example.com/some/very/long/path/segment/without/spaces/at/all/here";
        let html = format!(
            r#"<html><head><title>t</title><style>body{{margin:0;font-size:16px}}</style></head>
            <body><p>Link {token} end.</p>
            <p><code>abcdefghijklmnopqrst</code> after</p></body></html>"#
        );
        let p = render(&html, "https://example.com/");
        // Every run fits the viewport width by the measure
        // the layout used (paint font is close to it).
        for op in &p.ops {
            if let Op::Text {
                x,
                size,
                weight,
                text,
                ..
            } = op
            {
                let end = x + measure_text(text, *size, *weight >= 600);
                assert!(end <= 392.0, "run {text:?} ends at {end}");
            }
        }
        // The token survives in chunks across lines.
        let joined: String = texts(&p).concat();
        assert!(joined.contains("very/long/path"), "{joined}");
        // Monospace run: following word starts after the exact
        // 0.6em advance, not the proportional estimate.
        let (code_x, _, code_text) = text_pos(&p, "abcdefghij").expect("code");
        let (after_x, _, _) = text_pos(&p, "after").expect("after");
        assert!(code_text.contains("abcdefghijklmnopqrst"), "{code_text}");
        assert!(
            after_x - code_x > 165.0,
            "mono advance respected: {code_x} -> {after_x}"
        );
    }

    #[test]
    fn measure_approximation_sane() {
        // Roboto advances: "abcdefghij" sums to 4.66em, so
        // ~76px at 16px with the safety factor.
        let w = measure_text("abcdefghij", 16.0, false);
        assert!((70.0..82.0).contains(&w), "{w}");
        assert!(measure_text("iiii", 16.0, false) < measure_text("mmmm", 16.0, false));
        assert!(measure_text("bold", 16.0, true) > measure_text("bold", 16.0, false));
        // Narrow caps measure narrow (flat cap width was a
        // major over-measure: "III" painted far left of its
        // laid-out box and following runs drifted).
        assert!(measure_text("III", 16.0, false) < measure_text("WWW", 16.0, false) / 2.0);
        // Space is a quarter em, not a full character.
        let space = measure_text("a b", 16.0, false) - measure_text("ab", 16.0, false);
        assert!((3.5..4.5).contains(&space), "space {space}");
        // Combining marks add no advance.
        assert_eq!(
            measure_text("e\u{301}", 16.0, false),
            measure_text("e", 16.0, false)
        );
    }

    #[test]
    fn coalescing_keeps_wide_gaps_and_punctuation() {
        // Words separated by a wide gap (cell padding / flex
        // gap / justification) must keep their layout x
        // instead of joining into one run painted from the
        // first word. Closing punctuation joins its word.
        let html = r#"<html><head><title>t</title><style>
        body{margin:0;font-size:16px} .row{display:flex;gap:60px}
        </style></head><body>
        <div class="row"><span>Alpha</span><span>Beta</span></div>
        <p>See <a href="https://example.com/x">crabs</a>. Next sentence here.</p>
        </body></html>"#;
        let p = render(html, "https://example.com/");
        let pos = |needle: &str| {
            p.ops.iter().find_map(|op| match op {
                Op::Text { x, text, .. } if text.contains(needle) => Some((*x, text.clone())),
                _ => None,
            })
        };
        let (ax, _) = pos("Alpha").expect("alpha");
        let (bx, btext) = pos("Beta").expect("beta");
        assert_eq!(
            btext.trim(),
            "Beta",
            "beta not coalesced across gap: {btext:?}"
        );
        assert!(bx - ax > 90.0, "beta keeps gap: {ax} -> {bx}");
        let t = texts(&p);
        assert!(
            !t.iter().any(|s| s.contains("crabs .")),
            "no space before period: {t:?}"
        );
    }

    #[test]
    fn fixed_bottom_uses_nominal_viewport_height() {
        // position:fixed bottom:0 resolves against the same
        // nominal viewport height (1.9 x width) as vh/media,
        // not the engine's 800px default.
        let html = r#"<html><head><title>t</title><style>
        body{margin:0} .bar{position:fixed;left:0;right:0;bottom:0;height:50px;background:#123456}
        .top{position:fixed;left:0;top:0;width:120px;height:40px;background:#654321}
        </style></head><body><p>content</p><div class="bar"></div><div class="top"></div></body></html>"#;
        let p = render(html, "https://example.com/");
        let rect = |fill: u32| {
            p.ops.iter().find_map(|op| match op {
                Op::Rect {
                    x,
                    y,
                    w,
                    h,
                    fill: f,
                    ..
                } if *f == fill => Some((*x, *y, *w, *h)),
                _ => None,
            })
        };
        let bar = rect(0xFF12_3456).expect("fixed bottom bar");
        // 390 * 1.9 = 741 viewport; bar top at 741-50=691.
        assert!((bar.1 - 691.0).abs() < 2.0, "bar y {}", bar.1);
        assert!(bar.2 >= 388.0, "bar stretches left+right: {}", bar.2);
        let top = rect(0xFF65_4321).expect("fixed top bar");
        assert!(top.0.abs() < 1.0 && top.1.abs() < 1.0, "top bar at {top:?}");
    }
}
