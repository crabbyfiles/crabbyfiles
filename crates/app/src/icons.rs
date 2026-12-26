//! Vector icons drawn with the painter (no icon font, no emoji).
//!
//! File icons follow the Windows Explorer visual language with
//! restrained, professional color: a muted amber folder with a
//! crisp outline, neutral pages with a folded corner and a small
//! muted type glyph (consistent stroke, aligned geometry — no
//! saturated cartoon shapes). UI
//! glyphs are simple stroked paths (chevrons, arrows, gear, star)
//! so chrome never shows crude text characters like `<`, `^`, `R`.

use crabby_core::Kind;
use foundation::{Color, Point, Rect};
use render::Painter;
use ui::Theme;

fn pt(x: f32, y: f32) -> Point {
    Point::new(x, y)
}

/// Folder: back plate with tab, front face slightly lower/lighter.
pub fn folder(p: &mut Painter, r: Rect, _theme: &Theme) {
    let (x, y, w, h) = (r.left(), r.top(), r.width(), r.height());
    let back = Color::rgb(0xc9, 0x8f, 0x2e);
    let front_top = Color::rgb(0xe6, 0xb8, 0x55);
    let front_bot = Color::rgb(0xdb, 0xa8, 0x3f);
    let edge = Color::rgb(0x9a, 0x6d, 0x1f);
    // Back plate + tab.
    p.polygon(
        &[
            pt(x + w * 0.04, y + h * 0.22),
            pt(x + w * 0.04, y + h * 0.14),
            pt(x + w * 0.42, y + h * 0.14),
            pt(x + w * 0.52, y + h * 0.26),
            pt(x + w * 0.96, y + h * 0.26),
            pt(x + w * 0.96, y + h * 0.88),
            pt(x + w * 0.04, y + h * 0.88),
        ],
        back,
    );
    // Front face (trapezoid, top edge slants like an open folder).
    let front = Rect::new(x + w * 0.02, y + h * 0.34, w * 0.96, h * 0.56);
    p.polygon(
        &[
            pt(front.left(), front.top() + h * 0.06),
            pt(front.right(), front.top()),
            pt(front.right() - w * 0.04, front.bottom()),
            pt(front.left() + w * 0.04, front.bottom()),
        ],
        front_bot,
    );
    p.polygon(
        &[
            pt(front.left(), front.top() + h * 0.06),
            pt(front.right(), front.top()),
            pt(front.right() - w * 0.02, front.top() + h * 0.14),
            pt(front.left() + w * 0.02, front.top() + h * 0.20),
        ],
        front_top,
    );
    // Crisp outline so the folder reads as a drawn vector icon,
    // not a flat color blob, at every size.
    let lw = (w * 0.022).clamp(1.0, 2.0);
    let outline = [
        pt(x + w * 0.04, y + h * 0.88),
        pt(x + w * 0.04, y + h * 0.14),
        pt(x + w * 0.42, y + h * 0.14),
        pt(x + w * 0.52, y + h * 0.26),
        pt(x + w * 0.96, y + h * 0.26),
        pt(x + w * 0.96, y + h * 0.88),
        pt(x + w * 0.04, y + h * 0.88),
    ];
    for pair in outline.windows(2) {
        p.line(pair[0], pair[1], lw, edge);
    }
    p.line(
        pt(front.left(), front.top() + h * 0.06),
        pt(front.right(), front.top()),
        lw,
        edge,
    );
}

/// Page with folded corner; `band` colors the type stripe/glyph area.
fn page(p: &mut Painter, r: Rect, theme: &Theme, _band: Color) -> Rect {
    let (x, y, w, h) = (r.left(), r.top(), r.width(), r.height());
    let doc = Rect::new(x + w * 0.14, y + h * 0.04, w * 0.72, h * 0.92);
    let fold = w * 0.20;
    let fill = if theme.is_dark() {
        Color::rgb(0xf2, 0xf2, 0xf2)
    } else {
        Color::WHITE
    };
    p.polygon(
        &[
            pt(doc.left(), doc.top()),
            pt(doc.right() - fold, doc.top()),
            pt(doc.right(), doc.top() + fold),
            pt(doc.right(), doc.bottom()),
            pt(doc.left(), doc.bottom()),
        ],
        fill,
    );
    p.border(doc, 1.5, 1.2, theme.border);
    // Folded corner triangle.
    p.polygon(
        &[
            pt(doc.right() - fold, doc.top()),
            pt(doc.right() - fold, doc.top() + fold),
            pt(doc.right(), doc.top() + fold),
        ],
        Color::rgb(0xd4, 0xd4, 0xd4).blend_over(fill),
    );
    doc
}

fn lines(p: &mut Painter, doc: Rect, color: Color, n: usize) {
    for i in 0..n {
        let y = doc.top() + doc.height() * (0.42 + i as f32 * 0.16);
        p.line(
            pt(doc.left() + doc.width() * 0.18, y),
            pt(doc.right() - doc.width() * 0.18, y),
            (doc.height() * 0.045).max(1.2),
            color,
        );
    }
}

/// File/folder icon for a listing entry, sized to `r` (square-ish).
pub fn entry(p: &mut Painter, r: Rect, kind: Kind, is_dir: bool, theme: &Theme) {
    if is_dir || kind == Kind::Folder {
        folder(p, r, theme);
        return;
    }
    let s = r.width().min(r.height());
    match kind {
        Kind::Image => {
            let doc = page(p, r, theme, Color::rgb(0x3f, 0x7a, 0x5c));
            // Sun + mountains.
            p.circle(
                pt(
                    doc.left() + doc.width() * 0.68,
                    doc.top() + doc.height() * 0.34,
                ),
                s * 0.09,
                Color::rgb(0xc9, 0x8f, 0x2e),
            );
            p.polygon(
                &[
                    pt(
                        doc.left() + doc.width() * 0.12,
                        doc.bottom() - doc.height() * 0.14,
                    ),
                    pt(
                        doc.left() + doc.width() * 0.42,
                        doc.top() + doc.height() * 0.48,
                    ),
                    pt(
                        doc.left() + doc.width() * 0.62,
                        doc.bottom() - doc.height() * 0.14,
                    ),
                ],
                Color::rgb(0x5b, 0x7a, 0x68),
            );
            p.polygon(
                &[
                    pt(
                        doc.left() + doc.width() * 0.48,
                        doc.bottom() - doc.height() * 0.14,
                    ),
                    pt(
                        doc.left() + doc.width() * 0.72,
                        doc.top() + doc.height() * 0.58,
                    ),
                    pt(
                        doc.right() - doc.width() * 0.10,
                        doc.bottom() - doc.height() * 0.14,
                    ),
                ],
                Color::rgb(0x44, 0x5e, 0x50),
            );
        }
        Kind::Video => {
            let doc = page(p, r, theme, Color::rgb(0x3f, 0x3f, 0x46));
            let c = doc.center();
            p.circle(c, s * 0.20, Color::rgb(0x3f, 0x3f, 0x46));
            p.polygon(
                &[
                    pt(c.x - s * 0.06, c.y - s * 0.10),
                    pt(c.x - s * 0.06, c.y + s * 0.10),
                    pt(c.x + s * 0.11, c.y),
                ],
                Color::WHITE,
            );
        }
        Kind::Audio => {
            let doc = page(p, r, theme, Color::rgb(0xa3, 0x3a, 0x4a));
            let c = doc.center();
            // Eighth note: stem + flag + head.
            let col = Color::rgb(0xa3, 0x3a, 0x4a);
            p.line(
                pt(c.x + s * 0.10, c.y - s * 0.22),
                pt(c.x + s * 0.10, c.y + s * 0.14),
                (s * 0.05).max(1.4),
                col,
            );
            p.polygon(
                &[
                    pt(c.x + s * 0.10, c.y - s * 0.22),
                    pt(c.x + s * 0.24, c.y - s * 0.15),
                    pt(c.x + s * 0.24, c.y - s * 0.04),
                    pt(c.x + s * 0.10, c.y - s * 0.10),
                ],
                col,
            );
            p.circle(pt(c.x - s * 0.01, c.y + s * 0.16), s * 0.11, col);
        }
        Kind::Spreadsheet => {
            let doc = page(p, r, theme, Color::rgb(0x2e, 0x6b, 0x45));
            let col = Color::rgb(0x2e, 0x6b, 0x45);
            let gx = doc.left() + doc.width() * 0.16;
            let gy = doc.top() + doc.height() * 0.34;
            let gw = doc.width() * 0.68;
            let gh = doc.height() * 0.48;
            p.rounded_rect(
                Rect::new(gx, gy, gw, gh),
                1.5,
                col.with_alpha(36).blend_over(Color::WHITE),
            );
            for i in 0..=2 {
                let y = gy + gh * i as f32 / 2.0;
                p.line(pt(gx, y), pt(gx + gw, y), 1.2, col);
                let x = gx + gw * i as f32 / 2.0;
                p.line(pt(x, gy), pt(x, gy + gh), 1.2, col);
            }
        }
        Kind::Presentation => {
            let doc = page(p, r, theme, Color::rgb(0xa8, 0x4a, 0x32));
            let col = Color::rgb(0xa8, 0x4a, 0x32);
            // Pie chart.
            let c = pt(doc.center().x, doc.top() + doc.height() * 0.58);
            p.circle(c, s * 0.17, col.with_alpha(120).blend_over(Color::WHITE));
            p.polygon(
                &[
                    c,
                    pt(c.x, c.y - s * 0.17),
                    pt(c.x + s * 0.15, c.y + s * 0.08),
                ],
                col,
            );
        }
        Kind::Archive => {
            let doc = page(p, r, theme, Color::rgb(0x8a, 0x6d, 0x3b));
            let col = Color::rgb(0x8a, 0x6d, 0x3b);
            // Zipper teeth down the middle.
            for i in 0..5 {
                let y = doc.top() + doc.height() * (0.16 + i as f32 * 0.15);
                let off = if i % 2 == 0 { -1.0 } else { 1.0 } * s * 0.045;
                p.rounded_rect(
                    Rect::new(doc.center().x + off - s * 0.05, y, s * 0.10, s * 0.08),
                    1.0,
                    col,
                );
            }
        }
        Kind::Code => {
            let doc = page(p, r, theme, Color::rgb(0x3b, 0x5b, 0x8a));
            let col = Color::rgb(0x3b, 0x5b, 0x8a);
            let c = pt(doc.center().x, doc.top() + doc.height() * 0.58);
            let wdt = (s * 0.055).max(1.5);
            // < / >
            p.line(
                pt(c.x - s * 0.10, c.y - s * 0.13),
                pt(c.x - s * 0.24, c.y),
                wdt,
                col,
            );
            p.line(
                pt(c.x - s * 0.24, c.y),
                pt(c.x - s * 0.10, c.y + s * 0.13),
                wdt,
                col,
            );
            p.line(
                pt(c.x + s * 0.10, c.y - s * 0.13),
                pt(c.x + s * 0.24, c.y),
                wdt,
                col,
            );
            p.line(
                pt(c.x + s * 0.24, c.y),
                pt(c.x + s * 0.10, c.y + s * 0.13),
                wdt,
                col,
            );
            p.line(
                pt(c.x + s * 0.05, c.y - s * 0.16),
                pt(c.x - s * 0.05, c.y + s * 0.16),
                wdt,
                col,
            );
        }
        Kind::Document => {
            let doc = page(p, r, theme, Color::rgb(0xa3, 0x3a, 0x32));
            // Red type band.
            p.fill_rect(
                Rect::new(
                    doc.left(),
                    doc.top() + doc.height() * 0.30,
                    doc.width(),
                    doc.height() * 0.09,
                ),
                Color::rgb(0xa3, 0x3a, 0x32),
            );
            lines(p, doc, theme.text_faint, 2);
        }
        Kind::Executable => {
            let doc = page(p, r, theme, theme.accent);
            let c = pt(doc.center().x, doc.top() + doc.height() * 0.58);
            p.rounded_rect(
                Rect::new(c.x - s * 0.20, c.y - s * 0.16, s * 0.40, s * 0.32),
                2.0,
                theme.accent,
            );
            p.polygon(
                &[
                    pt(c.x - s * 0.05, c.y - s * 0.08),
                    pt(c.x - s * 0.05, c.y + s * 0.08),
                    pt(c.x + s * 0.09, c.y),
                ],
                Color::WHITE,
            );
        }
        Kind::Link => {
            let doc = page(p, r, theme, theme.accent);
            lines(p, doc, theme.text_faint, 2);
            // Shortcut arrow badge, bottom-left (Explorer style).
            let badge = Rect::new(r.left(), r.bottom() - s * 0.34, s * 0.34, s * 0.34);
            p.rounded_rect(badge, 2.0, Color::WHITE);
            p.border(badge, 2.0, 1.0, theme.border);
            let c = badge.center();
            p.line(
                pt(c.x - s * 0.08, c.y + s * 0.08),
                pt(c.x + s * 0.08, c.y - s * 0.08),
                (s * 0.05).max(1.3),
                theme.accent,
            );
            p.line(
                pt(c.x - s * 0.01, c.y - s * 0.09),
                pt(c.x + s * 0.09, c.y - s * 0.09),
                (s * 0.05).max(1.3),
                theme.accent,
            );
            p.line(
                pt(c.x + s * 0.09, c.y - s * 0.09),
                pt(c.x + s * 0.09, c.y + s * 0.01),
                (s * 0.05).max(1.3),
                theme.accent,
            );
        }
        Kind::Text | Kind::Other | Kind::Folder => {
            let doc = page(p, r, theme, theme.accent);
            lines(p, doc, theme.text_faint, 3);
        }
    }
}

/// Small stroked UI glyphs for chrome (nav, tabs, toolbar).
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Glyph {
    Back,
    Forward,
    Up,
    Refresh,
    Plus,
    Close,
    Gear,
    Star,
    Home,
    Drive,
    Globe,
    ChevronRight,
    Eye,
    Moon,
    Sun,
    Columns,
    Grid,
    List,
    Gallery,
    Terminal,
    Split,
    Preview,
    Gauge,
    Search,
}

pub fn glyph(p: &mut Painter, r: Rect, g: Glyph, color: Color) {
    let c = r.center();
    let s = r.width().min(r.height());
    let w = (s * 0.09).clamp(1.3, 2.2);
    match g {
        Glyph::Back => {
            p.line(
                pt(c.x + s * 0.14, c.y - s * 0.26),
                pt(c.x - s * 0.16, c.y),
                w,
                color,
            );
            p.line(
                pt(c.x - s * 0.16, c.y),
                pt(c.x + s * 0.14, c.y + s * 0.26),
                w,
                color,
            );
        }
        Glyph::Forward | Glyph::ChevronRight => {
            p.line(
                pt(c.x - s * 0.14, c.y - s * 0.26),
                pt(c.x + s * 0.16, c.y),
                w,
                color,
            );
            p.line(
                pt(c.x + s * 0.16, c.y),
                pt(c.x - s * 0.14, c.y + s * 0.26),
                w,
                color,
            );
        }
        Glyph::Up => {
            p.line(
                pt(c.x - s * 0.26, c.y + s * 0.14),
                pt(c.x, c.y - s * 0.16),
                w,
                color,
            );
            p.line(
                pt(c.x, c.y - s * 0.16),
                pt(c.x + s * 0.26, c.y + s * 0.14),
                w,
                color,
            );
        }
        Glyph::Refresh => {
            // Arc of segments + arrow head.
            let rad = s * 0.30;
            let mut prev: Option<Point> = None;
            for i in 0..=14 {
                let a = -1.1 + i as f32 / 14.0 * 5.0;
                let cur = pt(c.x + rad * a.cos(), c.y + rad * a.sin());
                if let Some(pr) = prev {
                    p.line(pr, cur, w, color);
                }
                prev = Some(cur);
            }
            let tip = pt(c.x + rad * (-1.1f32).cos(), c.y + rad * (-1.1f32).sin());
            p.polygon(
                &[
                    pt(tip.x + s * 0.20, tip.y - s * 0.02),
                    pt(tip.x - s * 0.04, tip.y - s * 0.20),
                    pt(tip.x - s * 0.02, tip.y + s * 0.12),
                ],
                color,
            );
        }
        Glyph::Plus => {
            p.line(pt(c.x - s * 0.26, c.y), pt(c.x + s * 0.26, c.y), w, color);
            p.line(pt(c.x, c.y - s * 0.26), pt(c.x, c.y + s * 0.26), w, color);
        }
        Glyph::Close => {
            p.line(
                pt(c.x - s * 0.20, c.y - s * 0.20),
                pt(c.x + s * 0.20, c.y + s * 0.20),
                w,
                color,
            );
            p.line(
                pt(c.x + s * 0.20, c.y - s * 0.20),
                pt(c.x - s * 0.20, c.y + s * 0.20),
                w,
                color,
            );
        }
        Glyph::Gear => {
            for i in 0..8 {
                let a = i as f32 * std::f32::consts::FRAC_PI_4;
                p.line(
                    pt(c.x + s * 0.24 * a.cos(), c.y + s * 0.24 * a.sin()),
                    pt(c.x + s * 0.38 * a.cos(), c.y + s * 0.38 * a.sin()),
                    w * 1.4,
                    color,
                );
            }
            p.circle_border(c, s * 0.24, w, color);
            p.circle(c, s * 0.08, color);
        }
        Glyph::Star => {
            let mut pts = Vec::new();
            for i in 0..10 {
                let a = -std::f32::consts::FRAC_PI_2 + i as f32 * std::f32::consts::PI / 5.0;
                let rad = if i % 2 == 0 { s * 0.38 } else { s * 0.16 };
                pts.push(pt(c.x + rad * a.cos(), c.y + rad * a.sin()));
            }
            for pair in pts.windows(2) {
                p.line(pair[0], pair[1], w, color);
            }
            if let (Some(first), Some(last)) = (pts.first(), pts.last()) {
                p.line(*last, *first, w, color);
            }
        }
        Glyph::Home => {
            // Stroked outline, same weight as every other glyph.
            let pts = [
                pt(c.x - s * 0.34, c.y - s * 0.02),
                pt(c.x, c.y - s * 0.34),
                pt(c.x + s * 0.34, c.y - s * 0.02),
                pt(c.x + s * 0.26, c.y - s * 0.02),
                pt(c.x + s * 0.26, c.y + s * 0.32),
                pt(c.x - s * 0.26, c.y + s * 0.32),
                pt(c.x - s * 0.26, c.y - s * 0.02),
            ];
            for pair in pts.windows(2) {
                p.line(pair[0], pair[1], w, color);
            }
        }
        Glyph::Drive => {
            let body = Rect::new(c.x - s * 0.36, c.y - s * 0.24, s * 0.72, s * 0.48);
            p.rounded_rect(body, 3.0, color.with_alpha(50));
            p.border(body, 3.0, w, color);
            p.line(
                pt(body.left() + s * 0.10, c.y + s * 0.08),
                pt(body.right() - s * 0.22, c.y + s * 0.08),
                w,
                color,
            );
            p.circle(
                pt(body.right() - s * 0.12, c.y + s * 0.08),
                s * 0.045,
                color,
            );
        }
        Glyph::Globe => {
            p.circle_border(c, s * 0.34, w, color);
            p.line(
                pt(c.x - s * 0.34, c.y),
                pt(c.x + s * 0.34, c.y),
                w * 0.8,
                color,
            );
            // Meridian ellipse approximated by two arcs of segments.
            for side in [-1.0f32, 1.0] {
                let mut prev: Option<Point> = None;
                for i in 0..=10 {
                    let a = -std::f32::consts::FRAC_PI_2 + i as f32 / 10.0 * std::f32::consts::PI;
                    let cur = pt(c.x + side * s * 0.16 * a.cos(), c.y + s * 0.34 * a.sin());
                    if let Some(pr) = prev {
                        p.line(pr, cur, w * 0.8, color);
                    }
                    prev = Some(cur);
                }
            }
        }
        Glyph::Eye => {
            p.polygon(
                &[
                    pt(c.x - s * 0.38, c.y),
                    pt(c.x - s * 0.16, c.y - s * 0.24),
                    pt(c.x + s * 0.16, c.y - s * 0.24),
                    pt(c.x + s * 0.38, c.y),
                    pt(c.x + s * 0.16, c.y + s * 0.24),
                    pt(c.x - s * 0.16, c.y + s * 0.24),
                ],
                color.with_alpha(45),
            );
            p.circle_border(c, s * 0.14, w, color);
            p.circle(c, s * 0.06, color);
        }
        Glyph::Moon => {
            // Crescent as a single polygon (outer arc + inner arc).
            let mut pts = Vec::new();
            for i in 0..=16 {
                let a = -1.2 + i as f32 / 16.0 * 4.4;
                pts.push(pt(c.x + s * 0.32 * a.cos(), c.y + s * 0.32 * a.sin()));
            }
            for i in (0..=16).rev() {
                let a = -1.2 + i as f32 / 16.0 * 4.4;
                pts.push(pt(
                    c.x + s * 0.14 + s * 0.26 * a.cos(),
                    c.y - s * 0.06 + s * 0.26 * a.sin(),
                ));
            }
            for pair in pts.windows(2) {
                p.line(pair[0], pair[1], w, color);
            }
            if let (Some(first), Some(last)) = (pts.first(), pts.last()) {
                p.line(*last, *first, w, color);
            }
        }
        Glyph::Sun => {
            p.circle_border(c, s * 0.18, w, color);
            for i in 0..8 {
                let a = i as f32 * std::f32::consts::FRAC_PI_4;
                p.line(
                    pt(c.x + s * 0.26 * a.cos(), c.y + s * 0.26 * a.sin()),
                    pt(c.x + s * 0.38 * a.cos(), c.y + s * 0.38 * a.sin()),
                    w,
                    color,
                );
            }
        }
        Glyph::List => {
            for i in 0..3 {
                let y = c.y - s * 0.24 + i as f32 * s * 0.24;
                p.circle(pt(c.x - s * 0.30, y), s * 0.05, color);
                p.line(pt(c.x - s * 0.16, y), pt(c.x + s * 0.34, y), w, color);
            }
        }
        Glyph::Grid => {
            for dx in [-0.20f32, 0.06] {
                for dy in [-0.20f32, 0.06] {
                    p.rounded_rect(
                        Rect::new(c.x + s * dx, c.y + s * dy, s * 0.20, s * 0.20),
                        2.0,
                        color,
                    );
                }
            }
        }
        Glyph::Columns => {
            for i in 0..3 {
                let x = c.x - s * 0.34 + i as f32 * s * 0.26;
                p.border(
                    Rect::new(x, c.y - s * 0.30, s * 0.20, s * 0.60),
                    2.0,
                    w,
                    color,
                );
            }
        }
        Glyph::Gallery => {
            let body = Rect::new(c.x - s * 0.36, c.y - s * 0.28, s * 0.72, s * 0.56);
            p.border(body, 3.0, w, color);
            p.circle(pt(c.x + s * 0.16, c.y - s * 0.12), s * 0.07, color);
            p.polygon(
                &[
                    pt(body.left() + s * 0.06, body.bottom() - s * 0.06),
                    pt(c.x - s * 0.08, c.y + s * 0.02),
                    pt(c.x + s * 0.10, body.bottom() - s * 0.06),
                ],
                color,
            );
        }
        Glyph::Terminal => {
            let body = Rect::new(c.x - s * 0.38, c.y - s * 0.30, s * 0.76, s * 0.60);
            p.rounded_rect(body, 3.0, color.with_alpha(45));
            p.border(body, 3.0, w, color);
            p.line(
                pt(c.x - s * 0.22, c.y - s * 0.12),
                pt(c.x - s * 0.06, c.y),
                w,
                color,
            );
            p.line(
                pt(c.x - s * 0.06, c.y),
                pt(c.x - s * 0.22, c.y + s * 0.12),
                w,
                color,
            );
            p.line(
                pt(c.x + s * 0.02, c.y + s * 0.14),
                pt(c.x + s * 0.22, c.y + s * 0.14),
                w,
                color,
            );
        }
        Glyph::Split => {
            let body = Rect::new(c.x - s * 0.36, c.y - s * 0.28, s * 0.72, s * 0.56);
            p.border(body, 3.0, w, color);
            p.line(pt(c.x, body.top()), pt(c.x, body.bottom()), w, color);
        }
        Glyph::Gauge => {
            let rad = s * 0.36;
            let mut prev: Option<Point> = None;
            for i in 0..=16 {
                let a = std::f32::consts::PI * (0.85 + i as f32 / 16.0 * 1.3);
                let cur = pt(c.x + rad * a.cos(), c.y + s * 0.12 + rad * a.sin());
                if let Some(pr) = prev {
                    p.line(pr, cur, w, color);
                }
                prev = Some(cur);
            }
            p.line(
                pt(c.x, c.y + s * 0.12),
                pt(c.x + s * 0.24, c.y - s * 0.18),
                w,
                color,
            );
            p.circle(pt(c.x, c.y + s * 0.12), s * 0.07, color);
        }
        Glyph::Search => {
            p.circle_border(pt(c.x - s * 0.08, c.y - s * 0.08), s * 0.24, w, color);
            p.line(
                pt(c.x + s * 0.10, c.y + s * 0.10),
                pt(c.x + s * 0.34, c.y + s * 0.34),
                w,
                color,
            );
        }
        Glyph::Preview => {
            let body = Rect::new(c.x - s * 0.36, c.y - s * 0.28, s * 0.72, s * 0.56);
            p.border(body, 3.0, w, color);
            p.line(
                pt(c.x + s * 0.08, body.top()),
                pt(c.x + s * 0.08, body.bottom()),
                w,
                color,
            );
            p.fill_rect(
                Rect::new(c.x + s * 0.12, c.y - s * 0.16, s * 0.18, s * 0.10),
                color.with_alpha(120),
            );
        }
    }
}
