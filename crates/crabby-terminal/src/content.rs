//! Content: the terminal pane card(s) — VT grid, cursor,
//! selection/find highlights, scrollbar, split headers —
//! plus the monospace glyph cache the grid draws with.
//!
//! UI text is the shared `suite::Text`; the shared type has
//! no monospace variant, so the grid keeps this small
//! mono-only cache (cell advance fixed by the mono font's
//! `M` width, exactly as before). Flagged for the chief:
//! Text Editor kept a whole local `Text` for the same
//! reason; a shared mono text type would delete both.

use std::cell::RefCell;
use std::collections::HashMap;

use crabby_text::{AlphaBitmap, Font};

use super::*;
use crate::chrome::{begin_card, end_card};

/// Monospace glyph cache for the terminal grid.
pub(crate) struct MonoText {
    font: Option<Font>,
    ui_font: Option<Font>,
    cache: RefCell<HashMap<(char, u32), AlphaBitmap>>,
}

impl MonoText {
    pub(crate) fn load() -> Self {
        Self {
            font: crabby_text::load_mono_font(),
            ui_font: crabby_text::load_ui_font(),
            cache: RefCell::new(HashMap::new()),
        }
    }
    fn face(&self) -> Option<&Font> {
        self.font.as_ref().or(self.ui_font.as_ref())
    }
    /// Fixed cell advance at `size` (the mono `M` width).
    pub(crate) fn cell_w(&self, size: f32) -> f32 {
        self.face()
            .map(|f| f.advance(f.glyph_id('M')) * size / f.units_per_em() as f32)
            .unwrap_or(size * 0.6)
            .max(4.0)
    }
    /// Draw a run advancing by the fixed cell width per
    /// char (grid alignment never depends on glyph advance).
    pub(crate) fn draw_run(
        &self,
        p: &mut Painter,
        s: &str,
        x: f32,
        baseline: f32,
        size: f32,
        color: Color,
    ) {
        let Some(font) = self.face() else { return };
        let cell = self.cell_w(size);
        let k = p.scale();
        let ds = size * k;
        if !ds.is_finite() || ds <= 0.0 || ds > 4096.0 {
            return;
        }
        let mut pen = x;
        let mut cache = self.cache.borrow_mut();
        for ch in s.chars() {
            let key = (ch, (ds * 16.0).round() as u32);
            if cache.len() >= 4096 && !cache.contains_key(&key) {
                cache.clear();
            }
            let bmp = cache
                .entry(key)
                .or_insert_with(|| font.rasterize(font.glyph_id(ch), ds));
            p.glyph_at(
                bmp,
                pen + bmp.left as f32 / k,
                baseline - bmp.top as f32 / k,
                color,
            );
            pen += cell;
        }
    }
}

pub(crate) fn draw_body(
    app: &mut TerminalState,
    text: &Text,
    mono: &MonoText,
    p: &mut Painter,
    ctx: &DrawCtx,
) {
    let design = &ctx.design;
    let (w, h) = (ctx.w, ctx.h);
    // Body: one pane, or two split panes with headers + divider.
    let area = body_area(w, h);
    if let Some(tab) = app.tabs.active() {
        match &app.split {
            Some((layout, secondary)) => {
                let (primary_rect, secondary_rect, divider) = layout.rects(area);
                app.hits.push_semantic(
                    primary_rect,
                    "pane:primary",
                    HitMeta::button(format!(
                        "Pane 1 terminal: {} \u{2014} {}{}",
                        tab.kind.label(),
                        display_title(tab),
                        if layout.focus == PaneFocus::Primary {
                            " (focused)"
                        } else {
                            ""
                        }
                    ))
                    .role(Role::Group)
                    .selected(layout.focus == PaneFocus::Primary),
                );
                app.hits.push_semantic(
                    secondary_rect,
                    "pane:secondary",
                    HitMeta::button(format!(
                        "Pane 2 terminal: {} \u{2014} {}{}",
                        secondary.kind.label(),
                        display_title(secondary),
                        if layout.focus == PaneFocus::Secondary {
                            " (focused)"
                        } else {
                            ""
                        }
                    ))
                    .role(Role::Group)
                    .selected(layout.focus == PaneFocus::Secondary),
                );
                app.hits.push_semantic(
                    pane_close_rect(secondary_rect),
                    "pane-close",
                    HitMeta::button("Close pane 2").shortcut("Ctrl+Shift+X"),
                );
                draw_pane(
                    p,
                    app,
                    text,
                    mono,
                    ctx,
                    tab,
                    primary_rect,
                    layout.focus == PaneFocus::Primary,
                    true,
                    "Pane 1",
                    false,
                    true,
                    PaneId::Primary,
                );
                draw_pane(
                    p,
                    app,
                    text,
                    mono,
                    ctx,
                    secondary,
                    secondary_rect,
                    layout.focus == PaneFocus::Secondary,
                    true,
                    "Pane 2",
                    true,
                    false,
                    PaneId::Secondary,
                );
                // Divider with grip dots.
                p.rounded_rect(
                    divider,
                    3.0,
                    if app.dragging_divider || divider.contains(app.hover) {
                        design.accent_mark
                    } else {
                        design.border_strong
                    },
                );
                for i in -1..=1 {
                    let c = divider.center();
                    let pt = match layout.orientation {
                        SplitOrientation::SideBySide => Point::new(c.x, c.y + i as f32 * 14.0),
                        SplitOrientation::Stacked => Point::new(c.x + i as f32 * 14.0, c.y),
                    };
                    p.circle(pt, 2.0, design.pane_muted);
                }
            }
            None => {
                app.hits.push_semantic(
                    area,
                    "pane:primary",
                    HitMeta::button(format!(
                        "Terminal: {} \u{2014} {}",
                        tab.kind.label(),
                        display_title(tab)
                    ))
                    .role(Role::Group)
                    .selected(true),
                );
                draw_pane(
                    p,
                    app,
                    text,
                    mono,
                    ctx,
                    tab,
                    area,
                    true,
                    false,
                    "",
                    false,
                    true,
                    PaneId::Primary,
                )
            }
        }
    } else {
        // Empty state (defensive: closing the last tab
        // quits, so this is the restore-failure surface):
        // a quiet card saying how to get a shell back.
        let area = body_area(w, h);
        begin_card(p, area, design.radius_card, design.surface_pane, false);
        let msg = tr(app.locale, "new_tab");
        text.draw_center(
            p,
            &msg,
            area.center().x,
            area.center().y,
            14.0,
            design.pane_muted,
            false,
        );
        end_card(p, area, design.radius_card, design.border);
    }
}

/// Draw one terminal image placement (sixel native pixels
/// or a kitty cell box) with nearest-neighbour sampling,
/// run-length merged per destination row and clipped to the
/// pane, so sampling work is bounded by the visible area
/// however large the declared display box is.
#[allow(clippy::too_many_arguments)]
fn draw_term_image(
    p: &mut Painter,
    ix: f32,
    iy: f32,
    dest_w: f32,
    dest_h: f32,
    width: usize,
    height: usize,
    pixels: &[Option<Color>],
    clip: Rect,
) {
    if width == 0 || height == 0 || dest_w <= 0.0 || dest_h <= 0.0 {
        return;
    }
    let x0 = ix.floor().max(clip.left().floor()) as i32;
    let x1 = (ix + dest_w).ceil().min(clip.right().ceil()) as i32;
    let y0 = iy.floor().max(clip.top().floor()) as i32;
    let y1 = (iy + dest_h).ceil().min(clip.bottom().ceil()) as i32;
    let src = |dx: i32, dy: i32| -> Option<Color> {
        let sx = (((dx as f32 - ix) / dest_w) * width as f32)
            .floor()
            .clamp(0.0, (width - 1) as f32) as usize;
        let sy = (((dy as f32 - iy) / dest_h) * height as f32)
            .floor()
            .clamp(0.0, (height - 1) as f32) as usize;
        pixels.get(sy * width + sx).copied().flatten()
    };
    for dy in y0..y1 {
        let mut dx = x0;
        while dx < x1 {
            let Some(color) = src(dx, dy) else {
                dx += 1;
                continue;
            };
            let start = dx;
            while dx < x1 && src(dx, dy) == Some(color) {
                dx += 1;
            }
            p.fill_rect(
                Rect::new(start as f32, dy as f32, (dx - start) as f32, 1.0),
                color,
            );
        }
    }
}

/// One terminal pane: optional header strip (split mode), VT grid,
/// cursor (focused pane only), scrollbar and scrollback badge.
#[allow(clippy::too_many_arguments)]
fn draw_pane(
    p: &mut Painter,
    app: &TerminalState,
    text: &Text,
    mono: &MonoText,
    ctx: &DrawCtx,
    tab: &TabSession,
    rect: Rect,
    focused: bool,
    header: bool,
    label: &str,
    closable: bool,
    show_find: bool,
    pane_id: PaneId,
) {
    let design = &ctx.design;
    // Pane card: dark terminal surface, rounded + clipped
    // so grid rows/images never paint square corners over
    // the canvas surround. Opaque in every theme.
    p.shadow(
        rect,
        design.radius_card,
        Point::new(0.0, 3.0),
        12.0,
        design.shadow,
    );
    begin_card(p, rect, design.radius_card, pane_bg(app, design), false);
    let head = if header { PANE_HEADER_H } else { 0.0 };
    if header {
        let hr = Rect::new(rect.x(), rect.y(), rect.width(), PANE_HEADER_H);
        p.fill_rect(
            hr,
            if focused {
                design.surface_pane_header
            } else {
                design.surface_pane_header_dim
            },
        );
        if focused {
            p.fill_rect(
                Rect::new(hr.x(), hr.bottom() - 2.0, hr.width(), 2.0),
                design.accent_mark,
            );
        }
        let dot = match tab.kind {
            ProfileKind::PowerShell => design.accent_mark,
            ProfileKind::Bash => ctx.teal_mark(),
        };
        if tab.exited {
            p.circle_border(
                Point::new(hr.x() + 16.0, hr.center().y),
                4.5,
                1.5,
                dot.with_alpha(140),
            );
        } else {
            p.circle(Point::new(hr.x() + 16.0, hr.center().y), 4.5, dot);
        }
        let title = format!("{label} · {} — {}", tab.kind.label(), display_title(tab));
        let shown = text.fit(
            &title,
            12.5,
            (hr.width() - if closable { 84.0 } else { 44.0 }).max(40.0),
        );
        text.draw(
            p,
            &shown,
            hr.x() + 28.0,
            hr.center().y + 4.5,
            12.5,
            if focused {
                design.pane_ink
            } else {
                design.pane_muted
            },
        );
        if closable {
            let cr = pane_close_rect(rect);
            if cr.contains(app.hover) {
                p.rounded_rect(cr, 5.0, Color::WHITE.with_alpha(34));
            }
            text.draw(
                p,
                "×",
                cr.center().x - 4.0,
                cr.center().y + 5.0,
                15.0,
                design.pane_muted,
            );
        }
    }
    let cell_w = mono.cell_w(app.font_size);
    let cell_h = cell_h(app.font_size);
    let origin_x = rect.x() + 12.0;
    let origin_y = rect.y() + head + 6.0;
    let clip = Rect::new(
        rect.x(),
        rect.y() + head,
        rect.width(),
        rect.height() - head,
    );
    p.push_clip(clip);
    // Images (sixel + kitty, z-sorted): negative z under text.
    let images = tab.visible_images(tab.scroll_offset);
    let draw_images = |p: &mut Painter, under: bool| {
        for v in images.iter().filter(|v| (v.z < 0) == under) {
            draw_term_image(
                p,
                origin_x + v.col as f32 * cell_w + v.offset_x as f32,
                origin_y + v.row as f32 * cell_h + v.offset_y as f32,
                v.disp_cols
                    .map(|c| c as f32 * cell_w)
                    .unwrap_or(v.width as f32),
                v.disp_rows
                    .map(|r| r as f32 * cell_h)
                    .unwrap_or(v.height as f32),
                v.width,
                v.height,
                &v.pixels,
                clip,
            );
        }
    };
    draw_images(p, true);
    for row in 0..tab.rows() {
        let Some(line) = tab.visible_line(tab.scroll_offset, row) else {
            continue;
        };
        let y = origin_y + row as f32 * cell_h;
        if y > rect.bottom() {
            break;
        }
        // Selection highlight under the glyphs.
        if let Some(sel) = &app.selection {
            if sel.pane == pane_id {
                let abs_line = tab.top_line() + row;
                if let Some((from, to)) = sel.cols_on_line(abs_line, line.len()) {
                    let sx = origin_x + from as f32 * cell_w;
                    p.fill_rect(
                        Rect::new(sx, y, (to - from + 1) as f32 * cell_w, cell_h),
                        if app.scheme_loaded {
                            rgb_color(app.scheme.selection_background).with_alpha(220)
                        } else {
                            design.selection
                        },
                    );
                }
            }
        }
        // Find highlights under the glyphs (primary pane only;
        // matches are computed against the active tab).
        if show_find && app.find_open {
            let abs_line = tab.top_line() + row;
            for (mi, m) in app.find_matches.iter().enumerate() {
                if m.line != abs_line {
                    continue;
                }
                let hx = origin_x + m.col as f32 * cell_w;
                if hx > rect.right() - 12.0 {
                    continue;
                }
                let current = app.find_current == Some(mi);
                p.rounded_rect(
                    Rect::new(hx - 1.0, y + 1.0, m.len as f32 * cell_w + 2.0, cell_h - 2.0),
                    3.0,
                    if current {
                        design.match_current
                    } else {
                        design.match_wash
                    },
                );
            }
        }
        // Shell-integration gutter dot: green/red for finished
        // commands, accent while running (only with OSC 133).
        {
            let abs_line = tab.top_line() + row;
            if let Some(block) = tab
                .shell
                .blocks()
                .iter()
                .find(|b| b.prompt_line == abs_line)
            {
                let color = match block.succeeded() {
                    Some(true) => ctx.pal.good,
                    Some(false) => ctx.pal.danger,
                    None => design.accent_mark,
                };
                p.circle(Point::new(rect.x() + 6.0, y + cell_h / 2.0), 3.0, color);
            }
        }
        // Bookmark gutter mark: amber diamond at the left
        // edge (shell-integration dot sits inside it).
        if tab.bookmarks.contains(tab.top_line() + row) {
            let cx = rect.x() + 6.0;
            let cy = y + cell_h / 2.0;
            p.fill_rect(Rect::new(cx - 1.0, cy - 5.0, 2.0, 10.0), ctx.pal.warn);
            p.fill_rect(Rect::new(cx - 5.0, cy - 1.0, 10.0, 2.0), ctx.pal.warn);
        }
        // Link underlines (URLs, paths, e-mails).
        {
            let text_line: String = line.iter().map(|c| c.ch).collect();
            for link in find_links(text_line.trim_end()) {
                let lx = origin_x + link.col as f32 * cell_w;
                if lx > rect.right() - 12.0 {
                    continue;
                }
                p.fill_rect(
                    Rect::new(lx, y + cell_h - 2.5, link.len as f32 * cell_w, 1.4),
                    design.link.with_alpha(190),
                );
            }
        }
        for (col, cell) in line.iter().enumerate() {
            let x = origin_x + col as f32 * cell_w;
            if x > rect.right() - 12.0 {
                break;
            }
            if cell.bg.a != 0 {
                p.fill_rect(
                    Rect::new(x, y, cell_w + 0.5, cell_h),
                    scheme_color(app, cell.bg),
                );
            }
            if cell.ch != ' ' {
                let mut buf = [0u8; 4];
                let s = cell.ch.encode_utf8(&mut buf);
                let on_current = show_find
                    && app.find_open
                    && app
                        .find_current
                        .and_then(|i| app.find_matches.get(i))
                        .is_some_and(|m| {
                            m.line == tab.top_line() + row && col >= m.col && col < m.col + m.len
                        });
                let fg = if on_current {
                    design.on_accent
                } else {
                    scheme_color(app, cell.fg)
                };
                mono.draw_run(p, s, x, y + cell_h - 4.0, app.font_size, fg);
                if cell.bold {
                    mono.draw_run(p, s, x + 0.7, y + cell_h - 4.0, app.font_size, fg);
                }
            }
        }
    }
    draw_images(p, false);
    if focused && app.blink_on && tab.scroll_offset == 0 && tab.cursor().2 && !tab.exited {
        let x = origin_x + tab.cursor().0 as f32 * cell_w;
        let y = origin_y + tab.cursor().1 as f32 * cell_h;
        p.fill_rect(
            Rect::new(x, y, cell_w, cell_h),
            if app.scheme_loaded {
                rgb_color(app.scheme.cursor).with_alpha(200)
            } else {
                design.cursor.with_alpha(220)
            },
        );
        if let Some(cell) = tab
            .visible_line(0, tab.cursor().1)
            .and_then(|l| l.get(tab.cursor().0).copied())
        {
            if cell.ch != ' ' {
                let mut buf = [0u8; 4];
                mono.draw_run(
                    p,
                    cell.ch.encode_utf8(&mut buf),
                    x,
                    y + cell_h - 4.0,
                    app.font_size,
                    pane_bg(app, design),
                );
            }
        }
    }
    // IME preedit: composition text underlined at the cursor
    // in the focused pane (commit arrives separately as
    // Text and goes to the shell; nothing is sent yet).
    if focused {
        if let Some(preedit) = &app.preedit {
            if !preedit.is_empty() && tab.scroll_offset == 0 {
                let x = origin_x + tab.cursor().0 as f32 * cell_w;
                let y = origin_y + tab.cursor().1 as f32 * cell_h;
                let shown: String = preedit.chars().take(64).collect();
                let w = (shown.chars().count() as f32 * cell_w).min(rect.width() - 24.0);
                p.fill_rect(Rect::new(x, y, w.max(cell_w), cell_h), pane_bg(app, design));
                mono.draw_run(
                    p,
                    &shown,
                    x,
                    y + cell_h - 4.0,
                    app.font_size,
                    scheme_color(app, design.pane_ink),
                );
                p.fill_rect(
                    Rect::new(x, y + cell_h - 2.0, w.max(cell_w), 2.0),
                    design.accent_mark,
                );
            }
        }
    }
    p.pop_clip();
    if header && !focused {
        // Dim the unfocused pane so focus is unambiguous.
        p.fill_rect(
            Rect::new(
                rect.x(),
                rect.y() + head,
                rect.width(),
                rect.height() - head,
            ),
            Color::BLACK.with_alpha(52),
        );
    }
    let total = tab.scrollback_len() + tab.rows();
    if total > tab.rows() {
        let track_h = rect.height() - head - 12.0;
        let thumb_h = (track_h * tab.rows() as f32 / total as f32).max(24.0);
        let frac = 1.0 - tab.scroll_offset as f32 / tab.scrollback_len().max(1) as f32;
        let thumb_y = rect.y() + head + 6.0 + (track_h - thumb_h) * frac;
        p.rounded_rect(
            Rect::new(rect.right() - 9.0, thumb_y, 5.0, thumb_h),
            2.5,
            design.pane_muted.with_alpha(150),
        );
        // Bookmark ticks on the scrollbar track.
        for bookmark in tab.bookmarks.iter() {
            let frac = bookmark.line as f32 / total.max(1) as f32;
            let tick_y = rect.y() + head + 6.0 + track_h * frac;
            p.fill_rect(
                Rect::new(rect.right() - 11.0, tick_y, 10.0, 2.0),
                ctx.pal.warn,
            );
        }
    }
    if tab.exited {
        // Exited chip: the shell is gone but its output
        // stays readable; say so on the pane itself, not
        // only in the status bar.
        let label = tr(app.locale, "exited_suffix").trim().to_string();
        let tw = text.width(&label, 11.5);
        let bx = (rect.right() - tw - 36.0).max(rect.x() + 8.0);
        let chip = Rect::new(bx, rect.y() + head + 8.0, tw + 20.0, 22.0);
        p.rounded_rect(chip, 11.0, design.danger.with_alpha(36));
        p.border(chip, 11.0, 1.0, design.danger.with_alpha(160));
        text.draw(
            p,
            &label,
            bx + 10.0,
            rect.y() + head + 23.0,
            11.5,
            design.pane_ink,
        );
    }
    if tab.scroll_offset > 0 {
        let label = format!(
            "{} lines back — Shift+PageDown to return",
            tab.scroll_offset
        );
        let tw = text.width(&label, 11.5);
        let bx = (rect.right() - tw - 36.0).max(rect.x() + 8.0);
        p.rounded_rect(
            Rect::new(bx, rect.y() + head + 8.0, tw + 20.0, 22.0),
            6.0,
            design.surface_pane_header,
        );
        p.border(
            Rect::new(bx, rect.y() + head + 8.0, tw + 20.0, 22.0),
            6.0,
            1.0,
            design.teal.with_alpha(120),
        );
        text.draw(
            p,
            &label,
            bx + 10.0,
            rect.y() + head + 23.0,
            11.5,
            design.pane_ink,
        );
    }
    end_card(p, rect, design.radius_card, design.border);
}
