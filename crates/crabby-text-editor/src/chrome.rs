//! Editor chrome: window background, navy tab band with the
//! small crab mark, navy status bar, and the shared small
//! controls every region draws with (clipped rounded cards,
//! inset fields, compact buttons). Suite components come
//! from `suite` (crabby-suite-ui); this module is the
//! editor's own chrome layer over the design tokens in
//! `theme`. Hit ids/geometry are unchanged from the
//! pre-overhaul draw — only the surfaces moved.

use super::*;
use crate::theme::LOGO_PX;

/// The small crab mark, drawn vectorially at any size and
/// designed for [`LOGO_PX`]: coral shell, raised claws, eye
/// stalks, side legs. `ink` is the body colour (the accent);
/// eyes stay paper-white with navy pupils.
pub(crate) fn draw_crab_mark(p: &mut Painter, r: Rect, ink: Color) {
    let (x, y, w, h) = (r.x(), r.y(), r.width(), r.height());
    let cx = x + w / 2.0;
    for i in 0..3 {
        let t = i as f32;
        let ly = y + h * (0.60 + t * 0.12);
        let lw = (w * 0.07).max(1.1);
        p.line(
            Point::new(cx - w * 0.26, ly),
            Point::new(x + w * 0.03, ly + h * 0.11),
            lw,
            ink,
        );
        p.line(
            Point::new(cx + w * 0.26, ly),
            Point::new(x + w * 0.97, ly + h * 0.11),
            lw,
            ink,
        );
    }
    for side in [-1.0f32, 1.0] {
        p.line(
            Point::new(cx + side * w * 0.24, y + h * 0.52),
            Point::new(cx + side * w * 0.38, y + h * 0.34),
            (w * 0.08).max(1.2),
            ink,
        );
        p.circle(
            Point::new(cx + side * w * 0.40, y + h * 0.28),
            w * 0.14,
            ink,
        );
    }
    p.rounded_rect(
        Rect::new(x + w * 0.20, y + h * 0.38, w * 0.60, h * 0.42),
        w * 0.22,
        ink,
    );
    for dx in [-0.12f32, 0.12] {
        p.line(
            Point::new(cx + w * dx, y + h * 0.42),
            Point::new(cx + w * dx, y + h * 0.22),
            (w * 0.06).max(1.0),
            ink,
        );
        p.circle(
            Point::new(cx + w * dx, y + h * 0.18),
            w * 0.085,
            Color::WHITE,
        );
        p.circle(
            Point::new(cx + w * dx, y + h * 0.18),
            w * 0.042,
            Color::rgb(0x0d, 0x26, 0x50),
        );
    }
}

/// Window surround: cream paper in Light, deep navy in
/// Dark, deep-sea gradient in Glass. Flat, no wallpaper.
pub(crate) fn draw_background(p: &mut Painter, ctx: &DrawCtx) {
    let (top, bottom) = if ctx.high_contrast {
        (ctx.pal.bg_top, ctx.pal.bg_bottom)
    } else {
        (ctx.design.surface_canvas, ctx.design.surface_canvas_bottom)
    };
    p.rounded_rect_gradient(Rect::new(0.0, 0.0, ctx.w, ctx.h), 0.0, top, bottom);
}

/// Begin a rounded card: fill, then clip contents to the
/// corner radius so rows/fields can never paint square
/// corners over the card edge. Pair with [`end_card`].
pub(crate) fn begin_card(p: &mut Painter, r: Rect, radius: f32, fill: Color, glass: bool) {
    if glass && fill.a < 255 {
        p.glass_panel(r, radius, fill, 7.0);
    } else {
        p.rounded_rect(r, radius, fill);
    }
    p.push_rounded_clip(r, render::CornerRadii::uniform(radius));
}

/// Finish a card begun with [`begin_card`]: pop the clip and
/// stroke the hairline border over the contents' edge.
pub(crate) fn end_card(p: &mut Painter, r: Rect, radius: f32, border: Color) {
    p.pop_clip();
    p.border(r, radius, 1.0, border);
}

/// Floating dialog surface: shadow, opaque fill, clipped
/// contents. Dialogs stay opaque in Glass (the Glass rule).
pub(crate) fn begin_dialog(p: &mut Painter, r: Rect, ctx: &DrawCtx) {
    let design = &ctx.design;
    p.shadow(
        r,
        design.radius_dialog,
        Point::new(0.0, 6.0),
        20.0,
        design.shadow,
    );
    let fill = if ctx.high_contrast {
        ctx.pal.paper
    } else {
        design.surface_dialog
    };
    begin_card(p, r, design.radius_dialog, fill, false);
}

pub(crate) fn end_dialog(p: &mut Painter, r: Rect, ctx: &DrawCtx) {
    end_card(p, r, ctx.design.radius_dialog, ctx.pal.border_strong);
}

/// Inset text field surface: field fill, hairline, accent
/// border when focused. Caller draws text + registers hit.
pub(crate) fn draw_field(p: &mut Painter, r: Rect, ctx: &DrawCtx, focused: bool) {
    let radius = ctx.design.radius_control.min(r.height() / 2.0);
    p.rounded_rect(r, radius, ctx.pal.field);
    p.border(
        r,
        radius,
        if focused { 1.8 } else { 1.0 },
        if focused {
            ctx.pal.accent_ink
        } else {
            ctx.pal.border
        },
    );
}

/// Compact button in the editor language: accent fill for
/// primary/toggled, accent-soft + accent border for
/// selected, quiet chip fill otherwise, ghost for the
/// command pill. Label centred, shrunk to fit narrow cells
/// instead of truncating (localized labels).
pub(crate) fn small_button(
    text: &Text,
    p: &mut Painter,
    r: Rect,
    label: &str,
    style: suite::Btn,
    pal: &suite::Pal,
    hover: bool,
) {
    let radius = (suite::radius::control() + 4.0).clamp(8.0, 12.0);
    let (fill, ink, border) = match style {
        suite::Btn::Accent => (pal.accent, pal.on_accent, pal.accent),
        suite::Btn::Selected => (pal.card_sel, pal.ink, pal.accent_ink),
        suite::Btn::Disabled => (
            pal.chip.with_alpha(90),
            pal.faint,
            pal.border.with_alpha(90),
        ),
        suite::Btn::Ghost => (
            if hover { pal.hover } else { Color::TRANSPARENT },
            pal.ink,
            Color::TRANSPARENT,
        ),
        suite::Btn::Danger => (pal.danger, Color::WHITE, pal.danger),
        _ => (if hover { pal.hover } else { pal.key }, pal.ink, pal.border),
    };
    if style != suite::Btn::Ghost || hover {
        p.rounded_rect(r, radius, fill);
        if border.a > 0 {
            p.border(
                r,
                radius,
                if style == suite::Btn::Selected {
                    1.4
                } else {
                    1.0
                },
                border,
            );
        }
    }
    let base_size = 12.5;
    let label_w = text.width(label, base_size);
    let size = if label_w > r.width() - 6.0 {
        (base_size * (r.width() - 6.0) / label_w).clamp(8.5, base_size)
    } else {
        base_size
    };
    text.draw_center(
        p,
        label,
        r.center().x,
        r.center().y + size * 0.36,
        size,
        ink,
    );
}

/// Section heading: teal tick + label. One language for the
/// outline rail and the bottom panels.
pub(crate) fn draw_section_heading(
    text: &Text,
    p: &mut Painter,
    label: &str,
    x: f32,
    y: f32,
    ink: Color,
    tick: Color,
) {
    p.rounded_rect(Rect::new(x, y - 10.0, 3.0, 13.0), 1.5, tick);
    text.draw(p, label, x + 10.0, y, 12.0, ink);
}

pub(crate) fn draw_tab_bar(
    app: &mut TextEditorState,
    ui_text: &Text,
    p: &mut Painter,
    ctx: &DrawCtx,
) {
    let design = &ctx.design;
    let pal = &ctx.pal;
    let t = ctx.theme;
    let (w, h, blink_on, modal) = (ctx.w, ctx.h, ctx.blink_on, ctx.modal);
    let _ = (design, pal, t, w, h, blink_on, modal);
    // ---- tab band: navy chrome in every theme (translucent
    // in Glass), small crab mark left, coral hairline below.
    if t.is_glass() && pal.chrome.a < 255 {
        p.glass_panel(Rect::new(0.0, 0.0, w, tab_h()), 0.0, pal.chrome, 7.0);
    } else {
        p.rounded_rect_gradient(
            Rect::new(0.0, 0.0, w, tab_h()),
            0.0,
            pal.chrome_top,
            pal.chrome_bottom,
        );
    }
    p.fill_rect(Rect::new(0.0, tab_h() - 2.0, w, 2.0), ctx.accent_mark());
    draw_crab_mark(
        p,
        Rect::new(
            suite::space::lg(),
            tab_h() / 2.0 - LOGO_PX / 2.0,
            LOGO_PX,
            LOGO_PX,
        ),
        ctx.accent_mark(),
    );
    let tabs = tab_rects(app, w);
    for (i, rect) in tabs.iter().enumerate() {
        let doc = &app.editor.tabs[i];
        let active = i == app.editor.active;
        let hovered = rect.contains(app.hover);
        // Active tab is the raised paper pill; inactive tabs
        // are quiet white-alpha chips on the navy band.
        let fill = if active {
            if ctx.high_contrast {
                pal.card
            } else {
                design.surface_paper
            }
        } else if hovered {
            Color::WHITE.with_alpha(34)
        } else {
            Color::WHITE.with_alpha(16)
        };
        p.rounded_rect(*rect, design.radius_control, fill);
        if !active {
            p.border(
                *rect,
                design.radius_control,
                1.0,
                Color::WHITE.with_alpha(36),
            );
        }
        if !modal {
            app.hits.push_semantic(
                *rect,
                format!("tab:{i}"),
                HitMeta::button(format!(
                    "{}{}",
                    doc.title(),
                    if doc.dirty {
                        app.s("unsaved_changes_suffix")
                    } else {
                        ""
                    }
                ))
                .role(ui::Role::Tab)
                .selected(active)
                .group(app.s("editor_tabs")),
            );
            if active {
                app.hits.push_semantic(
                    Rect::new(rect.right() - 30.0, rect.y(), 30.0, rect.height()),
                    format!("close:{i}"),
                    HitMeta::button(strings::tr(&app.lang, "close_tab_named").replacen(
                        "{}",
                        &doc.title(),
                        1,
                    ))
                    .shortcut("Ctrl+W"),
                );
            }
        }
        if active {
            p.rounded_rect(
                Rect::new(
                    rect.x() + 12.0,
                    rect.bottom() - 4.0,
                    rect.width() - 24.0,
                    3.0,
                ),
                1.5,
                ctx.accent_mark(),
            );
        }
        // Language dot (design-token hues, no forked palette).
        let dot = match doc.language() {
            Language::Rust => ctx.accent_mark(),
            Language::Python => pal.info,
            Language::Markdown => ctx.teal_mark(),
            Language::Json | Language::Toml | Language::Yaml => pal.warn,
            _ => {
                if active {
                    t.text_faint
                } else {
                    pal.on_chrome_muted
                }
            }
        };
        p.circle(Point::new(rect.x() + 16.0, rect.center().y), 4.0, dot);
        let title = ui_text.fit(&doc.title(), 13.0, rect.width() - 62.0);
        ui_text.draw(
            p,
            &title,
            rect.x() + 28.0,
            rect.center().y + 4.5,
            13.0,
            if active { t.text } else { pal.on_chrome_muted },
        );
        if doc.dirty {
            p.circle(
                Point::new(rect.right() - 16.0, rect.center().y),
                4.0,
                ctx.accent_mark(),
            );
        } else {
            ui_text.draw(
                p,
                "×",
                rect.right() - 21.0,
                rect.center().y + 5.0,
                15.0,
                if active {
                    t.text_faint
                } else {
                    pal.on_chrome_muted
                },
            );
        }
    }
    if let Some(last) = tabs.last() {
        let plus = Rect::new(last.right() + 6.0, 7.0, 34.0, 32.0);
        p.rounded_rect(
            plus,
            design.radius_control,
            if plus.contains(app.hover) {
                Color::WHITE.with_alpha(34)
            } else {
                Color::WHITE.with_alpha(16)
            },
        );
        p.border(
            plus,
            design.radius_control,
            1.0,
            Color::WHITE.with_alpha(36),
        );
        if !modal {
            app.hits.push_semantic(
                plus,
                "new-tab",
                HitMeta::button(app.s("new_tab")).shortcut("Ctrl+N"),
            );
        }
        ui_text.draw(
            p,
            "+",
            plus.center().x - 5.0,
            plus.center().y + 6.0,
            18.0,
            pal.on_chrome,
        );
    }
}

pub(crate) fn draw_status_bar(
    app: &mut TextEditorState,
    ui_text: &Text,
    p: &mut Painter,
    ctx: &DrawCtx,
    frame: &ContentFrame,
) {
    let design = &ctx.design;
    let pal = &ctx.pal;
    let t = ctx.theme;
    let (w, h, blink_on, modal) = (ctx.w, ctx.h, ctx.blink_on, ctx.modal);
    let _ = (design, pal, t, w, h, blink_on, modal);
    let doc = app.editor.doc();
    let (cur_line, cur_col) = (frame.cur_line, frame.cur_col);
    // ---- status bar: navy band, teal status dot (coral
    // stays on the tab hairline / active states).
    let sy = h - status_h();
    if t.is_glass() && pal.chrome.a < 255 {
        p.glass_panel(Rect::new(0.0, sy, w, status_h()), 0.0, pal.chrome, 7.0);
    } else {
        p.rounded_rect_gradient(
            Rect::new(0.0, sy, w, status_h()),
            0.0,
            pal.chrome_top,
            pal.chrome_bottom,
        );
    }
    p.circle(
        Point::new(suite::space::lg() + 3.0, sy + status_h() / 2.0),
        3.0,
        ctx.teal_mark(),
    );
    let sel_chars = doc.selected_text().chars().count();
    let left = format!(
        "{}{}{}   ·   {}",
        app.s("line_col")
            .replacen("{}", &(cur_line + 1).to_string(), 1)
            .replacen("{}", &(cur_col + 1).to_string(), 1),
        if sel_chars > 0 {
            app.s("selected_count")
                .replacen("{}", &sel_chars.to_string(), 1)
        } else {
            String::new()
        },
        if doc.multi.is_multi() {
            app.s("cursors_count")
                .replacen("{}", &doc.multi.count().to_string(), 1)
        } else {
            String::new()
        },
        app.status
    );
    ui_text.draw(
        p,
        &ui_text.fit(&left, 12.0, w * 0.58),
        suite::space::lg() + 14.0,
        sy + status_h() / 2.0 + 4.0,
        12.0,
        pal.on_chrome,
    );
    let lsp_seg = if app.lsp_label.is_some() || !app.lsp_diags.is_empty() {
        let errors = app
            .lsp_diags
            .iter()
            .filter(|d| d.severity == LspSeverity::Error)
            .count();
        let warnings = app
            .lsp_diags
            .iter()
            .filter(|d| d.severity == LspSeverity::Warning)
            .count();
        format!("LSP {errors}E {warnings}W   ·   ")
    } else {
        String::new()
    };
    let right = format!(
        "{lsp_seg}{}   ·   {}   ·   {}   ·   {}   ·   {} {}   ·   {} {}{}{}   ·   {}",
        doc.language().name(),
        doc.encoding.label(),
        doc.line_ending.label(),
        doc.detect_indent().label(),
        doc.word_count(),
        app.s("words"),
        app.outline_count_cached(),
        app.s("symbols"),
        if app.wrap {
            format!("   ·   {}", app.s("wrap"))
        } else {
            String::new()
        },
        if app.regex_find && app.find_open {
            "   ·   Regex"
        } else {
            ""
        },
        if doc.dirty {
            app.s("unsaved")
        } else {
            app.s("saved")
        }
    );
    let rw = ui_text.width(&right, 12.0);
    ui_text.draw(
        p,
        &right,
        w - rw - suite::space::lg(),
        sy + status_h() / 2.0 + 4.0,
        12.0,
        if doc.dirty {
            // Dirty marker reads on navy: brand accent, not
            // the paper-AA accent ink.
            ctx.accent_mark()
        } else {
            pal.on_chrome_muted
        },
    );
    if !modal {
        app.hits.push_semantic(
            Rect::new(0.0, sy, w, status_h()),
            "status-bar",
            HitMeta::button(format!("{} — {}", left, right))
                .role(ui::Role::StatusBar)
                .disabled(true),
        );
    }
}
