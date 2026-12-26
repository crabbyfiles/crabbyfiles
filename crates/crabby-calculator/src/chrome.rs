//! Calculator chrome: window background, navy title band
//! with the small crab mark, navy status bar, and the shared
//! small controls every region draws with (clipped rounded
//! cards, inset fields, compact buttons). Suite components
//! come from `suite` (crabby-suite-ui); this module is the
//! calculator's own chrome layer over the design tokens in
//! `theme`. Hit ids are unchanged from the pre-overhaul
//! draw (`theme:*` switcher, `status`); the mode tabs moved
//! into the floating pill in `command_bar`.
//!
//! Calculator has no modal dialogs — every state (error,
//! empty history, empty graph, empty dataset) renders
//! inline in `content`/`sidebar` — so there is no dialogs
//! region to extract.

use super::*;
use crate::theme::LOGO_PX;

/// The small crab mark, drawn vectorially at any size and
/// designed for [`LOGO_PX`]: coral shell, raised claws, eye
/// stalks, side legs. Same mark as Paint/Text Editor/
/// Terminal (each app still carries a copy — flagged for
/// the chief as a shared-extraction candidate). `ink` is
/// the body colour (the accent mark); eyes stay paper-white
/// with navy pupils.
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
/// Dark, deep-sea gradient in Glass (the frost needs
/// something to refract). Flat, no wallpaper scene; Glass
/// keeps two soft accent/teal glows so translucent chrome
/// has something to composite over.
pub(crate) fn draw_background(p: &mut Painter, ctx: &DrawCtx) {
    let (top, bottom) = if ctx.high_contrast {
        (ctx.pal.bg_top, ctx.pal.bg_bottom)
    } else {
        (ctx.design.surface_canvas, ctx.design.surface_canvas_bottom)
    };
    p.rounded_rect_gradient(Rect::new(0.0, 0.0, ctx.w, ctx.h), 0.0, top, bottom);
    if ctx.design.is_glass() && !ctx.high_contrast {
        p.circle(
            Point::new(ctx.w * 0.82, -120.0),
            300.0,
            ctx.design.accent_mark.with_alpha(14),
        );
        p.circle(
            Point::new(ctx.w * 0.08, ctx.h + 140.0),
            280.0,
            ctx.design.teal.with_alpha(12),
        );
    }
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

/// Reading-surface card (display, conversion, plot, history,
/// date/stats): opaque in every theme (Glass rule), clipped
/// contents, hairline border. Caller draws inside and pairs
/// with [`end_surface_card`].
pub(crate) fn begin_surface_card(p: &mut Painter, r: Rect, ctx: &DrawCtx) {
    let fill = if ctx.high_contrast {
        ctx.pal.paper
    } else {
        ctx.design.surface_dialog
    };
    begin_card(p, r, ctx.design.radius_card, fill, false);
}

pub(crate) fn end_surface_card(p: &mut Painter, r: Rect, ctx: &DrawCtx) {
    let border = if ctx.high_contrast {
        ctx.pal.border_strong
    } else {
        ctx.design.border
    };
    end_card(p, r, ctx.design.radius_card, border);
}

/// Inset text field surface: tinted fill, hairline, accent
/// border when focused. Caller draws text + registers hit.
pub(crate) fn draw_field(p: &mut Painter, r: Rect, ctx: &DrawCtx, focused: bool) {
    let design = &ctx.design;
    let radius = (r.height() / 2.0).min(design.radius_control);
    let (fill, border) = if ctx.high_contrast {
        (ctx.pal.field, ctx.pal.focus)
    } else {
        (design.surface_field, design.accent_ink)
    };
    p.rounded_rect(r, radius, fill);
    p.border(
        r,
        radius,
        if focused { 1.8 } else { 1.0 },
        if focused {
            border
        } else if ctx.high_contrast {
            ctx.pal.border
        } else {
            design.border
        },
    );
}

/// Compact button for stepper grids / presets / legend:
/// suite button padding truncates short labels in narrow
/// cells, so this draws the unified button language with the
/// label centred at full width — accent fill for primary,
/// accent-soft + accent border for selected, ghost
/// otherwise. Same control as Paint/Text Editor/Terminal
/// (replaces Calculator's local CRAB-filled variant).
pub(crate) fn small_button(
    text: &Text,
    p: &mut Painter,
    r: Rect,
    label: &str,
    style: Btn,
    pal: &Pal,
    hover: bool,
) {
    let radius = (suite::radius::control() + 4.0).clamp(8.0, 12.0);
    let (fill, ink, border) = match style {
        Btn::Accent => (pal.accent, pal.on_accent, pal.accent),
        Btn::Selected => (pal.card_sel, pal.ink, pal.accent_ink),
        Btn::Disabled => (Color::TRANSPARENT, pal.faint, pal.border.with_alpha(90)),
        Btn::Ghost => (
            if hover { pal.hover } else { Color::TRANSPARENT },
            pal.ink,
            Color::TRANSPARENT,
        ),
        Btn::Danger => (pal.danger, Color::WHITE, pal.danger),
        _ => (if hover { pal.hover } else { pal.key }, pal.ink, pal.border),
    };
    if style != Btn::Ghost || hover {
        p.rounded_rect(r, radius, fill);
        if border.a > 0 {
            p.border(
                r,
                radius,
                if style == Btn::Selected { 1.4 } else { 1.0 },
                border,
            );
        }
    }
    let base_size = 12.5;
    let label_w = text.width(label, base_size);
    let size = if label_w > r.width() - 4.0 {
        (base_size * (r.width() - 4.0) / label_w).clamp(8.0, base_size)
    } else {
        base_size
    };
    text.draw_center(
        p,
        label,
        r.x() + r.width() / 2.0,
        r.y() + r.height() / 2.0 + text.scaled(size) * 0.36,
        size,
        ink,
        matches!(style, Btn::Accent | Btn::Selected),
    );
}

/// Navy title band in every theme (translucent in Glass):
/// small crab mark, title/subtitle, segmented theme
/// switcher on the right, accent hairline below. Same band
/// as Paint; hit ids `theme:*` unchanged.
pub(crate) fn draw_title_bar(app: &mut App, text: &Text, p: &mut Painter, ctx: &DrawCtx) {
    let design = &ctx.design;
    let pal = &ctx.pal;
    let w = ctx.w;
    let m = crabby_suite_ui::density_metrics();
    let th = suite::title_h();
    let (band, ink, muted) = if ctx.high_contrast {
        (pal.chrome, pal.on_chrome, pal.on_chrome_muted)
    } else {
        (
            design.surface_chrome,
            design.chrome_ink,
            design.chrome_muted,
        )
    };
    if design.is_glass() && band.a < 255 && !ctx.high_contrast {
        p.glass_panel(Rect::new(0.0, 0.0, w, th), 0.0, band, 7.0);
    } else {
        p.fill_rect(Rect::new(0.0, 0.0, w, th), band);
    }
    // Accent hairline under the band: the one brand stripe.
    p.fill_rect(Rect::new(0.0, th - 2.0, w, 2.0), ctx.accent_mark());
    let mark = Rect::new(
        suite::space::lg(),
        th / 2.0 - LOGO_PX / 2.0,
        LOGO_PX,
        LOGO_PX,
    );
    draw_crab_mark(p, mark, ctx.accent_mark());
    let tx = mark.right() + suite::space::md();
    let seg_bw = (62.0 * crabby_suite_ui::current_density().ui())
        .max(text.width("Glass", 12.5) + m.button_pad_x * 1.4);
    let title_max =
        (w - tx - (seg_bw * 3.0 + 8.0) - suite::space::lg() - suite::space::md()).max(0.0);
    let title_fit = text.fit_styled("Crabby Calculator", 16.0, title_max, true);
    let sub_fit = text.fit(app.lang.tr("app.subtitle"), 12.0, title_max);
    if sub_fit.is_empty() {
        text.draw_bold(
            p,
            &title_fit,
            tx,
            th / 2.0 + text.scaled(16.0) * 0.36,
            16.0,
            ink,
        );
    } else {
        text.draw_bold(p, &title_fit, tx, th / 2.0 - 2.0, 16.0, ink);
        text.draw(
            p,
            &sub_fit,
            tx,
            th / 2.0 + 14.0 * crabby_suite_ui::current_density().text(),
            12.0,
            muted,
        );
    }
    // Segmented theme switcher: quiet track on navy, raised
    // cream active segment with navy ink.
    let labels = [
        ("Light", ThemeKind::Light),
        ("Dark", ThemeKind::Dark),
        ("Glass", ThemeKind::Glass),
    ];
    let bw = seg_bw;
    let bh = m.control_h * 0.86;
    let track = Rect::new(
        w - suite::space::lg() - bw * 3.0 - suite::space::sm(),
        (th - bh - 8.0) / 2.0,
        bw * 3.0 + 8.0,
        bh + 8.0,
    );
    let track_radius = (bh + 8.0) / 2.0;
    p.rounded_rect(track, track_radius, Color::WHITE.with_alpha(22));
    p.border(track, track_radius, 1.0, Color::WHITE.with_alpha(52));
    let mut x = track.x() + 4.0;
    for (label, k) in labels {
        let r = Rect::new(x, track.y() + 4.0, bw, bh);
        let active = k == app.kind;
        if active {
            p.rounded_rect(
                r,
                bh / 2.0,
                if ctx.high_contrast {
                    pal.card
                } else {
                    // Cream raised segment in every theme (the
                    // dark card token would swallow navy ink).
                    Color::rgb(0xf4, 0xf7, 0xff)
                },
            );
        }
        text.draw_center(
            p,
            label,
            x + bw / 2.0,
            r.center().y + text.scaled(12.5) * 0.36,
            12.5,
            if active {
                if ctx.high_contrast {
                    pal.ink
                } else {
                    Color::rgb(0x0d, 0x26, 0x50)
                }
            } else {
                muted
            },
            active,
        );
        app.hits.push_semantic(
            r,
            format!("theme:{}", label.to_ascii_lowercase()),
            HitMeta::button(format!("{label} theme"))
                .role(ui::Role::RadioButton)
                .selected(active)
                .checked(active)
                .group("Theme"),
        );
        x += bw;
    }
}

/// Navy status band (translucent in Glass), teal status
/// dot, message left, hint right (right capped at 45% so
/// the two never overlap). Same band as Paint.
pub(crate) fn draw_status_bar(app: &App, text: &Text, p: &mut Painter, ctx: &DrawCtx, right: &str) {
    let design = &ctx.design;
    let pal = &ctx.pal;
    let (w, h) = (ctx.w, ctx.h);
    let sh = suite::status_h();
    let (band, ink, muted) = if ctx.high_contrast {
        (pal.chrome, pal.on_chrome, pal.on_chrome_muted)
    } else {
        (
            design.surface_chrome,
            design.chrome_ink,
            design.chrome_muted,
        )
    };
    if design.is_glass() && band.a < 255 && !ctx.high_contrast {
        p.glass_panel(Rect::new(0.0, h - sh, w, sh), 0.0, band, 7.0);
    } else {
        p.fill_rect(Rect::new(0.0, h - sh, w, sh), band);
    }
    p.circle(
        Point::new(suite::space::lg() + 3.0, h - sh / 2.0),
        3.0,
        ctx.teal_mark(),
    );
    let right_fit = text.fit(right, 12.0, (w * 0.45).max(0.0));
    let right_w = text.width(&right_fit, 12.0);
    let left_fit = text.fit(
        &app.status,
        12.0,
        (w - right_w - suite::space::xl() * 2.0 - 14.0).max(0.0),
    );
    let baseline = h - sh / 2.0 + text.scaled(12.0) * 0.36;
    text.draw(p, &left_fit, suite::space::lg() + 14.0, baseline, 12.0, ink);
    text.draw_right(
        p,
        &right_fit,
        w - suite::space::lg(),
        baseline,
        12.0,
        muted,
        false,
    );
}
