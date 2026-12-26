//! Paint app chrome: title bar, status bar and the shared
//! small controls every region draws with. Suite components
//! come from `suite` (crabby-suite-ui); this module is
//! Paint's own chrome layer over the design tokens in
//! `theme` — navy title/status bands, a small crab mark
//! (never a tile), rounded cards whose contents are clipped
//! to the corner radius, and one button/field/slider/heading
//! language for every region.

use super::*;
use crate::theme::{PaintDesign, LOGO_PX};

/// The small crab mark, drawn vectorially at any size and
/// designed for [`LOGO_PX`]: coral shell, raised claws, eye
/// stalks, side legs. `ink` is the body colour (the accent);
/// eyes stay paper-white with navy pupils.
pub(crate) fn draw_crab_mark(p: &mut Painter, r: Rect, ink: Color) {
    let (x, y, w, h) = (r.x(), r.y(), r.width(), r.height());
    let cx = x + w / 2.0;
    // Legs under the shell, three a side angled down-out.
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
    // Claw arms + claws.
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
    // Shell: wide rounded body.
    p.rounded_rect(
        Rect::new(x + w * 0.20, y + h * 0.38, w * 0.60, h * 0.42),
        w * 0.22,
        ink,
    );
    // Eye stalks + eyes.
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
/// something to refract). Flat, no wallpaper scene.
pub(crate) fn draw_background(p: &mut Painter, w: f32, h: f32, design: &PaintDesign) {
    p.rounded_rect_gradient(
        Rect::new(0.0, 0.0, w, h),
        0.0,
        design.surface_canvas,
        design.surface_canvas_bottom,
    );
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

/// Floating surface (dialog / overlay panel): shadow,
/// opaque fill, clipped contents. Dialogs stay opaque in
/// Glass (the Glass rule).
pub(crate) fn begin_dialog(p: &mut Painter, r: Rect, design: &PaintDesign) {
    p.shadow(
        r,
        design.radius_dialog,
        Point::new(0.0, 6.0),
        20.0,
        design.shadow,
    );
    begin_card(p, r, design.radius_dialog, design.surface_dialog, false);
}

pub(crate) fn end_dialog(p: &mut Painter, r: Rect, design: &PaintDesign) {
    end_card(p, r, design.radius_dialog, design.border_strong);
}

/// Section heading: secondary-accent tick + semibold label. One
/// language for Tools / Colour / Layers / Adjust / panels.
pub(crate) fn draw_section_heading(
    text: &Text,
    p: &mut Painter,
    label: &str,
    x: f32,
    y: f32,
    ink: Color,
    tick: Color,
) {
    let s = text.scaled(suite::type_scale::BODY_SM);
    p.rounded_rect(Rect::new(x, y - s * 0.82, 3.0, s * 1.12), 1.5, tick);
    text.draw_bold(p, label, x + 10.0, y, suite::type_scale::BODY_SM, ink);
}

/// Inset text field surface: cream/navy fill, hairline,
/// accent border when focused. Caller draws the text and
/// registers the hit.
pub(crate) fn draw_field(p: &mut Painter, r: Rect, pal: &Pal, focused: bool) {
    let radius = (r.height() / 2.0).min(10.0);
    p.rounded_rect(r, radius, pal.field);
    p.border(
        r,
        radius,
        if focused { 1.8 } else { 1.0 },
        if focused { pal.accent_ink } else { pal.border },
    );
}

/// Slider: quiet track, accent fill, white knob with accent
/// ring. `frac` is 0..=1; caller registers the hit rect
/// (taller than the track, for density hit targets).
pub(crate) fn draw_slider(p: &mut Painter, track: Rect, frac: f32, pal: &Pal) {
    let frac = frac.clamp(0.0, 1.0);
    p.rounded_rect(track, track.height() / 2.0, pal.border.with_alpha(160));
    if frac > 0.01 {
        p.rounded_rect(
            Rect::new(track.x(), track.y(), track.width() * frac, track.height()),
            track.height() / 2.0,
            pal.accent,
        );
    }
    let knob_x = (track.x() + track.width() * frac).clamp(track.x() + 8.0, track.right() - 8.0);
    p.circle(Point::new(knob_x, track.center().y), 8.0, Color::WHITE);
    p.circle_border(Point::new(knob_x, track.center().y), 8.0, 1.6, pal.accent);
}

/// Compact button for dense grids: suite::button fits labels
/// inside 16px-per-side padding, which truncates short
/// labels in narrow cells ("Add" -> "..."). This draws the
/// Paint button language with the label centred at full
/// width: accent fill for primary, accent-soft + accent
/// border for selected, quiet key fill otherwise.
pub(crate) fn small_button(
    text: &Text,
    p: &mut Painter,
    r: Rect,
    label: &str,
    style: Btn,
    pal: &Pal,
    hover: bool,
) {
    draw_small_button_sized(text, p, r, label, style, pal, hover, 11.5);
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn draw_small_button_sized(
    text: &Text,
    p: &mut Painter,
    r: Rect,
    label: &str,
    style: Btn,
    pal: &Pal,
    hover: bool,
    base_size: f32,
) {
    // Shared density radius + the Paint offset (see theme).
    let radius = (suite::radius::control() + 4.0).clamp(8.0, 12.0);
    let (fill, ink, border) = match style {
        Btn::Accent => (pal.accent, Color::WHITE, pal.accent),
        Btn::Selected => (pal.card_sel, pal.ink, pal.accent_ink),
        Btn::Disabled => (
            pal.chip.with_alpha(90),
            pal.faint,
            pal.border.with_alpha(90),
        ),
        Btn::Ghost => (
            if hover { pal.chip } else { Color::TRANSPARENT },
            pal.muted,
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
    // Shrink long (translated) labels to fit the cell
    // instead of truncating/overflowing it; 8pt floor
    // keeps dense-grid abbreviations legible.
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

/// Paint title bar: navy band in every theme (translucent
/// in Glass), small crab mark + title/subtitle left,
/// segmented Light/Dark/Glass pill right. Hit ids are the
/// suite's `theme:<name>` so keyboard/AT wiring is
/// unchanged. In high contrast the caller passes the AAA
/// palette and `design` colours are not used for ink.
#[allow(clippy::too_many_arguments)]
pub(crate) fn draw_titlebar(
    text: &Text,
    p: &mut Painter,
    w: f32,
    title: &str,
    subtitle: &str,
    kind: ThemeKind,
    design: &PaintDesign,
    pal: &Pal,
    high_contrast: bool,
    hits: &mut Hits,
) {
    let m = crabby_suite_ui::density_metrics();
    let th = suite::title_h();
    let (band, ink, muted) = if high_contrast {
        (pal.chrome, pal.on_chrome, pal.on_chrome_muted)
    } else {
        (
            design.surface_chrome,
            design.chrome_ink,
            design.chrome_muted,
        )
    };
    if design.is_glass() && band.a < 255 {
        p.glass_panel(Rect::new(0.0, 0.0, w, th), 0.0, band, 7.0);
    } else {
        p.fill_rect(Rect::new(0.0, 0.0, w, th), band);
    }
    // Coral hairline under the band: the one brand stripe.
    p.fill_rect(
        Rect::new(0.0, th - 2.0, w, 2.0),
        if high_contrast {
            pal.accent
        } else {
            design.accent
        },
    );
    let mark = Rect::new(
        suite::space::lg(),
        th / 2.0 - LOGO_PX / 2.0,
        LOGO_PX,
        LOGO_PX,
    );
    draw_crab_mark(
        p,
        mark,
        if high_contrast {
            pal.accent
        } else {
            design.accent
        },
    );
    let tx = mark.right() + suite::space::md();
    let seg_bw = (62.0 * crabby_suite_ui::current_density().ui())
        .max(text.width("Glass", 12.5) + m.button_pad_x * 1.4);
    let title_max =
        (w - tx - (seg_bw * 3.0 + 8.0) - suite::space::lg() - suite::space::md()).max(0.0);
    let title_fit = text.fit_styled(title, 16.0, title_max, true);
    let sub_fit = text.fit(subtitle, 12.0, title_max);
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
        let active = k == kind;
        if active {
            p.rounded_rect(
                r,
                bh / 2.0,
                if high_contrast {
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
                if high_contrast {
                    pal.ink
                } else {
                    Color::rgb(0x0d, 0x26, 0x50)
                }
            } else {
                muted
            },
            active,
        );
        hits.push_semantic(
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

/// Paint status bar: navy band, coral status dot, message
/// left, tool/layer/colour right. Same fit rules as the
/// suite bar (right capped at 45% so the two never overlap).
#[allow(clippy::too_many_arguments)]
pub(crate) fn draw_statusbar(
    text: &Text,
    p: &mut Painter,
    w: f32,
    h: f32,
    left: &str,
    right: &str,
    design: &PaintDesign,
    pal: &Pal,
    high_contrast: bool,
) {
    let sh = suite::status_h();
    let (band, ink, muted) = if high_contrast {
        (pal.chrome, pal.on_chrome, pal.on_chrome_muted)
    } else {
        (
            design.surface_chrome,
            design.chrome_ink,
            design.chrome_muted,
        )
    };
    if design.is_glass() && band.a < 255 {
        p.glass_panel(Rect::new(0.0, h - sh, w, sh), 0.0, band, 7.0);
    } else {
        p.fill_rect(Rect::new(0.0, h - sh, w, sh), band);
    }
    p.circle(
        Point::new(suite::space::lg() + 3.0, h - sh / 2.0),
        3.0,
        if high_contrast {
            pal.accent
        } else {
            // Teal secondary mark (coral stays on the title
            // hairline / active states).
            design.teal
        },
    );
    let right_fit = text.fit(right, 12.0, (w * 0.45).max(0.0));
    let right_w = text.width(&right_fit, 12.0);
    let left_fit = text.fit(
        left,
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
