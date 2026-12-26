//! Command bar: the floating command pill under the title
//! band — the six mode tabs left, demo badge right, one
//! rounded surface with clipped contents over the canvas
//! surround. Hit ids are unchanged (`tab:<index>`); the tab
//! strip moved into the pill (the unified Paint/Text
//! Editor/Terminal command surface).

use super::*;
use crate::chrome::{begin_card, end_card};

/// Height of the command pill (tabs inset inside it).
pub(crate) const COMMAND_H: f32 = 42.0;

pub(crate) fn draw_command_bar(
    app: &mut App,
    text: &Text,
    p: &mut Painter,
    ctx: &DrawCtx,
    pill: Rect,
) {
    let design = &ctx.design;
    let pal = &ctx.pal;
    p.shadow(
        pill,
        design.radius_pill,
        Point::new(0.0, 3.0),
        12.0,
        design.shadow,
    );
    begin_card(
        p,
        pill,
        design.radius_pill,
        if ctx.high_contrast {
            pal.card
        } else {
            design.surface_command
        },
        design.is_glass() && !ctx.high_contrast,
    );
    let glass_pill = design.is_glass() && !ctx.high_contrast;
    let tabs: [&str; 6] = [
        app.lang.tr("tab.standard"),
        app.lang.tr("tab.scientific"),
        app.lang.tr("tab.units"),
        app.lang.tr("tab.programmer"),
        app.lang.tr("tab.graphing"),
        app.lang.tr("tab.date_stats"),
    ];
    // Demo badge reserves its width on the right; tabs share
    // what remains and shrink (labels fitted) on narrow
    // windows instead of sliding under the badge.
    let demo_w = if app.demo {
        text.width(app.lang.tr("demo.label"), 11.0) + 30.0
    } else {
        0.0
    };
    let avail = (pill.width() - 16.0 - demo_w).max(0.0);
    let natural: Vec<f32> = tabs
        .iter()
        .map(|label| text.width(label, 13.5) + 28.0)
        .collect();
    let total: f32 = natural.iter().sum::<f32>() + 4.0 * (tabs.len() - 1) as f32;
    let shrink = if total > avail && total > 0.0 {
        avail / total
    } else {
        1.0
    };
    let mut cx = pill.x() + 8.0;
    for (i, label) in tabs.iter().enumerate() {
        let tw = natural[i] * shrink;
        let r = Rect::new(cx, pill.y() + 5.0, tw, COMMAND_H - 10.0);
        let active = i == app.tab;
        let hov = r.contains(app.hover);
        if active {
            p.rounded_rect(r, r.height() / 2.0, pal.accent);
        } else if hov {
            p.rounded_rect(
                r,
                r.height() / 2.0,
                if glass_pill {
                    Color::WHITE.with_alpha(28)
                } else {
                    pal.hover
                },
            );
        }
        let ink = if active {
            pal.on_accent
        } else if glass_pill {
            design.chrome_muted
        } else if ctx.high_contrast {
            pal.ink
        } else {
            design.muted
        };
        let shown = text.fit_styled(label, 13.5, (tw - 10.0).max(0.0), active);
        text.draw_center(
            p,
            &shown,
            r.x() + tw / 2.0,
            r.center().y + text.scaled(13.5) * 0.36,
            13.5,
            ink,
            active,
        );
        app.hits.push_semantic(
            r,
            format!("tab:{i}"),
            HitMeta::button(*label)
                .role(ui::Role::Tab)
                .selected(active)
                .group("Tabs"),
        );
        cx += tw + 4.0;
    }
    if app.demo {
        let label = app.lang.tr("demo.label");
        let cw = demo_w - 12.0;
        let r = Rect::new(
            pill.right() - cw - 8.0,
            pill.y() + (COMMAND_H - 22.0) / 2.0,
            cw,
            22.0,
        );
        // Teal group separator before the badge.
        p.line(
            Point::new(r.x() - 10.0, pill.y() + 9.0),
            Point::new(r.x() - 10.0, pill.bottom() - 9.0),
            1.5,
            ctx.teal_mark(),
        );
        p.rounded_rect(r, 11.0, design.accent_soft);
        p.border(r, 11.0, 1.0, ctx.accent_mark().with_alpha(160));
        text.draw_center(
            p,
            label,
            r.x() + cw / 2.0,
            r.center().y + text.scaled(11.0) * 0.36,
            11.0,
            if glass_pill {
                design.chrome_ink
            } else {
                design.accent_ink
            },
            true,
        );
    }
    end_card(
        p,
        pill,
        design.radius_pill,
        if ctx.high_contrast {
            pal.border
        } else {
            design.surface_command_border
        },
    );
}
