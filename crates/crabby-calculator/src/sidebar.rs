//! History sidebar: the history tape card (newest first,
//! click to reuse, clear action, empty state). Opaque
//! clipped card in every theme (Glass rule); hit ids
//! (`hist:<index>`, `hist-clear`) unchanged.

use super::*;
use crate::chrome::{begin_surface_card, end_surface_card};

pub(crate) fn draw_history(
    app: &mut App,
    text: &Text,
    p: &mut Painter,
    x: f32,
    y: f32,
    w: f32,
    h: f32,
    ctx: &DrawCtx,
) {
    let pal = &ctx.pal;
    let r = Rect::new(x, y, w, h);
    begin_surface_card(p, r, ctx);
    suite::heading(
        text,
        p,
        app.lang.tr("history.title"),
        x + 16.0,
        y + 28.0,
        pal,
    );
    if !app.calc.history.is_empty() {
        // Width follows the localized label (Borrar/Löschen
        // are wider than Clear).
        let clear_w = (text.width(app.lang.tr("key.clear"), 12.5) + 44.0).max(66.0);
        let clear_r = Rect::new(x + w - 16.0 - clear_w, y + 12.0, clear_w, 26.0);
        suite::button(
            text,
            p,
            clear_r,
            app.lang.tr("key.clear"),
            Btn::Ghost,
            pal,
            clear_r.contains(app.hover),
            12.5,
        );
        app.hits.push_semantic(
            clear_r,
            "hist-clear",
            HitMeta::button(app.lang.tr("history.clear")),
        );
    }
    if app.calc.history.is_empty() {
        let lines = text.wrap(app.lang.tr("history.empty"), 13.0, w - 32.0, 4);
        for (i, line) in lines.iter().enumerate() {
            text.draw(
                p,
                line,
                x + 16.0,
                y + 62.0 + i as f32 * 19.0,
                13.0,
                pal.muted,
            );
        }
        end_surface_card(p, r, ctx);
        return;
    }
    // Newest first.
    let mut cy = y + 48.0;
    for (i, entry) in app.calc.history.iter().enumerate().rev() {
        if cy + 58.0 > y + h - 8.0 {
            break;
        }
        let row = Rect::new(x + 10.0, cy, w - 20.0, 56.0);
        suite::list_row(p, row, pal, row.contains(app.hover), false);
        let expr = text.fit(&entry.pretty_expression(), 13.0, w - 48.0);
        text.draw_right(p, &expr, x + w - 24.0, cy + 22.0, 13.0, pal.muted, false);
        let result = text.fit(&format!("= {}", entry.pretty_result()), 18.0, w - 48.0);
        text.draw_right(p, &result, x + w - 24.0, cy + 47.0, 18.0, pal.ink, true);
        app.hits.push_semantic(
            row,
            format!("hist:{i}"),
            HitMeta::button(format!(
                "Reuse result {} from {}",
                entry.pretty_result(),
                entry.pretty_expression()
            ))
            .role(ui::Role::ListItem)
            .group("History"),
        );
        cy += 60.0;
    }
    end_surface_card(p, r, ctx);
}
