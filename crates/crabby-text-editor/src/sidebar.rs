//! Sidebar: the navy outline rail (lexical symbols, click
//! to jump) and the minimap strip (whole-file density,
//! click/drag to scroll). Hit ids/geometry are unchanged
//! from the pre-overhaul draw.

use super::*;

pub(crate) fn draw_outline(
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
    let cur_line = frame.cur_line;
    // ---- outline sidebar (lexical symbols, click to jump)
    if let Some(panel) = outline_rect(app, w, h) {
        // Navy rail in every theme (translucent in Glass);
        // sidebar_pal carries ink that stays AA on it (AAA
        // palette untouched in high contrast).
        let spal = &ctx.sidebar_pal;
        if design.is_glass() && !ctx.high_contrast && design.surface_sidebar.a < 255 {
            p.glass_panel(panel, 0.0, design.surface_sidebar, 7.0);
        } else {
            p.rounded_rect_gradient(panel, 0.0, spal.sidebar_top, spal.sidebar_bottom);
        }
        chrome::draw_section_heading(
            ui_text,
            p,
            app.s("outline_title"),
            panel.x() + 16.0,
            panel.y() + 24.0,
            spal.ink,
            ctx.teal_mark(),
        );
        let items = doc.outline();
        let count = app
            .s("symbols_count")
            .replacen("{}", &items.len().to_string(), 1);
        let cw = ui_text.width(&count, 11.5);
        p.rounded_rect(
            Rect::new(panel.right() - cw - 26.0, panel.y() + 10.0, cw + 16.0, 20.0),
            10.0,
            spal.chip,
        );
        ui_text.draw(
            p,
            &count,
            panel.right() - cw - 14.0,
            panel.y() + 24.0,
            11.5,
            spal.faint,
        );
        ui_text.draw(
            p,
            app.s("outline_lexical_hint"),
            panel.x() + 16.0,
            panel.y() + 42.0,
            11.0,
            spal.faint,
        );
        p.fill_rect(
            Rect::new(
                panel.x() + 12.0,
                panel.y() + OUTLINE_HEAD_H - 4.0,
                panel.width() - 24.0,
                1.0,
            ),
            spal.divider,
        );
        if items.is_empty() {
            ui_text.draw(
                p,
                app.s("no_symbols"),
                panel.x() + 16.0,
                panel.y() + OUTLINE_HEAD_H + 24.0,
                12.5,
                spal.muted,
            );
            ui_text.draw(
                p,
                app.s("outline_hint"),
                panel.x() + 16.0,
                panel.y() + OUTLINE_HEAD_H + 44.0,
                12.0,
                spal.faint,
            );
            ui_text.draw(
                p,
                app.s("appear_here"),
                panel.x() + 16.0,
                panel.y() + OUTLINE_HEAD_H + 62.0,
                12.0,
                spal.faint,
            );
        }
        let current = doc.outline_index_at(&items, cur_line);
        let rows_visible = ((panel.height() - OUTLINE_HEAD_H - 8.0) / OUTLINE_ROW_H)
            .floor()
            .max(1.0) as usize;
        // Keep the current symbol in view without fighting wheel scroll:
        // only the drawn window clamps, app state is untouched in draw.
        let mut start = app.outline_scroll.min(items.len().saturating_sub(1));
        if let Some(cur) = current {
            if cur < start {
                start = cur;
            } else if cur >= start + rows_visible {
                start = cur + 1 - rows_visible;
            }
        }
        p.push_clip(panel);
        for (vi, item) in items.iter().skip(start).take(rows_visible).enumerate() {
            let idx = start + vi;
            let row = Rect::new(
                panel.x() + 8.0,
                panel.y() + OUTLINE_HEAD_H + vi as f32 * OUTLINE_ROW_H,
                panel.width() - 16.0,
                OUTLINE_ROW_H - 4.0,
            );
            if !modal {
                app.hits.push_semantic(
                    row,
                    format!("outline:{idx}"),
                    HitMeta::button(format!(
                        "{}, {}, line {}",
                        item.name,
                        item.kind.badge(),
                        item.line + 1
                    ))
                    .role(ui::Role::ListItem)
                    .selected(current == Some(idx))
                    .group(app.s("outline_symbols")),
                );
            }
            let is_current = current == Some(idx);
            if is_current {
                // Active symbol: accent pill, white ink.
                p.rounded_rect(row, design.radius_control, pal.accent);
            } else if row.contains(app.hover) {
                p.rounded_rect(row, design.radius_control, spal.hover);
            }
            let indent = item.depth as f32 * 14.0;
            // Kind badge chip.
            let badge = item.kind.badge();
            let bw = (ui_text.width(badge, 10.5) + 12.0).max(30.0);
            let chip = Rect::new(row.x() + 10.0 + indent, row.center().y - 9.0, bw, 18.0);
            p.rounded_rect(
                chip,
                5.0,
                if is_current {
                    Color::WHITE.with_alpha(46)
                } else {
                    spal.chip
                },
            );
            ui_text.draw(
                p,
                badge,
                chip.center().x - ui_text.width(badge, 10.5) / 2.0,
                chip.center().y + 3.5,
                10.5,
                if is_current { Color::WHITE } else { spal.muted },
            );
            let line_label = format!("{}", item.line + 1);
            let lw = ui_text.width(&line_label, 11.0);
            let name_x = chip.right() + 9.0;
            let name = ui_text.fit(
                &item.name,
                12.5,
                (row.right() - lw - 14.0 - name_x).max(24.0),
            );
            ui_text.draw(
                p,
                &name,
                name_x,
                row.center().y + 4.5,
                12.5,
                if is_current { Color::WHITE } else { spal.muted },
            );
            ui_text.draw(
                p,
                &line_label,
                row.right() - lw - 10.0,
                row.center().y + 4.0,
                11.0,
                spal.faint,
            );
        }
        p.pop_clip();
    }
}

pub(crate) fn draw_minimap(
    app: &mut TextEditorState,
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
    let (visible, first, cur_line) = (frame.visible, frame.first, frame.cur_line);
    // ---- minimap strip (whole-file density, click/drag to scroll)
    if let Some(strip) = minimap_rect(app, w, h) {
        if !modal {
            app.hits.push_semantic(
                strip,
                "minimap",
                HitMeta::button(
                    app.s("minimap")
                        .replacen("{}", &(cur_line + 1).to_string(), 1)
                        .replacen("{}", &doc.line_count().to_string(), 1),
                )
                .role(ui::Role::Image),
            );
        }
        p.fill_rect(
            strip,
            if ctx.high_contrast {
                t.surface
            } else {
                design.surface_gutter
            },
        );
        p.fill_rect(
            Rect::new(strip.x(), strip.y(), 1.0, strip.height()),
            t.border,
        );
        let inner = Rect::new(
            strip.x() + 7.0,
            strip.y() + 8.0,
            strip.width() - 14.0,
            strip.height() - 16.0,
        );
        let max_rows = (inner.height() / 3.0).floor().max(1.0) as usize;
        let rows = doc.minimap_rows(max_rows);
        let row_h = if rows.is_empty() {
            3.0
        } else {
            (inner.height() / rows.len() as f32).min(3.0)
        };
        for (i, row) in rows.iter().enumerate() {
            if row.kind == MinimapKind::Blank {
                continue;
            }
            let y = inner.y() + i as f32 * row_h;
            let x = inner.x() + (row.indent as f32 * 0.55).min(inner.width() * 0.45);
            let bw = ((row.max_len as f32 / 110.0) * inner.width())
                .clamp(5.0, inner.width() - (x - inner.x()));
            let color = match row.kind {
                MinimapKind::Heading => ctx.accent_mark(),
                MinimapKind::Comment => ctx.teal_mark().with_alpha(170),
                _ => t.text_faint.with_alpha(if app.dark { 150 } else { 190 }),
            };
            p.fill_rect(Rect::new(x, y, bw, (row_h - 1.0).max(1.0)), color);
        }
        // Viewport box + caret line marker.
        let total = doc.line_count().max(1) as f32;
        let view_h = (inner.height() * (visible as f32 / total)).clamp(14.0, inner.height());
        let view_y = inner.y()
            + (inner.height() - view_h)
                * (first as f32 / (total - visible as f32).max(1.0)).min(1.0);
        let view = Rect::new(strip.x() + 3.0, view_y, strip.width() - 6.0, view_h);
        p.rounded_rect(view, 4.0, ctx.teal_mark().with_alpha(28));
        p.border(view, 4.0, 1.0, ctx.teal_mark().with_alpha(160));
        let caret_y = inner.y() + inner.height() * (cur_line as f32 / total);
        p.fill_rect(
            Rect::new(strip.x() + 3.0, caret_y, strip.width() - 6.0, 1.6),
            ctx.accent_mark(),
        );
    }
}
