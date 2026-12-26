//! Editor content: the opaque paper text surface, gutter,
//! syntax/semantic highlighting, selection/multi-cursor,
//! find-match washes, fold chips, diagnostic squiggles,
//! empty-document hints and the scrollbar. Layout/hit
//! geometry is the pre-overhaul editor rect; the paper,
//! gutter tint and washes come from the design tokens.

use super::*;
use crate::theme::LOGO_PX;

pub(crate) fn draw_content(
    app: &mut TextEditorState,
    ui_text: &Text,
    mono: &Text,
    p: &mut Painter,
    ctx: &DrawCtx,
) -> ContentFrame {
    let design = &ctx.design;
    let pal = &ctx.pal;
    let t = ctx.theme;
    let (w, h, blink_on, modal) = (ctx.w, ctx.h, ctx.blink_on, ctx.modal);
    let _ = (design, pal, t, w, h, blink_on, modal);
    // ---- editor area
    let area = editor_rect(app, w, h);
    // Opaque paper in every theme (Glass rule); the
    // canvas surround shows only around the command pill.
    p.fill_rect(area, t.content);
    if !modal {
        let (line, col) = app.editor.doc().line_col(app.editor.doc().cursor);
        app.hits.push_semantic(
            area,
            "editor-surface",
            HitMeta::button(format!(
                "{}",
                strings::tr(&app.lang, "editor_surface")
                    .replacen("{}", &app.editor.doc().title(), 1)
                    .replacen("{}", &(line + 1).to_string(), 1)
                    .replacen("{}", &(col + 1).to_string(), 1)
            ))
            .role(ui::Role::TextField),
        );
    }
    let doc = app.editor.doc();
    let lh = app.line_height();
    let char_w = mono.width("M", app.font_size).max(1.0);
    let digits = format!("{}", doc.line_count()).len().max(3);
    let gutter_w = digits as f32 * char_w + 26.0;
    let visible = ((area.height() - 12.0) / lh).floor().max(1.0) as usize;
    let folds = compute_folds(doc);
    let vis_lines = doc.folds.visible_lines(&folds, doc.line_count());
    let first_idx = vis_lines
        .iter()
        .position(|&l| l >= doc.scroll_line)
        .unwrap_or_else(|| vis_lines.len().saturating_sub(1));
    let first = vis_lines.get(first_idx).copied().unwrap_or(0);
    let (cur_line, cur_col) = doc.line_col(doc.cursor);
    let (sel_a, sel_b) = doc.selection();
    let matches = app.matches();
    let spans = app.highlight_cached();
    let bracket_pair = app.matching_bracket_cached().map(|other| {
        // Probe char is at the caret or just before it.
        let probe = if doc.cursor < doc.text.len()
            && matches!(
                doc.text[doc.cursor..].chars().next(),
                Some('(' | '[' | '{' | ')' | ']' | '}')
            ) {
            doc.cursor
        } else {
            doc.cursor.saturating_sub(1)
        };
        (probe, other)
    });

    p.fill_rect(
        Rect::new(0.0, area.y(), gutter_w, area.height()),
        if ctx.high_contrast {
            t.surface
        } else {
            design.surface_gutter
        },
    );
    p.fill_rect(
        Rect::new(gutter_w - 1.0, area.y(), 1.0, area.height()),
        t.border,
    );

    // Semantic tokens paint only for the exact text they
    // were computed on (uri + hash), checked once per frame.
    let semantic_current = app.lsp_semantic_key.as_ref()
        == Some(&(app.lsp_active_uri().unwrap_or_default(), app.text_hash()));
    // LSP diagnostics as byte spans for squiggles / gutter dots.
    let diag_spans: Vec<(usize, usize, LspSeverity)> = app
        .lsp_diags
        .iter()
        .map(|d| {
            (
                position_to_offset(&doc.text, d.range.start),
                position_to_offset(&doc.text, d.range.end),
                d.severity,
            )
        })
        .collect();
    // Display rows: (line, segment start col, segment end col,
    // is first segment). Without wrap each line is one row;
    // with wrap a long line occupies several rows and
    // horizontal scrolling is off (scroll_col ignored).
    let wrap_cols = wrap_cols_for(app, area.width(), gutter_w, mono);
    app.wrap_cols = wrap_cols;
    let mut display_rows: Vec<(usize, usize, usize, bool)> = Vec::new();
    {
        let mut idx = first_idx;
        while display_rows.len() < visible {
            let Some(&line_idx) = vis_lines.get(idx) else {
                break;
            };
            if app.wrap {
                let segs = crabby_text_editor::wrap::wrap_line(doc.line_text(line_idx), wrap_cols);
                let skip = if idx == first_idx {
                    doc.scroll_seg.min(segs.len().saturating_sub(1))
                } else {
                    0
                };
                for (i, (a, b)) in segs.into_iter().enumerate().skip(skip) {
                    display_rows.push((line_idx, a, b, i == 0));
                    if display_rows.len() >= visible {
                        break;
                    }
                }
            } else {
                display_rows.push((line_idx, 0, usize::MAX, true));
            }
            idx += 1;
        }
    }
    p.push_clip(area);
    for (row, &(line_idx, seg_start, seg_end, first_seg)) in display_rows.iter().enumerate() {
        let y = area.y() + 6.0 + row as f32 * lh;
        let baseline = y + lh * 0.72;
        if line_idx == cur_line {
            // Rounded current-line wash, inset from the
            // gutter hairline; accent tick in the gutter.
            p.rounded_rect(
                Rect::new(
                    gutter_w + 4.0,
                    y + 1.0,
                    area.width() - gutter_w - 8.0,
                    lh - 2.0,
                ),
                6.0,
                if ctx.high_contrast {
                    t.surface_selected
                } else {
                    design.current_line
                },
            );
            if first_seg {
                p.rounded_rect(
                    Rect::new(2.0, y + 4.0, 3.0, lh - 8.0),
                    1.5,
                    ctx.accent_mark(),
                );
            }
        }
        // Line number (first wrapped segment only).
        if first_seg {
            let num = format!("{}", line_idx + 1);
            let nw = mono.width(&num, app.font_size - 1.5);
            mono.draw(
                p,
                &num,
                gutter_w - 12.0 - nw,
                baseline,
                app.font_size - 1.5,
                if line_idx == cur_line {
                    pal.accent_ink
                } else {
                    t.text_faint
                },
            );
        }
        // Fold chevron in the gutter for foldable lines.
        if first_seg && folds.iter().any(|f| f.start_line == line_idx) {
            // ASCII chevrons: the UI font has no ▸/▾ glyphs
            // (they rendered as tofu boxes in screenshot QA).
            let chevron = if doc.folds.is_collapsed(line_idx) {
                ">"
            } else {
                "v"
            };
            ui_text.draw(p, chevron, 4.0, baseline, 11.0, t.text_faint);
        }
        let (ls, le) = doc.line_range(line_idx);
        let line = &doc.text[ls..le];
        let seg_vcol = if app.wrap {
            visual_col(line, seg_start)
        } else {
            doc.scroll_col
        };
        let x0 = gutter_w + 14.0 - seg_vcol as f32 * char_w;
        if app.wrap {
            // Clip this row's text/highlights to its segment so
            // the rest of the logical line does not paint over
            // neighbouring rows.
            p.push_clip(Rect::new(gutter_w, y, area.width() - gutter_w, lh));
        }

        // Find-match highlights.
        for &(ms, me) in matches.iter() {
            if me <= ls || ms >= le {
                continue;
            }
            let a = doc.line_col(ms.max(ls)).1;
            let b = doc.line_col(me.min(le)).1;
            let x = x0 + visual_col(line, a) as f32 * char_w;
            let mw = (visual_col(line, b) - visual_col(line, a)) as f32 * char_w;
            let current = ms == sel_a && me == sel_b;
            p.rounded_rect(
                Rect::new(x - 1.0, y + 2.0, mw + 2.0, lh - 4.0),
                3.0,
                if current {
                    design.match_current
                } else {
                    design.match_wash
                },
            );
        }
        // Selection (the current find match already highlights itself).
        let sel_is_match = matches.iter().any(|&(ms, me)| ms == sel_a && me == sel_b);
        if !sel_is_match && sel_b > ls && sel_a < le {
            let a = doc.line_col(sel_a.max(ls)).1;
            let b = if sel_b > le {
                line.chars().count() + 1
            } else {
                doc.line_col(sel_b).1
            };
            let x = x0 + visual_col(line, a) as f32 * char_w;
            let sw = (visual_col(line, b.min(line.chars().count())) - visual_col(line, a)) as f32
                * char_w
                + if sel_b > le { char_w * 0.6 } else { 0.0 };
            p.rounded_rect(
                Rect::new(x, y + 1.0, sw.max(2.0), lh - 2.0),
                3.0,
                t.surface_selected,
            );
        }

        // Extra multi-cursor selections (primary drawn above).
        if doc.multi.is_multi() {
            for (i, sel) in doc.multi.selections().iter().enumerate() {
                if i == doc.multi.primary_index() {
                    continue;
                }
                let (sa, sb) = sel.range();
                if sb > ls && sa < le {
                    let a = doc.line_col(sa.max(ls)).1;
                    let b = doc.line_col(sb.min(le)).1;
                    let x = x0 + visual_col(line, a) as f32 * char_w;
                    let sw = (visual_col(line, b) - visual_col(line, a)) as f32 * char_w;
                    p.rounded_rect(
                        Rect::new(x, y + 1.0, sw.max(2.0), lh - 2.0),
                        3.0,
                        t.surface_selected.with_alpha(170),
                    );
                }
            }
        }
        // Syntax spans over plain text.
        let expanded = expand_tabs(line);
        // Map byte offset in line -> visual col, for span x positions.
        let vcol_of_byte = |byte: usize| -> usize {
            visual_col(line, line[..byte.min(line.len())].chars().count())
        };
        let mut plain_from = 0usize; // visual col
        let total_v = expanded.chars().count();
        let seg_end_vcol = if app.wrap {
            visual_col(line, seg_end.min(line.chars().count()))
        } else {
            usize::MAX
        };
        let draw_run = |p: &mut Painter, from_v: usize, to_v: usize, color: Color| {
            // In wrap mode draw only this row's segment slice,
            // starting exactly at the text margin: drawing the
            // whole line offset by the segment start drifts
            // because glyph advances are not exactly char_w.
            let (from_v, to_v) = if app.wrap {
                (from_v.max(seg_vcol), to_v.min(seg_end_vcol))
            } else {
                (from_v, to_v)
            };
            if to_v <= from_v {
                return;
            }
            let s: String = expanded.chars().skip(from_v).take(to_v - from_v).collect();
            if s.trim().is_empty() {
                return;
            }
            mono.draw(
                p,
                &s,
                x0 + from_v as f32 * char_w,
                baseline,
                app.font_size,
                color,
            );
        };
        if let Some(line_spans) = spans.get(line_idx) {
            for span in line_spans {
                let sv = vcol_of_byte(span.start);
                let ev = vcol_of_byte(span.end);
                draw_run(p, plain_from, sv, t.text);
                draw_run(p, sv, ev, token_color(span.kind, &design));
                plain_from = ev;
            }
        }
        draw_run(p, plain_from, total_v, t.text);
        // LSP semantic tokens over the lexical highlighting,
        // only when they were computed for this exact text
        // (uri + hash key): stale tokens never paint.
        if semantic_current {
            for token in app
                .lsp_semantic
                .iter()
                .filter(|token| token.line as usize == line_idx)
            {
                // UTF-16 col/len -> byte range in this line.
                let mut units = 0u32;
                let mut start_byte = None;
                let mut end_byte = None;
                for (i, ch) in line.char_indices() {
                    if units == token.col {
                        start_byte = Some(i);
                    }
                    if units == token.col.saturating_add(token.len) {
                        end_byte = Some(i);
                        break;
                    }
                    units += ch.len_utf16() as u32;
                    if units > token.col.saturating_add(token.len) {
                        break;
                    }
                }
                if end_byte.is_none() && units == token.col.saturating_add(token.len) {
                    end_byte = Some(line.len());
                }
                if let (Some(a), Some(b)) = (start_byte, end_byte) {
                    if a < b {
                        draw_run(
                            p,
                            vcol_of_byte(a),
                            vcol_of_byte(b),
                            semantic_color(token.type_name(), &design),
                        );
                    }
                }
            }
        }

        // Matching-bracket boxes.
        if let Some((probe, other)) = bracket_pair {
            for off in [probe, other] {
                let (l, c) = doc.line_col(off);
                if l == line_idx
                    && (!app.wrap || (c >= seg_start && c < seg_end.max(seg_start + 1)))
                {
                    let bx = x0 + visual_col(line, c) as f32 * char_w;
                    p.border(
                        Rect::new(bx - 1.0, y + 1.0, char_w + 2.0, lh - 2.0),
                        3.0,
                        1.2,
                        ctx.teal_mark().with_alpha(200),
                    );
                }
            }
        }
        // Caret (on the wrapped segment that contains it).
        let caret_here = !app.wrap
            || (cur_col >= seg_start
                && (cur_col < seg_end
                    || (cur_col == seg_end
                        && (seg_end >= line.chars().count() || caret_upstream(app)))));
        if line_idx == cur_line && caret_here && blink_on && app.focus == Focus::Editor {
            let cx = x0 + visual_col(line, cur_col) as f32 * char_w;
            p.rounded_rect(
                Rect::new(cx, y + 2.0, 2.0, lh - 4.0),
                1.0,
                ctx.accent_mark(),
            );
        }
        // Extra multi-cursor carets.
        if blink_on && app.focus == Focus::Editor && doc.multi.is_multi() {
            for (i, sel) in doc.multi.selections().iter().enumerate() {
                if i == doc.multi.primary_index() {
                    continue;
                }
                let (l, c) = doc.line_col(sel.head);
                if l == line_idx
                    && (!app.wrap
                        || (c >= seg_start && (c < seg_end || seg_end >= line.chars().count())))
                {
                    let cx = x0 + visual_col(line, c) as f32 * char_w;
                    p.rounded_rect(
                        Rect::new(cx, y + 2.0, 2.0, lh - 4.0),
                        1.0,
                        ctx.accent_mark(),
                    );
                }
            }
        }
        // LSP diagnostic squiggle + gutter dot (worst severity).
        let mut worst: Option<LspSeverity> = None;
        for &(ds, de, severity) in &diag_spans {
            if de <= ls || ds >= le {
                continue;
            }
            worst = Some(match worst {
                None => severity,
                Some(w) => w.min(severity),
            });
            let a = doc.line_col(ds.max(ls)).1;
            let b = doc.line_col(de.min(le)).1;
            let x = x0 + visual_col(line, a) as f32 * char_w;
            let width = ((visual_col(line, b) - visual_col(line, a)) as f32 * char_w).max(char_w);
            let color = severity_color(severity, &design);
            let base_y = baseline + 3.5;
            let mut sx = x;
            let mut up = true;
            while sx < x + width {
                let nx = (sx + 4.0).min(x + width);
                let y1 = if up { base_y } else { base_y - 2.5 };
                let y2 = if up { base_y - 2.5 } else { base_y };
                p.line(Point::new(sx, y1), Point::new(nx, y2), 1.4, color);
                sx = nx;
                up = !up;
            }
        }
        if let Some(severity) = worst.filter(|_| first_seg) {
            p.circle(
                Point::new(19.0, baseline - 4.0),
                3.2,
                severity_color(severity, &design),
            );
        }
        // Folded-block placeholder chip.
        if let Some(hidden) = doc
            .folds
            .placeholder(&folds, line_idx)
            .filter(|_| first_seg)
        {
            let label = format!("+{hidden} lines");
            let chip_v = if app.wrap {
                total_v.min(seg_vcol + wrap_cols)
            } else {
                total_v
            };
            let lx = x0 + chip_v as f32 * char_w + 10.0;
            let lw = ui_text.width(&label, 11.5) + 14.0;
            p.rounded_rect(Rect::new(lx, y + 2.0, lw, lh - 4.0), 5.0, pal.accent_soft);
            p.border(
                Rect::new(lx, y + 2.0, lw, lh - 4.0),
                5.0,
                1.0,
                pal.accent_ink,
            );
            ui_text.draw(p, &label, lx + 7.0, baseline, 11.5, pal.accent_ink);
        }
        if app.wrap {
            p.pop_clip();
        }
    }
    p.pop_clip();

    // Empty-document ghost hints (real empty state: a fresh
    // untitled buffer, not a render-only overlay).
    if doc.text.is_empty() {
        chrome::draw_crab_mark(
            p,
            Rect::new(gutter_w + 28.0, area.y() + 18.0, LOGO_PX, LOGO_PX),
            ctx.accent_mark(),
        );
        let hints = [
            app.s("start_typing").to_string(),
            String::new(),
            format!(
                "Ctrl+O  {}        Ctrl+S  {}        Ctrl+N  {}",
                app.s("open"),
                app.s("save"),
                app.s("new_tab")
            ),
            format!(
                "Ctrl+F  {}        Ctrl+H  {}     Ctrl+/  {}",
                app.s("find"),
                app.s("replace"),
                app.s("comment")
            ),
            format!(
                "Ctrl+D  {}   Ctrl+W  {}",
                app.s("duplicate_line"),
                app.s("close_tab")
            ),
        ];
        for (i, hint) in hints.iter().enumerate() {
            mono.draw(
                p,
                hint.as_str(),
                gutter_w + 28.0,
                area.y() + 66.0 + i as f32 * (lh + 4.0),
                app.font_size,
                t.text_faint,
            );
        }
    }

    // Scrollbar.
    let total = doc.line_count();
    if total > visible {
        let track = Rect::new(
            area.right() - 10.0,
            area.y() + 4.0,
            6.0,
            area.height() - 8.0,
        );
        let thumb_h = (track.height() * visible as f32 / total as f32).max(28.0);
        let max_scroll = (total - visible).max(1) as f32;
        let thumb_y = track.y() + (track.height() - thumb_h) * (first as f32 / max_scroll).min(1.0);
        p.rounded_rect(track, 3.0, design.chip);
        p.rounded_rect(
            Rect::new(track.x(), thumb_y, 6.0, thumb_h),
            3.0,
            ctx.teal_mark().with_alpha(170),
        );
    }

    ContentFrame {
        area,
        gutter_w,
        char_w,
        visible,
        first,
        first_idx,
        cur_line,
        cur_col,
        vis_lines,
        sel_a,
        sel_b,
        matches,
    }
}
