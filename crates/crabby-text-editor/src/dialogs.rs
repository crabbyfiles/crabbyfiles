//! Dialogs and floating panels: find/replace card, open /
//! save-as path card, go-to-line, command palette, rename,
//! LSP Problems/references panels, hover card, completion
//! and code-action popups. Dialog surfaces stay opaque in
//! Glass; contents are clipped to the card radius. Hit
//! ids/geometry are unchanged from the pre-overhaul draw.

use super::*;

pub(crate) fn draw_find_card(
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
    let area = frame.area;
    let matches = &frame.matches;
    let (sel_a, sel_b) = (frame.sel_a, frame.sel_b);
    // ---- find / replace card
    if app.find_open {
        let (card, find_f, repl_f, buttons) = find_layout(area.right(), &app.lang);
        p.shadow(
            card,
            10.0,
            Point::new(0.0, 4.0),
            14.0,
            Color::BLACK.with_alpha(70),
        );
        p.rounded_rect(card, 10.0, t.surface);
        p.border(card, 10.0, 1.0, t.border);
        for (field, value, placeholder, focused) in [
            (
                find_f,
                &app.find_query,
                app.s("find"),
                app.focus == Focus::Find,
            ),
            (
                repl_f,
                &app.replace_text,
                app.s("replace_with"),
                app.focus == Focus::Replace,
            ),
        ] {
            if !modal {
                let (id, name) = if placeholder == app.s("find") {
                    ("find-field", app.s("find"))
                } else {
                    ("replace-field", app.s("replace_with"))
                };
                app.hits
                    .push_semantic(field, id, HitMeta::button(name).role(ui::Role::TextField));
            }
            p.rounded_rect(field, 6.0, t.content);
            p.border(
                field,
                6.0,
                if focused { 2.0 } else { 1.0 },
                if focused { t.accent } else { t.border },
            );
            if value.is_empty() {
                ui_text.draw(
                    p,
                    placeholder,
                    field.x() + 10.0,
                    field.center().y + 4.5,
                    13.0,
                    t.text_faint,
                );
            } else {
                let shown = ui_text.fit(value, 13.0, field.width() - 70.0);
                ui_text.draw(
                    p,
                    &shown,
                    field.x() + 10.0,
                    field.center().y + 4.5,
                    13.0,
                    t.text,
                );
                if focused && blink_on {
                    let cx = field.x() + 11.0 + ui_text.width(&shown, 13.0);
                    p.fill_rect(
                        Rect::new(cx, field.y() + 6.0, 1.6, field.height() - 12.0),
                        t.accent,
                    );
                }
            }
        }
        // Match count inside the find field, right-aligned.
        let count_label = if app.find_query.is_empty() {
            String::new()
        } else if matches.is_empty() {
            app.s("no_results").to_string()
        } else {
            let cur = matches.iter().position(|&(s, e)| s == sel_a && e == sel_b);
            match cur {
                Some(i) => format!("{} of {}", i + 1, matches.len()),
                None => format!("{} matches", matches.len()),
            }
        };
        if !count_label.is_empty() {
            let cw = ui_text.width(&count_label, 12.0);
            ui_text.draw(
                p,
                &count_label,
                find_f.right() - cw - 10.0,
                find_f.center().y + 4.0,
                12.0,
                if matches.is_empty() {
                    t.danger
                } else {
                    t.text_muted
                },
            );
        }
        for (rect, action, label) in buttons {
            if !modal {
                let (id, meta) = action_meta(action, app);
                app.hits
                    .push_semantic(rect, id, meta.group(app.s("find_and_replace")));
            }
            let toggled = (action == Action::ToggleCase && app.case_sensitive)
                || (action == Action::ToggleWord && app.whole_word)
                || (action == Action::ToggleRegex && app.regex_find);
            let hovered = rect.contains(app.hover);
            let fill = if toggled {
                t.surface_selected
            } else if hovered {
                t.control_hover
            } else {
                t.control
            };
            p.rounded_rect(rect, 6.0, fill);
            p.border(rect, 6.0, 1.0, if toggled { t.accent } else { t.border });
            let lw = ui_text.width(label, 12.5);
            ui_text.draw(
                p,
                label,
                rect.center().x - lw / 2.0,
                rect.center().y + 4.5,
                12.5,
                t.text,
            );
        }
        if !modal {
            let (id, meta) = action_meta(Action::CloseFind, app);
            app.hits.push_semantic(
                Rect::new(card.right() - 28.0, card.y(), 24.0, 24.0),
                id,
                meta.group(app.s("find_and_replace")),
            );
        }
        ui_text.draw(
            p,
            "×",
            card.right() - 20.0,
            card.y() + 2.0,
            1.0,
            t.text_faint,
        );
    }
}

pub(crate) fn draw_path_card(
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
    // ---- path card (open / save as)
    if let Some(mode) = app.path_mode {
        let (card, field) = path_layout(w);
        p.shadow(
            card,
            10.0,
            Point::new(0.0, 4.0),
            14.0,
            Color::BLACK.with_alpha(70),
        );
        p.rounded_rect(card, 10.0, t.surface);
        p.border(card, 10.0, 1.0, t.border);
        let label = match mode {
            PathMode::Open => app.s("open_file_card"),
            PathMode::SaveAs => app.s("save_as_card"),
        };
        ui_text.draw(
            p,
            label,
            card.x() + 14.0,
            card.y() + 22.0,
            12.5,
            t.text_muted,
        );
        app.hits.push_semantic(
            field,
            "path-field",
            HitMeta::button(match mode {
                PathMode::Open => app.s("open_file_path"),
                PathMode::SaveAs => app.s("save_as_path"),
            })
            .role(ui::Role::TextField),
        );
        p.rounded_rect(field, 6.0, t.content);
        p.border(field, 6.0, 2.0, t.accent);
        let shown = ui_text.fit(&app.path_text, 13.5, field.width() - 24.0);
        ui_text.draw(
            p,
            &shown,
            field.x() + 10.0,
            field.center().y + 4.5,
            13.5,
            t.text,
        );
        if blink_on {
            let cx = field.x() + 11.0 + ui_text.width(&shown, 13.5);
            p.fill_rect(
                Rect::new(cx, field.y() + 6.0, 1.6, field.height() - 12.0),
                t.accent,
            );
        }
    }
}

pub(crate) fn draw_goto_card(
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
    let doc = app.editor.doc();
    // ---- go-to-line card
    if app.goto_open {
        let cw = 380.0f32.min(w - 24.0);
        let card = Rect::new((w - cw) / 2.0, tab_h() + tool_h() + 14.0, cw, 76.0);
        let field = Rect::new(card.x() + 14.0, card.y() + 32.0, cw - 28.0, 32.0);
        p.shadow(
            card,
            10.0,
            Point::new(0.0, 4.0),
            14.0,
            Color::BLACK.with_alpha(70),
        );
        p.rounded_rect(card, 10.0, t.dialog_surface());
        p.border(card, 10.0, 1.0, t.border);
        ui_text.draw(
            p,
            &app.s("goto_card")
                .replacen("{}", &doc.line_count().to_string(), 1),
            card.x() + 14.0,
            card.y() + 22.0,
            12.5,
            t.text_muted,
        );
        app.hits.push_semantic(
            field,
            "goto-field",
            HitMeta::button(app.s("goto_line")).role(ui::Role::TextField),
        );
        p.rounded_rect(field, 6.0, t.content);
        p.border(field, 6.0, 2.0, t.accent);
        ui_text.draw(
            p,
            &app.goto_text,
            field.x() + 10.0,
            field.center().y + 4.5,
            13.5,
            t.text,
        );
        if blink_on {
            let cx = field.x() + 11.0 + ui_text.width(&app.goto_text, 13.5);
            p.fill_rect(
                Rect::new(cx, field.y() + 6.0, 1.6, field.height() - 12.0),
                t.accent,
            );
        }
    }
}

pub(crate) fn draw_palette(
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
    // ---- command palette (Ctrl+Shift+P, modal)
    if app.focus == Focus::Palette {
        let matches = palette_matches(&app.palette_query, &app.lang);
        let shown = matches.len().min(10);
        let cw = 560.0f32.min(w - 24.0);
        let card = Rect::new(
            (w - cw) / 2.0,
            tab_h() + tool_h() + 14.0,
            cw,
            54.0 + shown.max(1) as f32 * 30.0 + 10.0,
        );
        p.shadow(
            card,
            10.0,
            Point::new(0.0, 4.0),
            14.0,
            Color::BLACK.with_alpha(70),
        );
        p.rounded_rect(card, 10.0, t.dialog_surface());
        p.border(card, 10.0, 1.0, t.border);
        let field = Rect::new(card.x() + 14.0, card.y() + 12.0, cw - 28.0, 32.0);
        app.hits.push_semantic(
            field,
            "palette-field",
            HitMeta::button(app.s("command_palette")).role(ui::Role::TextField),
        );
        p.rounded_rect(field, 6.0, t.content);
        p.border(field, 6.0, 2.0, t.accent);
        if app.palette_query.is_empty() {
            ui_text.draw(
                p,
                app.s("type_command"),
                field.x() + 10.0,
                field.center().y + 4.5,
                13.5,
                t.text_faint,
            );
        } else {
            ui_text.draw(
                p,
                &app.palette_query,
                field.x() + 10.0,
                field.center().y + 4.5,
                13.5,
                t.text,
            );
        }
        if blink_on {
            let cx = field.x() + 11.0 + ui_text.width(&app.palette_query, 13.5);
            p.fill_rect(
                Rect::new(cx, field.y() + 6.0, 1.6, field.height() - 12.0),
                t.accent,
            );
        }
        if matches.is_empty() {
            ui_text.draw(
                p,
                app.s("no_matching_command"),
                card.x() + 14.0,
                card.y() + 54.0 + 20.0,
                13.0,
                t.text_muted,
            );
        }
        // Keep the selected row in the shown window.
        let start = app
            .palette_selected
            .saturating_sub(shown.saturating_sub(1))
            .min(matches.len().saturating_sub(shown));
        for (row, &idx) in matches.iter().skip(start).take(shown).enumerate() {
            let (_, key, hint) = COMMANDS[idx];
            let name = app.s(key);
            let hint_owned;
            let hint = if let Some(hk) = hint.strip_prefix('@') {
                hint_owned = app.s(hk).to_string();
                hint_owned.as_str()
            } else {
                hint
            };
            let rect = Rect::new(
                card.x() + 8.0,
                card.y() + 52.0 + row as f32 * 30.0,
                cw - 16.0,
                28.0,
            );
            app.hits.push_semantic(
                rect,
                &format!("palette:{idx}"),
                HitMeta::button(name).group(app.s("command_palette")),
            );
            if start + row == app.palette_selected {
                p.rounded_rect(rect, 6.0, t.surface_selected);
            }
            ui_text.draw(
                p,
                name,
                rect.x() + 10.0,
                rect.center().y + 4.5,
                13.0,
                t.text,
            );
            if !hint.is_empty() {
                let hw = ui_text.width(hint, 11.5);
                ui_text.draw(
                    p,
                    hint,
                    rect.right() - hw - 10.0,
                    rect.center().y + 4.0,
                    11.5,
                    t.text_faint,
                );
            }
        }
    }
}

pub(crate) fn draw_rename_card(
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
    // ---- rename card (F2, modal like go-to)
    if let Some(prompt) = &app.rename {
        let cw = 440.0f32.min(w - 24.0);
        let card = Rect::new((w - cw) / 2.0, tab_h() + tool_h() + 14.0, cw, 96.0);
        let field = Rect::new(card.x() + 14.0, card.y() + 32.0, cw - 28.0, 32.0);
        p.shadow(
            card,
            10.0,
            Point::new(0.0, 4.0),
            14.0,
            Color::BLACK.with_alpha(70),
        );
        p.rounded_rect(card, 10.0, t.dialog_surface());
        p.border(card, 10.0, 1.0, t.border);
        ui_text.draw(
            p,
            &ui_text.fit(
                &app.s("rename_card").replacen("{}", &prompt.old, 1),
                12.5,
                cw - 28.0,
            ),
            card.x() + 14.0,
            card.y() + 22.0,
            12.5,
            t.text_muted,
        );
        app.hits.push_semantic(
            field,
            "rename-field",
            HitMeta::button(app.s("new_name_for").replacen("{}", &prompt.old, 1))
                .role(ui::Role::TextField),
        );
        p.rounded_rect(field, 6.0, t.content);
        p.border(field, 6.0, 2.0, t.accent);
        let shown = ui_text.fit(&app.rename_text, 13.5, field.width() - 24.0);
        ui_text.draw(
            p,
            &shown,
            field.x() + 10.0,
            field.center().y + 4.5,
            13.5,
            t.text,
        );
        if blink_on {
            let cx = field.x() + 11.0 + ui_text.width(&shown, 13.5);
            p.fill_rect(
                Rect::new(cx, field.y() + 6.0, 1.6, field.height() - 12.0),
                t.accent,
            );
        }
        ui_text.draw(
            p,
            app.s("rename_unsaved_note"),
            card.x() + 14.0,
            card.y() + 84.0,
            11.5,
            t.text_faint,
        );
    }
}

pub(crate) fn draw_problems_panel(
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
    let doc = app.editor.doc();
    // ---- LSP Problems panel
    if !app.lsp_diags.is_empty() {
        let panel = Rect::new(
            0.0,
            h - status_h() - refs_h(app) - problems_h(app),
            w,
            problems_h(app),
        );
        p.fill_rect(panel, t.surface);
        p.fill_rect(Rect::new(0.0, panel.y(), w, 1.0), t.border);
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
        ui_text.draw(
            p,
            &format!(
                "{}  {}  \u{b7}  {errors} {}  \u{b7}  {warnings} {}{}",
                app.s("problems"),
                app.lsp_diags.len(),
                app.s("errors"),
                app.s("warnings"),
                app.lsp_label
                    .as_ref()
                    .map(|label| format!("  \u{b7}  {label}"))
                    .unwrap_or_default()
            ),
            14.0,
            panel.y() + 21.0,
            12.0,
            t.text_muted,
        );
        for (i, diag) in app.lsp_diags.iter().take(4).enumerate() {
            let y = panel.y() + 36.0 + i as f32 * 24.0;
            let color = severity_color(diag.severity, &design);
            p.circle(Point::new(20.0, y + 8.0), 4.0, color);
            ui_text.draw(p, diag.severity.label(), 32.0, y + 12.0, 12.0, color);
            let where_label = format!(
                "{}:{}:{}",
                doc.title(),
                diag.range.start.line + 1,
                diag.range.start.character + 1
            );
            let ww = ui_text.width(&where_label, 11.5);
            let source = diag
                .source
                .as_ref()
                .map(|src| {
                    format!(
                        " [{src}{}]",
                        diag.code
                            .as_ref()
                            .map(|c| format!(" {c}"))
                            .unwrap_or_default()
                    )
                })
                .unwrap_or_default();
            let message = ui_text.fit(
                &format!("{}{source}", diag.message.replace('\n', " ")),
                12.5,
                (w - 130.0 - ww).max(80.0),
            );
            ui_text.draw(p, &message, 104.0, y + 12.0, 12.5, t.text);
            ui_text.draw(p, &where_label, w - ww - 14.0, y + 12.0, 11.5, t.text_faint);
        }
        if app.lsp_diags.len() > 4 {
            let more =
                app.s("more_count")
                    .replacen("{}", &(app.lsp_diags.len() - 4).to_string(), 1);
            let mw = ui_text.width(&more, 11.5);
            ui_text.draw(
                p,
                &more,
                w - mw - 14.0,
                panel.y() + 21.0,
                11.5,
                t.text_faint,
            );
        }
    }
}

pub(crate) fn draw_refs_panel(
    app: &mut TextEditorState,
    ui_text: &Text,
    mono: &Text,
    p: &mut Painter,
    ctx: &DrawCtx,
) {
    let design = &ctx.design;
    let pal = &ctx.pal;
    let t = ctx.theme;
    let (w, h, blink_on, modal) = (ctx.w, ctx.h, ctx.blink_on, ctx.modal);
    let _ = (design, pal, t, w, h, blink_on, modal);
    // ---- LSP references panel (Shift+F12)
    if let Some(panel_rect) = refs_panel_rect(app, w, h) {
        let panel = app.lsp_refs.as_ref().expect("rect implies panel");
        p.fill_rect(panel_rect, t.surface);
        p.fill_rect(Rect::new(0.0, panel_rect.y(), w, 1.0), t.border);
        let files = {
            let mut uris: Vec<&str> = panel.rows.iter().map(|r| r.location.uri.as_str()).collect();
            uris.dedup();
            uris.len()
        };
        ui_text.draw(
            p,
            &ui_text.fit(
                &format!(
                    "{}  {}  \u{b7}  '{}'  \u{b7}  {files} {}{}  \u{b7}  {}{}",
                    app.s("references_title"),
                    panel.rows.len(),
                    panel.symbol,
                    app.s("files_word"),
                    if panel.truncated {
                        app.s("truncated_more")
                    } else {
                        ""
                    },
                    app.s("refs_hint"),
                    app.lsp_label
                        .as_ref()
                        .map(|label| format!("  \u{b7}  {label}"))
                        .unwrap_or_default()
                ),
                12.0,
                w - 28.0,
            ),
            14.0,
            panel_rect.y() + 21.0,
            12.0,
            t.text_muted,
        );
        let start = refs_window_start(panel);
        for (vi, row) in panel
            .rows
            .iter()
            .skip(start)
            .take(REFS_VISIBLE_ROWS)
            .enumerate()
        {
            let idx = start + vi;
            let rect = Rect::new(
                8.0,
                panel_rect.y() + REFS_HEAD_H + vi as f32 * REFS_ROW_H,
                w - 16.0,
                REFS_ROW_H - 2.0,
            );
            if !modal {
                app.hits.push_semantic(
                    rect,
                    format!("refs:{idx}"),
                    HitMeta::button(
                        app.s("reference_of")
                            .replacen("{}", &(idx + 1).to_string(), 1)
                            .replacen("{}", &panel.rows.len().to_string(), 1)
                            .replacen("{}", &row.file_label, 1)
                            .replacen("{}", &(row.location.range.start.line + 1).to_string(), 1)
                            .replacen("{}", &row.preview, 1),
                    )
                    .role(ui::Role::ListItem)
                    .selected(idx == panel.selected)
                    .group(app.s("references")),
                );
            }
            if idx == panel.selected {
                p.rounded_rect(rect, 6.0, t.surface_selected);
                p.fill_rect(
                    Rect::new(rect.x(), rect.y() + 4.0, 3.0, rect.height() - 8.0),
                    hex(0xf06423),
                );
            } else if rect.contains(app.hover) {
                p.rounded_rect(rect, 6.0, t.control_hover);
            }
            let where_label = format!(
                "{}:{}:{}",
                row.file_label,
                row.location.range.start.line + 1,
                row.location.range.start.character + 1
            );
            let where_shown = ui_text.fit(&where_label, 12.0, 250.0);
            ui_text.draw(
                p,
                &where_shown,
                rect.x() + 12.0,
                rect.center().y + 4.5,
                12.0,
                if idx == panel.selected {
                    t.text
                } else {
                    t.text_muted
                },
            );
            let preview_x = rect.x() + 274.0;
            if preview_x < rect.right() - 40.0 {
                let preview = mono.fit(&row.preview, 12.0, rect.right() - preview_x - 12.0);
                mono.draw(
                    p,
                    &preview,
                    preview_x,
                    rect.center().y + 4.5,
                    12.0,
                    t.text_faint,
                );
            }
        }
        if panel.rows.len() > REFS_VISIBLE_ROWS {
            let more = format!(
                "{}-{} of {}",
                start + 1,
                (start + REFS_VISIBLE_ROWS).min(panel.rows.len()),
                panel.rows.len()
            );
            let mw = ui_text.width(&more, 11.5);
            ui_text.draw(
                p,
                &more,
                w - mw - 14.0,
                panel_rect.y() + 21.0,
                11.5,
                t.text_faint,
            );
        }
    }
}

pub(crate) fn draw_hover_card(
    app: &mut TextEditorState,
    ui_text: &Text,
    mono: &Text,
    p: &mut Painter,
    ctx: &DrawCtx,
) {
    let design = &ctx.design;
    let pal = &ctx.pal;
    let t = ctx.theme;
    let (w, h, blink_on, modal) = (ctx.w, ctx.h, ctx.blink_on, ctx.modal);
    let _ = (design, pal, t, w, h, blink_on, modal);
    // ---- LSP hover card
    if let Some(hover) = &app.lsp_hover {
        let lines: Vec<&str> = hover.lines().take(8).collect();
        let cw = 580.0f32.min(w - 24.0);
        let card = Rect::new(
            (w - cw) / 2.0,
            tab_h() + tool_h() + 14.0,
            cw,
            34.0 + lines.len().max(1) as f32 * 19.0,
        );
        p.shadow(
            card,
            10.0,
            Point::new(0.0, 4.0),
            14.0,
            Color::BLACK.with_alpha(70),
        );
        p.rounded_rect(card, 10.0, t.dialog_surface());
        p.border(card, 10.0, 1.0, t.border);
        ui_text.draw(
            p,
            app.s("hover_dismiss"),
            card.x() + 14.0,
            card.y() + 20.0,
            11.0,
            t.text_muted,
        );
        for (i, line) in lines.iter().enumerate() {
            let shown = mono.fit(line, 12.5, cw - 28.0);
            mono.draw(
                p,
                &shown,
                card.x() + 14.0,
                card.y() + 42.0 + i as f32 * 19.0,
                12.5,
                t.text,
            );
        }
    }
}

pub(crate) fn draw_completion_popup(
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
    let area = frame.area;
    let (gutter_w, char_w) = (frame.gutter_w, frame.char_w);
    let (cur_line, cur_col, first_idx) = (frame.cur_line, frame.cur_col, frame.first_idx);
    let vis_lines = &frame.vis_lines;
    let lh = app.line_height();
    // ---- LSP completion popup (anchored under the caret)
    if let Some((items, selected)) = &app.lsp_completion {
        let shown = items.len().min(8);
        let start = selected
            .saturating_sub(shown.saturating_sub(1))
            .min(items.len() - shown);
        let cw = 440.0f32.min(w - 24.0);
        let caret_row = vis_lines
            .iter()
            .position(|&l| l == cur_line)
            .map(|idx| idx.saturating_sub(first_idx))
            .unwrap_or(0);
        let line_text = doc.line_text(cur_line);
        let caret_x = gutter_w + 14.0 + visual_col(line_text, cur_col) as f32 * char_w;
        let popup = Rect::new(
            caret_x.min((w - cw - 12.0).max(12.0)),
            (area.y() + 6.0 + (caret_row + 1) as f32 * lh)
                .min(h - status_h() - shown as f32 * 26.0 - 16.0),
            cw,
            shown as f32 * 26.0 + 8.0,
        );
        p.shadow(
            popup,
            10.0,
            Point::new(0.0, 4.0),
            14.0,
            Color::BLACK.with_alpha(70),
        );
        p.rounded_rect(popup, 10.0, t.dialog_surface());
        p.border(popup, 10.0, 1.0, t.border);
        for (vi, item) in items.iter().skip(start).take(shown).enumerate() {
            let idx = start + vi;
            let row = Rect::new(
                popup.x() + 5.0,
                popup.y() + 4.0 + vi as f32 * 26.0,
                cw - 10.0,
                24.0,
            );
            if idx == *selected {
                p.rounded_rect(row, 6.0, t.surface_selected);
            }
            let label = ui_text.fit(&item.label, 12.5, cw * 0.55);
            ui_text.draw(p, &label, row.x() + 9.0, row.center().y + 4.5, 12.5, t.text);
            if let Some(detail) = &item.detail {
                let detail = ui_text.fit(detail, 11.5, cw * 0.38);
                let dw = ui_text.width(&detail, 11.5);
                ui_text.draw(
                    p,
                    &detail,
                    row.right() - dw - 9.0,
                    row.center().y + 4.0,
                    11.5,
                    t.text_faint,
                );
            }
        }
    }
}

pub(crate) fn draw_actions_popup(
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
    let area = frame.area;
    let (gutter_w, char_w) = (frame.gutter_w, frame.char_w);
    let (cur_line, cur_col, first_idx) = (frame.cur_line, frame.cur_col, frame.first_idx);
    let vis_lines = &frame.vis_lines;
    let lh = app.line_height();
    // ---- LSP code-action popup (anchored under the caret)
    if let Some((items, selected)) = &app.lsp_actions {
        let shown = items.len().min(8);
        let start = selected
            .saturating_sub(shown.saturating_sub(1))
            .min(items.len() - shown);
        let cw = 520.0f32.min(w - 24.0);
        let caret_row = vis_lines
            .iter()
            .position(|&l| l == cur_line)
            .map(|idx| idx.saturating_sub(first_idx))
            .unwrap_or(0);
        let line_text = doc.line_text(cur_line);
        let caret_x = gutter_w + 14.0 + visual_col(line_text, cur_col) as f32 * char_w;
        let popup = Rect::new(
            caret_x.min((w - cw - 12.0).max(12.0)),
            (area.y() + 6.0 + (caret_row + 1) as f32 * lh)
                .min(h - status_h() - shown as f32 * 26.0 - 16.0),
            cw,
            shown as f32 * 26.0 + 8.0,
        );
        p.shadow(
            popup,
            10.0,
            Point::new(0.0, 4.0),
            14.0,
            Color::BLACK.with_alpha(70),
        );
        p.rounded_rect(popup, 10.0, t.dialog_surface());
        p.border(popup, 10.0, 1.0, t.border);
        for (vi, item) in items.iter().skip(start).take(shown).enumerate() {
            let idx = start + vi;
            let row = Rect::new(
                popup.x() + 5.0,
                popup.y() + 4.0 + vi as f32 * 26.0,
                cw - 10.0,
                24.0,
            );
            if idx == *selected {
                p.rounded_rect(row, 6.0, t.surface_selected);
            }
            let disabled = item.disabled_reason.is_some();
            let label = ui_text.fit(&item.title, 12.5, cw * 0.68);
            ui_text.draw(
                p,
                &label,
                row.x() + 9.0,
                row.center().y + 4.5,
                12.5,
                if disabled { t.text_faint } else { t.text },
            );
            let detail = match (&item.disabled_reason, &item.kind) {
                (Some(reason), _) => reason.clone(),
                (None, Some(kind)) if !kind.is_empty() => kind.clone(),
                _ => String::new(),
            };
            if !detail.is_empty() {
                let detail = ui_text.fit(&detail, 11.5, cw * 0.26);
                let dw = ui_text.width(&detail, 11.5);
                ui_text.draw(
                    p,
                    &detail,
                    row.right() - dw - 9.0,
                    row.center().y + 4.0,
                    11.5,
                    t.text_faint,
                );
            }
        }
    }
}
