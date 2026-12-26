//! Dialogs: find card, rename card and the settings panel
//! — floating opaque cards (Glass rule) with clipped
//! contents, inset fields and the unified button language.
//! Hit ids/geometry are the pre-overhaul cards shifted
//! below the command pill; only the surfaces moved.

use super::*;
use crate::chrome::{begin_dialog, draw_field, end_dialog, small_button};

pub(crate) fn draw_find_card(app: &mut TerminalState, text: &Text, p: &mut Painter, ctx: &DrawCtx) {
    let design = &ctx.design;
    let w = ctx.w;
    if !app.find_open {
        return;
    }
    // Find card (Windows Terminal style, top-right).
    let (card, case_btn, word_btn, regex_btn, prev, next, close) = find_layout(w);
    begin_dialog(p, card, ctx);
    let field = Rect::new(
        card.x() + 10.0,
        card.y() + 8.0,
        case_btn.x() - card.x() - 18.0,
        32.0,
    );
    draw_field(p, field, ctx, true);
    let shown = if app.find_query.is_empty() {
        tr(app.locale, "find_placeholder").to_string()
    } else {
        text.fit(&app.find_query, 13.5, field.width() - 92.0)
    };
    text.draw(
        p,
        &shown,
        field.x() + 10.0,
        field.center().y + 4.5,
        13.5,
        if app.find_query.is_empty() {
            design.faint
        } else {
            design.ink
        },
    );
    if app.blink_on {
        let cx = field.x() + 11.0 + text.width(&shown, 13.5);
        if cx < field.right() - 86.0 {
            p.fill_rect(
                Rect::new(cx, field.y() + 6.0, 1.6, field.height() - 12.0),
                design.accent_fill,
            );
        }
    }
    let count = if let Some(error) = &app.find_error {
        // Pattern error, not "no results": say what is
        // wrong with the regex (engine diagnostic).
        text.fit(
            &trf(app.locale, "invalid_regex", &[("error", error)]),
            12.0,
            field.width() - 120.0,
        )
    } else if app.find_query.is_empty() || (!app.find_regex && app.find_query.trim().is_empty()) {
        String::new()
    } else if app.find_matches.is_empty() {
        tr(app.locale, "no_results").to_string()
    } else {
        trf(
            app.locale,
            "match_of",
            &[
                (
                    "current",
                    &app.find_current.map(|i| i + 1).unwrap_or(0).to_string(),
                ),
                ("total", &app.find_matches.len().to_string()),
            ],
        )
    };
    let cw2 = text.width(&count, 12.0);
    text.draw(
        p,
        &count,
        field.right() - cw2 - 10.0,
        field.center().y + 4.0,
        12.0,
        design.muted,
    );
    app.hits.push_semantic(
        field,
        "find-query",
        HitMeta::button(if app.find_query.is_empty() {
            tr(app.locale, "find_placeholder").to_string()
        } else {
            trf(
                app.locale,
                "find_query_label",
                &[("query", &app.find_query)],
            )
        })
        .role(Role::TextField)
        .access_key('f')
        .shortcut("Ctrl+Shift+F"),
    );
    for (r, id, name_key) in [
        (prev, "find-prev", "prev_match"),
        (next, "find-next", "next_match"),
        (close, "find-close", "close_find"),
    ] {
        app.hits
            .push_semantic(r, id, HitMeta::button(tr(app.locale, name_key)));
    }
    app.hits.push_semantic(
        case_btn,
        "find-case",
        HitMeta::button(trf(
            app.locale,
            "find_case",
            &[("mode", app.find_case.label())],
        ))
        .role(Role::ToggleButton)
        .checked(app.find_case == CaseMode::Sensitive)
        .shortcut("Alt+C"),
    );
    app.hits.push_semantic(
        word_btn,
        "find-word",
        HitMeta::button(tr(app.locale, "whole_word"))
            .role(Role::ToggleButton)
            .checked(app.find_whole_word)
            .shortcut("Alt+W"),
    );
    app.hits.push_semantic(
        regex_btn,
        "find-regex",
        HitMeta::button(tr(app.locale, "find_regex"))
            .role(Role::ToggleButton)
            .checked(app.find_regex)
            .shortcut("Alt+R"),
    );
    // Toggle buttons: accent fill when active (sensitive
    // case / whole word); smart case shows muted Aa.
    for (r, label, active) in [
        (case_btn, "Aa", app.find_case == CaseMode::Sensitive),
        (word_btn, "W", app.find_whole_word),
        (regex_btn, ".*", app.find_regex),
    ] {
        if active {
            p.rounded_rect(r, design.radius_control, design.accent_fill);
        } else if r.contains(app.hover) {
            p.rounded_rect(r, design.radius_control, design.hover);
        }
        let size = if label == "Aa" { 12.0 } else { 13.0 };
        let tw = text.width(label, size);
        text.draw(
            p,
            label,
            r.center().x - tw / 2.0,
            r.center().y + 4.5,
            size,
            if active {
                design.on_accent
            } else if label == "Aa" && app.find_case == CaseMode::Insensitive {
                design.faint
            } else {
                design.ink
            },
        );
    }
    for (r, label) in [(prev, "\u{2039}"), (next, "\u{203a}"), (close, "\u{d7}")] {
        if r.contains(app.hover) {
            p.rounded_rect(r, design.radius_control, design.hover);
        }
        text.draw(
            p,
            label,
            r.center().x - 4.0,
            r.center().y + 6.0,
            17.0,
            design.ink,
        );
    }
    end_dialog(p, card, ctx);
}

pub(crate) fn draw_rename_card(
    app: &mut TerminalState,
    text: &Text,
    p: &mut Painter,
    ctx: &DrawCtx,
) {
    let design = &ctx.design;
    let w = ctx.w;
    if !app.rename_open {
        return;
    }
    // Rename card (Ctrl+Shift+R / double-click tab): one
    // text field, Enter commits (empty clears), Esc or ×
    // cancels. Same slot as the find card.
    let (card, field, close) = rename_layout(w);
    begin_dialog(p, card, ctx);
    draw_field(p, field, ctx, true);
    let shown = if app.rename_query.is_empty() {
        tr(app.locale, "rename_placeholder").to_string()
    } else {
        text.fit(&app.rename_query, 13.5, field.width() - 20.0)
    };
    text.draw(
        p,
        &shown,
        field.x() + 10.0,
        field.center().y + 4.5,
        13.5,
        if app.rename_query.is_empty() {
            design.faint
        } else {
            design.ink
        },
    );
    if app.blink_on && !app.rename_query.is_empty() {
        let cx = field.x() + 11.0 + text.width(&shown, 13.5);
        if cx < field.right() - 6.0 {
            p.fill_rect(
                Rect::new(cx, field.y() + 6.0, 1.6, field.height() - 12.0),
                design.accent_fill,
            );
        }
    }
    let target_title = if app.rename_secondary {
        app.split
            .as_ref()
            .map(|(_, session)| display_title(session))
            .unwrap_or_default()
    } else {
        app.tabs.active().map(display_title).unwrap_or_default()
    };
    app.hits.push_semantic(
        field,
        "rename-query",
        HitMeta::button(trf(app.locale, "rename_label", &[("title", &target_title)]))
            .role(Role::TextField)
            .shortcut("Ctrl+Shift+R"),
    );
    app.hits.push_semantic(
        close,
        "rename-close",
        HitMeta::button(tr(app.locale, "close_rename")),
    );
    if close.contains(app.hover) {
        p.rounded_rect(close, design.radius_control, design.hover);
    }
    text.draw(
        p,
        "\u{d7}",
        close.center().x - 4.0,
        close.center().y + 6.0,
        17.0,
        design.ink,
    );
    end_dialog(p, card, ctx);
}

pub(crate) fn draw_settings_card(
    app: &mut TerminalState,
    text: &Text,
    p: &mut Painter,
    ctx: &DrawCtx,
) {
    let design = &ctx.design;
    let pal = &ctx.pal;
    let w = ctx.w;
    if !app.settings_open {
        return;
    }
    // Settings card: the persisted settings (font size,
    // theme). Buttons route through App::activate ->
    // set_font_size / cycle_theme, the keyboard paths.
    let (card, decrease, increase, reset, theme_btn, blink_btn, notify_btn, close) =
        settings_layout(w);
    begin_dialog(p, card, ctx);
    app.hits.push_semantic(
        card,
        "settings-dialog",
        HitMeta::button(trf(
            app.locale,
            "settings_dialog",
            &[
                ("size", &format!("{:.0}", app.font_size)),
                ("theme", theme_label(app.locale, app.theme.kind)),
            ],
        ))
        .role(Role::Dialog)
        .disabled(true),
    );
    text.draw(
        p,
        tr(app.locale, "settings"),
        card.x() + 16.0,
        card.y() + 28.0,
        16.0,
        design.ink,
    );
    let size_label = trf(
        app.locale,
        "font_size_label",
        &[
            ("size", &format!("{:.0}", app.font_size)),
            ("min", &format!("{:.0}", MIN_FONT_SIZE)),
            ("max", &format!("{:.0}", MAX_FONT_SIZE)),
            ("default", &format!("{:.0}", FONT_SIZE)),
        ],
    );
    text.draw(
        p,
        &size_label,
        card.x() + 16.0,
        card.y() + 52.0,
        13.5,
        design.ink,
    );
    let theme_btn_label = trf(
        app.locale,
        "theme_button",
        &[("theme", theme_label(app.locale, app.theme.kind))],
    );
    for (r, id, name, label, shortcut) in [
        (
            decrease,
            "settings-font-decrease",
            "decrease_font",
            "-",
            "Ctrl+-",
        ),
        (
            increase,
            "settings-font-increase",
            "increase_font",
            "+",
            "Ctrl+=",
        ),
        (
            reset,
            "settings-font-reset",
            "reset_font",
            tr(app.locale, "reset"),
            "Ctrl+0",
        ),
        (
            theme_btn,
            "settings-theme-cycle",
            "cycle_theme",
            theme_btn_label.as_str(),
            "Ctrl+Shift+L",
        ),
        (
            blink_btn,
            "settings-cursor-blink",
            if app.cursor_blink {
                "cursor_blink_on"
            } else {
                "cursor_blink_off"
            },
            tr(
                app.locale,
                if app.cursor_blink {
                    "cursor_blink_on"
                } else {
                    "cursor_blink_off"
                },
            ),
            "",
        ),
        (
            notify_btn,
            "settings-notifications",
            if app.notifications_enabled {
                "notifications_on"
            } else {
                "notifications_off"
            },
            tr(
                app.locale,
                if app.notifications_enabled {
                    "notifications_on"
                } else {
                    "notifications_off"
                },
            ),
            "",
        ),
        (close, "settings-close", "close_settings", "\u{d7}", "Esc"),
    ] {
        let at_limit = (id == "settings-font-decrease" && app.font_size <= MIN_FONT_SIZE)
            || (id == "settings-font-increase" && app.font_size >= MAX_FONT_SIZE)
            || (id == "settings-font-reset" && app.font_size == FONT_SIZE);
        app.hits.push_semantic(
            r,
            id,
            HitMeta::button(tr(app.locale, name))
                .shortcut(shortcut)
                .disabled(at_limit),
        );
        small_button(
            text,
            p,
            r,
            label,
            if at_limit { Btn::Disabled } else { Btn::Normal },
            pal,
            r.contains(app.hover) && !at_limit,
        );
    }
    text.draw(
        p,
        tr(app.locale, "saved_note"),
        card.x() + 16.0,
        card.y() + 252.0,
        12.0,
        design.muted,
    );
    text.draw(
        p,
        "CRABBY_TERMINAL_SESSION=off disables persistence.",
        card.x() + 16.0,
        card.y() + 270.0,
        12.0,
        design.muted,
    );
    end_dialog(p, card, ctx);
}
