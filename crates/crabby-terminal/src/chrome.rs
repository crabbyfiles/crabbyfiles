//! Terminal chrome: window background, navy tab band with
//! the small crab mark, navy status bar, and the shared
//! small controls every region draws with (clipped rounded
//! cards, inset fields, compact buttons). Suite components
//! come from `suite` (crabby-suite-ui); this module is the
//! terminal's own chrome layer over the design tokens in
//! `theme`. Hit ids are unchanged from the pre-overhaul
//! draw; tab geometry only shifted right for the crab mark
//! and the command cluster moved to the floating pill in
//! `command_bar`.

use super::*;
use crate::theme::LOGO_PX;

/// The small crab mark, drawn vectorially at any size and
/// designed for [`LOGO_PX`]: coral shell, raised claws, eye
/// stalks, side legs. Same mark as Paint/Text Editor (each
/// app still carries a copy — flagged for the chief as a
/// shared-extraction candidate). `ink` is the body colour
/// (the accent); eyes stay paper-white with navy pupils.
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
    let border = if ctx.high_contrast {
        ctx.pal.border_strong
    } else {
        ctx.design.border_strong
    };
    end_card(p, r, ctx.design.radius_dialog, border);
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

/// Compact button for the command pill / dialogs: suite
/// button padding truncates short labels in narrow cells,
/// so this draws the unified button language with the label
/// centred at full width — accent fill for primary/toggled,
/// accent-soft + accent border for selected, ghost
/// otherwise. Same control as Paint/Text Editor.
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
        Btn::Disabled => (
            pal.chip.with_alpha(90),
            pal.faint,
            pal.border.with_alpha(90),
        ),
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
    let base_size = 13.0;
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

/// Quiet chip button on the navy tab band (overflow paging,
/// new tab): white-alpha fill + hairline, chrome ink.
pub(crate) fn band_button(p: &mut Painter, r: Rect, ctx: &DrawCtx, hover: bool, enabled: bool) {
    let radius = ctx.design.radius_control;
    let fill = if ctx.high_contrast {
        ctx.pal.card
    } else if hover && enabled {
        Color::WHITE.with_alpha(34)
    } else {
        Color::WHITE.with_alpha(16)
    };
    p.rounded_rect(r, radius, fill);
    p.border(
        r,
        radius,
        1.0,
        if ctx.high_contrast {
            ctx.pal.border
        } else {
            Color::WHITE.with_alpha(36)
        },
    );
}

pub(crate) fn draw_tab_bar(
    app: &mut TerminalState,
    text: &Text,
    p: &mut Painter,
    ctx: &DrawCtx,
    strip: &TabStrip,
) {
    let design = &ctx.design;
    let pal = &ctx.pal;
    let w = ctx.w;
    // Navy tab band in every theme (translucent in Glass),
    // small crab mark left, accent hairline below.
    if design.is_glass() && design.surface_chrome.a < 255 && !ctx.high_contrast {
        p.glass_panel(
            Rect::new(0.0, 0.0, w, tab_bar_h()),
            0.0,
            design.surface_chrome,
            7.0,
        );
    } else {
        let (top, bottom) = if ctx.high_contrast {
            (pal.chrome_top, pal.chrome_bottom)
        } else {
            (design.surface_chrome, design.surface_chrome_bottom)
        };
        p.rounded_rect_gradient(Rect::new(0.0, 0.0, w, tab_bar_h()), 0.0, top, bottom);
    }
    p.fill_rect(Rect::new(0.0, tab_bar_h() - 2.0, w, 2.0), ctx.accent_mark());
    draw_crab_mark(
        p,
        Rect::new(12.0, tab_bar_h() / 2.0 - LOGO_PX / 2.0, LOGO_PX, LOGO_PX),
        ctx.accent_mark(),
    );
    for (i, tab) in app
        .tabs
        .iter()
        .enumerate()
        .filter(|(i, _)| (strip.start..strip.end).contains(i))
    {
        let r = strip.rect(i);
        let active = i == app.tabs.active_index();
        let hov = r.contains(app.hover);
        if active {
            // Active tab is the dark pane surface raised on
            // the navy band (it ties to the pane card below).
            p.rounded_rect(r, design.radius_control, pane_bg(app, design));
            p.border(r, design.radius_control, 1.0, Color::WHITE.with_alpha(52));
        } else {
            p.rounded_rect(
                r,
                design.radius_control,
                if ctx.high_contrast {
                    pal.chip
                } else if hov {
                    Color::WHITE.with_alpha(34)
                } else {
                    Color::WHITE.with_alpha(16)
                },
            );
            if !ctx.high_contrast {
                p.border(r, design.radius_control, 1.0, Color::WHITE.with_alpha(36));
            }
        }
        if active {
            p.rounded_rect(
                Rect::new(r.x() + 10.0, r.bottom() - 4.0, r.width() - 20.0, 3.0),
                1.5,
                ctx.accent_mark(),
            );
        }
        // Profile dot: orange PowerShell, green bash; hollow when exited.
        let dot = match tab.kind {
            ProfileKind::PowerShell => ctx.accent_mark(),
            ProfileKind::Bash => ctx.teal_mark(),
        };
        if tab.exited {
            p.circle_border(
                Point::new(r.x() + 16.0, r.center().y),
                5.0,
                1.5,
                dot.with_alpha(140),
            );
        } else {
            p.circle(Point::new(r.x() + 16.0, r.center().y), 5.0, dot);
        }
        // Background activity/bell badge: a small dot left of
        // the close button (accent for output, brighter with a
        // ring for a bell). The active tab never badges — its
        // output is being seen.
        if !active && (tab.has_unseen_bell() || tab.has_unseen_output()) {
            let badge = Point::new(r.right() - 36.0, r.y() + 12.0);
            p.circle(badge, 4.0, ctx.accent_mark());
            if tab.has_unseen_bell() {
                p.circle_border(badge, 6.5, 1.5, ctx.accent_mark());
            }
        }
        // OSC 9;4 progress: bar along the tab's bottom edge
        // (red on error, amber paused, accent otherwise;
        // indeterminate shows a third-width segment).
        if let Some(progress) = tab.progress {
            use crabby_terminal::host_osc::ProgressState;
            let frac = match progress.state {
                ProgressState::Remove => 0.0,
                ProgressState::Indeterminate => 0.34,
                _ => progress.percent as f32 / 100.0,
            };
            let color = match progress.state {
                ProgressState::Remove => design.accent_mark,
                ProgressState::Error => pal.danger,
                ProgressState::Paused => pal.warn,
                _ => design.accent_mark,
            };
            p.fill_rect(
                Rect::new(
                    r.x() + 8.0,
                    r.bottom() - 4.0,
                    (r.width() - 16.0) * frac,
                    2.5,
                ),
                color,
            );
        }
        let shown_title = display_title(tab);
        // Narrow tabs reclaim padding so the label keeps a
        // readable run of characters beside dot and close.
        let (label_x, label_room) = if r.width() < 130.0 {
            (24.0, r.width() - 54.0)
        } else {
            (28.0, r.width() - 62.0)
        };
        let label = text.fit(&shown_title, 13.5, label_room.max(0.0));
        text.draw(
            p,
            &label,
            r.x() + label_x,
            r.center().y + 5.0,
            13.5,
            if active {
                design.pane_ink
            } else {
                pal.on_chrome_muted
            },
        );
        let mut meta = HitMeta::button(format!(
            "{}{}",
            trf(
                app.locale,
                "tab_label",
                &[("profile", tab.kind.label()), ("title", &shown_title)]
            ),
            if tab.exited {
                tr(app.locale, "exited_suffix")
            } else if tab.progress.is_some() {
                // Progress label is program-state, not chrome
                // text; leak-free via a static-ish suffix is
                // not possible, so it rides the status bar and
                // the bar itself; name stays localized.
                tr(app.locale, "activity_suffix")
            } else if !active && tab.has_unseen_bell() {
                tr(app.locale, "bell_suffix")
            } else if !active && tab.has_unseen_output() {
                tr(app.locale, "activity_suffix")
            } else {
                ""
            }
        ))
        .role(Role::Tab)
        .group(tr(app.locale, "terminal_tabs"))
        .selected(active);
        if i < 9 {
            meta = meta.shortcut(format!("Alt+{}", i + 1));
        }
        app.hits.push_semantic(r, format!("tab:{i}"), meta);
        let cr = strip.close_rect(i);
        app.hits.push_semantic(
            cr,
            format!("tab-close:{i}"),
            HitMeta::button(trf(app.locale, "close_tab", &[("title", &shown_title)])),
        );
        if cr.contains(app.hover) {
            p.rounded_rect(cr, 5.0, Color::WHITE.with_alpha(34));
        }
        text.draw(
            p,
            "×",
            cr.center().x - 4.0,
            cr.center().y + 5.0,
            15.0,
            pal.on_chrome_muted,
        );
    }
    // Overflow paging buttons (windowed strip only). Both
    // stay registered; the exhausted direction is disabled
    // and dimmed, and labels carry the hidden-tab count.
    for (rect, id, glyph, hidden, what) in [
        (
            strip.prev,
            "tabs-prev",
            "\u{2039}",
            strip.hidden_before(),
            ("show_earlier", "no_earlier"),
        ),
        (
            strip.next,
            "tabs-next",
            "\u{203a}",
            strip.hidden_after(),
            ("show_later", "no_later"),
        ),
    ] {
        let Some(r) = rect else { continue };
        let enabled = hidden > 0;
        app.hits.push_semantic(
            r,
            id,
            HitMeta::button(if enabled {
                trf(app.locale, what.0, &[("hidden", &hidden.to_string())])
            } else {
                tr(app.locale, what.1).to_string()
            })
            .disabled(!enabled),
        );
        band_button(p, r, ctx, enabled && r.contains(app.hover), enabled);
        text.draw(
            p,
            glyph,
            r.center().x - 4.0,
            r.center().y + 6.0,
            17.0,
            if enabled {
                pal.on_chrome
            } else {
                pal.on_chrome_muted.with_alpha(140)
            },
        );
    }
    // New-tab (+ = default profile) and profile launchers.
    // The strip layout always leaves room for it; at the tab
    // cap it stays clickable so the refusal notice explains
    // itself instead of the button silently vanishing.
    let nr = strip.new_tab;
    {
        let at_cap = app.tabs.len() >= MAX_TABS;
        app.hits.push_semantic(
            nr,
            "new-tab",
            HitMeta::button(if at_cap {
                trf(
                    app.locale,
                    "new_tab_limit",
                    &[("max", &MAX_TABS.to_string())],
                )
            } else {
                tr(app.locale, "new_tab").to_string()
            })
            .access_key('n')
            .shortcut("Ctrl+Shift+T"),
        );
        band_button(p, nr, ctx, nr.contains(app.hover), !at_cap);
        text.draw(
            p,
            "+",
            nr.center().x - 5.0,
            nr.center().y + 6.0,
            18.0,
            if at_cap {
                pal.on_chrome_muted.with_alpha(140)
            } else {
                pal.on_chrome
            },
        );
    }
}

pub(crate) fn draw_status_bar(
    app: &mut TerminalState,
    text: &Text,
    p: &mut Painter,
    ctx: &DrawCtx,
) {
    let design = &ctx.design;
    let pal = &ctx.pal;
    let (w, h) = (ctx.w, ctx.h);
    // Navy status band (translucent in Glass), teal status
    // dot — accent when a notice is showing.
    if design.is_glass() && design.surface_chrome.a < 255 && !ctx.high_contrast {
        p.glass_panel(
            Rect::new(0.0, h - status_h(), w, status_h()),
            0.0,
            design.surface_chrome,
            7.0,
        );
    } else {
        let (top, bottom) = if ctx.high_contrast {
            (pal.chrome_top, pal.chrome_bottom)
        } else {
            (design.surface_chrome, design.surface_chrome_bottom)
        };
        p.rounded_rect_gradient(
            Rect::new(0.0, h - status_h(), w, status_h()),
            0.0,
            top,
            bottom,
        );
    }
    p.circle(
        Point::new(suite::space::lg() + 3.0, h - status_h() / 2.0),
        3.0,
        if app.notice.is_some() {
            ctx.accent_mark()
        } else {
            ctx.teal_mark()
        },
    );
    let Some(tab) = app.tabs.active() else {
        app.hits.push_semantic(
            Rect::new(0.0, h - status_h(), w, status_h()),
            "status",
            HitMeta::button("").role(Role::StatusBar).disabled(true),
        );
        return;
    };
    let (status_text, cols, rows, focus_label) = match &app.split {
        Some((layout, secondary)) if layout.focus == PaneFocus::Secondary => (
            secondary.status.clone(),
            secondary.cols(),
            secondary.rows(),
            tr(app.locale, "pane_focused_2"),
        ),
        Some(_) => (
            tab.status.clone(),
            tab.cols(),
            tab.rows(),
            tr(app.locale, "pane_focused_1"),
        ),
        None => (tab.status.clone(), tab.cols(), tab.rows(), ""),
    };
    let status = text.fit(
        &match &app.notice {
            Some(notice) => notice.clone(),
            None => format!("{status_text}{focus_label}"),
        },
        12.0,
        (w - 560.0).max(80.0),
    );
    text.draw(
        p,
        &status,
        suite::space::lg() + 14.0,
        h - status_h() / 2.0 + 4.0,
        12.0,
        pal.on_chrome,
    );
    let focused_tab = match &app.split {
        Some((layout, secondary)) if layout.focus == PaneFocus::Secondary => secondary,
        _ => tab,
    };
    let exit_note = match focused_tab.shell.last_exit_code() {
        Some(code) => trf(app.locale, "last_exit", &[("code", &code.to_string())]),
        None => String::new(),
    };
    let link_count: usize = (0..focused_tab.rows())
        .filter_map(|row| focused_tab.visible_line(focused_tab.scroll_offset, row))
        .map(|line| {
            let text: String = line.iter().map(|c| c.ch).collect();
            find_links(text.trim_end()).len()
        })
        .sum();
    let link_note = if link_count > 0 {
        trf(
            app.locale,
            "links_count",
            &[("count", &link_count.to_string())],
        )
    } else {
        String::new()
    };
    let progress_note = match focused_tab.progress {
        Some(progress) => format!(" \u{b7} {}", progress.label()),
        None => String::new(),
    };
    let bookmark_note = if focused_tab.bookmarks.is_empty() {
        String::new()
    } else {
        format!(" \u{b7} {} bookmark(s)", focused_tab.bookmarks.len())
    };
    let right = if app.split.is_some() {
        format!(
            "{cols}\u{d7}{rows}{exit_note}{link_note}{progress_note}{bookmark_note} \u{b7} {}",
            tr(app.locale, "status_hints")
        )
    } else {
        format!(
            "{cols}\u{d7}{rows}{exit_note}{link_note}{progress_note}{bookmark_note} \u{b7} {}",
            tr(app.locale, "status_hints_find")
        )
    };
    let rw = text.width(&right, 12.0);
    text.draw(p, &right, w - rw - 18.0, h - 9.0, 12.0, pal.on_chrome_muted);
    app.hits.push_semantic(
        Rect::new(0.0, h - status_h(), w, status_h()),
        "status",
        HitMeta::button(status).role(Role::StatusBar).disabled(true),
    );
    // Live-region announcement (announce.rs queue drained
    // in poll_all): published for the AT bridge.
    if let Some(announcement) = &app.announcement {
        app.hits.push_semantic(
            Rect::new(0.0, h - status_h(), w, status_h()),
            "announcement",
            HitMeta::button(announcement.clone())
                .role(Role::StatusBar)
                .disabled(true),
        );
    }
}
