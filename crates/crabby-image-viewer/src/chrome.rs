//! Image Viewer chrome: navy title band with the small
//! shared crab mark, floating command-pill group tracks,
//! status pill, and the shared pill/chrome buttons every
//! region draws with. Hit ids and Tab order are unchanged
//! by the extraction.

use super::*;

/// Pill button on content/panel surfaces (Tools/Albums/Edit/
/// curation controls): accent active, teal-soft hover fade
/// (shared `HoverFades`/`hover_fill`) with a teal ring,
/// hairline resting border, dimmed when disabled. Mirrors
/// Archive `pill_button`; label fitted, never spilled.
#[allow(clippy::too_many_arguments)]
pub(crate) fn pill_button(
    p: &mut Painter,
    text: &Text,
    ip: &ImagePalette,
    rect: Rect,
    label: &str,
    primary: bool,
    enabled: bool,
    hover_fade: f32,
    size: f32,
) {
    let rad = rect.height() / 2.0;
    if primary && enabled {
        p.rounded_rect(rect, rad, ip.design.accent_fill);
        if hover_fade > 0.0 {
            p.rounded_rect(
                rect,
                rad,
                crabby_suite_ui::hover_fill(Color::WHITE.with_alpha(22), hover_fade),
            );
        }
    } else {
        p.rounded_rect(rect, rad, ip.design.surface_key);
        if hover_fade > 0.0 && enabled {
            p.rounded_rect(
                rect,
                rad,
                crabby_suite_ui::hover_fill(ip.design.teal_soft, hover_fade),
            );
            p.border(
                rect,
                rad,
                1.0,
                ip.teal.with_alpha((150.0 * hover_fade) as u8),
            );
        } else {
            p.border(rect, rad, 1.0, ip.line);
        }
    }
    let ink = if !enabled {
        ip.faint
    } else if primary {
        ip.on_accent
    } else {
        ip.ink
    };
    centered_label(text, p, label, rect, size, ink);
}

/// Toolbar pill on the navy chrome (all themes): ghost
/// white-alpha resting, accent when active, shared hover
/// fade, dimmed when disabled.
#[allow(clippy::too_many_arguments)]
pub(crate) fn chrome_button(
    p: &mut Painter,
    text: &Text,
    ip: &ImagePalette,
    rect: Rect,
    label: &str,
    active: bool,
    enabled: bool,
    hover_fade: f32,
    size: f32,
) {
    let rad = rect.height() / 2.0;
    if active && enabled {
        p.rounded_rect(rect, rad, ip.design.accent_fill);
    } else if enabled {
        p.rounded_rect(rect, rad, Color::WHITE.with_alpha(14));
        if hover_fade > 0.0 {
            p.rounded_rect(
                rect,
                rad,
                crabby_suite_ui::hover_fill(Color::WHITE.with_alpha(38), hover_fade),
            );
        }
    }
    if !active {
        p.border(rect, rad, 1.0, Color::WHITE.with_alpha(36));
    }
    let ink = if !enabled {
        Color::WHITE.with_alpha(105)
    } else if active {
        ip.on_accent
    } else {
        ip.chrome_ink
    };
    centered_label(text, p, label, rect, size, ink);
}

pub(crate) fn draw_toolbar(app: &App, text: &Text, p: &mut Painter, w: f32, ip: &ImagePalette) {
    // Navy chrome in every theme (unified Crabby look;
    // translucent in Glass), gradient + teal hairline,
    // small shared crab mark, soft shadow over content.
    let bar = Rect::new(0.0, 0.0, w, top_h());
    p.shadow(
        Rect::new(0.0, 0.0, w, top_h()),
        0.0,
        Point::new(0.0, 3.0),
        10.0,
        ip.design.shadow,
    );
    p.rounded_rect_gradient(bar, 0.0, ip.chrome, ip.chrome_bottom);
    p.fill_rect(Rect::new(0.0, 0.0, w, 1.0), Color::WHITE.with_alpha(36));
    p.fill_rect(
        Rect::new(0.0, top_h() - 1.0, w, 1.0),
        ip.teal.with_alpha(90),
    );
    suite::crab_mark(
        &mut *p,
        Point::new(26.0, top_h() / 2.0),
        theme::LOGO_PX / 2.0,
        ip.design.accent_mark,
    );
    // Command-pill group tracks behind the buttons (last
    // track is the theme segmented control).
    for group in toolbar_groups(w) {
        let rad = group.height() / 2.0;
        p.rounded_rect(group, rad, Color::WHITE.with_alpha(9));
        p.border(group, rad, 1.0, Color::WHITE.with_alpha(26));
    }
    let buttons = toolbar(app, w);
    let title_x = 46.0;
    let title_max = buttons.first().map(|b| b.0.x()).unwrap_or(w) - title_x - 15.0;
    let title = app
        .current()
        .map(|i| i.name.clone())
        .unwrap_or_else(|| "Crabby Image Viewer".into());
    // Title type grows sub-linearly at display scale: at the
    // full rate the filename ellipsised beside the wider
    // toolbar even though the band had room for it.
    let title_size = 16.0 / grown(1.0, ui_scale(), 0.65);
    // At >=125% the capped toolbar leaves a narrow title slot:
    // ellipsise, and drop the title entirely rather than show
    // a stub when even that would crowd the pill tracks.
    if ui_scale() < 1.25 || title_max >= 140.0 {
        let title = text.fit(&title, title_size, title_max.max(40.0));
        text.draw(
            p,
            &title,
            title_x,
            top_h() / 2.0 + 6.0 * grown(1.0, ui_scale(), 0.6),
            title_size,
            ip.chrome_ink,
        );
    }
    for (i, (r, action, label)) in buttons.into_iter().enumerate() {
        let active = match action {
            Action::Gallery => app.grid,
            Action::Albums => app.albums_open,
            Action::Tools => app.tools_open,
            Action::Edit => app.edit_open,
            Action::Info => app.info,
            Action::Slideshow => app.slideshow && !app.slide_paused,
            Action::Fit => app.fit_mode,
            Action::SetTheme(kind) => app.theme_kind == kind,
            _ => false,
        };
        let enabled = match action {
            Action::Prev | Action::Next | Action::Slideshow => app.items.len() >= 2,
            Action::ZoomOut
            | Action::ZoomLabel
            | Action::ZoomIn
            | Action::Fit
            | Action::Actual
            | Action::Rotate => app.image.is_some(),
            _ => true,
        };
        chrome_button(
            p,
            text,
            ip,
            r,
            &label,
            active,
            enabled,
            app.hover_fades.fade((1, i), r.contains(app.hover)),
            // Labels shrink sub-linearly past the toolbar
            // factor cap so they keep fitting at 150%.
            if matches!(action, Action::SetTheme(_)) {
                12.5 / grown(1.0, ui_scale(), 0.5)
            } else {
                13.5 / grown(1.0, ui_scale(), 0.35)
            },
        );
    }
}

pub(crate) fn draw_status(
    app: &App,
    text: &Text,
    p: &mut Painter,
    w: f32,
    h: f32,
    ip: &ImagePalette,
) {
    // Floating status pill inset in the reserved status
    // band (layout heights unchanged): navy chrome
    // gradient, shadow, teal dot — same ideology as the
    // sibling overhauls' status pills.
    let bar = Rect::new(
        10.0,
        h - status_h() + 3.0,
        (w - 20.0).max(120.0),
        (status_h() - 6.0).max(18.0),
    );
    let pill_rad = bar.height() / 2.0;
    p.rounded_rect(
        Rect::new(bar.x(), bar.y() + 2.0, bar.width(), bar.height()),
        pill_rad,
        ip.design.shadow,
    );
    p.rounded_rect_gradient(bar, pill_rad, ip.chrome_bottom, ip.chrome);
    p.border(bar, pill_rad, 1.0, ip.teal.with_alpha(80));
    p.circle(Point::new(bar.x() + 16.0, bar.center().y), 3.5, ip.teal);
    let left = if app.items.is_empty() {
        strings(app.locale).no_image.to_string()
    } else {
        let dims = app
            .image
            .as_ref()
            .map(|i| format!(" · {}×{}", i.width, i.height))
            .unwrap_or_default();
        format!(
            "{} / {}{} · {}",
            app.index + 1,
            app.items.len(),
            dims,
            app.current().map(|i| i.name.as_str()).unwrap_or("")
        )
    };
    let left = text.fit(&left, 12.5, w * 0.42);
    text.draw(
        p,
        &left,
        bar.x() + 28.0,
        bar.center().y + 4.5,
        12.5,
        ip.chrome_ink,
    );
    let hint = if !app.status.is_empty() {
        app.status.clone()
    } else if app.edit_open {
        "Drag sliders · Ctrl+Z undo · Ctrl+Y redo · E close editor".into()
    } else if app.albums_open {
        "Search/filter above · Results opens the grid · click an album · A back".into()
    } else if app.grid {
        "Click to select · double-click or Enter to open · G back to viewer".into()
    } else {
        "+/− zoom · arrows pan when zoomed (navigate when fit) · 0 fit · 1 actual · I info · G gallery"
            .into()
    };
    let right = if app.image.is_none() {
        String::new()
    } else {
        format!(
            "{}%{}",
            (app.transform.scale * 100.0).round() as i64,
            match app.transform.rotation {
                Rotation::Deg0 => "",
                Rotation::Deg90 => " · rot 90",
                Rotation::Deg180 => " · rot 180",
                Rotation::Deg270 => " · rot 270",
            }
        )
    };
    text.draw(
        p,
        &right,
        bar.right() - text.width(&right, 12.5) - 16.0,
        bar.center().y + 4.5,
        12.5,
        ip.chrome_ink,
    );
    // Hint gets the space actually left between the left and
    // right segments (a fixed 44% of width ellipsised it at
    // 125%/150% even when the bar had room), centred in it.
    let left_end = bar.x() + 28.0 + text.width(&left, 12.5);
    let right_start = bar.right() - text.width(&right, 12.5) - 16.0;
    let avail = (right_start - left_end - 32.0).max(0.0);
    if avail > 60.0 {
        let hint = text.fit(&hint, 12.5, avail);
        let hint_w = text.width(&hint, 12.5);
        text.draw(
            p,
            &hint,
            left_end + (right_start - left_end - hint_w) / 2.0,
            bar.center().y + 4.5,
            12.5,
            ip.chrome_muted,
        );
    }
}
