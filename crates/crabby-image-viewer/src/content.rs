//! Image Viewer content: the neutral photo stage (canvas,
//! empty/error states, compare, animation/TIFF chips),
//! filmstrip tray and gallery grid. The photo canvas stays
//! literal-neutral in every theme (see theme.rs).

use super::*;

pub(crate) fn draw_canvas(
    app: &mut App,
    text: &Text,
    fb: &mut Framebuffer,
    vp: Rect,
    scale: f32,
    ip: &ImagePalette,
) {
    let mut p_owned = Painter::new(fb);
    p_owned.set_scale(scale);
    let p = &mut p_owned;
    // Photo stage: literal-neutral near-black in every
    // theme, like Photos/Lightroom, framed by a rounded
    // hairline inset from the viewport edge (geometry and
    // fit unchanged; the frame is paint-only).
    p.fill_rect(vp, ip.canvas);
    if app.items.is_empty() {
        draw_empty(app, text, p, vp, ip);
        return;
    }
    if let Some(err) = &app.error {
        let card = Rect::new(vp.center().x - 300.0, vp.center().y - 70.0, 600.0, 140.0);
        p.shadow(
            card,
            ip.design.radius_dialog,
            Point::new(0.0, 6.0),
            18.0,
            ip.design.shadow,
        );
        p.rounded_rect(card, ip.design.radius_dialog, ip.error_card);
        p.border(
            card,
            ip.design.radius_dialog,
            1.0,
            ip.on_pill.with_alpha(50),
        );
        // Accent rule + danger dot: the one coral mark on
        // the neutral error card.
        p.fill_rect(
            Rect::new(card.x() + 24.0, card.y() + 14.0, 36.0, 3.0),
            ip.design.accent_mark,
        );
        centered_label(
            text,
            p,
            strings(app.locale).could_not_open,
            Rect::new(card.x(), card.y() + 18.0, card.width(), 30.0),
            18.0,
            ip.on_pill,
        );
        let msg = text.fit(err, 13.0, card.width() - 40.0);
        centered_label(
            text,
            p,
            &msg,
            Rect::new(card.x(), card.y() + 58.0, card.width(), 24.0),
            13.0,
            ip.on_pill.with_alpha(180),
        );
        centered_label(
            text,
            p,
            "Use ‹ › to move to another image in the folder",
            Rect::new(card.x(), card.y() + 92.0, card.width(), 24.0),
            13.0,
            ip.on_pill.with_alpha(140),
        );
        return;
    }
    let stage = vp.inset(10.0, 10.0, 10.0, 10.0);
    p.border(stage, ip.design.radius_card, 1.0, ip.on_pill.with_alpha(28));
    if app.edit_open {
        // Editor canvas: fit the rendered preview (or the original
        // while comparing), with rule-of-thirds guides.
        // Borrowed, not cloned: a full-size clone per draw was
        // the single most expensive thing the canvas did.
        let shown: Option<&Image> = if app.compare_before {
            app.image.as_ref()
        } else {
            app.edited_preview()
        };
        if let Some(img) = shown {
            let area = vp.inset(28.0, 24.0, 28.0, 24.0);
            let scale_fit = fit_scale(area, img.width, img.height, Rotation::Deg0);
            let dw = img.width as f32 * scale_fit;
            let dh = img.height as f32 * scale_fit;
            let rect = Rect::new(
                area.center().x - dw / 2.0,
                area.center().y - dh / 2.0,
                dw,
                dh,
            );
            drop(p_owned);
            blit_fit(fb, img, rect, scale, false);
            let mut p2 = Painter::new(fb);
            p2.set_scale(scale);
            p2.border(rect, 2.0, 1.5, ip.accent.with_alpha(200));
            for i in 1..3 {
                let gx = rect.x() + rect.width() * i as f32 / 3.0;
                let gy = rect.y() + rect.height() * i as f32 / 3.0;
                p2.line(
                    Point::new(gx, rect.y()),
                    Point::new(gx, rect.bottom()),
                    1.0,
                    ip.on_pill.with_alpha(70),
                );
                p2.line(
                    Point::new(rect.x(), gy),
                    Point::new(rect.right(), gy),
                    1.0,
                    ip.on_pill.with_alpha(70),
                );
            }
            let label = if app.compare_before {
                strings(app.locale).before
            } else {
                strings(app.locale).after
            };
            let pill = Rect::new(rect.x() + 12.0, rect.y() + 12.0, 74.0, 26.0);
            p2.rounded_rect(pill, 13.0, ip.pill);
            centered_label(text, &mut p2, label, pill, 12.0, ip.on_pill);
        }
        return;
    }
    if app.compare_active() {
        // A/B compare: pinned photo left, current right, each
        // fit into its half with a name pill. Zoom/pan apply to
        // the single-photo view again once unpinned.
        let (pin, pinned_img) = app.compare_image.as_ref().unwrap();
        let pin = *pin;
        let current_img = app.image.as_ref();
        let half = vp.width() / 2.0;
        let left = Rect::new(vp.x(), vp.y(), half, vp.height());
        let right = Rect::new(vp.x() + half, vp.y(), half, vp.height());
        drop(p_owned);
        for (area, img) in [(left, Some(pinned_img)), (right, current_img)] {
            if let Some(img) = img {
                let inset = area.inset(18.0, 18.0, 18.0, 44.0);
                let fit = fit_scale(inset, img.width, img.height, Rotation::Deg0);
                let (dw, dh) = (img.width as f32 * fit, img.height as f32 * fit);
                let rect = Rect::new(
                    inset.center().x - dw / 2.0,
                    inset.center().y - dh / 2.0,
                    dw,
                    dh,
                );
                blit_fit(fb, img, rect, scale, false);
            }
        }
        let mut p2 = Painter::new(fb);
        p2.set_scale(scale);
        p2.line(
            Point::new(vp.x() + half, vp.y() + 10.0),
            Point::new(vp.x() + half, vp.bottom() - 10.0),
            1.5,
            ip.accent.with_alpha(200),
        );
        let t = strings(app.locale);
        let pin_name = app
            .items
            .get(pin)
            .map(|i| i.name.clone())
            .unwrap_or_default();
        let cur_name = app.current().map(|i| i.name.clone()).unwrap_or_default();
        for (area, label) in [
            (left, format!("{} · {pin_name}", t.pinned)),
            (right, format!("{} · {cur_name}", t.current)),
        ] {
            let label = text.fit(&label, 12.5, area.width() - 48.0);
            let pill_w = text.width(&label, 12.5) + 28.0;
            let pill = Rect::new(
                area.center().x - pill_w / 2.0,
                area.bottom() - 38.0,
                pill_w,
                26.0,
            );
            p2.rounded_rect(pill, 13.0, ip.pill);
            centered_label(text, &mut p2, &label, pill, 12.5, ip.on_pill);
        }
        return;
    }
    let Some(img) = app.image.as_ref() else {
        return;
    };
    let rect = app.transform.display_rect(vp, img.width, img.height);
    // Checkerboard under transparency, only where the image lands.
    if let Some(clip) = rect.intersect(vp) {
        let sq = 12.0;
        let mut y = (clip.top() / sq).floor() * sq;
        while y < clip.bottom() {
            let mut x = (clip.left() / sq).floor() * sq;
            while x < clip.right() {
                let dark = (((x / sq) as i32 + (y / sq) as i32) % 2 + 2) % 2 == 0;
                let cell = Rect::new(x, y, sq, sq);
                if let Some(c) = cell.intersect(clip) {
                    p.fill_rect(c, if dark { ip.checker_a } else { ip.checker_b });
                }
                x += sq;
            }
            y += sq;
        }
    }
    drop(p_owned);
    blit_transformed(fb, img, vp, &app.transform, scale);
    let mut p_owned = Painter::new(fb);
    p_owned.set_scale(scale);
    let p = &mut p_owned;
    if !app.chrome {
        // Immersive hint pill.
        let hint = strings(app.locale).show_controls;
        let hw = text.width(hint, 12.0) + 24.0;
        let pill = Rect::new(vp.right() - hw - 14.0, vp.bottom() - 40.0, hw, 28.0);
        p.rounded_rect(pill, 14.0, ip.pill.with_alpha(150));
        centered_label(text, p, hint, pill, 12.0, ip.on_pill.with_alpha(210));
    }
    if let Some(player) = &app.anim {
        // Animation chip: format, frame position, loop behaviour.
        let label = player.chip_label();
        let cw = text.width(&label, 12.0) + 28.0;
        let chip = Rect::new(vp.x() + 14.0, vp.bottom() - 40.0, cw, 28.0);
        p.rounded_rect(chip, 14.0, ip.pill);
        p.circle(
            Point::new(chip.x() + 15.0, chip.center().y),
            4.0,
            if player.playing { ip.good } else { ip.warn },
        );
        text.draw(
            p,
            &label,
            chip.x() + 26.0,
            chip.center().y + 4.5,
            12.0,
            ip.on_pill.with_alpha(225),
        );
    } else if app.tiff_pages > 1 {
        // Multi-page TIFF chip, same slot/style as animation.
        let label = format!(
            "TIFF \u{b7} page {} of {} \u{b7} [ ]",
            app.tiff_page + 1,
            app.tiff_pages
        );
        let cw = text.width(&label, 12.0) + 28.0;
        let chip = Rect::new(vp.x() + 14.0, vp.bottom() - 40.0, cw, 28.0);
        p.rounded_rect(chip, 14.0, ip.pill);
        p.circle(Point::new(chip.x() + 15.0, chip.center().y), 4.0, ip.accent);
        text.draw(
            p,
            &label,
            chip.x() + 26.0,
            chip.center().y + 4.5,
            12.0,
            ip.on_pill.with_alpha(225),
        );
    }
}

pub(crate) fn draw_empty(app: &App, text: &Text, p: &mut Painter, vp: Rect, ip: &ImagePalette) {
    let c = vp.center();
    // Neutral stage card (also covers the gallery-empty
    // call, where the surround is cream/navy canvas):
    // opaque, rounded, clipped-look hairline.
    let stage = vp.inset(14.0, 14.0, 14.0, 14.0);
    p.shadow(
        stage,
        ip.design.radius_card,
        Point::new(0.0, 4.0),
        14.0,
        ip.design.shadow,
    );
    p.rounded_rect(stage, ip.design.radius_card, ip.canvas);
    p.border(stage, ip.design.radius_card, 1.0, ip.on_pill.with_alpha(28));
    // Small shared crab mark in a soft accent disc — no
    // oversized logo tile/face.
    p.circle(Point::new(c.x, c.y - 90.0), 30.0, ip.design.accent_soft);
    p.circle_border(
        Point::new(c.x, c.y - 90.0),
        30.0,
        1.0,
        ip.accent.with_alpha(90),
    );
    suite::crab_mark(p, Point::new(c.x, c.y - 90.0), 13.0, ip.design.accent_mark);
    let title = Rect::new(vp.x(), c.y - 24.0, vp.width(), 36.0);
    centered_label(text, p, "Crabby Image Viewer", title, 28.0, ip.on_pill);
    let sub = Rect::new(vp.x(), c.y + 16.0, vp.width(), 26.0);
    centered_label(
        text,
        p,
        strings(app.locale).drop_hint,
        sub,
        15.0,
        ip.on_pill.with_alpha(190),
    );
    let sub2 = Rect::new(vp.x(), c.y + 42.0, vp.width(), 26.0);
    centered_label(
        text,
        p,
        strings(app.locale).drop_hint2,
        sub2,
        15.0,
        ip.on_pill.with_alpha(190),
    );
    let btn = demo_button(vp);
    p.rounded_rect(btn, btn.height() / 2.0, ip.design.accent_fill);
    if btn.contains(app.hover) {
        p.rounded_rect(btn, btn.height() / 2.0, Color::WHITE.with_alpha(22));
    }
    centered_label(
        text,
        p,
        strings(app.locale).open_demo,
        btn,
        15.0,
        ip.on_accent,
    );
    let rects = recent_rects(app, vp);
    if !rects.is_empty() {
        let head = Rect::new(vp.x(), vp.center().y + 140.0, vp.width(), 22.0);
        centered_label(
            text,
            p,
            strings(app.locale).recent,
            head,
            13.0,
            ip.on_pill.with_alpha(170),
        );
        for (i, r) in rects.into_iter().enumerate() {
            if r.contains(app.hover) {
                p.rounded_rect(r, ip.design.radius_control, ip.on_pill.with_alpha(28));
            }
            let name = app.recents.paths[i]
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_default();
            centered_label(text, p, &name, r, 14.0, ip.on_pill.with_alpha(220));
        }
    }
}

/// Empty-state recent-photo rows (up to 5 shown; the full list
/// persists). Shared by drawing, hits and pointer clicks.
pub(crate) fn recent_rects(app: &App, vp: Rect) -> Vec<Rect> {
    app.recents
        .paths
        .iter()
        .take(5)
        .enumerate()
        .map(|(i, _)| {
            Rect::new(
                vp.center().x - 190.0,
                vp.center().y + 166.0 + i as f32 * 30.0,
                380.0,
                28.0,
            )
        })
        .collect()
}

pub(crate) fn demo_button(vp: Rect) -> Rect {
    Rect::new(vp.center().x - 95.0, vp.center().y + 86.0, 190.0, 40.0)
}

pub(crate) fn draw_filmstrip(
    app: &mut App,
    text: &Text,
    fb: &mut Framebuffer,
    w: f32,
    h: f32,
    scale: f32,
    ip: &ImagePalette,
) {
    let w = w - right_w(app);
    let mut p_owned = Painter::new(fb);
    p_owned.set_scale(scale);
    let p = &mut p_owned;
    let rects = filmstrip_rects(app, w, h);
    if rects.is_empty() {
        return;
    }
    let strip = Rect::new(0.0, h - status_h() - film_h(), w, film_h());
    // Floating filmstrip tray card matching the
    // toolbar/status chrome (translucent in Glass: it is
    // chrome; thumbnails stay opaque). Thumb geometry is
    // unchanged — the tray insets around them.
    let tray = strip.inset(8.0, 4.0, 8.0, 4.0);
    p.shadow(
        tray,
        ip.design.radius_card,
        Point::new(0.0, 3.0),
        12.0,
        ip.design.shadow,
    );
    p.rounded_rect_gradient(tray, ip.design.radius_card, ip.chrome, ip.chrome_bottom);
    p.border(tray, ip.design.radius_card, 1.0, ip.teal.with_alpha(70));
    // Warm the thumb cache first (mutable), then paint from
    // borrowed thumbs: cloning every visible thumbnail per
    // draw was pure waste (Leap-2 review).
    for (i, _) in &rects {
        let _ = app.thumb(*i);
    }
    drop(p_owned);
    for (i, r) in rects {
        let thumb = app.thumbs.get(&i).and_then(|t| t.as_ref());
        {
            let mut p = Painter::new(fb);
            p.set_scale(scale);
            p.rounded_rect(r, ip.design.radius_control, ip.thumb_bg);
        }
        if let Some(img) = thumb {
            blit_fit(fb, img, r.inset(3.0, 3.0, 3.0, 3.0), scale, false);
        }
        let mut p = Painter::new(fb);
        p.set_scale(scale);
        if thumb.is_none() {
            centered_label(text, &mut p, "?", r, 18.0, ip.on_pill.with_alpha(120));
        }
        if app
            .lib_id_of(i)
            .and_then(|id| app.library.get(id))
            .map(|e| e.favorite)
            .unwrap_or(false)
        {
            let c = Point::new(r.right() - 11.0, r.y() + 11.0);
            p.circle(c, 5.5, ip.accent);
            p.circle_border(c, 5.5, 1.4, ip.on_pill);
        }
        if i == app.index {
            p.border(r, ip.design.radius_control, 2.5, ip.accent);
        } else if r.contains(app.hover) {
            p.border(r, ip.design.radius_control, 1.5, ip.on_pill.with_alpha(120));
        }
    }
}

pub(crate) fn draw_grid(
    app: &mut App,
    text: &Text,
    fb: &mut Framebuffer,
    w: f32,
    h: f32,
    scale: f32,
    ip: &ImagePalette,
) {
    let mut p_owned = Painter::new(fb);
    p_owned.set_scale(scale);
    let p = &mut p_owned;
    let area = Rect::new(0.0, top_h(), w - right_w(app), h - top_h() - status_h());
    // Cream (Light) / navy (Dark+Glass) canvas surround;
    // photo cards below are opaque in every theme.
    p.rounded_rect_gradient(area, 0.0, ip.bg_top, ip.bg_bottom);
    if app.items.is_empty() {
        draw_empty(app, text, p, area, ip);
        return;
    }
    if !app.album_title.is_empty() {
        text.draw(p, &app.album_title, 20.0, area.y() + 30.0, 20.0, ip.ink);
    }
    let mut cells: Vec<(usize, Rect)> = Vec::new();
    for (pos, i) in app.display_indices().into_iter().enumerate() {
        let r = grid_cell(app, area.width(), pos);
        if r.bottom() < area.y() || r.y() > area.bottom() {
            continue;
        }
        let _ = app.thumb(i);
        cells.push((i, r));
    }
    drop(p_owned);
    for (i, r) in cells {
        let thumb = app.thumbs.get(&i).and_then(|t| t.as_ref());
        let name = &app.items[i].name;
        let img_rect = Rect::new(r.x(), r.y(), r.width(), r.height() - 26.0);
        {
            let mut p = Painter::new(fb);
            p.set_scale(scale);
            p.shadow(
                r,
                ip.design.radius_card,
                Point::new(0.0, 3.0),
                10.0,
                ip.design.shadow,
            );
            p.rounded_rect(r, ip.design.radius_card, ip.card);
            p.border(r, ip.design.radius_card, 1.0, ip.line);
            p.rounded_rect(img_rect, ip.design.radius_card, ip.thumb_bg);
        }
        if let Some(img) = thumb {
            blit_fit(fb, img, img_rect.inset(4.0, 4.0, 4.0, 4.0), scale, false);
        }
        let mut p = Painter::new(fb);
        p.set_scale(scale);
        if thumb.is_none() {
            centered_label(
                text,
                &mut p,
                "?",
                img_rect,
                22.0,
                ip.on_pill.with_alpha(120),
            );
        }
        if i == app.index {
            p.border(r, ip.design.radius_card, 2.5, ip.accent);
        } else if r.contains(app.hover) {
            p.border(r, ip.design.radius_card, 1.5, ip.design.border_strong);
        }
        // Library overlay: favorite dot + star rating pill.
        if let Some(entry) = app.lib_id_of(i).and_then(|id| app.library.get(id)) {
            if entry.favorite {
                let c = Point::new(img_rect.right() - 14.0, img_rect.y() + 14.0);
                p.circle(c, 7.0, ip.accent);
                p.circle_border(c, 7.0, 1.6, ip.on_pill);
            }
            if entry.rating > 0 {
                let pill = Rect::new(img_rect.x() + 8.0, img_rect.y() + 8.0, 46.0, 22.0);
                p.rounded_rect(pill, 11.0, ip.pill);
                draw_star(
                    &mut p,
                    Point::new(pill.x() + 14.0, pill.center().y),
                    7.0,
                    ip.accent,
                );
                text.draw(
                    &mut p,
                    &entry.rating.to_string(),
                    pill.x() + 26.0,
                    pill.center().y + 4.5,
                    12.0,
                    ip.on_pill,
                );
            }
        }
        let label = text.fit(name, 12.0, r.width() - 12.0);
        text.draw(&mut p, &label, r.x() + 8.0, r.bottom() - 8.0, 12.0, ip.ink);
    }
}

// ---------- albums + editor surfaces ----------

/// The 10 vertices of a 5-point star (alternating outer/inner
/// radius, first point up). Split out for testing: the loop
/// once ran 0..12 over a TAU/10 step, drawing two extra
/// vertices past a full turn and distorting every star
/// (Leap-2 review regression).
pub(crate) fn star_points(center: Point, r: f32) -> Vec<Point> {
    (0..10)
        .map(|i| {
            let rad = if i % 2 == 0 { r } else { r * 0.45 };
            let a = -std::f32::consts::FRAC_PI_2 + i as f32 * std::f32::consts::TAU / 10.0;
            Point::new(center.x + a.cos() * rad, center.y + a.sin() * rad)
        })
        .collect()
}

/// Drawn star (never a glyph/emoji), filled or muted.
pub(crate) fn draw_star(p: &mut Painter, center: Point, r: f32, color: Color) {
    p.polygon(&star_points(center, r), color);
}
