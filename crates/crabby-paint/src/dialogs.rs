//! Dialogs and overlay panels: brush dynamics, image
//! panel, font picker (modal), IME candidate popup helpers.

use super::*;
use crate::chrome::small_button;

/// Brush dynamics panel: overlay card over the canvas wiring
/// paint_ops (opacity / velocity thinning / taper / stabilizer /
/// spacing) plus fill tolerance and gradient angle. Sliders are
/// click-to-set; preset chips set coherent combinations.
pub(crate) fn draw_dynamics_panel(
    app: &mut PaintState,
    text: &Text,
    p: &mut Painter,
    canvas_area: Rect,
    pal: &Pal,
    glass: bool,
) {
    app.dyn_slider_rects.clear();
    app.dynamics_panel_rect = None;
    if !app.dynamics_open {
        return;
    }
    let w = 308.0;
    let h: f32 = 452.0;
    let panel = Rect::new(
        canvas_area.x() + canvas_area.width() - w - 12.0,
        canvas_area.y() + 12.0,
        w,
        h.min(canvas_area.height() - 56.0),
    );
    app.dynamics_panel_rect = Some(panel);
    p.shadow(
        panel,
        14.0,
        Point::new(0.0, 4.0),
        16.0,
        Color::BLACK.with_alpha(70),
    );
    suite::card(p, panel, pal, glass);
    p.border(panel, 14.0, 1.0, pal.border);
    suite::heading(
        text,
        p,
        crabby_paint::strings::tr(&app.lang, "brush_dynamics"),
        panel.x() + 16.0,
        panel.y() + 28.0,
        pal,
    );
    text.draw(
        p,
        "Applies to Brush and Pencil strokes",
        panel.x() + 16.0,
        panel.y() + 48.0,
        11.5,
        pal.muted,
    );
    // Preset chips.
    let presets: [(&str, &str); 4] = [
        ("Plain", "dyn-preset:plain"),
        ("Ink", "dyn-preset:ink"),
        ("Marker", "dyn-preset:marker"),
        ("Calligraphy", "dyn-preset:calligraphy"),
    ];
    let mut px = panel.x() + 16.0;
    for (label, id) in presets {
        let bw = text.width(label, 11.5) + 22.0;
        let r = Rect::new(px, panel.y() + 58.0, bw, 28.0);
        small_button(text, p, r, label, Btn::Normal, pal, r.contains(app.hover));
        app.hits.push_semantic(
            r,
            id,
            HitMeta::button(format!("{label} brush preset")).group("Brush presets"),
        );
        px += bw + 6.0;
    }
    // Sliders.
    let sliders = app.dynamics_sliders();
    for (i, (label, value, min, max)) in sliders.iter().enumerate() {
        let row_y = panel.y() + 102.0 + i as f32 * 38.0;
        text.draw(p, label, panel.x() + 16.0, row_y + 4.0, 12.0, pal.ink);
        let shown = if i >= 6 {
            format!("{value:.0}")
        } else if i == 5 {
            format!("{:.0}%", value * 100.0)
        } else {
            format!("{:.0}%", value * 100.0)
        };
        text.draw_right(
            p,
            &shown,
            panel.x() + panel.width() - 16.0,
            row_y + 4.0,
            12.0,
            pal.muted,
            false,
        );
        let track = Rect::new(panel.x() + 16.0, row_y + 12.0, panel.width() - 32.0, 6.0);
        let frac = ((value - min) / (max - min)).clamp(0.0, 1.0);
        p.rounded_rect(track, 3.0, pal.border.with_alpha(150));
        if frac > 0.01 {
            p.rounded_rect(
                Rect::new(track.x(), track.y(), track.width() * frac, track.height()),
                3.0,
                CRAB,
            );
        }
        let knob_x = (track.x() + track.width() * frac).clamp(track.x() + 8.0, track.right() - 8.0);
        p.circle(Point::new(knob_x, track.center().y), 8.0, Color::WHITE);
        p.circle_border(Point::new(knob_x, track.center().y), 8.0, 1.6, CRAB);
        app.dyn_slider_rects.push((track, i));
        app.hits.push_semantic(
            Rect::new(track.x(), track.y() - 8.0, track.width(), 22.0),
            format!("dyn-slider:{i}"),
            HitMeta::button(format!("{label} {shown}"))
                .role(ui::Role::ScrollBar)
                .group("Brush dynamics"),
        );
    }
    let note_y = panel.y() + 102.0 + 8.0 * 38.0 + 8.0;
    text.draw(
        p,
        "Mouse pressure is 1.0; velocity, taper",
        panel.x() + 16.0,
        note_y,
        11.0,
        pal.faint,
    );
    text.draw(
        p,
        "and stabilizer are live. D closes.",
        panel.x() + 16.0,
        note_y + 16.0,
        11.0,
        pal.faint,
    );
}

/// Image panel: canvas resize (steppers + anchor + apply),
/// active-layer rename field, recent files. Overlay card
/// like the Brush dynamics panel.
pub(crate) fn draw_image_panel(
    app: &mut PaintState,
    text: &Text,
    p: &mut Painter,
    canvas_area: Rect,
    pal: &Pal,
    glass: bool,
) {
    app.image_panel_rect = None;
    if !app.image_open {
        return;
    }
    let w = 308.0;
    let h: f32 = 452.0;
    let panel = Rect::new(
        canvas_area.x() + canvas_area.width() - w - 12.0,
        canvas_area.y() + 12.0,
        w,
        h.min(canvas_area.height() - 56.0),
    );
    app.image_panel_rect = Some(panel);
    p.shadow(
        panel,
        14.0,
        Point::new(0.0, 4.0),
        16.0,
        Color::BLACK.with_alpha(70),
    );
    suite::card(p, panel, pal, glass);
    p.border(panel, 14.0, 1.0, pal.border);
    suite::heading(
        text,
        p,
        crabby_paint::strings::tr(&app.lang, "image"),
        panel.x() + 16.0,
        panel.y() + 28.0,
        pal,
    );
    text.draw(
        p,
        &format!(
            "{} {} x {} px{}",
            crabby_paint::strings::tr(&app.lang, "canvas"),
            app.doc.width,
            app.doc.height,
            if app.dirty {
                format!(" · {}", crabby_paint::strings::tr(&app.lang, "unsaved"))
            } else {
                String::new()
            }
        ),
        panel.x() + 16.0,
        panel.y() + 48.0,
        11.5,
        pal.muted,
    );
    // Resize steppers: label, -, value, + per axis.
    for (row, (label, value, minus, plus)) in [
        (
            crabby_paint::strings::tr(&app.lang, "width"),
            app.resize_w,
            "resize-w-minus",
            "resize-w-plus",
        ),
        (
            crabby_paint::strings::tr(&app.lang, "height"),
            app.resize_h,
            "resize-h-minus",
            "resize-h-plus",
        ),
    ]
    .iter()
    .enumerate()
    {
        let y = panel.y() + 62.0 + row as f32 * 40.0;
        text.draw(p, label, panel.x() + 16.0, y + 20.0, 12.5, pal.ink);
        for (i, (btn, id)) in [("-", *minus), ("+", *plus)].iter().enumerate() {
            let r = Rect::new(panel.x() + 150.0 + i as f32 * 92.0, y, 40.0, 30.0);
            small_button(text, p, r, btn, Btn::Normal, pal, r.contains(app.hover));
            app.hits.push_semantic(
                r,
                *id,
                HitMeta::button(format!(
                    "{} canvas {} by 10 pixels",
                    if *btn == "-" { "Decrease" } else { "Increase" },
                    if *minus == "resize-w-minus" {
                        "width"
                    } else {
                        "height"
                    }
                ))
                .group("Canvas size"),
            );
        }
        text.draw_center(
            p,
            &value.to_string(),
            panel.x() + 216.0,
            y + 20.0,
            13.0,
            pal.ink,
            true,
        );
    }
    let y = panel.y() + 146.0;
    for (i, (label, id, selected)) in [
        (
            crabby_paint::strings::tr(
                &app.lang,
                if app.resize_centre {
                    "anchor_centre"
                } else {
                    "anchor_top_left"
                },
            ),
            "resize-anchor",
            app.resize_centre,
        ),
        (
            crabby_paint::strings::tr(&app.lang, "apply_resize"),
            "resize-apply",
            false,
        ),
    ]
    .iter()
    .enumerate()
    {
        let r = Rect::new(panel.x() + 16.0 + i as f32 * 142.0, y, 134.0, 30.0);
        small_button(
            text,
            p,
            r,
            label,
            if *selected {
                Btn::Selected
            } else if *id == "resize-apply" {
                Btn::Accent
            } else {
                Btn::Normal
            },
            pal,
            r.contains(app.hover),
        );
        app.hits.push_semantic(
            r,
            *id,
            HitMeta::button(*label)
                .role(if *id == "resize-anchor" {
                    ui::Role::ToggleButton
                } else {
                    ui::Role::Button
                })
                .checked(*selected)
                .group("Canvas size"),
        );
    }
    // Layer rename.
    let y = panel.y() + 196.0;
    suite::heading(
        text,
        p,
        crabby_paint::strings::tr(&app.lang, "layer_name"),
        panel.x() + 16.0,
        y,
        pal,
    );
    let field = Rect::new(panel.x() + 16.0, y + 10.0, w - 32.0 - 76.0, 32.0);
    p.rounded_rect(field, 8.0, pal.field);
    p.border(
        field,
        8.0,
        if app.focus_rename { 1.8 } else { 1.0 },
        if app.focus_rename { CRAB } else { pal.border },
    );
    let shown = text.fit(&app.rename_text.clone(), 12.5, field.width() - 20.0);
    text.draw(p, &shown, field.x() + 10.0, y + 31.0, 12.5, pal.ink);
    app.hits.push_semantic(
        field,
        "rename-field",
        HitMeta::button(format!("Layer name {}", app.rename_text)).role(ui::Role::TextField),
    );
    let r = Rect::new(panel.x() + w - 16.0 - 68.0, y + 10.0, 68.0, 32.0);
    small_button(
        text,
        p,
        r,
        crabby_paint::strings::tr(&app.lang, "rename"),
        Btn::Normal,
        pal,
        r.contains(app.hover),
    );
    app.hits.push_semantic(
        r,
        "rename-apply",
        HitMeta::button("Rename active layer").group("Layer name"),
    );
    // Recent files.
    let y = panel.y() + 262.0;
    suite::heading(
        text,
        p,
        crabby_paint::strings::tr(&app.lang, "recent_files"),
        panel.x() + 16.0,
        y,
        pal,
    );
    if app.recent_files.is_empty() {
        text.draw(
            p,
            "No recent files yet. Open or save one.",
            panel.x() + 16.0,
            y + 22.0,
            11.5,
            pal.faint,
        );
    }
    for (i, path) in app.recent_files.iter().take(5).enumerate() {
        let r = Rect::new(panel.x() + 16.0, y + 10.0 + i as f32 * 34.0, w - 32.0, 30.0);
        suite::list_row(p, r, pal, r.contains(app.hover), false);
        let shown = text.fit(path, 12.0, r.width() - 20.0);
        text.draw(p, &shown, r.x() + 10.0, r.y() + 20.0, 12.0, pal.ink);
        app.hits.push_semantic(
            r,
            format!("recent-file:{i}"),
            HitMeta::button(format!("Open recent file {path}")).group("Recent files"),
        );
    }
}

/// Draw `s` in a specific face (picker rows, sample pane,
/// live entry preview): glyphs rasterized from that face via
/// the text engine, cached per family/char/size. Truncates
/// with "..." to `max_w`. Returns (drawn width, any ink
/// rasterized). This is
/// the honest preview — the same rasterizer commit uses.
#[allow(clippy::too_many_arguments)]
pub(crate) fn draw_face_text(
    p: &mut Painter,
    cache: &mut GlyphCache,
    key: usize,
    font: &Font,
    s: &str,
    x: f32,
    baseline: f32,
    size: f32,
    color: Color,
    bold: bool,
    max_w: f32,
) -> (f32, bool) {
    if cache.len() > 4096 {
        cache.clear();
    }
    let mut shown = s.to_string();
    if font.measure(&shown, size) > max_w {
        while !shown.is_empty() && font.measure(&format!("{shown}..."), size) > max_w {
            shown.pop();
        }
        shown.push_str("...");
    }
    let scale = p.scale();
    let ds = size * scale;
    let bucket = (ds * 16.0).round() as u32;
    let mut pen = x;
    let mut has_ink = false;
    for ch in shown.chars() {
        if ch == '\n' {
            continue;
        }
        let entry = cache.entry((key, ch, bucket)).or_insert_with(|| {
            let gid = font.glyph_id(ch);
            (font.rasterize(gid, ds), font.advance_px(gid, size))
        });
        let (bmp, adv) = (&entry.0, entry.1);
        has_ink |= bmp.data.iter().any(|&a| a > 0);
        p.glyph_at(
            bmp,
            pen + bmp.left as f32 / scale,
            baseline - bmp.top as f32 / scale,
            color,
        );
        if bold {
            let dx = (size * 0.035).round().max(1.0);
            p.glyph_at(
                bmp,
                pen + dx + bmp.left as f32 / scale,
                baseline - bmp.top as f32 / scale,
                color,
            );
        }
        pen += adv;
    }
    (pen - x, has_ink)
}

/// Font picker dialog: modal card over the window — search
/// field, family list (each Latin-covering family named in
/// its own face), true-raster sample pane, Use/Cancel.
/// Selection previews live; only Use font applies it.
pub(crate) fn draw_font_picker(
    app: &mut PaintState,
    text: &Text,
    p: &mut Painter,
    w: f32,
    h: f32,
    pal: &Pal,
) {
    if !app.font_picker_open {
        return;
    }
    let Some(catalog) = &app.font_catalog else {
        return;
    };
    let families = catalog.families().to_vec();
    let omitted = catalog.omitted_color_families;
    let face_total = catalog.face_total;
    let visible = app.font_picker.ensure_visible(&families, FONT_PICKER_ROWS);
    let scroll = app.font_picker.scroll;
    let selected = app.font_picker.selected;
    // A stale selection outside the matches (no-match search)
    // must not preview as if it were chosen.
    let has_match = visible.contains(&selected);
    let query = app.font_picker.query.clone();
    let confirmed = app.text_family.clone();
    let hover = app.hover;
    let entry_sample = app
        .text_entry
        .as_ref()
        .map(|e| e.text.split('\n').next().unwrap_or("").trim().to_string())
        .filter(|s| !s.is_empty());

    // Modal backdrop + opaque dialog panel (Glass rule:
    // dialogs carry reading material, never translucent).
    p.fill_rect(Rect::new(0.0, 0.0, w, h), Color::BLACK.with_alpha(138));
    let d = suite::dialog_rect(w, h, 580.0, 624.0);
    p.shadow(
        d,
        16.0,
        Point::new(0.0, 10.0),
        26.0,
        Color::BLACK.with_alpha(90),
    );
    let top = if pal.card_top.a < 255 {
        pal.paper.lerp(Color::WHITE, 0.07)
    } else {
        pal.card_top
    };
    p.rounded_rect_gradient(d, 16.0, top, pal.paper);
    p.border(d, 16.0, 1.0, pal.border_strong);

    let pad = 22.0;
    let ix = d.x() + pad;
    let iw = d.width() - pad * 2.0;
    suite::crab_mark(p, Point::new(ix + 13.0, d.y() + 30.0), 13.0, CRAB);
    text.draw(p, "Font", ix + 36.0, d.y() + 38.0, 19.0, pal.ink);
    text.draw(
        p,
        &format!(
            "Text tool typeface · {} from {}",
            plural(families.len(), "family", "families"),
            plural(face_total, "face", "faces")
        ),
        ix + 36.0,
        d.y() + 57.0,
        11.5,
        pal.muted,
    );
    // Close (cancel) button.
    let close_r = Rect::new(d.right() - pad - 32.0, d.y() + 16.0, 32.0, 32.0);
    if close_r.contains(hover) {
        p.rounded_rect(close_r, 8.0, pal.card_sel);
    }
    let c = close_r.center();
    p.line(
        Point::new(c.x - 5.0, c.y - 5.0),
        Point::new(c.x + 5.0, c.y + 5.0),
        1.8,
        pal.muted,
    );
    p.line(
        Point::new(c.x + 5.0, c.y - 5.0),
        Point::new(c.x - 5.0, c.y + 5.0),
        1.8,
        pal.muted,
    );
    app.hits
        .push_semantic(close_r, "font-close", HitMeta::button("Close font picker"));

    // Search field.
    let search_r = Rect::new(ix, d.y() + 70.0, iw, 38.0);
    suite::search_bar(
        text,
        p,
        search_r,
        &query,
        "Search families",
        true,
        pal,
        38.0,
    );
    let mag = Point::new(search_r.x() + 18.0, search_r.center().y - 1.0);
    p.circle_border(mag, 6.0, 1.8, pal.muted);
    p.line(
        Point::new(mag.x + 4.5, mag.y + 4.5),
        Point::new(mag.x + 9.0, mag.y + 9.0),
        1.8,
        pal.muted,
    );
    app.hits.push_semantic(
        search_r,
        "font-search",
        HitMeta::button(format!("Search font families {query}")).role(ui::Role::TextField),
    );

    // Family list.
    let list_y = d.y() + 122.0;
    let row_h = 40.0;
    let list_h = FONT_PICKER_ROWS as f32 * row_h + 12.0;
    let list_r = Rect::new(ix, list_y, iw, list_h);
    p.rounded_rect(list_r, 12.0, pal.field);
    p.border(list_r, 12.0, 1.0, pal.border);
    if app.embedded_font.is_none() {
        app.embedded_font = crabby_text::embedded_fallback_font();
    }
    let rows_w = iw - 12.0 - 34.0;
    if visible.is_empty() {
        text.draw_center(
            p,
            &format!("No families match \"{}\"", status_safe(query.trim(), 48)),
            list_r.center().x,
            list_r.center().y,
            13.0,
            pal.muted,
            false,
        );
    }
    for (slot, &fi) in visible
        .iter()
        .skip(scroll)
        .take(FONT_PICKER_ROWS)
        .enumerate()
    {
        let family = &families[fi];
        let r = Rect::new(
            ix + 6.0,
            list_y + 6.0 + slot as f32 * row_h,
            rows_w,
            row_h - 2.0,
        );
        let is_selected = fi == selected;
        if is_selected {
            p.rounded_rect(r, 9.0, pal.card_sel);
            p.rounded_rect(
                Rect::new(r.x(), r.y() + 7.0, 4.0, r.height() - 14.0),
                2.0,
                CRAB,
            );
        } else if r.contains(hover) {
            p.rounded_rect(r, 9.0, pal.hover);
        }
        // Dot marks the family currently in effect.
        if confirmed.as_deref() == Some(family.name.as_str()) {
            p.circle(Point::new(r.x() + 14.0, r.center().y), 4.0, CRAB);
        }
        let meta = if family.embedded {
            "embedded".to_string()
        } else if !family.covers_latin {
            "no Latin".to_string()
        } else if family.face_count > 1 {
            format!("{} faces", family.face_count)
        } else {
            "1 face".to_string()
        };
        let meta_w = text.width(&meta, 11.0);
        text.draw_right(
            p,
            &meta,
            r.right() - 12.0,
            r.center().y + 4.0,
            11.0,
            pal.faint,
            false,
        );
        let name_x = r.x() + 26.0;
        let name_max = r.width() - 26.0 - meta_w - 24.0;
        let baseline = r.center().y + 6.0;
        if family.covers_latin {
            // Name in its own face — the Windows picker
            // behaviour, and a real rasterization proof.
            let (catalog, cache, embedded) = (
                &mut app.font_catalog,
                &mut app.glyph_cache,
                &app.embedded_font,
            );
            let font = if family.embedded {
                embedded.as_ref()
            } else {
                catalog.as_mut().and_then(|c| c.preview_face(fi))
            };
            match font {
                Some(font) => {
                    let (_, has_ink) = draw_face_text(
                        p,
                        cache,
                        fi,
                        font,
                        &family.name,
                        name_x,
                        baseline,
                        17.0,
                        pal.ink,
                        false,
                        name_max,
                    );
                    if !has_ink {
                        // Symbol/math faces can map the name
                        // to blank glyphs; label it readably.
                        let shown = text.fit(&family.name, 14.5, name_max);
                        text.draw(p, &shown, name_x, baseline, 14.5, pal.ink);
                    }
                }
                None => {
                    let shown = text.fit(&family.name, 14.5, name_max);
                    text.draw(p, &shown, name_x, baseline, 14.5, pal.ink);
                }
            }
        } else {
            // No Latin glyphs: the name itself is Latin, so
            // the UI font labels it (flagged "no Latin").
            let shown = text.fit(&family.name, 14.5, name_max);
            text.draw(p, &shown, name_x, baseline, 14.5, pal.ink);
        }
        app.hits.push_semantic(
            r,
            format!("font:{fi}"),
            HitMeta::button(format!("Font {}", family.name))
                .role(ui::Role::ListItem)
                .selected(is_selected)
                .group("Font families"),
        );
    }
    // Scroll buttons + scrollbar in the list's right rail.
    let rail_x = ix + iw - 36.0;
    for (id, ry, up) in [
        ("font-scroll-up", list_y + 6.0, true),
        ("font-scroll-down", list_y + list_h - 30.0, false),
    ] {
        let r = Rect::new(rail_x, ry, 24.0, 24.0);
        if r.contains(hover) {
            p.rounded_rect(r, 7.0, pal.card_sel);
        }
        let c = r.center();
        let (a, b, cc) = if up {
            (
                Point::new(c.x - 5.0, c.y + 3.0),
                Point::new(c.x, c.y - 3.0),
                Point::new(c.x + 5.0, c.y + 3.0),
            )
        } else {
            (
                Point::new(c.x - 5.0, c.y - 3.0),
                Point::new(c.x, c.y + 3.0),
                Point::new(c.x + 5.0, c.y - 3.0),
            )
        };
        p.line(a, b, 1.8, pal.muted);
        p.line(b, cc, 1.8, pal.muted);
        app.hits.push_semantic(
            r,
            id,
            HitMeta::button(if up {
                "Scroll font list up"
            } else {
                "Scroll font list down"
            }),
        );
    }
    let track = Rect::new(rail_x + 8.0, list_y + 36.0, 8.0, list_h - 72.0);
    let frac = if visible.is_empty() {
        1.0
    } else {
        FONT_PICKER_ROWS as f32 / visible.len() as f32
    };
    let pos = if visible.len() > FONT_PICKER_ROWS {
        scroll as f32 / (visible.len() - FONT_PICKER_ROWS) as f32
    } else {
        0.0
    };
    suite::draw_scrollbar(p, track, pal, frac, pos, true);

    // Sample pane: true rasterization of the highlighted
    // family (entry text when typing, else a fixed sample).
    let sample_y = list_y + list_h + 14.0;
    let sample_r = Rect::new(ix, sample_y, iw, 94.0);
    p.rounded_rect(sample_r, 12.0, pal.field);
    p.border(sample_r, 12.0, 1.0, pal.border);
    text.draw(p, "PREVIEW", ix + 14.0, sample_y + 20.0, 10.0, pal.faint);
    if !has_match {
        text.draw(
            p,
            "No family selected. Edit the search or press Esc to cancel.",
            ix + 14.0,
            sample_y + 58.0,
            14.5,
            pal.muted,
        );
    } else if let Some(family) = families.get(selected) {
        text.draw_right(
            p,
            &text.fit(&family.name, 11.5, iw * 0.55),
            ix + iw - 14.0,
            sample_y + 20.0,
            11.5,
            pal.muted,
            false,
        );
        let (catalog, cache, embedded) = (
            &mut app.font_catalog,
            &mut app.glyph_cache,
            &app.embedded_font,
        );
        let font = if family.embedded {
            embedded.as_ref()
        } else {
            catalog.as_mut().and_then(|c| c.preview_face(selected))
        };
        match font {
            Some(font) => {
                draw_face_text(
                    p,
                    cache,
                    selected,
                    font,
                    "AaBbCcDdEe 0123456789",
                    ix + 14.0,
                    sample_y + 58.0,
                    30.0,
                    pal.ink,
                    false,
                    iw - 28.0,
                );
                if family.covers_latin {
                    let line2 = entry_sample
                        .as_deref()
                        .unwrap_or("Crabby Paint, fresh paint!");
                    draw_face_text(
                        p,
                        cache,
                        selected,
                        font,
                        line2,
                        ix + 14.0,
                        sample_y + 86.0,
                        19.0,
                        pal.muted,
                        false,
                        iw - 28.0,
                    );
                }
            }
            None => {
                text.draw(
                    p,
                    "This face could not be loaded.",
                    ix + 14.0,
                    sample_y + 58.0,
                    14.5,
                    pal.warn,
                );
            }
        }
        if !family.covers_latin {
            text.draw(
                p,
                "No Latin glyphs in this face: boxes above are what Latin text would paint.",
                ix + 14.0,
                sample_y + 86.0,
                11.5,
                pal.warn,
            );
        }
    }

    // Footer: honest notes + Cancel / Use font.
    let foot_y = sample_y + 94.0 + 14.0;
    text.draw(
        p,
        "Preview and commit use this face; bold is synthetic.",
        ix,
        foot_y + 14.0,
        11.0,
        pal.faint,
    );
    let note2 = if omitted > 0 {
        format!("{omitted} colour-bitmap families omitted: they rasterize empty.")
    } else {
        "Applies to new text; committed text stays pixels.".to_string()
    };
    text.draw(p, &note2, ix, foot_y + 30.0, 11.0, pal.faint);
    let use_r = Rect::new(d.right() - pad - 124.0, foot_y, 124.0, 38.0);
    let cancel_r = Rect::new(use_r.x() - 104.0, foot_y, 96.0, 38.0);
    small_button(
        text,
        p,
        cancel_r,
        "Cancel",
        Btn::Normal,
        pal,
        cancel_r.contains(hover),
    );
    app.hits.push_semantic(
        cancel_r,
        "font-cancel",
        HitMeta::button("Cancel font picker"),
    );
    small_button(
        text,
        p,
        use_r,
        "Use font",
        if has_match {
            Btn::Accent
        } else {
            Btn::Disabled
        },
        pal,
        has_match && use_r.contains(hover),
    );
    app.hits.push_semantic(
        use_r,
        "font-use",
        HitMeta::button(if has_match {
            "Use selected font"
        } else {
            "Use selected font (no matching family)"
        })
        .disabled(!has_match),
    );
}
