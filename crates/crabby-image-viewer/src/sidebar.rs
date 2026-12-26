//! Image Viewer sidebar: Edit panel (sliders, histogram,
//! export), curation controls and the Info/EXIF panel.
//! Opaque clipped cards in every theme (Glass rule).

use super::*;

/// Adjustment sliders (see `Adjustments::sliders`) plus the
/// straighten slider that follows them in the Edit panel.
pub(crate) const EDIT_ADJ_SLIDERS: usize = 14;
pub(crate) const EDIT_SLIDERS: usize = EDIT_ADJ_SLIDERS + 1;

/// Editor panel layout shared by drawing and input.
/// Editor panel layout shared by drawing and input.
pub(crate) struct EditLayout {
    pub(crate) panel: Rect,
    pub(crate) sliders_top: f32,
    pub(crate) slider_row_h: f32,
}

pub(crate) fn edit_layout(w: f32, h: f32) -> EditLayout {
    let top = top_h();
    EditLayout {
        panel: Rect::new(w - edit_w(), top, edit_w(), h - status_h() - top),
        sliders_top: top + grown(118.0, ui_scale(), 0.5),
        // Density-token row height, clamped so filters + export
        // options still fit the panel at large densities (the
        // Export button overflowed an 800px window at 21px rows).
        slider_row_h: crabby_suite_ui::density_metrics().row_h.clamp(18.0, 20.0),
    }
}

/// Slider rows: 0..14 adjustments, 14 = straighten.
pub(crate) fn edit_slider_track(layout: &EditLayout, i: usize) -> Rect {
    Rect::new(
        layout.panel.x() + 108.0,
        layout.sliders_top + i as f32 * layout.slider_row_h + 6.0,
        layout.panel.width() - 108.0 - 52.0,
        6.0,
    )
}

/// Filter chips in the Edit panel (engine `filters::Filter`).
pub(crate) const FILTERS: [(Filter, &str); 9] = [
    (Filter::None, "None"),
    (Filter::GaussianBlur { sigma: 2.0 }, "Blur"),
    (
        Filter::Sharpen {
            amount: 1.2,
            sigma: 1.0,
        },
        "Sharpen",
    ),
    (Filter::EdgeDetect, "Edge"),
    (Filter::Emboss, "Emboss"),
    (Filter::Median3, "Median"),
    (Filter::Pixelate { block: 12 }, "Pixelate"),
    (Filter::Posterize { levels: 5 }, "Posterize"),
    (Filter::Invert, "Invert"),
];

#[derive(Clone, Copy, PartialEq)]
pub(crate) enum EditBtn {
    Undo,
    Redo,
    Auto,
    Reset,
    FlipH,
    FlipV,
    RotateEdit,
    Compare,
    Export,
    Aspect(usize),
    Filter(usize),
    Format,
    JpegQuality,
    MaxDim,
    ResampleKind,
}

pub(crate) fn edit_buttons(app: &App, layout: &EditLayout) -> Vec<(Rect, EditBtn, String)> {
    let x = layout.panel.x() + 16.0;
    let inner = layout.panel.width() - 32.0;
    let y = layout.sliders_top + EDIT_SLIDERS as f32 * layout.slider_row_h + 8.0;
    let mut out = Vec::new();
    let t = strings(app.locale);
    let row1 = [
        (EditBtn::Undo, t.undo),
        (EditBtn::Redo, t.redo),
        (EditBtn::Auto, t.auto),
        (EditBtn::Reset, t.reset),
    ];
    for (i, (btn, label)) in row1.iter().enumerate() {
        out.push((
            Rect::new(x + i as f32 * (inner / 4.0), y, inner / 4.0 - 6.0, 32.0),
            *btn,
            label.to_string(),
        ));
    }
    // Aspect chips.
    for (i, preset) in AspectPreset::ALL.iter().enumerate() {
        out.push((
            Rect::new(
                x + i as f32 * (inner / 7.0),
                y + 42.0,
                inner / 7.0 - 5.0,
                28.0,
            ),
            EditBtn::Aspect(i),
            if *preset == AspectPreset::Original {
                "Orig".to_string()
            } else {
                preset.label().to_string()
            },
        ));
    }
    let row3 = [
        (EditBtn::FlipH, "Flip H"),
        (EditBtn::FlipV, "Flip V"),
        (EditBtn::RotateEdit, "Rotate"),
        (EditBtn::Compare, t.before),
    ];
    for (i, (btn, label)) in row3.iter().enumerate() {
        out.push((
            Rect::new(
                x + i as f32 * (inner / 4.0),
                y + 80.0,
                inner / 4.0 - 6.0,
                32.0,
            ),
            *btn,
            label.to_string(),
        ));
    }
    // Filter chips (3x3).
    for (i, (_, label)) in FILTERS.iter().enumerate() {
        let col = i % 3;
        let row = i / 3;
        out.push((
            Rect::new(
                x + col as f32 * (inner / 3.0),
                y + 126.0 + row as f32 * 32.0,
                inner / 3.0 - 6.0,
                28.0,
            ),
            EditBtn::Filter(i),
            label.to_string(),
        ));
    }
    // Export options: format / JPEG quality / size cap /
    // resampler (all cycle on click). Short labels so four chips
    // fit the panel width without truncation.
    let size_label = if app.export_max_dim == 0 {
        "Full".to_string()
    } else {
        format!("{}px", app.export_max_dim)
    };
    let resample_label = match app.resample {
        Resample::AreaAverage => "Area",
        other => other.label(),
    };
    let options = [
        (
            EditBtn::Format,
            app.export_format.extension().to_uppercase(),
        ),
        (
            EditBtn::JpegQuality,
            format!("Q{}", app.export_jpeg_quality),
        ),
        (EditBtn::MaxDim, size_label),
        (EditBtn::ResampleKind, resample_label.to_string()),
    ];
    for (i, (btn, label)) in options.into_iter().enumerate() {
        out.push((
            Rect::new(
                x + i as f32 * (inner / 4.0),
                y + 228.0,
                inner / 4.0 - 6.0,
                30.0,
            ),
            btn,
            label,
        ));
    }
    out.push((
        Rect::new(x, y + 264.0, inner, 36.0),
        EditBtn::Export,
        if app.export_format == ExportFormat::Jpeg {
            format!(
                "{} (JPG Q{})",
                strings(app.locale).export_copy,
                app.export_jpeg_quality
            )
        } else {
            format!(
                "{} ({})",
                strings(app.locale).export_copy,
                app.export_format.extension().to_uppercase()
            )
        },
    ));
    out
}

pub(crate) fn draw_edit_panel(
    app: &mut App,
    text: &Text,
    p: &mut Painter,
    w: f32,
    h: f32,
    ip: &ImagePalette,
) {
    let layout = edit_layout(w, h);
    let panel = layout.panel;
    // Opaque clipped card in every theme (Glass rule:
    // panels carry reading material; only chrome is
    // translucent). Geometry/hits unchanged — the card
    // insets inside the reserved panel rect.
    let card = panel.inset(6.0, 6.0, 6.0, 6.0);
    p.shadow(
        card,
        ip.design.radius_card,
        Point::new(0.0, 4.0),
        14.0,
        ip.design.shadow,
    );
    p.rounded_rect(card, ip.design.radius_card, ip.content);
    p.border(card, ip.design.radius_card, 1.0, ip.line);
    p.fill_rect(
        Rect::new(panel.x() + 16.0, panel.y() + 12.0, 36.0, 3.0),
        ip.design.accent_mark,
    );
    let x = panel.x() + 16.0;
    text.draw(
        p,
        strings(app.locale).edit,
        x,
        panel.y() + 32.0,
        20.0,
        ip.ink,
    );
    let stack = app.history.current();
    let state = if stack.is_identity() && app.filter.is_none() {
        strings(app.locale).original_no_edits.to_string()
    } else {
        format!(
            "{} edit step{} · non-destructive",
            app.history.labels().len(),
            if app.history.labels().len() == 1 {
                ""
            } else {
                "s"
            }
        )
    };
    text.draw(p, &state, x, panel.y() + 54.0, 12.0, ip.muted);

    // Histogram of the edited preview.
    let hist_rect = Rect::new(x, panel.y() + 58.0, panel.width() - 32.0, 56.0);
    p.rounded_rect(hist_rect, ip.design.radius_control, ip.canvas);
    p.border(hist_rect, ip.design.radius_control, 1.0, ip.line);
    if let Some(preview) = app.edited_preview() {
        let hist = Histogram::compute(preview);
        // RGB channels (common-normalized, translucent so
        // overlaps read as mixes) with the luma shape overlaid
        // as a narrow pale bar; edge bins keep the accent
        // clipping warning colour on the luma overlay.
        let channels = hist.channel_bars(72);
        let luma = hist.luma_bars(72);
        let bw = (hist_rect.width() - 16.0) / luma.len() as f32;
        let channel_colors = [
            Color::rgb(0xff, 0x5a, 0x5a).with_alpha(205),
            Color::rgb(0x51, 0xd8, 0x7a).with_alpha(205),
            Color::rgb(0x5a, 0x8c, 0xff).with_alpha(205),
        ];
        for (channel, color) in channels.iter().zip(channel_colors) {
            for (i, v) in channel.iter().enumerate() {
                let bh = (*v).powf(0.55) * (hist_rect.height() - 30.0);
                let bx = hist_rect.x() + 8.0 + i as f32 * bw;
                let by = hist_rect.bottom() - 22.0 - bh;
                p.fill_rect(Rect::new(bx, by, (bw * 0.85).max(1.0), bh.max(1.0)), color);
            }
        }
        for (i, v) in luma.iter().enumerate() {
            let bh = (*v).powf(0.55) * (hist_rect.height() - 30.0);
            let bx = hist_rect.x() + 8.0 + i as f32 * bw + bw * 0.3;
            let by = hist_rect.bottom() - 22.0 - bh;
            let color = if i < 4 || i > luma.len() - 5 {
                ip.accent
            } else {
                ip.on_pill.with_alpha(110)
            };
            p.fill_rect(Rect::new(bx, by, (bw * 0.3).max(1.0), bh.max(1.0)), color);
        }
        let (black, white) = hist.clipped();
        let clip = format!(
            "RGB histogram · clipped {:.1}% black · {:.1}% white",
            black * 100.0,
            white * 100.0
        );
        text.draw(
            p,
            &clip,
            hist_rect.x() + 10.0,
            hist_rect.bottom() - 7.0,
            11.0,
            ip.on_pill.with_alpha(190),
        );
    }

    // Sliders.
    let sliders = stack.adj.sliders();
    for i in 0..EDIT_SLIDERS {
        let (label, value, min, max) = if i < EDIT_ADJ_SLIDERS {
            sliders[i]
        } else {
            ("Straighten", stack.straighten_deg, -15.0, 15.0)
        };
        let row_y = layout.sliders_top + i as f32 * layout.slider_row_h;
        if i == app.edit_focus {
            p.rounded_rect(
                Rect::new(
                    x - 6.0,
                    row_y - 3.0,
                    panel.width() - 20.0,
                    layout.slider_row_h,
                ),
                7.0,
                ip.accent.with_alpha(28),
            );
        }
        text.draw(p, label, x, row_y + 14.0, 12.5, ip.ink);
        let track = edit_slider_track(&layout, i);
        let frac = ((value - min) / (max - min)).clamp(0.0, 1.0);
        p.rounded_rect(track, 3.0, ip.line.with_alpha(140));
        // Center tick for bipolar sliders.
        if min < 0.0 {
            let cx = track.x() + track.width() / 2.0;
            p.line(
                Point::new(cx, track.y() - 3.0),
                Point::new(cx, track.bottom() + 3.0),
                1.0,
                ip.faint,
            );
        }
        if min < 0.0 {
            let cx = track.x() + track.width() / 2.0;
            let kx = track.x() + track.width() * frac;
            let (fx, fw) = if kx >= cx {
                (cx, kx - cx)
            } else {
                (kx, cx - kx)
            };
            if fw > 1.0 {
                p.rounded_rect(Rect::new(fx, track.y(), fw, track.height()), 3.0, ip.accent);
            }
        } else {
            let fill_w = (track.width() * frac).max(6.0);
            p.rounded_rect(
                Rect::new(track.x(), track.y(), fill_w, track.height()),
                3.0,
                ip.accent,
            );
        }
        let knob = Point::new(track.x() + track.width() * frac, track.center().y);
        p.circle(knob, 8.0, ip.card_solid);
        p.circle_border(knob, 8.0, 1.6, ip.accent);
        let shown = if i == 0 {
            format!("{value:+.2}")
        } else if i == 11 || i == EDIT_SLIDERS - 1 {
            format!("{value:+.1}°")
        } else {
            format!("{:+.0}", value * 100.0)
        };
        text.draw(p, &shown, track.right() + 8.0, row_y + 14.0, 12.0, ip.muted);
    }

    // Filter heading above the chips.
    text.draw(
        p,
        &format!("{} · {}", strings(app.locale).filter, app.filter.label()),
        x,
        layout.sliders_top + EDIT_SLIDERS as f32 * layout.slider_row_h + 8.0 + 122.0,
        12.0,
        ip.muted,
    );
    // Buttons.
    for (i, (r, btn, label)) in edit_buttons(app, &layout).into_iter().enumerate() {
        let enabled = match btn {
            EditBtn::Undo => app.history.can_undo(),
            EditBtn::Redo => app.history.can_redo(),
            _ => true,
        };
        let accent = btn == EditBtn::Export
            || (btn == EditBtn::Compare && app.compare_before)
            || matches!(btn, EditBtn::Filter(i) if FILTERS[i].0 == app.filter);
        pill_button(
            p,
            text,
            ip,
            r,
            &label,
            accent,
            enabled,
            app.hover_fades.fade((4, i), r.contains(app.hover)),
            12.5,
        );
    }
    let _crop_label = if stack.crop.is_full() {
        "Crop: full frame".to_string()
    } else {
        let (ow, oh) = app
            .image
            .as_ref()
            .map(|img| stack.output_dims(img.width, img.height))
            .unwrap_or((0, 0));
        format!("Crop output: {ow} × {oh} px")
    };
}

/// Info-panel Library curation card layout (favorite, stars,
/// tag entry, add-to-album), shared by drawing and input.
pub(crate) struct CurationLayout {
    pub(crate) card: Rect,
    pub(crate) favorite: Rect,
    pub(crate) stars: [Rect; 5],
    pub(crate) tag_field: Rect,
    pub(crate) tag_add: Rect,
    pub(crate) album: Rect,
}

pub(crate) fn curation_layout(panel: Rect, bottom: f32) -> CurationLayout {
    // Card geometry grows sub-linearly with display scale so
    // the scaled labels ("Favorited", album button) keep
    // fitting their controls at 125%/150%.
    let f = grown(1.0, ui_scale(), 0.45);
    let card_h = 178.0 * f;
    let card = Rect::new(
        panel.x() + 14.0,
        bottom - card_h - 14.0,
        panel.width() - 28.0,
        card_h,
    );
    let x = card.x() + 14.0;
    let inner = card.width() - 28.0;
    let fav_w = grown(118.0, ui_scale(), 0.6);
    let star_w = grown(26.0, ui_scale(), 0.45);
    let add_w = grown(58.0, ui_scale(), 0.6);
    CurationLayout {
        card,
        favorite: Rect::new(x, card.y() + 36.0 * f, fav_w, 34.0 * f),
        stars: std::array::from_fn(|i| {
            Rect::new(
                x + fav_w + 10.0 + i as f32 * star_w,
                card.y() + 36.0 * f,
                star_w - 2.0,
                34.0 * f,
            )
        }),
        tag_field: Rect::new(x, card.y() + 94.0 * f, inner - add_w - 8.0, 34.0 * f),
        tag_add: Rect::new(x + inner - add_w, card.y() + 94.0 * f, add_w, 34.0 * f),
        album: Rect::new(x, card.y() + 136.0 * f, inner, 34.0 * f),
    }
}

pub(crate) fn draw_curation(
    app: &App,
    text: &Text,
    p: &mut Painter,
    panel: Rect,
    bottom: f32,
    ip: &ImagePalette,
) {
    let layout = curation_layout(panel, bottom);
    let card = layout.card;
    p.shadow(
        card,
        ip.design.radius_card,
        Point::new(0.0, 2.0),
        8.0,
        ip.design.shadow,
    );
    p.rounded_rect(card, ip.design.radius_card, ip.card);
    p.border(card, ip.design.radius_card, 1.0, ip.line);
    let f = grown(1.0, ui_scale(), 0.45);
    text.draw(
        p,
        strings(app.locale).library,
        card.x() + 14.0,
        card.y() + 24.0 * f,
        14.0,
        ip.ink,
    );
    let entry = app.current_entry();
    let favorite = entry.map(|e| e.favorite).unwrap_or(false);
    let rating = entry.map(|e| e.rating).unwrap_or(0);
    let tags: &[String] = entry.map(|e| e.tags.as_slice()).unwrap_or(&[]);
    // Favorite toggle.
    pill_button(
        p,
        text,
        ip,
        layout.favorite,
        if favorite {
            strings(app.locale).favorited
        } else {
            strings(app.locale).favorite
        },
        favorite,
        true,
        app.hover_fades
            .fade((5, 0), layout.favorite.contains(app.hover)),
        12.5,
    );
    // Star rating (drawn stars; click again to clear).
    for (i, r) in layout.stars.iter().enumerate() {
        let filled = (i as u8) < rating;
        draw_star(
            p,
            r.center(),
            grown(10.0, ui_scale(), 0.45),
            if filled {
                ip.accent
            } else {
                ip.faint.with_alpha(120)
            },
        );
    }
    let tag_line = if tags.is_empty() {
        "No tags yet".to_string()
    } else {
        tags.iter()
            .map(|t| format!("#{t}"))
            .collect::<Vec<_>>()
            .join("  ")
    };
    let tag_line = text.fit(&tag_line, 12.0, card.width() - 28.0);
    text.draw(
        p,
        &tag_line,
        card.x() + 14.0,
        card.y() + 86.0 * f,
        12.0,
        ip.muted,
    );
    // Tag entry field + Add.
    let field = layout.tag_field;
    p.rounded_rect(field, ip.design.radius_control, ip.field);
    p.border(
        field,
        9.0,
        if app.tag_focus { 1.8 } else { 1.0 },
        if app.tag_focus { ip.accent } else { ip.line },
    );
    let shown = if app.tag_text.is_empty() {
        "Add a tag".to_string()
    } else {
        app.tag_text.clone()
    };
    let shown = text.fit(&shown, 12.5, field.width() - 24.0);
    text.draw(
        p,
        &shown,
        field.x() + 10.0,
        field.center().y + 4.5,
        12.5,
        if app.tag_text.is_empty() {
            ip.faint
        } else {
            ip.ink
        },
    );
    if app.tag_focus {
        let cx = field.x() + 12.0 + text.width(&shown, 12.5);
        p.line(
            Point::new(cx, field.y() + 8.0),
            Point::new(cx, field.bottom() - 8.0),
            1.6,
            ip.accent,
        );
    }
    pill_button(
        p,
        text,
        ip,
        layout.tag_add,
        "Add",
        false,
        true,
        app.hover_fades
            .fade((5, 1), layout.tag_add.contains(app.hover)),
        12.5,
    );
    // Add to a user album.
    let album_label = if app.library.user_albums().is_empty() {
        "Add to album (creates Keepers)".to_string()
    } else {
        format!(
            "Add to album ({} album{})",
            app.library.user_albums().len(),
            if app.library.user_albums().len() == 1 {
                ""
            } else {
                "s"
            }
        )
    };
    pill_button(
        p,
        text,
        ip,
        layout.album,
        &album_label,
        false,
        true,
        app.hover_fades
            .fade((5, 2), layout.album.contains(app.hover)),
        12.5,
    );
}

pub(crate) fn curation_click(app: &mut App, pt: Point, w: f32, h: f32) -> bool {
    let top = if app.chrome { top_h() } else { 0.0 };
    let bottom = if app.chrome { h - status_h() } else { h };
    let panel = Rect::new(w - info_w(), top, info_w(), bottom - top);
    let layout = curation_layout(panel, bottom);
    if layout.favorite.contains(pt) {
        app.toggle_favorite();
    } else if let Some(i) = layout.stars.iter().position(|r| r.contains(pt)) {
        app.set_current_rating(i as u8 + 1);
    } else if layout.tag_field.contains(pt) {
        app.tag_focus = true;
        app.search_focus = false;
    } else if layout.tag_add.contains(pt) {
        app.add_current_tag();
    } else if layout.album.contains(pt) {
        app.add_current_to_album();
    } else {
        return false;
    }
    true
}

pub(crate) fn draw_info(
    app: &mut App,
    text: &Text,
    p: &mut Painter,
    w: f32,
    h: f32,
    ip: &ImagePalette,
) {
    let top = if app.chrome { top_h() } else { 0.0 };
    let bottom = if app.chrome { h - status_h() } else { h };
    let panel = Rect::new(w - info_w(), top, info_w(), bottom - top);
    // Opaque clipped card in every theme (see Edit panel).
    let card = panel.inset(6.0, 6.0, 6.0, 6.0);
    p.shadow(
        card,
        ip.design.radius_card,
        Point::new(0.0, 4.0),
        14.0,
        ip.design.shadow,
    );
    p.rounded_rect(card, ip.design.radius_card, ip.content);
    p.border(card, ip.design.radius_card, 1.0, ip.line);
    p.fill_rect(
        Rect::new(panel.x() + 18.0, top + 12.0, 36.0, 3.0),
        ip.design.accent_mark,
    );
    let f = grown(1.0, ui_scale(), 0.5);
    text.draw(
        p,
        strings(app.locale).info,
        panel.x() + 18.0,
        top + 34.0 * f,
        19.0,
        ip.ink,
    );
    let name = app.current().map(|i| i.name.clone()).unwrap_or_default();
    let name = text.fit(&name, 13.0, panel.width() - 36.0);
    text.draw(p, &name, panel.x() + 18.0, top + 58.0 * f, 13.0, ip.muted);
    let mut rows: Vec<(String, String)> = Vec::new();
    if let Some(img) = &app.image {
        rows.push((
            strings(app.locale).dimensions.into(),
            format!("{} × {} px", img.width, img.height),
        ));
        let mp = img.width as f64 * img.height as f64 / 1_000_000.0;
        rows.push((strings(app.locale).megapixels.into(), format!("{mp:.1} MP")));
    }
    if let Some(player) = &app.anim {
        rows.push((
            strings(app.locale).animation.into(),
            format!(
                "{} \u{b7} {} frames \u{b7} {:.1} s",
                player.anim.kind.label(),
                player.anim.frames.len(),
                player.anim.pass_duration_ms() as f64 / 1000.0
            ),
        ));
        rows.push((
            strings(app.locale).frame.into(),
            format!(
                "{} / {} \u{b7} {}",
                player.frame + 1,
                player.anim.frames.len(),
                player.anim.loop_label()
            ),
        ));
    }
    // Aggregate analysis (palette/sharpness/exposure) — the
    // same summary the agent analyze verb returns.
    let analysis = app.current_analysis();
    if let Some(a) = &analysis {
        rows.push((strings(app.locale).analysis.into(), a.summary()));
        rows.push((
            strings(app.locale).sharpness.into(),
            format!(
                "{} ({:.0}%)",
                sharpness_label(a.sharpness),
                a.sharpness * 100.0
            ),
        ));
        rows.push((
            strings(app.locale).palette.into(),
            a.palette
                .iter()
                .take(4)
                .map(|c| c.hex())
                .collect::<Vec<_>>()
                .join(" "),
        ));
    }
    rows.extend(app.fields.iter().cloned());
    if rows.is_empty() {
        text.draw(
            p,
            strings(app.locale).no_exif,
            panel.x() + 18.0,
            top + 96.0 * f,
            13.0,
            ip.muted,
        );
    }
    let mut y = top + 88.0 * f;
    for (label, value) in rows {
        if y > bottom - grown(178.0, ui_scale(), 0.45) - 30.0 {
            break;
        }
        text.draw(p, &label, panel.x() + 18.0, y, 12.5, ip.faint);
        // Value gets whatever the (scaled) label leaves, so
        // long values stop ellipsising at 125%/150% just
        // because the reserve was a fixed 140px.
        let label_w = text.width(&label, 12.5);
        let value = text.fit(&value, 13.5, (panel.width() - 48.0 - label_w).max(40.0));
        let vw = text.width(&value, 13.5);
        text.draw(p, &value, panel.right() - 18.0 - vw, y, 13.5, ip.ink);
        y += 27.0 * grown(1.0, ui_scale(), 0.25);
        p.line(
            Point::new(panel.x() + 18.0, y - 18.0 * f),
            Point::new(panel.right() - 18.0, y - 18.0 * f),
            1.0,
            ip.line.with_alpha(90),
        );
    }
    // Palette swatch strip above the curation card.
    if let Some(a) = &analysis {
        if !a.palette.is_empty() {
            let sw_y = bottom - grown(178.0, ui_scale(), 0.45) - 34.0;
            if sw_y > y {
                let sw_w = (panel.width() - 36.0) / a.palette.len() as f32;
                for (i, c) in a.palette.iter().enumerate() {
                    let r = Rect::new(panel.x() + 18.0 + i as f32 * sw_w, sw_y, sw_w - 4.0, 14.0);
                    p.rounded_rect(r, 4.0, Color::rgb(c.r, c.g, c.b));
                    p.border(r, 4.0, 1.0, ip.line.with_alpha(120));
                }
            }
        }
    }
    draw_curation(app, text, p, panel, bottom, ip);
}
