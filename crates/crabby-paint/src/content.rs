//! Content: the inspector column (colour, layers, mask,
//! adjust) and the canvas pixel blit.

use super::*;
use crate::chrome::{begin_card, draw_field, draw_section_heading, end_card, small_button};
use crate::theme::PaintDesign;

pub(crate) fn draw_palette(
    app: &mut PaintState,
    text: &Text,
    p: &mut Painter,
    x: f32,
    y: f32,
    w: f32,
    h: f32,
    pal: &Pal,
    design: &PaintDesign,
) {
    // Inspector card (translucent in Glass; the canvas card
    // beside it stays opaque), contents clipped to radius.
    let panel = Rect::new(x, y, w, h);
    begin_card(
        p,
        panel,
        design.radius_card,
        design.surface_card,
        design.is_glass(),
    );
    draw_section_heading(
        text,
        p,
        crabby_paint::strings::tr(&app.lang, "colour"),
        x + 16.0,
        y + 28.0,
        pal.ink,
        pal.accent_ink,
    );
    // Primary / secondary swatches (gradient ends) + swap.
    let swatch = Rect::new(x + 16.0, y + 36.0, 52.0, 30.0);
    p.rounded_rect(swatch, 9.0, Color::from_argb_u32(app.color));
    p.border(swatch, 9.0, 1.8, pal.accent_ink);
    let swatch2 = Rect::new(x + 76.0, y + 36.0, 52.0, 30.0);
    p.rounded_rect(swatch2, 9.0, Color::from_argb_u32(app.color2));
    p.border(swatch2, 9.0, 1.0, pal.border);
    app.hits.push_semantic(
        swatch2,
        "set-secondary",
        HitMeta::button(format!(
            "Secondary colour #{:06x}, set from primary",
            app.color2 & 0xffffff
        )),
    );
    let swap = Rect::new(x + 136.0, y + 36.0, w - 152.0, 30.0);
    // small_button (shrink-to-fit): suite::button padding
    // would truncate Échanger/Tauschen in this width.
    small_button(
        text,
        p,
        swap,
        crabby_paint::strings::tr(&app.lang, "swap"),
        Btn::Normal,
        pal,
        swap.contains(app.hover),
    );
    app.hits.push_semantic(
        swap,
        "swap-colors",
        HitMeta::button("Swap primary and secondary colours"),
    );
    text.draw(
        p,
        crabby_paint::strings::tr(&app.lang, "primary_secondary"),
        x + 16.0,
        y + 80.0,
        11.0,
        pal.faint,
    );
    // Hex field.
    let field = Rect::new(x + 16.0, y + 86.0, w - 32.0, 30.0);
    draw_field(p, field, pal, app.focus_hex);
    let shown = if app.focus_hex {
        app.hex_text.clone()
    } else {
        format!("#{:06x}", app.color & 0xffffff)
    };
    text.draw(p, &shown, field.x() + 12.0, y + 106.0, 14.5, pal.ink);
    text.draw_right(
        p,
        crabby_paint::strings::tr(&app.lang, "click_to_type"),
        x + w - 28.0,
        y + 106.0,
        11.0,
        pal.faint,
        false,
    );
    app.hits.push_semantic(
        field,
        "hex-field",
        HitMeta::button(format!("Primary colour hex #{:06x}", app.color & 0xffffff))
            .role(ui::Role::TextField),
    );

    // Palette grid.
    let cols = 6;
    let cell = (w - 32.0 - (cols as f32 - 1.0) * 7.0) / cols as f32;
    let gy = y + 118.0;
    for (i, color) in PALETTE.iter().enumerate() {
        let col = i % cols;
        let row = i / cols;
        let r = Rect::new(
            x + 16.0 + col as f32 * (cell + 7.0),
            gy + row as f32 * 21.0,
            cell,
            19.0,
        );
        p.rounded_rect(r, 7.0, Color::from_argb_u32(*color));
        if *color == app.color {
            p.border(r, 7.0, 2.2, pal.accent_ink);
        } else {
            p.border(r, 7.0, 1.0, pal.border);
        }
        app.hits.push_semantic(
            r,
            format!("color:{i}"),
            HitMeta::button(format!("Colour #{:06x}", color & 0xffffff))
                .role(ui::Role::RadioButton)
                .selected(*color == app.color)
                .checked(*color == app.color)
                .group("Palette colours"),
        );
    }
    let mut cy = gy + 5.0 * 21.0 + 2.0;
    // Harmonies of the current colour.
    text.draw(
        p,
        crabby_paint::strings::tr(&app.lang, "harmonies"),
        x + 16.0,
        cy + 12.0,
        12.0,
        pal.muted,
    );
    for (i, color) in harmonies(app.color).iter().enumerate() {
        let r = Rect::new(x + 88.0 + i as f32 * 27.0, cy, 23.0, 20.0);
        p.rounded_rect(r, 6.0, Color::from_argb_u32(*color));
        p.border(r, 6.0, 1.0, pal.border);
        app.hits.push_semantic(
            r,
            format!("harmony:{i}"),
            HitMeta::button(format!("Harmony colour #{:06x}", color & 0xffffff))
                .group("Harmony colours"),
        );
    }
    cy += 23.0;
    // Recent colours.
    text.draw(
        p,
        crabby_paint::strings::tr(&app.lang, "recent"),
        x + 16.0,
        cy + 12.0,
        12.0,
        pal.muted,
    );
    if app.recent.is_empty() {
        text.draw(
            p,
            crabby_paint::strings::tr(&app.lang, "picked_colours_hint"),
            x + 72.0,
            cy + 12.0,
            11.5,
            pal.faint,
        );
    } else {
        for (i, color) in app.recent.iter().take(5).enumerate() {
            let r = Rect::new(x + 88.0 + i as f32 * 27.0, cy, 23.0, 20.0);
            if r.x() + cell > x + w - 12.0 {
                break;
            }
            p.rounded_rect(r, 6.0, Color::from_argb_u32(*color));
            p.border(r, 6.0, 1.0, pal.border);
            app.hits.push_semantic(
                r,
                format!("recent:{i}"),
                HitMeta::button(format!("Recent colour #{:06x}", color & 0xffffff))
                    .group("Recent colours"),
            );
        }
    }
    cy += 23.0;

    // Layers (top layer first).
    draw_section_heading(
        text,
        p,
        crabby_paint::strings::tr(&app.lang, "layers"),
        x + 16.0,
        cy + 14.0,
        pal.ink,
        pal.accent_ink,
    );
    let tr = |key: &str| crabby_paint::strings::tr(&app.lang, key);
    let layer_btns: [(&str, &str); 6] = [
        (tr("layer_add"), "layer:add"),
        (tr("layer_dup"), "layer:dup"),
        (tr("layer_del"), "layer:del"),
        (tr("layer_up"), "layer:up"),
        (tr("layer_down"), "layer:down"),
        (tr("layer_merge"), "layer:merge"),
    ];
    let bw = (w - 32.0 - 5.0 * 6.0) / 6.0;
    for (i, (label, id)) in layer_btns.iter().enumerate() {
        let r = Rect::new(x + 16.0 + i as f32 * (bw + 6.0), cy + 20.0, bw, 26.0);
        small_button(text, p, r, label, Btn::Normal, pal, r.contains(app.hover));
        let a11y_label = match *id {
            "layer:add" => "Add layer",
            "layer:dup" => "Duplicate layer",
            "layer:del" => "Delete layer",
            "layer:up" => "Move layer up",
            "layer:down" => "Move layer down",
            _ => "Merge layer down",
        };
        app.hits
            .push_semantic(r, *id, HitMeta::button(a11y_label).group("Layer actions"));
    }
    cy += 48.0;
    // Fewer layer rows on short panels so the Adjust section
    // below (incl. the adjustment-layer toggle) stays reachable
    // instead of vanishing once a third/fourth layer exists.
    let max_rows = if h < 720.0 { 3usize } else { 4usize };
    let total = app.doc.layers.len();
    // Scrollable window over the stack (top first): every
    // layer is reachable via the More/Top button below, and
    // the window follows the active layer.
    let active_from_top = total.saturating_sub(1 + app.doc.active);
    if active_from_top < app.layer_scroll {
        app.layer_scroll = active_from_top;
    } else if active_from_top >= app.layer_scroll + max_rows {
        app.layer_scroll = active_from_top + 1 - max_rows;
    }
    app.layer_scroll = app.layer_scroll.min(total.saturating_sub(max_rows));
    for (row, idx) in (0..total)
        .rev()
        .skip(app.layer_scroll)
        .take(max_rows)
        .enumerate()
    {
        let layer = &app.doc.layers[idx];
        let r = Rect::new(x + 16.0, cy + row as f32 * 32.0, w - 32.0, 30.0);
        let active = idx == app.doc.active;
        if active {
            p.rounded_rect(r, 9.0, pal.card_sel);
            p.border(r, 9.0, 1.5, pal.accent_ink);
        } else if r.contains(app.hover) {
            p.rounded_rect(r, 9.0, pal.chip);
        }
        // Visibility eye (drawn, not a glyph).
        let eye = Rect::new(r.x() + 6.0, r.y() + 7.0, 24.0, 24.0);
        let ec = Point::new(eye.x() + 12.0, eye.y() + 12.0);
        let eye_color = if layer.visible { pal.ink } else { pal.faint };
        p.circle_border(ec, 7.0, 1.8, eye_color);
        if layer.visible {
            p.circle(ec, 3.0, pal.accent);
        } else {
            p.line(
                Point::new(ec.x - 8.0, ec.y + 8.0),
                Point::new(ec.x + 8.0, ec.y - 8.0),
                2.0,
                pal.faint,
            );
        }
        let meta = format!(
            "{}%{}{}",
            (layer.opacity * 100.0).round() as i32,
            if layer.blend == crabby_paint::BlendMode::Normal {
                String::new()
            } else {
                format!(" {}", layer.blend.label())
            },
            if layer.has_mask() { " · mask" } else { "" },
        );
        let meta = if layer.is_adjustment() {
            format!("{meta} · adj")
        } else {
            meta
        };
        text.draw(
            p,
            &text.fit(
                &layer.name,
                13.0,
                (w - 90.0 - text.width(&meta, 11.5)).max(36.0),
            ),
            r.x() + 38.0,
            r.y() + 21.0,
            13.0,
            if active { pal.ink } else { pal.muted },
        );
        text.draw_right(
            p,
            &meta,
            r.x() + r.width() - 10.0,
            r.y() + 21.0,
            11.5,
            pal.muted,
            false,
        );
        app.hits.push_semantic(
            r,
            format!("layer:select:{idx}"),
            HitMeta::button(format!("Layer {} {}", layer.name, meta))
                .role(ui::Role::ListItem)
                .selected(active)
                .group("Layers"),
        );
        app.hits.push_semantic(
            eye,
            format!("layer:eye:{idx}"),
            HitMeta::button(format!(
                "{} layer {}",
                if layer.visible { "Hide" } else { "Show" },
                layer.name
            ))
            .role(ui::Role::ToggleButton)
            .checked(layer.visible),
        );
    }
    cy += max_rows.min(total) as f32 * 32.0 + 2.0;
    if total > max_rows {
        let below = total - max_rows - app.layer_scroll;
        let label = if below > 0 {
            format!("+ {below} more layers below")
        } else {
            "Show top layers".to_string()
        };
        let r = Rect::new(x + 16.0, cy, w - 32.0, 22.0);
        small_button(text, p, r, &label, Btn::Ghost, pal, r.contains(app.hover));
        app.hits.push_semantic(
            r,
            "layer:scroll",
            HitMeta::button(format!("Scroll layer list: {label}")).group("Layers"),
        );
        cy += 24.0;
    }
    // Opacity + blend for the active layer. Row height follows
    // the shared density tokens (clamped so the panel still fits).
    let row_h = crabby_suite_ui::density_metrics()
        .control_h
        .clamp(26.0, 28.0);
    let third = (w - 32.0 - 16.0) / 3.0;
    // Blend-mode names come from the document crate and
    // stay English for now. Adjustment layers blend too:
    // the adjusted composite blends with the backdrop.
    let blend_label = app.doc.active_layer().blend.label();
    let opacity_label = crabby_paint::strings::tr(&app.lang, "opacity");
    for (i, (label, id)) in [
        (
            format!("{opacity_label} -"),
            "layer:opacity-down".to_string(),
        ),
        (format!("{opacity_label} +"), "layer:opacity-up".to_string()),
        (
            blend_label.to_string(),
            format!("layer:blend:{}", app.doc.active),
        ),
    ]
    .iter()
    .enumerate()
    {
        let r = Rect::new(x + 16.0 + i as f32 * (third + 8.0), cy, third, row_h);
        small_button(text, p, r, label, Btn::Normal, pal, r.contains(app.hover));
        app.hits.push_semantic(
            r,
            id.clone(),
            HitMeta::button(if id.starts_with("layer:blend") {
                format!("Layer blend mode {label}")
            } else {
                label.clone()
            })
            .group("Layer properties"),
        );
    }
    cy += row_h + 6.0;
    // Layer mask panel: real mask engine (add/invert/apply/
    // remove + paint hide/reveal). Disabled states are honest:
    // invert/apply/remove need a mask on the active layer.
    let has_mask = app.doc.active_layer().has_mask();
    text.draw(
        p,
        crabby_paint::strings::tr(&app.lang, if has_mask { "mask_on" } else { "mask_none" }),
        x + 16.0,
        cy + 12.0,
        12.0,
        pal.muted,
    );
    cy += 14.0;
    let paint_label = crabby_paint::strings::tr(
        &app.lang,
        match app.mask_paint {
            None => "mask_paint_off",
            Some(0) => "mask_paint_hide",
            Some(_) => "mask_paint_reveal",
        },
    );
    let mask_btns: [(&str, &str, bool, bool); 6] = [
        (
            paint_label,
            "layer:mask-paint",
            true,
            app.mask_paint.is_some(),
        ),
        (tr("layer_add"), "layer:mask-add", true, false),
        (tr("invert"), "layer:mask-invert", has_mask, false),
        (
            tr("apply"),
            "layer:mask-apply",
            has_mask && !app.doc.active_layer().is_adjustment(),
            false,
        ),
        (tr("remove"), "layer:mask-remove", has_mask, false),
        (
            tr(if app.gradient_radial {
                "radial"
            } else {
                "linear"
            }),
            "gradient-kind",
            true,
            app.gradient_radial,
        ),
    ];
    for (i, (label, id, enabled, selected)) in mask_btns.iter().enumerate() {
        let col = i % 3;
        let row = i / 3;
        let r = Rect::new(
            x + 16.0 + col as f32 * (third + 8.0),
            cy + row as f32 * (row_h + 5.0),
            third,
            row_h,
        );
        let style = if !enabled {
            Btn::Disabled
        } else if *selected {
            Btn::Selected
        } else {
            Btn::Normal
        };
        small_button(text, p, r, label, style, pal, r.contains(app.hover));
        app.hits.push_semantic(
            r,
            *id,
            HitMeta::button(match *id {
                "layer:mask-paint" => format!("Mask paint mode {label}"),
                "layer:mask-add" => "Add layer mask".to_string(),
                "layer:mask-invert" => "Invert layer mask".to_string(),
                "layer:mask-apply" => "Apply layer mask".to_string(),
                "layer:mask-remove" => "Remove layer mask".to_string(),
                _ => format!("Gradient kind {label}"),
            })
            .role(if matches!(*id, "layer:mask-paint" | "gradient-kind") {
                ui::Role::ToggleButton
            } else {
                ui::Role::Button
            })
            .checked(*selected)
            .disabled(!*enabled)
            .group("Layer mask"),
        );
    }
    cy += 2.0 * (row_h + 5.0) + 2.0;

    // Adjustments (active layer, or adjustment layers with
    // the As layer toggle) + whole-document transforms.
    if cy + 155.0 < y + h {
        draw_section_heading(
            text,
            p,
            crabby_paint::strings::tr(&app.lang, "adjust"),
            x + 16.0,
            cy + 14.0,
            pal.ink,
            pal.accent_ink,
        );
        // Heading-row controls: Hue (no grid slot left) and
        // the destructive / adjustment-layer mode toggle.
        // Widths leave the heading (Anpassen/Ajuster)
        // clear; labels shrink-to-fit inside them.
        let hue_r = Rect::new(x + w - 16.0 - 128.0, cy - 4.0, 46.0, 24.0);
        small_button(
            text,
            p,
            hue_r,
            &format!("{}+30", tr("hue")),
            Btn::Ghost,
            pal,
            hue_r.contains(app.hover),
        );
        app.hits.push_semantic(
            hue_r,
            "hue",
            HitMeta::button("Adjust Hue+30").group("Adjustments"),
        );
        let toggle_r = Rect::new(x + w - 16.0 - 76.0, cy - 4.0, 76.0, 24.0);
        small_button(
            text,
            p,
            toggle_r,
            tr(if app.adjust_as_layer {
                "as_layer_on"
            } else {
                "as_layer_off"
            }),
            if app.adjust_as_layer {
                Btn::Selected
            } else {
                Btn::Normal
            },
            pal,
            toggle_r.contains(app.hover),
        );
        app.hits.push_semantic(
            toggle_r,
            "adjust-as-layer",
            HitMeta::button("Adjustments as non-destructive layers")
                .role(ui::Role::ToggleButton)
                .checked(app.adjust_as_layer)
                .group("Adjustments"),
        );
        cy += 24.0;
        // Sepia is the same word in all four locales.
        let actions: [(&str, &str); 18] = [
            (tr("invert"), "invert"),
            (tr("gray"), "gray"),
            ("Sepia", "sepia"),
            (tr("blur"), "blur"),
            (tr("sharpen"), "sharpen"),
            (tr("bright"), "bright"),
            (tr("contrast"), "contrast"),
            (tr("saturate"), "saturate"),
            (tr("flip_h"), "flip-h"),
            (tr("flip_v"), "flip-v"),
            (tr("rotate"), "rotate"),
            (tr("sel_clear"), "clear"),
            (tr("posterize"), "posterize"),
            (tr("threshold"), "threshold"),
            (tr("auto_levels"), "auto-levels"),
            (tr("emboss"), "emboss"),
            (tr("edge"), "edge"),
            (tr("pixelate"), "pixelate"),
        ];
        for (i, (label, id)) in actions.iter().enumerate() {
            let col = i % 4;
            let row = i / 4;
            let cell_w = (w - 32.0 - 18.0) / 4.0;
            let r = Rect::new(
                x + 16.0 + col as f32 * (cell_w + 6.0),
                cy + row as f32 * 27.0,
                cell_w,
                25.0,
            );
            small_button(text, p, r, label, Btn::Ghost, pal, r.contains(app.hover));
            app.hits.push_semantic(
                r,
                *id,
                HitMeta::button(format!("Adjust {label}")).group("Adjustments"),
            );
        }
    }
    end_card(p, panel, design.radius_card, design.surface_card_border);
}

pub(crate) fn blit_canvas(app: &PaintState, fb: &mut Framebuffer, scale: f32) {
    let dest = app.canvas_dest;
    // Only the part inside the canvas viewport is visible;
    // a zoomed dest rect extends past the chrome.
    let Some(visible) = dest.intersect(app.canvas_viewport) else {
        return;
    };
    let (fb_w, fb_h) = (fb.width() as i32, fb.height() as i32);
    let x0 = (visible.x() * scale).ceil() as i32;
    let y0 = (visible.y() * scale).ceil() as i32;
    let x1 = ((visible.x() + visible.width()) * scale).floor() as i32;
    let y1 = ((visible.y() + visible.height()) * scale).floor() as i32;
    let (dx0, dx1) = (x0.max(0), x1.min(fb_w));
    if dx1 <= dx0 {
        return;
    }
    // Source-column mapping is identical for every row:
    // compute it once per frame instead of a float divide
    // per pixel. -1 marks columns outside the canvas.
    let cols: Vec<i32> = (dx0..dx1)
        .map(|dx| {
            let cx = (((dx as f32 / scale) - dest.x()) / app.canvas_scale) as i32;
            if (0..app.canvas.width as i32).contains(&cx) {
                cx
            } else {
                -1
            }
        })
        .collect();
    let pixels = fb.pixels_mut();
    let opaque = app.canvas_opaque;
    for dy in y0.max(0)..y1.min(fb_h) {
        let cy = (((dy as f32 / scale) - dest.y()) / app.canvas_scale) as i32;
        if cy < 0 || cy >= app.canvas.height as i32 {
            continue;
        }
        let src_row = &app.canvas.pixels[(cy as u32 * app.canvas.width) as usize..]
            [..app.canvas.width as usize];
        let dst_row = &mut pixels[(dy * fb_w + dx0) as usize..(dy * fb_w + dx1) as usize];
        if opaque {
            // Fast path: assign, no per-pixel alpha blend.
            for (dst, &cx) in dst_row.iter_mut().zip(&cols) {
                if cx >= 0 {
                    *dst = src_row[cx as usize];
                }
            }
        } else {
            for (dst, &cx) in dst_row.iter_mut().zip(&cols) {
                if cx >= 0 {
                    *dst = crabby_paint::blend_over(*dst, src_row[cx as usize]);
                }
            }
        }
    }
}
