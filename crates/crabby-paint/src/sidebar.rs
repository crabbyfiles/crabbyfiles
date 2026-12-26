//! Sidebar: the navy tool rail (tool grid, brush size,
//! selection/transform actions, contextual text controls).

use super::*;
use crate::chrome::{
    begin_card, draw_field, draw_section_heading, draw_slider, end_card, small_button,
};
use crate::theme::PaintDesign;

pub(crate) fn draw_tools(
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
    // Navy tool rail: gradient card, contents clipped to
    // the corner radius. `pal` is the sidebar palette
    // variant (ink/fills that stay AA on navy).
    let panel = Rect::new(x, y, w, h);
    begin_card(
        p,
        panel,
        design.radius_card,
        design.surface_sidebar_top,
        design.is_glass(),
    );
    p.rounded_rect_gradient(
        panel,
        design.radius_card,
        design.surface_sidebar_top,
        design.surface_sidebar_bottom,
    );
    draw_section_heading(
        text,
        p,
        crabby_paint::strings::tr(&app.lang, "tools"),
        x + 14.0,
        y + 26.0,
        pal.ink,
        pal.accent_ink,
    );
    // Two-column tool grid, icon over label. Cells are a touch
    // tighter than the original 14-tool grid so all 15 tools
    // plus the contextual controls below fit the panel.
    let mut cy = y + 36.0;
    let cell_w = (w - 28.0 - 8.0) / 2.0;
    for (i, tool) in TOOLS.iter().enumerate() {
        let col = i % 2;
        let row = i / 2;
        let r = Rect::new(
            x + 14.0 + col as f32 * (cell_w + 8.0),
            cy + row as f32 * 42.0,
            cell_w,
            40.0,
        );
        let active = *tool == app.tool;
        if active {
            p.rounded_rect(r, design.radius_control, design.sidebar_active);
        } else if r.contains(app.hover) {
            p.rounded_rect(r, design.radius_control, design.sidebar_hover);
        }
        tool_icon(
            p,
            *tool,
            Point::new(r.x() + cell_w / 2.0, r.y() + 14.0),
            if active { Color::WHITE } else { pal.muted },
        );
        // Long tool names (Seleccionar/Sélectionner/
        // Cuentagotas) shrink to the cell instead of
        // spilling into the neighbouring tool.
        let tool_label = tool.label_i18n(&app.lang);
        let tool_w = text.width(tool_label, 11.0);
        let tool_size = if tool_w > cell_w - 4.0 {
            (11.0 * (cell_w - 4.0) / tool_w).clamp(8.0, 11.0)
        } else {
            11.0
        };
        text.draw_center(
            p,
            tool_label,
            r.x() + cell_w / 2.0,
            r.y() + 34.0,
            tool_size,
            if active { pal.ink } else { pal.muted },
            active,
        );
        let shortcut = match tool {
            Tool::Pencil => Some("P"),
            Tool::Brush => Some("B"),
            Tool::Spray => Some("A"),
            Tool::Eraser => Some("E"),
            Tool::Fill => Some("G"),
            Tool::Line => Some("L"),
            Tool::Rect => Some("R"),
            Tool::Ellipse => Some("O"),
            Tool::Select => Some("S"),
            Tool::Picker => Some("I"),
            Tool::Text => Some("T"),
            _ => None,
        };
        let mut meta = HitMeta::button(format!("{} tool", tool.label()))
            .role(ui::Role::RadioButton)
            .selected(active)
            .checked(active)
            .group("Tools");
        if let Some(sc) = shortcut {
            meta = meta.shortcut(sc);
        }
        app.hits.push_semantic(r, format!("tool:{i}"), meta);
    }
    cy += 8.0 * 42.0 + 4.0;
    // Fill/soft toggles side by side (small_button: chrome
    // button padding would truncate these half-width labels).
    for (i, (label, id, on)) in [
        (
            crabby_paint::strings::tr(&app.lang, "fill_shapes"),
            "fill-toggle",
            app.fill_shapes,
        ),
        (
            crabby_paint::strings::tr(&app.lang, "soft_brush"),
            "soft-toggle",
            app.soft_brush,
        ),
    ]
    .iter()
    .enumerate()
    {
        let r = Rect::new(x + 14.0 + i as f32 * (cell_w + 8.0), cy, cell_w, 30.0);
        small_button(
            text,
            p,
            r,
            label,
            if *on { Btn::Selected } else { Btn::Normal },
            pal,
            r.contains(app.hover),
        );
        app.hits.push_semantic(
            r,
            *id,
            HitMeta::button(*label)
                .role(ui::Role::ToggleButton)
                .checked(*on),
        );
    }
    cy += 37.0;
    app.text_slider_rect = None;
    if app.tool == Tool::Text {
        draw_text_controls(app, text, p, x, cy, w, pal, design);
        end_card(p, panel, design.radius_card, Color::WHITE.with_alpha(40));
        return;
    }
    // Brush size presets. The Select tool swaps this block
    // for the Transform controls below (contextual, like the
    // Text tool's controls), so both fit the panel.
    if app.tool != Tool::Select {
        text.draw(
            p,
            crabby_paint::strings::tr(&app.lang, "brush_size"),
            x + 14.0,
            cy + 14.0,
            12.0,
            pal.muted,
        );
        text.draw_right(
            p,
            &format!("{} px", (app.brush_radius * 2.0) as i32),
            x + w - 14.0,
            cy + 14.0,
            12.0,
            pal.muted,
            false,
        );
        cy += 24.0;
        for (i, radius) in [2.0f32, 4.0, 7.0, 12.0, 20.0, 32.0].iter().enumerate() {
            let col = i % 3;
            let row = i / 3;
            let cell = (w - 28.0 - 16.0) / 3.0;
            let r = Rect::new(
                x + 14.0 + col as f32 * (cell + 8.0),
                cy + row as f32 * 37.0,
                cell,
                32.0,
            );
            let active = (app.brush_radius - radius).abs() < 0.1;
            if active {
                p.rounded_rect(r, design.radius_control, design.sidebar_active);
            } else if r.contains(app.hover) {
                p.rounded_rect(r, design.radius_control, design.sidebar_hover);
            }
            p.circle(
                Point::new(r.x() + cell / 2.0, r.y() + 17.0),
                (radius * 0.42).clamp(1.5, 13.0),
                if active { Color::WHITE } else { pal.muted },
            );
            app.hits.push_semantic(
                r,
                format!("brush:{radius}"),
                HitMeta::button(format!("Brush diameter {} pixels", (radius * 2.0) as i32))
                    .role(ui::Role::RadioButton)
                    .selected(active)
                    .checked(active)
                    .group("Brush size"),
            );
        }
        cy += 80.0;
    }
    // Selection actions.
    if cy + 96.0 < y + h {
        draw_section_heading(
            text,
            p,
            crabby_paint::strings::tr(&app.lang, "selection"),
            x + 14.0,
            cy + 14.0,
            pal.ink,
            pal.accent_ink,
        );
        cy += 24.0;
        let tr = |key: &str| crabby_paint::strings::tr(&app.lang, key);
        let actions: [(&str, &str); 6] = [
            (tr("sel_copy"), "sel-copy"),
            (tr("sel_cut"), "sel-cut"),
            (tr("sel_paste"), "sel-paste"),
            (tr("sel_delete"), "sel-delete"),
            (tr("sel_crop"), "sel-crop"),
            (tr("sel_clear"), "sel-none"),
        ];
        for (i, (label, id)) in actions.iter().enumerate() {
            let col = i % 3;
            let row = i / 3;
            let cell = (w - 28.0 - 16.0) / 3.0;
            let r = Rect::new(
                x + 14.0 + col as f32 * (cell + 8.0),
                cy + row as f32 * 33.0,
                cell,
                28.0,
            );
            let enabled = app.selection.is_some() || *id == "sel-paste" && app.clipboard.is_some();
            small_button(
                text,
                p,
                r,
                label,
                if enabled { Btn::Normal } else { Btn::Disabled },
                pal,
                r.contains(app.hover),
            );
            app.hits.push_semantic(
                r,
                *id,
                HitMeta::button(format!("Selection {}", label.to_ascii_lowercase()))
                    .group("Selection")
                    .disabled(!enabled),
            );
        }
        cy += 66.0;
    }
    // Transform controls, contextual to the Select tool
    // (they take the brush-size block's space). They act on
    // the selection's contents on the active layer.
    if app.tool == Tool::Select && cy + 96.0 < y + h {
        draw_section_heading(
            text,
            p,
            crabby_paint::strings::tr(&app.lang, "transform"),
            x + 14.0,
            cy + 14.0,
            pal.ink,
            pal.accent_ink,
        );
        cy += 24.0;
        let actions: [(&str, &str); 10] = [
            ("Flip H", "sel-flip-h"),
            ("Flip V", "sel-flip-v"),
            ("CW 90", "sel-rot-cw"),
            ("CCW 90", "sel-rot-ccw"),
            ("CW 15", "sel-rot-cw15"),
            ("CCW 15", "sel-rot-ccw15"),
            ("50%", "sel-scale-half"),
            ("200%", "sel-scale-double"),
            ("Skew H", "sel-skew-h"),
            ("Skew V", "sel-skew-v"),
        ];
        for (i, (label, id)) in actions.iter().enumerate() {
            let col = i % 3;
            let row = i / 3;
            let cell = (w - 28.0 - 16.0) / 3.0;
            let r = Rect::new(
                x + 14.0 + col as f32 * (cell + 8.0),
                cy + row as f32 * 33.0,
                cell,
                28.0,
            );
            let enabled = app.selection.is_some();
            small_button(
                text,
                p,
                r,
                label,
                if enabled { Btn::Normal } else { Btn::Disabled },
                pal,
                r.contains(app.hover),
            );
            app.hits.push_semantic(
                r,
                *id,
                HitMeta::button(format!("Selection transform {label}"))
                    .group("Transform")
                    .disabled(!enabled),
            );
        }
        cy += 132.0;
        if cy + 28.0 < y + h {
            text.draw(
                p,
                "Drag handles to scale",
                x + 14.0,
                cy + 10.0,
                10.5,
                pal.faint,
            );
            text.draw(
                p,
                "Shift aspect, arrows nudge",
                x + 14.0,
                cy + 24.0,
                10.5,
                pal.faint,
            );
        }
    }
    end_card(p, panel, design.radius_card, Color::WHITE.with_alpha(40));
}

/// Contextual Text-tool controls in the tools panel: size
/// slider (12-96 px, click-to-set like the Brush panel),
/// synthetic-bold toggle, steppers, and commit/cancel while
/// an entry is open. Colour is the primary colour (right
/// panel), read live at commit.
pub(crate) fn draw_text_controls(
    app: &mut PaintState,
    text: &Text,
    p: &mut Painter,
    x: f32,
    mut cy: f32,
    w: f32,
    pal: &Pal,
    _design: &PaintDesign,
) {
    draw_section_heading(
        text,
        p,
        crabby_paint::strings::tr(&app.lang, "tool_text"),
        x + 14.0,
        cy + 14.0,
        pal.ink,
        pal.accent_ink,
    );
    text.draw_right(
        p,
        &format!("{:.0} px", app.text_size),
        x + w - 14.0,
        cy + 14.0,
        12.0,
        pal.muted,
        false,
    );
    cy += 22.0;
    // Font family button: opens the picker dialog. Shows the
    // chosen family (or the UI-font default) with a chevron,
    // Windows combo-box style.
    let font_r = Rect::new(x + 14.0, cy, w - 28.0, 34.0);
    draw_field(p, font_r, pal, app.font_picker_open);
    text.draw(
        p,
        "Aa",
        font_r.x() + 10.0,
        font_r.y() + 23.0,
        15.0,
        pal.accent_ink,
    );
    let label = text.fit(app.text_family_label(), 12.5, font_r.width() - 58.0);
    text.draw(
        p,
        &label,
        font_r.x() + 34.0,
        font_r.y() + 22.0,
        12.5,
        pal.ink,
    );
    let chev = Point::new(font_r.right() - 14.0, font_r.y() + 13.0);
    p.line(chev, Point::new(chev.x + 5.0, chev.y + 6.0), 1.8, pal.muted);
    p.line(
        Point::new(chev.x + 5.0, chev.y + 6.0),
        Point::new(chev.x + 10.0, chev.y),
        1.8,
        pal.muted,
    );
    app.hits.push_semantic(
        font_r,
        "font-open",
        HitMeta::button(format!("Font family {}", app.text_family_label())),
    );
    cy += 42.0;
    // Size slider, same visual language as Brush dynamics.
    let track = Rect::new(x + 14.0, cy + 6.0, w - 28.0, 6.0);
    let frac = ((app.text_size - TEXT_SIZE_MIN) / (TEXT_SIZE_MAX - TEXT_SIZE_MIN)).clamp(0.0, 1.0);
    draw_slider(p, track, frac, pal);
    app.text_slider_rect = Some(track);
    app.hits.push_semantic(
        Rect::new(track.x(), track.y() - 8.0, track.width(), 22.0),
        "text-size-slider",
        HitMeta::button(format!("Text size {:.0} pixels", app.text_size)).role(ui::Role::ScrollBar),
    );
    text.draw(p, "12", x + 14.0, cy + 28.0, 10.0, pal.faint);
    text.draw_right(p, "96", x + w - 14.0, cy + 28.0, 10.0, pal.faint, false);
    cy += 36.0;
    // Bold toggle + size steppers.
    let bold_r = Rect::new(x + 14.0, cy, 56.0, 30.0);
    small_button(
        text,
        p,
        bold_r,
        crabby_paint::strings::tr(&app.lang, "bold"),
        if app.text_bold {
            Btn::Selected
        } else {
            Btn::Normal
        },
        pal,
        bold_r.contains(app.hover),
    );
    app.hits.push_semantic(
        bold_r,
        "text-bold",
        HitMeta::button("Bold text")
            .role(ui::Role::ToggleButton)
            .checked(app.text_bold),
    );
    for (i, (label, id)) in [("-", "text-size-down"), ("+", "text-size-up")]
        .iter()
        .enumerate()
    {
        let r = Rect::new(x + 78.0 + i as f32 * 38.0, cy, 32.0, 30.0);
        small_button(text, p, r, label, Btn::Normal, pal, r.contains(app.hover));
        app.hits.push_semantic(
            r,
            *id,
            HitMeta::button(if *id == "text-size-down" {
                "Decrease text size"
            } else {
                "Increase text size"
            }),
        );
    }
    cy += 38.0;
    // Commit / cancel while typing; Edit / Delete for a
    // selected object; honest hints otherwise.
    let tr = |key: &str| crabby_paint::strings::tr(&app.lang, key);
    let actions: Option<[(&str, &str, Btn); 2]> = if app.text_entry.is_some() {
        Some([
            (tr("commit"), "text-commit", Btn::Accent),
            (tr("cancel"), "text-cancel", Btn::Normal),
        ])
    } else if app.selected_text.is_some() {
        Some([
            (tr("edit"), "text-edit", Btn::Accent),
            (tr("sel_delete"), "text-delete", Btn::Normal),
        ])
    } else {
        None
    };
    if let Some(actions) = actions {
        let half = (w - 28.0 - 8.0) / 2.0;
        for (i, (label, id, style)) in actions.iter().enumerate() {
            let r = Rect::new(x + 14.0 + i as f32 * (half + 8.0), cy, half, 30.0);
            small_button(text, p, r, label, *style, pal, r.contains(app.hover));
            app.hits
                .push_semantic(r, *id, HitMeta::button(format!("{label} text")));
        }
        cy += 38.0;
    }
    let hints: [&str; 3] = if app.is_composing() {
        [
            "IME composing:",
            "preedit underlined,",
            "Esc cancels composition.",
        ]
    } else if app.text_entry.is_some() {
        ["Ctrl+Enter commits", "editable text,", "Esc cancels."]
    } else if app.selected_text.is_some() {
        [
            "Drag to move.",
            "Double-click re-edits.",
            "Delete key removes.",
        ]
    } else {
        [
            "Click canvas, type.",
            "Click text to select,",
            "double-click to re-edit.",
        ]
    };
    for line in hints {
        text.draw(p, line, x + 14.0, cy + 12.0, 11.0, pal.faint);
        cy += 15.0;
    }
}

pub(crate) fn tool_icon(p: &mut Painter, tool: Tool, c: Point, color: Color) {
    let (x, y) = (c.x, c.y);
    match tool {
        Tool::Pencil => {
            p.line(
                Point::new(x - 7.0, y + 7.0),
                Point::new(x + 5.0, y - 5.0),
                3.5,
                color,
            );
            p.polygon(
                &[
                    Point::new(x + 3.0, y - 8.0),
                    Point::new(x + 8.0, y - 3.0),
                    Point::new(x + 5.0, y - 5.0),
                ],
                color,
            );
            p.circle(Point::new(x - 7.0, y + 7.0), 1.8, color);
        }
        Tool::Brush => {
            p.line(
                Point::new(x + 7.0, y - 8.0),
                Point::new(x - 2.0, y + 1.0),
                4.0,
                color,
            );
            p.polygon(
                &[
                    Point::new(x - 2.0, y + 1.0),
                    Point::new(x - 8.0, y + 8.0),
                    Point::new(x + 1.0, y + 6.0),
                ],
                color,
            );
        }
        Tool::Eraser => {
            p.polygon(
                &[
                    Point::new(x - 8.0, y + 3.0),
                    Point::new(x + 1.0, y - 7.0),
                    Point::new(x + 8.0, y - 1.0),
                    Point::new(x + 2.0, y + 6.0),
                    Point::new(x - 4.0, y + 6.0),
                ],
                color,
            );
            p.line(
                Point::new(x - 8.0, y + 9.0),
                Point::new(x + 8.0, y + 9.0),
                2.0,
                color,
            );
        }
        Tool::Fill => {
            p.polygon(
                &[
                    Point::new(x - 8.0, y - 2.0),
                    Point::new(x - 1.0, y - 8.0),
                    Point::new(x + 6.0, y - 1.0),
                    Point::new(x - 1.0, y + 6.0),
                ],
                color,
            );
            p.circle(Point::new(x + 6.0, y + 6.0), 3.0, color);
        }
        Tool::Line => {
            p.line(
                Point::new(x - 8.0, y + 8.0),
                Point::new(x + 8.0, y - 8.0),
                3.0,
                color,
            );
            p.circle(Point::new(x - 8.0, y + 8.0), 2.4, color);
            p.circle(Point::new(x + 8.0, y - 8.0), 2.4, color);
        }
        Tool::Rect => {
            p.border(Rect::new(x - 8.0, y - 6.0, 16.0, 12.0), 1.0, 2.6, color);
        }
        Tool::Ellipse => {
            p.circle_border(c, 8.0, 2.6, color);
        }
        Tool::Spray => {
            p.border(Rect::new(x - 3.0, y - 9.0, 7.0, 13.0), 2.0, 2.4, color);
            for (dx, dy) in [(8.0, -7.0), (10.0, -2.0), (8.0, 3.0), (5.0, -10.0)] {
                p.circle(Point::new(x + dx, y + dy), 1.5, color);
            }
            p.line(
                Point::new(x - 3.0, y + 4.0),
                Point::new(x - 3.0, y + 9.0),
                2.4,
                color,
            );
        }
        Tool::Gradient => {
            for i in 0..4 {
                let a = 70 + i * 60;
                p.fill_rect(
                    Rect::new(x - 9.0 + i as f32 * 4.5, y - 7.0, 4.5, 14.0),
                    color.with_alpha(a as u8),
                );
            }
            p.border(Rect::new(x - 9.0, y - 7.0, 18.0, 14.0), 1.0, 1.8, color);
        }
        Tool::Rounded => {
            p.border(Rect::new(x - 8.0, y - 6.0, 16.0, 12.0), 5.0, 2.6, color);
        }
        Tool::Triangle => {
            p.line(
                Point::new(x, y - 8.0),
                Point::new(x - 8.0, y + 7.0),
                2.6,
                color,
            );
            p.line(
                Point::new(x - 8.0, y + 7.0),
                Point::new(x + 8.0, y + 7.0),
                2.6,
                color,
            );
            p.line(
                Point::new(x + 8.0, y + 7.0),
                Point::new(x, y - 8.0),
                2.6,
                color,
            );
        }
        Tool::Star => {
            let mut pts = Vec::new();
            for i in 0..10 {
                let r = if i % 2 == 0 { 9.0 } else { 4.0 };
                let a = -std::f32::consts::FRAC_PI_2 + i as f32 * std::f32::consts::TAU / 10.0;
                pts.push(Point::new(x + a.cos() * r, y + a.sin() * r));
            }
            p.polygon(&pts, color);
        }
        Tool::Select => {
            // Dashed rectangle.
            for i in 0..3 {
                let dx = -9.0 + i as f32 * 7.0;
                p.line(
                    Point::new(x + dx, y - 7.0),
                    Point::new(x + dx + 4.0, y - 7.0),
                    2.2,
                    color,
                );
                p.line(
                    Point::new(x + dx, y + 7.0),
                    Point::new(x + dx + 4.0, y + 7.0),
                    2.2,
                    color,
                );
            }
            for i in 0..2 {
                let dy = -7.0 + i as f32 * 8.0;
                p.line(
                    Point::new(x - 9.0, y + dy),
                    Point::new(x - 9.0, y + dy + 4.0),
                    2.2,
                    color,
                );
                p.line(
                    Point::new(x + 9.0, y + dy),
                    Point::new(x + 9.0, y + dy + 4.0),
                    2.2,
                    color,
                );
            }
        }
        Tool::Text => {
            // Serif-style capital A drawn from strokes, over a
            // baseline rule: reads as "text" at toolbar size.
            p.line(
                Point::new(x, y - 8.0),
                Point::new(x - 6.0, y + 4.0),
                3.0,
                color,
            );
            p.line(
                Point::new(x, y - 8.0),
                Point::new(x + 6.0, y + 4.0),
                3.0,
                color,
            );
            p.line(
                Point::new(x - 3.6, y + 0.0),
                Point::new(x + 3.6, y + 0.0),
                2.6,
                color,
            );
            p.line(
                Point::new(x - 8.0, y + 7.5),
                Point::new(x + 8.0, y + 7.5),
                2.0,
                color,
            );
        }
        Tool::Picker => {
            p.line(
                Point::new(x + 6.0, y - 8.0),
                Point::new(x - 3.0, y + 3.0),
                4.5,
                color,
            );
            p.line(
                Point::new(x - 3.0, y + 3.0),
                Point::new(x - 7.0, y + 8.0),
                2.2,
                color,
            );
            p.circle(Point::new(x + 7.0, y - 7.0), 3.2, color);
        }
    }
}
