//! Command bar: the floating command pill (file/edit
//! actions + path field) under the title bar.

use super::*;

pub(crate) fn draw_command_bar(
    app: &mut PaintState,
    text: &Text,
    p: &mut Painter,
    y: f32,
    w: f32,
    pal: &Pal,
) {
    // Ribbon-style groups: File | Edit. Image adjustments live in
    // the right panel so labels never truncate here. Button width
    // is text + 36 (chrome pads 16px per side) — the old +24
    // clipped every label to "N...", "O...", "S...".
    let lang = app.lang.clone();
    let tr = |key: &str| crabby_paint::strings::tr(&lang, key);
    let buttons: [(&str, &str, Btn); 9] = [
        (tr("new"), "new", Btn::Normal),
        (tr("open"), "open", Btn::Normal),
        (tr("save_png"), "save-png", Btn::Accent),
        (tr("save_bmp"), "save-bmp", Btn::Normal),
        (tr("save_project"), "save-project", Btn::Normal),
        (tr("brush"), "dynamics", Btn::Normal),
        (tr("image"), "image", Btn::Normal),
        (tr("undo"), "undo", Btn::Normal),
        (tr("redo"), "redo", Btn::Normal),
    ];
    let mut x = 16.0;
    for (i, (label, id, style)) in buttons.iter().enumerate() {
        if i == 7 {
            // Group separator.
            p.line(
                Point::new(x + 2.0, y + 6.0),
                Point::new(x + 2.0, y + 32.0),
                1.0,
                pal.border,
            );
            x += 12.0;
        }
        let bw = text.width(label, 13.5) + 36.0;
        let r = Rect::new(x, y, bw, 38.0);
        let style = match *id {
            "undo" if !app.history.can_undo() => Btn::Disabled,
            "redo" if !app.history.can_redo() => Btn::Disabled,
            "dynamics" if app.dynamics_open => Btn::Selected,
            "image" if app.image_open => Btn::Selected,
            _ => *style,
        };
        suite::button(text, p, r, label, style, pal, r.contains(app.hover), 13.5);
        let mut meta = HitMeta::button(if *id == "dynamics" {
            "Brush dynamics panel".to_string()
        } else if *id == "image" {
            "Image panel: canvas size, layer name, recent files".to_string()
        } else {
            label.to_string()
        })
        .group("Toolbar");
        if *id == "dynamics" {
            meta = meta.role(ui::Role::ToggleButton).checked(app.dynamics_open);
        }
        if *id == "image" {
            meta = meta.role(ui::Role::ToggleButton).checked(app.image_open);
        }
        if matches!(*id, "undo" if !app.history.can_undo())
            || matches!(*id, "redo" if !app.history.can_redo())
        {
            meta = meta.disabled(true);
        }
        meta = match *id {
            "new" => meta.access_key('n'),
            "open" => meta.access_key('o').shortcut("Ctrl+O"),
            "save-png" => meta.access_key('s').shortcut("Ctrl+S"),
            "undo" => meta.shortcut("Ctrl+Z"),
            "redo" => meta.shortcut("Ctrl+Y"),
            _ => meta,
        };
        app.hits.push_semantic(r, *id, meta);
        x += bw + 8.0;
    }
    // Path field fills the rest.
    let field = Rect::new(x + 6.0, y, (w - 16.0 - x - 6.0).max(80.0), 38.0);
    p.rounded_rect(field, 9.0, pal.field);
    p.border(
        field,
        9.0,
        if app.focus_path { 1.8 } else { 1.0 },
        if app.focus_path { CRAB } else { pal.border },
    );
    let shown = text.fit(&app.path.clone(), 13.0, field.width() - 24.0);
    text.draw(p, &shown, field.x() + 12.0, y + 24.0, 13.0, pal.ink);
    app.hits.push_semantic(
        field,
        "path-field",
        HitMeta::button(format!("File path {}", app.path)).role(ui::Role::TextField),
    );
}
