//! Command bar: the floating command pill under the title
//! bar — file/edit actions left, path field right, one
//! rounded surface with clipped contents. This is Paint's
//! primary command surface; image adjustments live in the
//! inspector so labels never truncate here.

use super::*;
use crate::chrome::{begin_card, draw_field, draw_small_button_sized, end_card};
use crate::theme::PaintDesign;

/// Height of the command pill (buttons inset inside it).
pub(crate) const COMMAND_H: f32 = 50.0;

pub(crate) fn draw_command_bar(
    app: &mut PaintState,
    text: &Text,
    p: &mut Painter,
    y: f32,
    w: f32,
    pal: &Pal,
    design: &PaintDesign,
) {
    // `y` is the button row top (layout contract with
    // `draw`); the pill wraps it with a 6px inset.
    let pill = Rect::new(16.0, y - 6.0, (w - 32.0).max(0.0), COMMAND_H);
    p.shadow(
        pill,
        design.radius_pill,
        Point::new(0.0, 3.0),
        12.0,
        design.shadow,
    );
    begin_card(
        p,
        pill,
        design.radius_pill,
        design.surface_command,
        design.is_glass(),
    );
    let tr = |key: &str| crabby_paint::strings::tr(&app.lang, key);
    let buttons: [(&str, &str, Btn); 9] = [
        (tr("new"), "new", Btn::Ghost),
        (tr("open"), "open", Btn::Ghost),
        (tr("save_png"), "save-png", Btn::Accent),
        (tr("save_bmp"), "save-bmp", Btn::Ghost),
        (tr("save_project"), "save-project", Btn::Ghost),
        (tr("brush"), "dynamics", Btn::Ghost),
        (tr("image"), "image", Btn::Ghost),
        (tr("undo"), "undo", Btn::Ghost),
        (tr("redo"), "redo", Btn::Ghost),
    ];
    let mut x = pill.x() + 8.0;
    for (i, (label, id, style)) in buttons.iter().enumerate() {
        if i == 7 {
            // Edit-group separator: teal hairline (`pal.info`
            // is the teal token; the AAA palette in high
            // contrast).
            p.line(
                Point::new(x + 2.0, y + 7.0),
                Point::new(x + 2.0, y + 31.0),
                1.5,
                pal.info,
            );
            x += 12.0;
        }
        let bw = text.width(label, suite::type_scale::BODY_SM) + 28.0;
        let r = Rect::new(x, y, bw, 38.0);
        let style = match *id {
            "undo" if !app.history.can_undo() => Btn::Disabled,
            "redo" if !app.history.can_redo() => Btn::Disabled,
            "dynamics" if app.dynamics_open => Btn::Selected,
            "image" if app.image_open => Btn::Selected,
            _ => *style,
        };
        draw_small_button_sized(
            text,
            p,
            r,
            label,
            style,
            pal,
            r.contains(app.hover),
            suite::type_scale::BODY_SM,
        );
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
        x += bw + 4.0;
    }
    // Path field: inset pill at the right end, capped so a
    // desktop-width window does not stretch it absurdly;
    // shrinks to the remaining space on narrow windows.
    let avail = (pill.right() - 8.0 - x - 8.0).max(80.0);
    let field_w = avail.min(560.0);
    let field = Rect::new(pill.right() - 8.0 - field_w, y, field_w, 38.0);
    draw_field(p, field, pal, app.focus_path);
    let shown = text.fit(&app.path, 13.0, field.width() - 24.0);
    text.draw(p, &shown, field.x() + 12.0, y + 24.0, 13.0, pal.ink);
    app.hits.push_semantic(
        field,
        "path-field",
        HitMeta::button(format!("File path {}", app.path)).role(ui::Role::TextField),
    );
    end_card(p, pill, design.radius_pill, design.surface_command_border);
}
