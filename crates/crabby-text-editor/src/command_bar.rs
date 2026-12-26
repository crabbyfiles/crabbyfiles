//! Command bar: the floating command pill under the tab
//! band — file/edit actions left, font/theme right, one
//! rounded surface with clipped contents over the canvas
//! surround. Button rects/hit ids are the pre-overhaul
//! toolbar geometry; only the surface changed.

use super::*;

pub(crate) fn draw_command_bar(
    app: &mut TextEditorState,
    ui_text: &Text,
    p: &mut Painter,
    ctx: &DrawCtx,
) {
    let design = &ctx.design;
    let pal = &ctx.pal;
    let t = ctx.theme;
    let (w, h, blink_on, modal) = (ctx.w, ctx.h, ctx.blink_on, ctx.modal);
    let _ = (design, pal, t, w, h, blink_on, modal);
    // ---- floating command pill over the canvas surround
    let pill = Rect::new(10.0, tab_h() + 3.0, (w - 20.0).max(0.0), tool_h() - 6.0);
    let pill_radius = pill.height() / 2.0;
    p.shadow(pill, pill_radius, Point::new(0.0, 3.0), 12.0, design.shadow);
    chrome::begin_card(
        p,
        pill,
        pill_radius,
        if ctx.high_contrast {
            pal.card
        } else {
            design.surface_command
        },
        design.is_glass() && !ctx.high_contrast,
    );
    for (rect, action, label) in toolbar_buttons(w, &app.lang) {
        if !modal {
            let (id, meta) = action_meta(action, app);
            app.hits
                .push_semantic(rect, id, meta.group(app.s("toolbar")));
        }
        // Teal group separators in the layout gaps.
        if matches!(action, Action::Find | Action::Comment) {
            p.line(
                Point::new(rect.x() - 7.0, rect.y() + 5.0),
                Point::new(rect.x() - 7.0, rect.bottom() - 5.0),
                1.5,
                ctx.teal_mark(),
            );
        }
        let hovered = rect.contains(app.hover);
        let toggled =
            (action == Action::Outline && app.outline_open) || (action == Action::Wrap && app.wrap);
        // Save is the primary action while the buffer is
        // dirty; toggles take the accent pill; the rest are
        // ghost buttons on the pill surface.
        let style = if toggled || (action == Action::Save && app.editor.doc().dirty) {
            suite::Btn::Accent
        } else {
            suite::Btn::Ghost
        };
        chrome::small_button(ui_text, p, rect, label, style, pal, hovered);
    }
    chrome::end_card(p, pill, pill_radius, design.surface_command_border);
}
