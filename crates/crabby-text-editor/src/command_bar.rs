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
    // ---- toolbar
    p.fill_rect(Rect::new(0.0, tab_h(), w, tool_h()), t.surface);
    p.fill_rect(Rect::new(0.0, tab_h() + tool_h() - 1.0, w, 1.0), t.border);
    for (rect, action, label) in toolbar_buttons(w, &app.lang) {
        if !modal {
            let (id, meta) = action_meta(action, app);
            app.hits
                .push_semantic(rect, id, meta.group(app.s("toolbar")));
        }
        let hovered = rect.contains(app.hover);
        let toggled =
            (action == Action::Outline && app.outline_open) || (action == Action::Wrap && app.wrap);
        suite::button_surface(
            p,
            rect,
            if toggled {
                suite::Btn::Accent
            } else {
                suite::Btn::Normal
            },
            &pal,
            suite::BtnState {
                hover: hovered,
                focused: toggled,
                ..Default::default()
            },
        );
        let lw = ui_text.width(label, 12.5);
        ui_text.draw(
            p,
            label,
            rect.center().x - lw / 2.0,
            rect.center().y + 4.5,
            12.5,
            if toggled { Color::WHITE } else { t.text },
        );
    }
}
