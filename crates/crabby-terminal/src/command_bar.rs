//! Command bar: the floating command pill under the tab
//! band — split/settings actions left, profile launchers
//! right, one rounded surface with clipped contents over
//! the canvas surround. Button hit ids are unchanged; the
//! cluster moved out of the tab band into the pill (the
//! unified Paint/Text Editor command surface).

use super::*;
use crate::chrome::{begin_card, end_card, small_button};

/// Height of the command pill (buttons inset inside it).
pub(crate) const COMMAND_H: f32 = 42.0;

pub(crate) fn command_pill_rect(w: f32) -> Rect {
    Rect::new(10.0, tab_bar_h() + 4.0, (w - 20.0).max(0.0), COMMAND_H)
}

pub(crate) fn draw_command_bar(
    app: &mut TerminalState,
    text: &Text,
    p: &mut Painter,
    ctx: &DrawCtx,
) {
    let design = &ctx.design;
    let pal = &ctx.pal;
    let w = ctx.w;
    let pill = command_pill_rect(w);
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
        if ctx.high_contrast {
            pal.card
        } else {
            design.surface_command
        },
        design.is_glass() && !ctx.high_contrast,
    );
    for (i, orientation) in [SplitOrientation::SideBySide, SplitOrientation::Stacked]
        .iter()
        .enumerate()
    {
        let r = split_rect(i, w);
        let active_split = matches!(&app.split, Some((l, _)) if l.orientation == *orientation);
        app.hits.push_semantic(
            r,
            match orientation {
                SplitOrientation::SideBySide => "split-right",
                SplitOrientation::Stacked => "split-down",
            },
            HitMeta::button(tr(
                app.locale,
                match orientation {
                    SplitOrientation::SideBySide => "split_right",
                    SplitOrientation::Stacked => "split_down",
                },
            ))
            .role(Role::ToggleButton)
            .checked(active_split)
            .access_key(match orientation {
                SplitOrientation::SideBySide => 'r',
                SplitOrientation::Stacked => 'd',
            })
            .shortcut(match orientation {
                SplitOrientation::SideBySide => "Alt+Shift+=",
                SplitOrientation::Stacked => "Alt+Shift+-",
            }),
        );
        let label = tr(
            app.locale,
            match orientation {
                SplitOrientation::SideBySide => "split_right",
                SplitOrientation::Stacked => "split_down",
            },
        );
        small_button(
            text,
            p,
            r,
            label,
            if active_split {
                Btn::Accent
            } else {
                Btn::Ghost
            },
            pal,
            r.contains(app.hover),
        );
    }
    {
        let r = settings_button_rect(w);
        app.hits.push_semantic(
            r,
            "settings",
            HitMeta::button(tr(app.locale, "settings"))
                .role(Role::ToggleButton)
                .checked(app.settings_open)
                .access_key('s')
                .shortcut("Ctrl+,"),
        );
        small_button(
            text,
            p,
            r,
            tr(app.locale, "settings"),
            if app.settings_open {
                Btn::Accent
            } else {
                Btn::Ghost
            },
            pal,
            r.contains(app.hover),
        );
    }
    for (i, kind) in ProfileKind::all().iter().enumerate() {
        let r = profile_rect(i, w);
        let installed = resolve_current(*kind).is_some();
        // Teal group separator before the profile launchers.
        if i == 0 {
            p.line(
                Point::new(r.x() - 10.0, r.y() + 5.0),
                Point::new(r.x() - 10.0, r.bottom() - 5.0),
                1.5,
                ctx.teal_mark(),
            );
        }
        app.hits.push_semantic(
            r,
            match kind {
                ProfileKind::PowerShell => "profile:powershell",
                ProfileKind::Bash => "profile:bash",
            },
            HitMeta::button(trf(
                app.locale,
                if installed {
                    "new_profile_tab"
                } else {
                    "new_profile_tab_missing"
                },
                &[("profile", kind.label())],
            ))
            .access_key(match kind {
                ProfileKind::PowerShell => 'p',
                ProfileKind::Bash => 'b',
            }),
        );
        let label = format!("+ {}", kind.label());
        small_button(
            text,
            p,
            r,
            &label,
            if installed { Btn::Ghost } else { Btn::Disabled },
            pal,
            r.contains(app.hover) && installed,
        );
    }
    end_card(
        p,
        pill,
        design.radius_pill,
        if ctx.high_contrast {
            pal.border
        } else {
            design.surface_command_border
        },
    );
}
