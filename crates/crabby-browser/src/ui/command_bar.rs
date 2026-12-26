//! Floating command pill planner: nav cluster, address pill
//! and trailing actions inside the command bar rect. Collapse
//! order at narrow widths is home, then find, then forward --
//! back, reload, address and menu always survive.

use super::chrome::UiRect;
use super::theme::SPACE_1;

pub const BUTTON: f32 = 38.0;
pub const BUTTON_GAP: f32 = SPACE_1;
pub const ADDRESS_MIN_W: f32 = 180.0;

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct CommandBarPlan {
    pub back: UiRect,
    pub forward: Option<UiRect>,
    pub reload: UiRect,
    pub home: Option<UiRect>,
    pub address: UiRect,
    pub find: Option<UiRect>,
    pub downloads: UiRect,
    pub menu: UiRect,
}

/// Plan inside `bar` (logical LTR coordinates; the shell
/// mirrors rects for RTL). Buttons are vertically centered.
pub fn layout_command_bar(bar: UiRect) -> CommandBarPlan {
    let y = bar.y + ((bar.h - BUTTON) / 2.0).max(0.0);
    let slot = BUTTON + BUTTON_GAP;
    // Trailing cluster: downloads + menu always, find optional.
    // Leading cluster: back + reload always, forward/home optional.
    let mut leading = 2usize;
    let mut trailing = 2usize;
    let fixed = |leading: usize, trailing: usize| {
        (leading + trailing) as f32 * slot + ADDRESS_MIN_W + BUTTON_GAP * 2.0
    };
    // Collapse order: home first, then find, then forward.
    if bar.w >= fixed(4, 3) {
        leading = 4;
        trailing = 3;
    } else if bar.w >= fixed(3, 3) {
        leading = 3;
        trailing = 3;
    } else if bar.w >= fixed(3, 2) {
        leading = 3;
    }
    let at = |i: usize| UiRect::new(bar.x + 6.0 + i as f32 * slot, y, BUTTON, BUTTON);
    let back = at(0);
    let (forward, reload, home) = match leading {
        4 => (Some(at(1)), at(2), Some(at(3))),
        3 => (Some(at(1)), at(2), None),
        _ => (None, at(1), None),
    };
    let trailing_at = |i: usize| {
        UiRect::new(
            bar.right() - 6.0 - (trailing - i) as f32 * slot + BUTTON_GAP,
            y,
            BUTTON,
            BUTTON,
        )
    };
    let (find, downloads, menu) = if trailing == 3 {
        (Some(trailing_at(0)), trailing_at(1), trailing_at(2))
    } else {
        (None, trailing_at(0), trailing_at(1))
    };
    let address_x = bar.x + 6.0 + leading as f32 * slot + BUTTON_GAP;
    let address_right = bar.right() - 6.0 - trailing as f32 * slot - BUTTON_GAP;
    let address = UiRect::new(
        address_x,
        y,
        (address_right - address_x).max(ADDRESS_MIN_W.min(bar.w.max(0.0))),
        BUTTON,
    );
    CommandBarPlan {
        back,
        forward,
        reload,
        home,
        address,
        find,
        downloads,
        menu,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn no_overlap(plan: &CommandBarPlan) {
        let mut rects = vec![
            plan.back,
            plan.reload,
            plan.address,
            plan.downloads,
            plan.menu,
        ];
        for opt in [plan.forward, plan.home, plan.find] {
            if let Some(r) = opt {
                rects.push(r);
            }
        }
        rects.sort_by(|a, b| a.x.partial_cmp(&b.x).unwrap());
        for pair in rects.windows(2) {
            assert!(
                pair[0].right() <= pair[1].x + 0.5,
                "{:?} overlaps {:?}",
                pair[0],
                pair[1]
            );
        }
    }

    #[test]
    fn wide_bar_has_everything() {
        let plan = layout_command_bar(UiRect::new(268.0, 12.0, 1600.0, 52.0));
        assert!(plan.forward.is_some() && plan.home.is_some() && plan.find.is_some());
        assert!(plan.address.w > 900.0);
        no_overlap(&plan);
    }

    #[test]
    fn narrow_bar_collapses_in_order() {
        // 460: home collapsed, find + forward survive.
        let plan = layout_command_bar(UiRect::new(0.0, 0.0, 460.0, 52.0));
        assert!(plan.home.is_none() && plan.find.is_some() && plan.forward.is_some());
        assert!(plan.address.w >= ADDRESS_MIN_W - 1.0);
        no_overlap(&plan);
        // 420: find collapsed too, forward survives.
        let narrower = layout_command_bar(UiRect::new(0.0, 0.0, 420.0, 52.0));
        assert!(narrower.home.is_none() && narrower.find.is_none() && narrower.forward.is_some());
        no_overlap(&narrower);
        // 380: forward collapsed; back/reload/address/menu remain.
        let tiny = layout_command_bar(UiRect::new(0.0, 0.0, 380.0, 52.0));
        assert!(tiny.forward.is_none() && tiny.find.is_none() && tiny.home.is_none());
        no_overlap(&tiny);
    }

    #[test]
    fn address_grows_with_window() {
        let a = layout_command_bar(UiRect::new(0.0, 0.0, 900.0, 52.0));
        let b = layout_command_bar(UiRect::new(0.0, 0.0, 1800.0, 52.0));
        assert!(b.address.w > a.address.w + 800.0);
    }
}
