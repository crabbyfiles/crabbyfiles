//! Chrome layout planner: where the sidebar, command bar,
//! bookmarks bar, content card and status bar sit for a given
//! window size. Pure geometry, unit-tested offline; the shell
//! paints exactly these rects and registers hits on them, so
//! paint and hit-testing can never disagree.
//!
//! Modes (distinct Crabby layout, reference: vertical tab rail
//! + floating address pill):
//! - `Rail` (>= 1080px): full vertical tab rail, floating
//!   command pill, rounded content card.
//! - `SlimRail` (820..1080): icon rail, same pill + card.
//! - `Strip` (< 820): classic top tab strip (narrow windows
//!   keep the Leap-16 shrink planner), full-width content.

use super::theme::SPACE_3;

#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct UiRect {
    pub x: f32,
    pub y: f32,
    pub w: f32,
    pub h: f32,
}

impl UiRect {
    pub const fn new(x: f32, y: f32, w: f32, h: f32) -> Self {
        Self { x, y, w, h }
    }
    pub fn right(&self) -> f32 {
        self.x + self.w
    }
    pub fn bottom(&self) -> f32 {
        self.y + self.h
    }
    pub fn contains(&self, px: f32, py: f32) -> bool {
        px >= self.x && px < self.right() && py >= self.y && py < self.bottom()
    }
    pub fn inset(&self, dx: f32, dy: f32) -> Self {
        Self::new(
            self.x + dx,
            self.y + dy,
            (self.w - dx * 2.0).max(0.0),
            (self.h - dy * 2.0).max(0.0),
        )
    }
    pub fn union(&self, other: UiRect) -> UiRect {
        let x = self.x.min(other.x);
        let y = self.y.min(other.y);
        UiRect::new(
            x,
            y,
            self.right().max(other.right()) - x,
            self.bottom().max(other.bottom()) - y,
        )
    }
    pub fn area(&self) -> f32 {
        (self.w.max(0.0)) * (self.h.max(0.0))
    }
    fn mirrored(&self, window_w: f32) -> UiRect {
        UiRect::new(window_w - self.right(), self.y, self.w, self.h)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ChromeMode {
    Rail,
    SlimRail,
    Strip,
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct ChromeLayout {
    pub mode: ChromeMode,
    /// Vertical tab rail (empty in Strip mode).
    pub sidebar: UiRect,
    /// Top tab strip (empty in rail modes).
    pub tab_strip: UiRect,
    /// Floating command pill row (nav + address + actions).
    pub command_bar: UiRect,
    pub bookmarks_bar: UiRect,
    /// Page / internal-page surface.
    pub content: UiRect,
    pub status_bar: UiRect,
}

pub const RAIL_MIN_W: f32 = 1080.0;
pub const SLIM_RAIL_MIN_W: f32 = 820.0;
pub const RAIL_W: f32 = 256.0;
pub const RAIL_W_WIDE: f32 = 276.0;
pub const SLIM_RAIL_W: f32 = 76.0;
/// Floating pill / content card inset from the window edge.
pub const CHROME_INSET: f32 = SPACE_3;

pub fn chrome_mode(window_w: f32) -> ChromeMode {
    if window_w >= RAIL_MIN_W {
        ChromeMode::Rail
    } else if window_w >= SLIM_RAIL_MIN_W {
        ChromeMode::SlimRail
    } else {
        ChromeMode::Strip
    }
}

/// Plan the whole chrome. Heights are density-scaled by the
/// caller (tab strip / toolbar / bookmarks / status).
pub fn layout_chrome(
    window_w: f32,
    window_h: f32,
    rtl: bool,
    strip_h: f32,
    command_h: f32,
    bookmarks_h: f32,
    status_h: f32,
) -> ChromeLayout {
    let w = window_w.max(0.0);
    let h = window_h.max(0.0);
    let mode = chrome_mode(w);
    let layout = match mode {
        ChromeMode::Rail | ChromeMode::SlimRail => {
            let rail_w = if mode == ChromeMode::SlimRail {
                SLIM_RAIL_W
            } else if w >= 2000.0 {
                RAIL_W_WIDE
            } else {
                RAIL_W
            };
            let main_x = rail_w;
            let main_w = (w - rail_w).max(0.0);
            let main = UiRect::new(main_x, 0.0, main_w, h).inset(CHROME_INSET, 0.0);
            let command = UiRect::new(main.x, CHROME_INSET, main.w, command_h);
            let bookmarks = UiRect::new(main.x, command.bottom() + 6.0, main.w, bookmarks_h);
            let status = UiRect::new(main.x, h - status_h - 6.0, main.w, status_h);
            let content_top = bookmarks.bottom() + 6.0;
            let content = UiRect::new(
                main.x,
                content_top,
                main.w,
                (status.y - 6.0 - content_top).max(0.0),
            );
            ChromeLayout {
                mode,
                sidebar: UiRect::new(0.0, 0.0, rail_w, h),
                tab_strip: UiRect::default(),
                command_bar: command,
                bookmarks_bar: bookmarks,
                content,
                status_bar: status,
            }
        }
        ChromeMode::Strip => {
            let strip = UiRect::new(0.0, 0.0, w, strip_h);
            let command = UiRect::new(0.0, strip_h, w, command_h);
            let bookmarks = UiRect::new(0.0, strip_h + command_h, w, bookmarks_h);
            let content_top = strip_h + command_h + bookmarks_h;
            ChromeLayout {
                mode,
                sidebar: UiRect::default(),
                tab_strip: strip,
                command_bar: command,
                bookmarks_bar: bookmarks,
                content: UiRect::new(0.0, content_top, w, (h - content_top - status_h).max(0.0)),
                status_bar: UiRect::new(0.0, h - status_h, w, status_h),
            }
        }
    };
    if rtl {
        ChromeLayout {
            mode: layout.mode,
            sidebar: layout.sidebar.mirrored(w),
            tab_strip: layout.tab_strip,
            command_bar: layout.command_bar.mirrored(w),
            bookmarks_bar: layout.bookmarks_bar.mirrored(w),
            content: layout.content.mirrored(w),
            status_bar: layout.status_bar.mirrored(w),
        }
    } else {
        layout
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn plan(w: f32, h: f32, rtl: bool) -> ChromeLayout {
        layout_chrome(w, h, rtl, 44.0, 52.0, 34.0, 28.0)
    }

    #[test]
    fn modes_by_width() {
        assert_eq!(chrome_mode(2560.0), ChromeMode::Rail);
        assert_eq!(chrome_mode(1366.0), ChromeMode::Rail);
        assert_eq!(chrome_mode(1024.0), ChromeMode::SlimRail);
        assert_eq!(chrome_mode(760.0), ChromeMode::Strip);
        assert_eq!(chrome_mode(640.0), ChromeMode::Strip);
    }

    #[test]
    fn rail_layout_never_overlaps() {
        for (w, h) in [
            (2560.0, 1440.0),
            (1366.0, 768.0),
            (1180.0, 760.0),
            (900.0, 700.0),
        ] {
            let l = plan(w, h, false);
            assert!(l.sidebar.right() <= l.command_bar.x, "{w}x{h}");
            assert!(l.command_bar.bottom() <= l.bookmarks_bar.y);
            assert!(l.bookmarks_bar.bottom() <= l.content.y);
            assert!(l.content.bottom() <= l.status_bar.y);
            assert!(l.status_bar.bottom() <= h);
            assert!(l.content.w > 400.0 && l.content.h > 300.0);
        }
    }

    #[test]
    fn strip_layout_matches_classic_chrome() {
        let l = plan(760.0, 600.0, false);
        assert_eq!(l.mode, ChromeMode::Strip);
        assert_eq!(l.tab_strip.h, 44.0);
        assert_eq!(l.content.y, 44.0 + 52.0 + 34.0);
        assert_eq!(l.content.w, 760.0);
        assert_eq!(l.status_bar.bottom(), 600.0);
    }

    #[test]
    fn rtl_mirrors_rail_to_trailing_side() {
        let ltr = plan(1366.0, 768.0, false);
        let rtl = plan(1366.0, 768.0, true);
        assert_eq!(ltr.sidebar.x, 0.0);
        assert_eq!(rtl.sidebar.right(), 1366.0);
        assert_eq!(rtl.content.x, 12.0);
        assert_eq!(rtl.content.w, ltr.content.w);
    }

    #[test]
    fn tiny_window_stays_non_negative() {
        let l = plan(320.0, 320.0, false);
        assert!(l.content.w >= 0.0 && l.content.h >= 0.0);
    }
}
