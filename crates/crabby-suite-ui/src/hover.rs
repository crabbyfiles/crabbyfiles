//! Shared hover-fade helper (`motion.hover-in` 120ms /
//! `motion.hover-out` 180ms; reduced motion snaps).
//!
//! This is the single owner of the per-app `hover_fade` /
//! `hover_fill` pair that the system apps (devmgr, diskmgr,
//! eventviewer, firewall, launcher, lock, login, notifications,
//! recovery, search, security, services) each carried as a
//! byte-identical local copy over [`ui::HoverMap`]. Apps keep
//! only their slot numbering and their hover colours; the fade
//! bookkeeping and the alpha scaling live here so a motion or
//! alpha fix lands once, suite-wide.
//!
//! Usage per app: hold one [`HoverFades`] in the app state,
//! call [`HoverFades::fade`] unconditionally for every hoverable
//! element while drawing (so fade-out progresses after the
//! pointer leaves), paint [`hover_fill`] when the factor is
//! above the caller's visibility threshold, call
//! [`HoverFades::tick`] once per frame, and keep redrawing
//! while [`HoverFades::animating`] is true. Hover chrome only —
//! never content or credential surfaces.

use std::cell::RefCell;

use foundation::Color;

/// Hover slot identity: `(category, index)`. The category
/// numbering is app-defined (conventionally 0 = sidebar/list
/// rows, 1 = command-bar elements); the index is the element's
/// position within its category. Slots must stay stable across
/// frames for a given element or its fade restarts.
pub type HoverSlot = (u8, usize);

/// Hover fill colour at fade factor `fade`: the app's existing
/// hover colour with its alpha scaled, so a settled fade
/// (`fade == 1.0`) is pixel-identical to an instant hover fill
/// and `fade == 0.0` paints nothing. RGB is preserved; the
/// factor is clamped by [`Color::scale_alpha`] (out-of-range
/// clamps, NaN paints nothing, +infinity is full alpha), so a
/// hostile or buggy factor can never exceed the colour's own
/// alpha.
pub fn hover_fill(color: Color, fade: f32) -> Color {
    color.scale_alpha(fade)
}

/// Per-app hover fade state: interior-mutable wrapper over
/// [`ui::HoverMap`] keyed by [`HoverSlot`], so draw code that
/// only holds `&App` can register hover state without each app
/// re-declaring the `RefCell` field and borrow boilerplate.
#[derive(Debug)]
pub struct HoverFades {
    inner: RefCell<ui::HoverMap<HoverSlot>>,
}

impl HoverFades {
    /// New fade state. `reduced_motion` (from
    /// `SuiteA11y::reduced_motion`) makes every fade snap
    /// straight to its target instead of animating.
    pub fn new(reduced_motion: bool) -> Self {
        Self {
            inner: RefCell::new(ui::HoverMap::new(reduced_motion)),
        }
    }

    /// Register `slot`'s hover state for this frame and return
    /// its current fade factor in `0.0..=1.0`. Call
    /// unconditionally for every hoverable element each frame.
    pub fn fade(&self, slot: HoverSlot, hovered: bool) -> f32 {
        self.inner.borrow_mut().set(slot, hovered)
    }

    /// Current fade factor for `slot` without registering a
    /// hover state (0.0 for an unknown or pruned slot).
    pub fn value(&self, slot: HoverSlot) -> f32 {
        self.inner.borrow().value(&slot)
    }

    /// Advance every fade by `dt` seconds; returns true while
    /// any fade is still moving (the host keeps redrawing and
    /// caps its event-loop wait at the frame interval).
    pub fn tick(&self, dt: f32) -> bool {
        self.inner.borrow_mut().tick(dt)
    }

    /// True while any fade is still moving toward its target.
    pub fn animating(&self) -> bool {
        self.inner.borrow().animating()
    }

    /// Whether fades currently snap (reduced motion).
    pub fn reduced_motion(&self) -> bool {
        self.inner.borrow().reduced_motion()
    }

    /// Switch reduced motion live; turning it on settles every
    /// in-flight fade to its target immediately.
    pub fn set_reduced_motion(&self, reduced_motion: bool) {
        self.inner.borrow_mut().set_reduced_motion(reduced_motion)
    }
}

impl Default for HoverFades {
    fn default() -> Self {
        Self::new(false)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hover_fill_endpoints_and_midpoint() {
        // Settled fade is the colour itself; rest paints nothing;
        // midpoint rounds half alpha up (255 * 0.5 -> 128).
        assert_eq!(hover_fill(Color::WHITE, 1.0), Color::WHITE);
        assert_eq!(hover_fill(Color::WHITE, 0.0).a, 0);
        assert_eq!(hover_fill(Color::WHITE, 0.5).a, 128);
        assert_eq!(hover_fill(Color::WHITE, 0.25).a, 64);
        // RGB is preserved at every factor.
        let navy = Color::rgb(0x0a, 0x2a, 0x38);
        for fade in [0.0, 0.25, 0.5, 1.0] {
            let c = hover_fill(navy, fade);
            assert_eq!((c.r, c.g, c.b), (navy.r, navy.g, navy.b), "{fade}");
        }
    }

    #[test]
    fn hover_fill_alpha_bounds() {
        // A translucent hover colour never exceeds its own alpha,
        // even at full fade.
        let soft = Color::WHITE.with_alpha(36);
        assert_eq!(hover_fill(soft, 1.0).a, 36);
        assert_eq!(hover_fill(soft, 0.5).a, 18);
        // Out-of-range factors clamp; NaN paints nothing.
        assert_eq!(hover_fill(Color::WHITE, 2.0).a, 255);
        assert_eq!(hover_fill(Color::WHITE, -1.0).a, 0);
        assert_eq!(hover_fill(Color::WHITE, f32::NAN).a, 0);
        assert_eq!(hover_fill(Color::WHITE, f32::INFINITY).a, 255);
        assert_eq!(hover_fill(Color::WHITE, f32::NEG_INFINITY).a, 0);
        // Alpha is monotonic in the factor.
        let mut prev = 0;
        for i in 0..=10 {
            let a = hover_fill(Color::WHITE, i as f32 / 10.0).a;
            assert!(a >= prev, "{i}: {a} < {prev}");
            prev = a;
        }
    }

    #[test]
    fn fade_partial_tick_and_settle() {
        let fades = HoverFades::new(false);
        // First registration reports rest; one frame tick lands
        // strictly between rest and full.
        assert_eq!(fades.fade((0, 1), true), 0.0);
        assert!(fades.animating());
        assert!(fades.tick(0.016));
        let v = fades.fade((0, 1), true);
        assert!(v > 0.0 && v < 1.0, "{v}");
        assert_eq!(fades.value((0, 1)), v);
        // Repeated ticks settle exactly at full and stop animating
        // (exponential approach: one long tick alone is ~95%).
        for _ in 0..20 {
            if !fades.tick(0.05) {
                break;
            }
        }
        assert_eq!(fades.fade((0, 1), true), 1.0);
        assert!(!fades.animating());
        // Fade-out mirrors it back to rest.
        assert_eq!(fades.fade((0, 1), false), 1.0);
        assert!(fades.tick(0.016));
        let v = fades.fade((0, 1), false);
        assert!(v > 0.0 && v < 1.0, "{v}");
        for _ in 0..20 {
            if !fades.tick(0.05) {
                break;
            }
        }
        assert_eq!(fades.value((0, 1)), 0.0);
    }

    #[test]
    fn reduced_motion_snaps_both_ways() {
        let fades = HoverFades::new(true);
        assert!(fades.reduced_motion());
        assert_eq!(fades.fade((1, 0), true), 1.0);
        assert!(!fades.animating());
        assert_eq!(fades.fade((1, 0), false), 0.0);
        // Turning reduced motion on mid-fade settles immediately.
        let fades = HoverFades::new(false);
        assert_eq!(fades.fade((0, 2), true), 0.0);
        assert!(fades.tick(0.016));
        assert!(fades.animating());
        fades.set_reduced_motion(true);
        assert_eq!(fades.value((0, 2)), 1.0);
        assert!(!fades.animating());
        // Turning it back off re-enables animation.
        fades.set_reduced_motion(false);
        assert!(!fades.reduced_motion());
        assert_eq!(fades.fade((0, 2), false), 1.0);
        assert!(fades.tick(0.016));
        let v = fades.fade((0, 2), false);
        assert!(v > 0.0 && v < 1.0, "{v}");
    }

    #[test]
    fn slots_are_independent() {
        let fades = HoverFades::new(true);
        assert_eq!(fades.fade((0, 1), true), 1.0);
        // Same index, different category; same category,
        // different index: neither inherits the other's fade.
        assert_eq!(fades.value((1, 1)), 0.0);
        assert_eq!(fades.value((0, 2)), 0.0);
        assert_eq!(fades.fade((1, 1), false), 0.0);
        assert_eq!(fades.value((0, 1)), 1.0);
    }
}
