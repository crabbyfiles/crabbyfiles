//! Damage tracking, layer keys and frame pacing for the
//! Browser chrome. Granularity rule (shared with the other
//! apps): regions, not pixels and not the whole window --
//! sidebar / command bar / bookmarks / content / status /
//! overlay invalidate independently, damage rects merge under
//! a cap, static background is a cached layer, and presents
//! are paced + coalesced. The final present uses the exact
//! pixel-diff region so an unchanged frame presents nothing.

use super::chrome::UiRect;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DamageKind {
    Sidebar,
    CommandBar,
    BookmarksBar,
    Content,
    StatusBar,
    Overlay,
    Full,
}

const MAX_DAMAGE_RECTS: usize = 16;

#[derive(Clone, Debug, Default)]
pub struct DamageTracker {
    rects: Vec<UiRect>,
    full: bool,
    pub invalidations: u64,
    pub coalesced: u64,
}

impl DamageTracker {
    pub fn invalidate_kind(&mut self, kind: DamageKind, rect: UiRect) {
        // Region identity is retained for the layer split;
        // Full collapses to a whole-window invalidation.
        if kind == DamageKind::Full {
            self.invalidate_full();
        } else {
            self.invalidate(rect);
        }
    }

    pub fn invalidate(&mut self, rect: UiRect) {
        if rect.w <= 0.0 || rect.h <= 0.0 {
            return;
        }
        self.invalidations += 1;
        if self.full {
            self.coalesced += 1;
            return;
        }
        // Merge into an existing rect when they overlap or
        // touch; otherwise keep separate under the cap.
        for existing in &mut self.rects {
            let touches = rect.x <= existing.right() + 1.0
                && existing.x <= rect.right() + 1.0
                && rect.y <= existing.bottom() + 1.0
                && existing.y <= rect.bottom() + 1.0;
            if touches {
                *existing = existing.union(rect);
                self.coalesced += 1;
                return;
            }
        }
        if self.rects.len() >= MAX_DAMAGE_RECTS {
            let merged = self.rects.iter().copied().fold(rect, |acc, r| acc.union(r));
            self.rects.clear();
            self.rects.push(merged);
            self.coalesced += 1;
            return;
        }
        self.rects.push(rect);
    }

    pub fn invalidate_full(&mut self) {
        self.invalidations += 1;
        self.full = true;
        self.rects.clear();
    }

    pub fn is_dirty(&self) -> bool {
        self.full || !self.rects.is_empty()
    }

    /// Take the merged bounding damage (logical px). `None`
    /// when nothing was invalidated.
    pub fn take(&mut self) -> Option<UiRect> {
        if self.full {
            self.full = false;
            self.rects.clear();
            return Some(UiRect::new(0.0, 0.0, f32::MAX / 4.0, f32::MAX / 4.0));
        }
        if self.rects.is_empty() {
            return None;
        }
        let merged = self
            .rects
            .iter()
            .copied()
            .skip(1)
            .fold(self.rects[0], |acc, r| acc.union(r));
        self.rects.clear();
        Some(merged)
    }
}

/// Exact changed-pixel bounding region between two ARGB
/// frames, row-diffed (identical rows skip by memcmp).
/// `None` = identical frame, present nothing.
pub fn damage_between(
    prev: &[u32],
    next: &[u32],
    width: u32,
    height: u32,
) -> Option<(u32, u32, u32, u32)> {
    let w = width as usize;
    if w == 0 || prev.len() < w * height as usize || next.len() < w * height as usize {
        return Some((0, 0, width, height));
    }
    let (mut x0, mut y0) = (width, height);
    let (mut x1, mut y1) = (0u32, 0u32);
    for y in 0..height as usize {
        let row = y * w;
        let old = &prev[row..row + w];
        let new = &next[row..row + w];
        if old == new {
            continue;
        }
        let first = old.iter().zip(new).position(|(a, b)| a != b).unwrap_or(0) as u32;
        let last = (w - old
            .iter()
            .rev()
            .zip(new.iter().rev())
            .position(|(a, b)| a != b)
            .unwrap_or(0)) as u32;
        x0 = x0.min(first);
        x1 = x1.max(last);
        y0 = y0.min(y as u32);
        y1 = y1.max(y as u32 + 1);
    }
    if y1 == 0 {
        None
    } else {
        Some((x0, y0, x1 - x0, y1 - y0))
    }
}

/// Cache key for the static window-background layer. Theme,
/// accent and size are mixed in by the painter; the kind tag
/// keeps Browser layers distinct from other apps' layers.
pub fn background_layer_key(theme_tag: u64, accent_argb: u32) -> u64 {
    0x4252_4f57_5345_5201u64 ^ theme_tag.wrapping_mul(0x9e37_79b9) ^ u64::from(accent_argb)
}

/// Present pacing: coalesce bursts (hover storms) to the
/// display cadence; a pending frame is never dropped, only
/// delayed to the next slot.
#[derive(Clone, Copy, Debug)]
pub struct FramePacer {
    pub interval_ms: u64,
    last_present_ms: Option<u64>,
    pending: bool,
}

impl FramePacer {
    pub fn new(hz: u32) -> Self {
        Self {
            interval_ms: (1000 / hz.max(1) as u64).max(1),
            last_present_ms: None,
            pending: false,
        }
    }
    pub fn request(&mut self) {
        self.pending = true;
    }
    pub fn should_present(&mut self, now_ms: u64) -> bool {
        if !self.pending {
            return false;
        }
        match self.last_present_ms {
            None => {
                self.pending = false;
                self.last_present_ms = Some(now_ms);
                true
            }
            Some(last) if now_ms.saturating_sub(last) >= self.interval_ms => {
                self.pending = false;
                self.last_present_ms = Some(now_ms);
                true
            }
            Some(_) => false,
        }
    }
    pub fn is_pending(&self) -> bool {
        self.pending
    }
    /// Milliseconds until a coalesced frame may present.
    pub fn next_wait_ms(&self, now_ms: u64) -> Option<u64> {
        if !self.pending {
            return None;
        }
        Some(match self.last_present_ms {
            None => 0,
            Some(last) => self.interval_ms.saturating_sub(now_ms.saturating_sub(last)),
        })
    }
    /// Record a frame presented outside the pacer (input,
    /// resize, animation) so hover pacing stays honest.
    pub fn note_presented(&mut self, now_ms: u64) {
        self.pending = false;
        self.last_present_ms = Some(now_ms);
    }
}

impl Default for FramePacer {
    fn default() -> Self {
        Self::new(60)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn damage_merges_touching_and_caps() {
        let mut d = DamageTracker::default();
        d.invalidate(UiRect::new(0.0, 0.0, 100.0, 50.0));
        d.invalidate(UiRect::new(50.0, 10.0, 100.0, 50.0));
        assert_eq!(d.take(), Some(UiRect::new(0.0, 0.0, 150.0, 60.0)));
        assert_eq!(d.take(), None);
        for i in 0..40 {
            d.invalidate(UiRect::new(i as f32 * 100.0, 0.0, 10.0, 10.0));
        }
        let merged = d.take().unwrap();
        assert!(merged.w >= 3900.0);
        assert!(d.coalesced > 0);
    }

    #[test]
    fn damage_between_exact_bounds() {
        let prev = vec![0u32; 100];
        assert_eq!(damage_between(&prev, &prev, 10, 10), None);
        let mut next = prev.clone();
        next[2 * 10 + 3] = 1;
        next[5 * 10 + 7] = 1;
        assert_eq!(damage_between(&prev, &next, 10, 10), Some((3, 2, 5, 4)));
        assert_eq!(damage_between(&[], &next, 10, 10), Some((0, 0, 10, 10)));
    }

    #[test]
    fn pacer_coalesces_bursts() {
        let mut p = FramePacer::new(60);
        assert!(!p.should_present(0));
        p.request();
        assert!(p.should_present(0));
        p.request();
        p.request();
        assert!(!p.should_present(8));
        assert!(p.is_pending());
        assert_eq!(p.next_wait_ms(8), Some(8));
        assert!(p.should_present(17));
        assert!(!p.is_pending());
        assert_eq!(p.next_wait_ms(17), None);
        p.request();
        p.note_presented(20);
        assert!(!p.is_pending());
    }

    #[test]
    fn layer_keys_differ_by_theme_and_accent() {
        assert_ne!(background_layer_key(1, 0), background_layer_key(2, 0));
        assert_ne!(background_layer_key(1, 0), background_layer_key(1, 7));
    }
}
