//! A CPU pixel buffer: `width * height` ARGB `u32`s, row-major.

use foundation::Color;

/// An in-memory image the painter draws into and the platform layer blits
/// to the window.
#[derive(Debug, Clone, PartialEq)]
pub struct Framebuffer {
    width: u32,
    height: u32,
    pixels: Vec<u32>,
    /// Reusable glass-backdrop snapshot buffer. Lives here (not in the
    /// per-frame Painter) so its capacity survives across frames and
    /// panels: glass chrome never allocates after the first frame.
    glass_scratch: Vec<Color>,
    /// Reusable glass tap-index table (one entry per panel
    /// column), retained for the same reason as
    /// `glass_scratch`: steady-state glass allocates nothing.
    tap_scratch: Vec<[usize; 3]>,
    /// Reusable glass column-sum table (separable blur).
    col_scratch: Vec<[u32; 3]>,
    /// Reusable image column map `(sx0, sx1, fx_frac)` per
    /// destination column, retained so steady-state image
    /// draws allocate nothing.
    img_col_scratch: Vec<(usize, usize, f32)>,
}

/// Hard pixel cap for a framebuffer (aligned with the image
/// decoders' 100M cap): a hostile/corrupt window size must not
/// force a multi-gigabyte allocation or an overflow panic.
/// Oversized requests yield an empty buffer that still reports
/// the requested dimensions; every accessor is bounds-guarded
/// against the actual pixel storage, so painting into it is a
/// safe no-op and the presenter can detect `is_empty()`.
pub const MAX_FRAMEBUFFER_PIXELS: u64 = 100_000_000;

/// `(n + 127) / 255` for `n <= 255 * 255` (a source-over
/// numerator), without a division: the multiply-shift form is
/// exact over the whole domain (pinned exhaustively in tests).
/// This is the inner loop of every translucent span, glyph and
/// AA edge pixel, where three hardware divisions per pixel
/// dominated suite frame time.
#[inline]
pub(crate) fn div255_round(n: u32) -> u32 {
    let t = n + 128;
    (t + (t >> 8)) >> 8
}

/// Source-over blend of `color` (alpha < 255) over an opaque
/// ARGB pixel, integer-exact: identical to the float
/// `Color::blend_over` result when the destination alpha is
/// 255 (the rational value is never within float error of a
/// .5 boundary). Callers keep the float path for non-opaque
/// destinations.
#[inline]
pub(crate) fn blend_over_opaque(color: Color, dst: u32) -> u32 {
    let sa = u32::from(color.a);
    let inv = 255 - sa;
    let r = div255_round(u32::from(color.r) * sa + ((dst >> 16) & 0xff) * inv);
    let g = div255_round(u32::from(color.g) * sa + ((dst >> 8) & 0xff) * inv);
    let b = div255_round(u32::from(color.b) * sa + (dst & 0xff) * inv);
    0xff00_0000 | (r << 16) | (g << 8) | b
}

fn alloc_pixels(width: u32, height: u32) -> Vec<u32> {
    let count = u64::from(width) * u64::from(height);
    if count == 0 || count > MAX_FRAMEBUFFER_PIXELS {
        return Vec::new();
    }
    let mut pixels = Vec::new();
    // try_reserve: allocation failure degrades to empty, never abort.
    if pixels.try_reserve_exact(count as usize).is_err() {
        return Vec::new();
    }
    pixels.resize(count as usize, 0);
    pixels
}

impl Framebuffer {
    pub fn new(width: u32, height: u32) -> Self {
        Self {
            width,
            height,
            pixels: alloc_pixels(width, height),
            glass_scratch: Vec::new(),
            tap_scratch: Vec::new(),
            col_scratch: Vec::new(),
            img_col_scratch: Vec::new(),
        }
    }

    /// True when there is no usable pixel storage (zero size,
    /// over the pixel cap, or allocation failure).
    pub fn is_empty(&self) -> bool {
        self.pixels.is_empty()
    }

    /// Bytes of pixel storage actually allocated.
    pub fn byte_len(&self) -> usize {
        self.pixels.len() * 4
    }

    /// Deterministic FNV-1a checksum of dimensions + pixels, for
    /// identical-frame skipping and golden tests.
    pub fn checksum(&self) -> u64 {
        let mut hash = 0xcbf2_9ce4_8422_2325u64;
        let mut mix = |v: u32| {
            hash ^= u64::from(v);
            hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
        };
        mix(self.width);
        mix(self.height);
        for &px in &self.pixels {
            mix(px);
        }
        hash
    }

    /// Take the reusable glass snapshot buffer (capacity retained).
    pub fn take_glass_scratch(&mut self) -> Vec<Color> {
        std::mem::take(&mut self.glass_scratch)
    }

    /// Return the glass snapshot buffer for reuse next panel/frame.
    pub fn put_glass_scratch(&mut self, scratch: Vec<Color>) {
        // Retention is bounded by the canvas: a scratch grown
        // for an oversized/offscreen region must not pin that
        // allocation for the framebuffer's whole lifetime.
        let cap =
            (u64::from(self.width) * u64::from(self.height)).min(MAX_FRAMEBUFFER_PIXELS) as usize;
        if scratch.capacity() <= cap && scratch.capacity() > self.glass_scratch.capacity() {
            self.glass_scratch = scratch;
        }
    }

    /// Take the reusable glass tap-index table.
    pub(crate) fn take_tap_scratch(&mut self) -> Vec<[usize; 3]> {
        std::mem::take(&mut self.tap_scratch)
    }

    /// Return the tap-index table for reuse (bounded by width).
    pub(crate) fn put_tap_scratch(&mut self, scratch: Vec<[usize; 3]>) {
        if scratch.capacity() <= self.width as usize + 2
            && scratch.capacity() > self.tap_scratch.capacity()
        {
            self.tap_scratch = scratch;
        }
    }

    pub(crate) fn take_col_scratch(&mut self) -> Vec<[u32; 3]> {
        std::mem::take(&mut self.col_scratch)
    }
    pub(crate) fn put_col_scratch(&mut self, scratch: Vec<[u32; 3]>) {
        if scratch.capacity() <= self.width as usize + 2
            && scratch.capacity() > self.col_scratch.capacity()
        {
            self.col_scratch = scratch;
        }
    }

    pub(crate) fn take_img_col_scratch(&mut self) -> Vec<(usize, usize, f32)> {
        std::mem::take(&mut self.img_col_scratch)
    }
    pub(crate) fn put_img_col_scratch(&mut self, scratch: Vec<(usize, usize, f32)>) {
        if scratch.capacity() <= self.width as usize + 2
            && scratch.capacity() > self.img_col_scratch.capacity()
        {
            self.img_col_scratch = scratch;
        }
    }

    /// Capacity of the retained glass snapshot buffer (tests/metrics).
    pub fn glass_scratch_capacity(&self) -> usize {
        self.glass_scratch.capacity()
    }

    pub fn width(&self) -> u32 {
        self.width
    }

    pub fn height(&self) -> u32 {
        self.height
    }

    pub fn pixels(&self) -> &[u32] {
        &self.pixels
    }

    pub fn pixels_mut(&mut self) -> &mut [u32] {
        &mut self.pixels
    }

    /// Resize, discarding previous contents. The pixel
    /// allocation is reused when its capacity already fits
    /// (resize drags and swap-with-previous-frame loops then
    /// allocate nothing); contents are zeroed either way.
    pub fn resize(&mut self, width: u32, height: u32) {
        self.width = width;
        self.height = height;
        let count = u64::from(width) * u64::from(height);
        if count == 0 || count > MAX_FRAMEBUFFER_PIXELS {
            self.pixels = Vec::new();
        } else if self.pixels.capacity() >= count as usize {
            self.pixels.clear();
            self.pixels.resize(count as usize, 0);
        } else {
            self.pixels = alloc_pixels(width, height);
        }
        let cap = (u64::from(width) * u64::from(height)).min(MAX_FRAMEBUFFER_PIXELS) as usize;
        if self.glass_scratch.capacity() > cap {
            self.glass_scratch = Vec::new();
        }
        if self.tap_scratch.capacity() > width as usize + 2 {
            self.tap_scratch = Vec::new();
        }
        if self.col_scratch.capacity() > width as usize + 2 {
            self.col_scratch = Vec::new();
        }
        if self.img_col_scratch.capacity() > width as usize + 2 {
            self.img_col_scratch = Vec::new();
        }
    }

    /// Fill every pixel with a color (no blending).
    pub fn fill(&mut self, color: Color) {
        self.pixels.fill(color.to_argb_u32());
    }

    fn index(&self, x: i32, y: i32) -> Option<usize> {
        if x < 0 || y < 0 || x >= self.width as i32 || y >= self.height as i32 {
            None
        } else {
            let i = (y as usize) * (self.width as usize) + (x as usize);
            (i < self.pixels.len()).then_some(i)
        }
    }

    /// Read a pixel; out-of-bounds returns transparent.
    pub fn get_pixel(&self, x: i32, y: i32) -> Color {
        match self.index(x, y) {
            Some(i) => Color::from_argb_u32(self.pixels[i]),
            None => Color::TRANSPARENT,
        }
    }

    /// Alpha-blend `color` over the pixel at (x, y). Out-of-bounds writes
    /// are ignored.
    pub fn set_pixel(&mut self, x: i32, y: i32, color: Color) {
        if color.a == 0 {
            return;
        }
        if let Some(i) = self.index(x, y) {
            if color.a == 255 {
                self.pixels[i] = color.to_argb_u32();
            } else if self.pixels[i] >> 24 == 0xff {
                // AA edge pixels over an opaque backdrop: exact
                // integer blend, no float path per pixel.
                self.pixels[i] = blend_over_opaque(color, self.pixels[i]);
            } else {
                let dst = Color::from_argb_u32(self.pixels[i]);
                self.pixels[i] = color.blend_over(dst).to_argb_u32();
            }
        }
    }

    /// Write a pixel without blending. Out-of-bounds writes are ignored.
    pub fn set_pixel_raw(&mut self, x: i32, y: i32, color: Color) {
        if let Some(i) = self.index(x, y) {
            self.pixels[i] = color.to_argb_u32();
        }
    }

    /// Fill the horizontal span `x0..x1` on row `y` without blending.
    /// Out-of-bounds parts are clipped. This is the painter's hot path:
    /// one slice fill instead of per-pixel bounds checks.
    pub fn fill_span(&mut self, y: i32, x0: i32, x1: i32, color: Color) {
        if y < 0 || y >= self.height as i32 {
            return;
        }
        let x0 = x0.max(0);
        let x1 = x1.min(self.width as i32);
        if x1 <= x0 {
            return;
        }
        let row = y as usize * self.width as usize;
        let (a, b) = (row + x0 as usize, row + x1 as usize);
        if b <= self.pixels.len() {
            self.pixels[a..b].fill(color.to_argb_u32());
        }
    }

    /// Alpha-blend a horizontal span (coverage-scaled color),
    /// clipped. The translucent counterpart of [`Self::fill_span`].
    pub fn blend_span(&mut self, y: i32, x0: i32, x1: i32, color: Color) {
        if color.a == 0 || y < 0 || y >= self.height as i32 {
            return;
        }
        if color.a == 255 {
            self.fill_span(y, x0, x1, color);
            return;
        }
        let x0 = x0.max(0);
        let x1 = x1.min(self.width as i32);
        if x1 <= x0 {
            return;
        }
        let row = y as usize * self.width as usize;
        let (a, b) = (row + x0 as usize, row + x1 as usize);
        if b > self.pixels.len() {
            return;
        }
        // Integer source-over for the common opaque backdrop
        // (see `blend_over_opaque`); non-opaque pixels keep the
        // exact float path. Source terms are hoisted: the
        // per-pixel form recomputed `channel * alpha` three
        // times per pixel of every translucent span (shadow
        // interiors, washes). Same arithmetic, bit-identical.
        let sa = u32::from(color.a);
        let inv = 255 - sa;
        let (sr, sg, sb) = (
            u32::from(color.r) * sa,
            u32::from(color.g) * sa,
            u32::from(color.b) * sa,
        );
        for px in &mut self.pixels[a..b] {
            let dst = *px;
            if dst >> 24 == 0xff {
                let r = div255_round(sr + ((dst >> 16) & 0xff) * inv);
                let g = div255_round(sg + ((dst >> 8) & 0xff) * inv);
                let bl = div255_round(sb + (dst & 0xff) * inv);
                *px = 0xff00_0000 | (r << 16) | (g << 8) | bl;
            } else {
                *px = color.blend_over(Color::from_argb_u32(dst)).to_argb_u32();
            }
        }
    }

    /// Fill an axis-aligned rect (device pixels, clipped, no
    /// blending for opaque colors). Coordinates may be negative
    /// or overflow-prone; all math is saturating/clamped.
    pub fn fill_rect(&mut self, x: i32, y: i32, width: i32, height: i32, color: Color) {
        if width <= 0 || height <= 0 || color.a == 0 {
            return;
        }
        let x1 = x.saturating_add(width);
        let y1 = y.saturating_add(height);
        for row in y.max(0)..y1.min(self.height as i32) {
            if color.a == 255 {
                self.fill_span(row, x, x1, color);
            } else {
                self.blend_span(row, x, x1, color);
            }
        }
    }

    /// Copy `src` over this buffer at (`dx`, `dy`), clipped on
    /// every edge (raw copy, no blending). Source pixels outside
    /// its actual storage are skipped.
    pub fn blit_from(&mut self, src: &Framebuffer, dx: i32, dy: i32) {
        if self.is_empty() || src.is_empty() {
            return;
        }
        // Row-slice copies of the clipped intersection (the
        // per-pixel form made cached-background blits and
        // thumbnail copies needlessly slow).
        let sx0 = dx.saturating_neg().max(0);
        let sy0 = dy.saturating_neg().max(0);
        let dx0 = dx.max(0);
        let dy0 = dy.max(0);
        let copy_w = (src.width as i32 - sx0).min(self.width as i32 - dx0);
        let copy_h = (src.height as i32 - sy0).min(self.height as i32 - dy0);
        if copy_w <= 0 || copy_h <= 0 {
            return;
        }
        for row in 0..copy_h {
            let s_row = (sy0 + row) as usize * src.width as usize + sx0 as usize;
            let d_row = (dy0 + row) as usize * self.width as usize + dx0 as usize;
            let n = copy_w as usize;
            if s_row + n <= src.pixels.len() && d_row + n <= self.pixels.len() {
                self.pixels[d_row..d_row + n].copy_from_slice(&src.pixels[s_row..s_row + n]);
            }
        }
    }
    /// Damage between this (new) frame and the previously
    /// presented frame `prev`: the coalesced set of device-pixel
    /// rects whose pixels differ. Empty when the frames are
    /// identical (skip the present entirely); the full frame
    /// when sizes differ or either buffer has no storage.
    ///
    /// Types live in `render::framebuffer` (no crate-root
    /// re-export in this bundle; that file is outside the
    /// shared claim).
    ///
    /// Adoption (suite apps): retain two framebuffers and swap
    /// them after each present instead of allocating a fresh
    /// buffer per frame, repaint into the back buffer, then
    /// present only `fb.compute_damage(&prev).bounding_rect()` via
    /// the platform `present_region`, or each rect in
    /// `damage.rects()` where the backend supports several
    /// regions. Row-slice comparison keeps the diff at memcmp
    /// speed for unchanged rows, so a hover/selection repaint
    /// presents a strip instead of the whole window.
    pub fn compute_damage(&self, prev: &Framebuffer) -> DamageSet {
        let mut damage = DamageSet::new();
        if self.width != prev.width
            || self.height != prev.height
            || self.is_empty()
            || prev.is_empty()
        {
            damage.add_rect(DamageRect::new(0, 0, self.width as i32, self.height as i32));
            return damage;
        }
        let w = self.width as usize;
        // Merge consecutive rows with the identical changed
        // span into one rect before the set coalesces further.
        let mut run: Option<DamageRect> = None;
        for y in 0..self.height as usize {
            let row = y * w;
            let new = &self.pixels[row..row + w];
            let old = &prev.pixels[row..row + w];
            let span = if new == old {
                None
            } else {
                let first = new.iter().zip(old).position(|(a, b)| a != b).unwrap_or(0);
                let last = new
                    .iter()
                    .zip(old)
                    .rposition(|(a, b)| a != b)
                    .unwrap_or(first);
                Some((first as i32, (last - first + 1) as i32))
            };
            match (run, span) {
                (Some(mut r), Some((x, rw))) if r.x == x && r.w == rw && r.y + r.h == y as i32 => {
                    r.h += 1;
                    run = Some(r);
                }
                (_, span) => {
                    if let Some(r) = run.take() {
                        damage.add_rect(r);
                    }
                    run = span.map(|(x, rw)| DamageRect::new(x, y as i32, rw, 1));
                }
            }
        }
        if let Some(r) = run {
            damage.add_rect(r);
        }
        damage
    }
}

/// One damaged device-pixel rectangle (`w`/`h` <= 0 is empty).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DamageRect {
    pub x: i32,
    pub y: i32,
    pub w: i32,
    pub h: i32,
}

impl DamageRect {
    pub fn new(x: i32, y: i32, w: i32, h: i32) -> Self {
        Self { x, y, w, h }
    }
    pub fn is_empty(&self) -> bool {
        self.w <= 0 || self.h <= 0
    }
    pub fn right(&self) -> i32 {
        self.x.saturating_add(self.w)
    }
    pub fn bottom(&self) -> i32 {
        self.y.saturating_add(self.h)
    }
    pub fn area(&self) -> i64 {
        if self.is_empty() {
            0
        } else {
            i64::from(self.w) * i64::from(self.h)
        }
    }
    /// Smallest rect containing both (empty rects are identity).
    pub fn union(&self, other: DamageRect) -> DamageRect {
        if self.is_empty() {
            return other;
        }
        if other.is_empty() {
            return *self;
        }
        let x = self.x.min(other.x);
        let y = self.y.min(other.y);
        DamageRect::new(
            x,
            y,
            self.right().max(other.right()).saturating_sub(x),
            self.bottom().max(other.bottom()).saturating_sub(y),
        )
    }
    /// Overlap of the two rects (empty when disjoint).
    pub fn intersect(&self, other: DamageRect) -> DamageRect {
        let x = self.x.max(other.x);
        let y = self.y.max(other.y);
        DamageRect::new(
            x,
            y,
            self.right().min(other.right()).saturating_sub(x),
            self.bottom().min(other.bottom()).saturating_sub(y),
        )
    }
    /// True when the rects overlap or touch (touching rects
    /// present as one region with no wasted pixels between).
    pub fn touches(&self, other: DamageRect) -> bool {
        !self.is_empty()
            && !other.is_empty()
            && self.x <= other.right()
            && other.x <= self.right()
            && self.y <= other.bottom()
            && other.y <= self.bottom()
    }
    /// Clamp inside a `width`x`height` frame.
    pub fn clipped(&self, width: u32, height: u32) -> DamageRect {
        self.intersect(DamageRect::new(0, 0, width as i32, height as i32))
    }
    /// `(x, y, w, h)` in the platform `present_region` form,
    /// or `None` when empty / outside the frame.
    pub fn to_present_region(&self, width: u32, height: u32) -> Option<(u32, u32, u32, u32)> {
        let r = self.clipped(width, height);
        if r.is_empty() {
            None
        } else {
            Some((r.x as u32, r.y as u32, r.w as u32, r.h as u32))
        }
    }
}

/// A bounded, coalescing set of damaged rects for one frame.
///
/// `add_rect` merges a rect into any existing rect it touches, so
/// a list of per-widget invalidations (hover row, caret, status
/// text) collapses to the few regions actually worth
/// presenting. Storage is capped: past [`Self::MAX_RECTS`] the
/// set collapses to its bounding box, so hostile/buggy
/// invalidation floods stay O(1) memory and present as one
/// region. Apps that know what changed add rects directly;
/// apps that repaint everything use
/// [`Framebuffer::compute_damage`] against the retained previous
/// frame instead.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DamageSet {
    rects: Vec<DamageRect>,
}

impl DamageSet {
    pub const MAX_RECTS: usize = 16;

    pub fn new() -> Self {
        Self { rects: Vec::new() }
    }
    pub fn is_empty(&self) -> bool {
        self.rects.is_empty()
    }
    pub fn rects(&self) -> &[DamageRect] {
        &self.rects
    }
    pub fn clear(&mut self) {
        self.rects.clear();
    }
    /// Take the rects out, leaving the set empty (capacity
    /// retained for the next frame).
    pub fn take_rects(&mut self) -> Vec<DamageRect> {
        std::mem::take(&mut self.rects)
    }
    pub fn add_rect(&mut self, rect: DamageRect) {
        if rect.is_empty() {
            return;
        }
        let mut merged = rect;
        let mut i = 0;
        while i < self.rects.len() {
            if merged.touches(self.rects[i]) {
                merged = merged.union(self.rects.swap_remove(i));
                i = 0; // the grown rect may now touch earlier ones
            } else {
                i += 1;
            }
        }
        if self.rects.len() >= Self::MAX_RECTS {
            // Collapse: one bounding region beats unbounded
            // bookkeeping (and most backends present one rect).
            let bounds = self.rects.iter().fold(merged, |acc, r| acc.union(*r));
            self.rects.clear();
            self.rects.push(bounds);
        } else {
            self.rects.push(merged);
        }
    }
    pub fn add_rects(&mut self, rects: impl IntoIterator<Item = DamageRect>) {
        for r in rects {
            self.add_rect(r);
        }
    }
    /// Single region covering all damage (the form the current
    /// platform `present_region` takes), `None` when clean.
    pub fn bounding_rect(&self) -> Option<DamageRect> {
        self.rects.iter().copied().reduce(|a, b| a.union(b))
    }
    /// Total damaged pixels (rects are disjoint after merging
    /// only in the touching sense; overlapping-but-separated
    /// rects cannot exist, so this never double-counts).
    pub fn area(&self) -> i64 {
        self.rects.iter().map(|r| r.area()).sum()
    }
    /// True when the damage covers the whole frame (present
    /// fully; region bookkeeping buys nothing).
    pub fn covers_frame(&self, width: u32, height: u32) -> bool {
        match self.bounding_rect() {
            Some(b) => {
                b.x <= 0
                    && b.y <= 0
                    && b.right() >= width as i32
                    && b.bottom() >= height as i32
                    && self.area() >= i64::from(width) * i64::from(height)
            }
            None => false,
        }
    }
    /// Clip every rect to the frame, dropping empties.
    pub fn clip_to_frame(&mut self, width: u32, height: u32) {
        let mut clipped = DamageSet::new();
        for r in self.rects.drain(..) {
            clipped.add_rect(r.clipped(width, height));
        }
        *self = clipped;
    }
}

/// Partial-present decision over a [`DamageSet`]: the single
/// shared policy Paint and Editor previously copied per app.
///
/// `Some((x, y, w, h))` — the damage bounding rect clipped to
/// the `pw`x`ph` frame, in the platform `present_region` form —
/// when a region present is worth it; `None` for a plain full
/// present. `None` covers every case where a region buys
/// nothing or does not exist:
///
/// * empty damage (no bounding rect) — callers normally skip
///   the present entirely in this case instead of presenting
///   fully; `None` here only means "no partial region";
/// * damage entirely off-frame (clipping leaves it empty);
/// * damage covering the whole frame ([`DamageSet::covers_frame`],
///   including a full-frame rect with smaller rects coalesced
///   in afterwards — never downgraded to a region);
/// * near-full damage: a clipped bounding region whose area is
///   at least 3/4 of the frame area. The comparison is strict,
///   so a region of exactly 3/4 the frame area is `None` and
///   only strictly smaller regions are `Some`. The 3/4
///   threshold is the shared policy: a near-full region present
///   saves nothing over a full present on the current backends.
///
/// Partially off-frame damage is clipped, not rejected, so a
/// rect hanging off an edge presents as its on-frame part.
/// The decision uses the bounding rect, not the individual
/// rects: separated small rects present as one region spanning
/// the gap, matching the single-region platform form. Pure
/// arithmetic over the set — no allocation.
pub fn partial_present_region(
    damage: &DamageSet,
    pw: u32,
    ph: u32,
) -> Option<(u32, u32, u32, u32)> {
    if damage.covers_frame(pw, ph) {
        return None;
    }
    let region = damage.bounding_rect()?.to_present_region(pw, ph)?;
    let area = u64::from(region.2) * u64::from(region.3);
    (area < u64::from(pw) * u64::from(ph) * 3 / 4).then_some(region)
}

/// Frame pacing + redraw coalescing for app main loops.
///
/// Suite apps historically repainted, reallocated and fully
/// presented on every loop iteration (event or 250ms timeout),
/// so a wheel/key-repeat flood or a hover animation repainted
/// as fast as events arrived. A pacer caps that at the display
/// rate and folds bursts into one frame:
///
/// ```ignore
/// let mut pacer = FramePacer::with_fps(60.0);
/// // on any state change / event that needs a repaint:
/// pacer.request_redraw();
/// // in the loop, before drawing:
/// if pacer.take_due(Instant::now()) { draw_and_present(); }
/// // event wait timeout: pacer.wait_duration(Instant::now()) so the
/// // loop wakes exactly when the next frame is due.
/// ```
///
/// Time is passed in (never read internally), so pacing is
/// deterministic under test and the caller owns the clock.
/// A late frame does not schedule catch-up frames: the next
/// deadline is measured from the frame actually presented.
#[derive(Clone, Debug)]
pub struct FramePacer {
    interval: std::time::Duration,
    last_present: Option<std::time::Instant>,
    pending: bool,
    coalesced: u64,
}

impl FramePacer {
    /// Pacer at `fps` frames/second (clamped to 1..=1000;
    /// non-finite falls back to 60).
    pub fn with_fps(fps: f64) -> Self {
        let fps = if fps.is_finite() {
            fps.clamp(1.0, 1000.0)
        } else {
            60.0
        };
        Self::with_interval(std::time::Duration::from_secs_f64(1.0 / fps))
    }
    pub fn with_interval(interval: std::time::Duration) -> Self {
        Self {
            interval: interval.max(std::time::Duration::from_micros(1)),
            last_present: None,
            pending: false,
            coalesced: 0,
        }
    }
    pub fn interval(&self) -> std::time::Duration {
        self.interval
    }
    pub fn set_interval(&mut self, interval: std::time::Duration) {
        self.interval = interval.max(std::time::Duration::from_micros(1));
    }
    /// Ask for a repaint. Repeated requests before the frame
    /// is due coalesce into that one frame.
    pub fn request_redraw(&mut self) {
        if self.pending {
            self.coalesced = self.coalesced.saturating_add(1);
        }
        self.pending = true;
    }
    pub fn has_pending(&self) -> bool {
        self.pending
    }
    /// Requests folded into an already-pending frame (metrics).
    pub fn coalesced_requests(&self) -> u64 {
        self.coalesced
    }
    pub fn is_due(&self, now: std::time::Instant) -> bool {
        self.pending
            && match self.last_present {
                Some(t) => now >= t + self.interval,
                None => true,
            }
    }
    /// How long the event loop may sleep before the pending
    /// frame is due (`None` when clean: sleep until an event;
    /// zero when already due).
    pub fn wait_duration(&self, now: std::time::Instant) -> Option<std::time::Duration> {
        if !self.pending {
            None
        } else {
            Some(match self.last_present {
                Some(t) => (t + self.interval).saturating_duration_since(now),
                None => std::time::Duration::ZERO,
            })
        }
    }
    /// Consume the pending frame if it is due at `now`,
    /// recording the present time. Returns whether to draw.
    pub fn take_due(&mut self, now: std::time::Instant) -> bool {
        if self.is_due(now) {
            self.pending = false;
            self.last_present = Some(now);
            true
        } else {
            false
        }
    }
    /// Record a present that happened outside `take_due`
    /// (forced/expose repaint), restarting the interval.
    pub fn record_present(&mut self, now: std::time::Instant) {
        self.pending = false;
        self.last_present = Some(now);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn new_fill_and_read() {
        let mut fb = Framebuffer::new(4, 3);
        assert_eq!(fb.width(), 4);
        assert_eq!(fb.height(), 3);
        assert_eq!(fb.pixels().len(), 12);
        fb.fill(Color::rgb(10, 20, 30));
        assert_eq!(fb.get_pixel(0, 0), Color::rgb(10, 20, 30));
        assert_eq!(fb.get_pixel(3, 2), Color::rgb(10, 20, 30));
        assert_eq!(fb.get_pixel(4, 0), Color::TRANSPARENT);
        assert_eq!(fb.get_pixel(-1, 0), Color::TRANSPARENT);
    }

    #[test]
    fn set_pixel_blends() {
        let mut fb = Framebuffer::new(2, 2);
        fb.fill(Color::BLACK);
        fb.set_pixel(0, 0, Color::rgba(255, 255, 255, 128));
        let p = fb.get_pixel(0, 0);
        assert!((p.r as i32 - 128).abs() <= 1);
        assert_eq!(p.a, 255);
        // Opaque write replaces.
        fb.set_pixel(0, 0, Color::rgb(255, 0, 0));
        assert_eq!(fb.get_pixel(0, 0), Color::rgb(255, 0, 0));
        // Transparent write is a no-op.
        fb.set_pixel(0, 0, Color::TRANSPARENT);
        assert_eq!(fb.get_pixel(0, 0), Color::rgb(255, 0, 0));
    }

    #[test]
    fn out_of_bounds_writes_ignored() {
        let mut fb = Framebuffer::new(2, 2);
        fb.set_pixel(-1, 0, Color::WHITE);
        fb.set_pixel(0, 5, Color::WHITE);
        fb.set_pixel_raw(100, 100, Color::WHITE);
        assert!(fb.pixels().iter().all(|&p| p == 0));
    }

    #[test]
    fn resize_discards() {
        let mut fb = Framebuffer::new(2, 2);
        fb.fill(Color::WHITE);
        fb.resize(3, 1);
        assert_eq!(fb.pixels().len(), 3);
        assert_eq!(fb.get_pixel(0, 0), Color::TRANSPARENT);
    }
    #[test]
    fn hostile_dimensions_never_panic_or_overallocate() {
        for (w, h) in [(u32::MAX, u32::MAX), (100_000, 100_000), (0, 10), (10, 0)] {
            let mut fb = Framebuffer::new(w, h);
            assert!(fb.is_empty(), "{w}x{h}");
            fb.fill(Color::WHITE);
            fb.set_pixel(0, 0, Color::WHITE);
            fb.fill_span(0, i32::MIN, i32::MAX, Color::WHITE);
            fb.fill_rect(i32::MIN, i32::MIN, i32::MAX, i32::MAX, Color::WHITE);
            assert_eq!(fb.get_pixel(0, 0), Color::TRANSPARENT);
            fb.resize(w, h);
            assert!(fb.is_empty());
        }
    }

    #[test]
    fn fill_rect_blend_span_blit_and_checksum() {
        let mut fb = Framebuffer::new(6, 4);
        fb.fill(Color::BLACK);
        fb.fill_rect(-2, 1, 5, 2, Color::rgb(255, 0, 0));
        assert_eq!(fb.get_pixel(0, 1), Color::rgb(255, 0, 0));
        assert_eq!(fb.get_pixel(2, 2), Color::rgb(255, 0, 0));
        assert_eq!(fb.get_pixel(3, 1), Color::BLACK);
        assert_eq!(fb.get_pixel(0, 0), Color::BLACK);
        let before = fb.checksum();
        fb.blend_span(0, 0, 6, Color::rgba(255, 255, 255, 128));
        assert_ne!(fb.checksum(), before);
        assert!((fb.get_pixel(0, 0).r as i32 - 128).abs() <= 1);
        // Deterministic: identical buffers hash identically.
        let mut other = Framebuffer::new(6, 4);
        other.pixels_mut().copy_from_slice(fb.pixels());
        assert_eq!(fb.checksum(), other.checksum());
        // Blit clipped on right/bottom and negative origin.
        let mut src = Framebuffer::new(3, 3);
        src.fill(Color::rgb(0, 255, 0));
        fb.blit_from(&src, 4, 2);
        assert_eq!(fb.get_pixel(5, 3), Color::rgb(0, 255, 0));
        fb.blit_from(&src, -1, -1);
        assert_eq!(fb.get_pixel(0, 0), Color::rgb(0, 255, 0));
        assert_eq!(fb.byte_len(), 6 * 4 * 4);
    }
    #[test]
    fn proof63_glass_scratch_retention_bounded_by_canvas() {
        let mut fb = Framebuffer::new(4, 3);
        let mut big = Vec::with_capacity(100_000);
        big.resize(100_000, Color::BLACK);
        fb.put_glass_scratch(big);
        assert!(
            fb.glass_scratch_capacity() <= 12,
            "cap {}",
            fb.glass_scratch_capacity()
        );
        // A scratch that fits the canvas is still retained for reuse.
        let mut fits = Vec::with_capacity(12);
        fits.resize(12, Color::BLACK);
        fb.put_glass_scratch(fits);
        assert_eq!(fb.glass_scratch_capacity(), 12);
    }

    #[test]
    fn div255_round_exhaustive_and_blend_matches_float() {
        for n in 0..=255 * 255u32 {
            assert_eq!(div255_round(n), (n + 127) / 255, "n={n}");
        }
        // Integer opaque blend == float blend_over for every
        // alpha and a spread of channel values incl. edges.
        for a in 1..255u8 {
            for s in [0u8, 1, 63, 127, 128, 191, 254, 255] {
                for d in [0u8, 1, 63, 127, 128, 191, 254, 255] {
                    let src = Color::rgba(s, 255 - s, s / 2, a);
                    let dst = Color::rgb(d, d / 3, 255 - d);
                    assert_eq!(
                        blend_over_opaque(src, dst.to_argb_u32()),
                        src.blend_over(dst).to_argb_u32(),
                        "a={a} s={s} d={d}"
                    );
                }
            }
        }
    }

    #[test]
    fn damage_set_coalesces_caps_and_clips() {
        let mut d = DamageSet::new();
        assert!(d.is_empty() && d.bounding_rect().is_none());
        d.add_rect(DamageRect::new(0, 0, 10, 10));
        d.add_rect(DamageRect::new(10, 0, 10, 10)); // touching: merges
        d.add_rect(DamageRect::new(100, 100, 5, 5)); // separate
        d.add_rect(DamageRect::new(0, 0, 0, 9)); // empty: ignored
        assert_eq!(d.rects().len(), 2);
        assert_eq!(d.bounding_rect(), Some(DamageRect::new(0, 0, 105, 105)));
        assert_eq!(d.area(), 20 * 10 + 25);
        assert!(!d.covers_frame(105, 105));
        // Flood collapses to one bounding rect, bounded storage.
        let mut flood = DamageSet::new();
        for i in 0..500 {
            flood.add_rect(DamageRect::new(i * 10, i * 10, 2, 2));
        }
        assert!(flood.rects().len() <= DamageSet::MAX_RECTS);
        flood.clip_to_frame(100, 50);
        assert!(flood
            .rects()
            .iter()
            .all(|r| r.x >= 0 && r.y >= 0 && r.right() <= 100 && r.bottom() <= 50));
        assert_eq!(
            DamageRect::new(-5, 5, 20, 20).to_present_region(100, 100),
            Some((0, 5, 15, 20))
        );
        assert_eq!(
            DamageRect::new(200, 0, 5, 5).to_present_region(100, 100),
            None
        );
        let mut full = DamageSet::new();
        full.add_rect(DamageRect::new(0, 0, 64, 48));
        assert!(full.covers_frame(64, 48));
        assert_eq!(full.take_rects().len(), 1);
        assert!(full.is_empty());
    }

    #[test]
    fn compute_damage_diff_rows() {
        let mut prev = Framebuffer::new(20, 10);
        prev.fill(Color::WHITE);
        let mut fb = prev.clone();
        assert!(fb.compute_damage(&prev).is_empty(), "identical frames");
        fb.fill_rect(3, 2, 4, 3, Color::BLACK);
        fb.fill_rect(15, 8, 2, 1, Color::BLACK);
        let d = fb.compute_damage(&prev);
        assert_eq!(d.rects().len(), 2);
        assert!(d.rects().contains(&DamageRect::new(3, 2, 4, 3)));
        assert!(d.rects().contains(&DamageRect::new(15, 8, 2, 1)));
        assert_eq!(d.bounding_rect(), Some(DamageRect::new(3, 2, 14, 7)));
        // Size change / empty prev: full damage.
        let other = Framebuffer::new(10, 10);
        assert!(fb.compute_damage(&other).covers_frame(20, 10));
        assert!(fb
            .compute_damage(&Framebuffer::new(0, 0))
            .covers_frame(20, 10));
    }

    #[test]
    fn partial_present_region_shared_policy() {
        // Ported from the identical Paint/Editor
        // `shared_damage_drives_partial_present` copies (Editor
        // additionally pinned full+small and caret-blink cases).
        // Empty damage: no partial region (caller skips present).
        assert!(DamageSet::new().is_empty());
        assert_eq!(partial_present_region(&DamageSet::new(), 100, 100), None);
        // Stroke/caret-sized damage presents as its bounding
        // region, coalesced by the shared set.
        let mut dmg = DamageSet::new();
        dmg.add_rect(DamageRect::new(10, 10, 20, 10));
        dmg.add_rect(DamageRect::new(50, 5, 10, 10));
        assert_eq!(
            partial_present_region(&dmg, 100, 100),
            Some((10, 5, 50, 15))
        );
        // Caret-blink-sized damage at a real window size stays
        // a bounded region, never a surprise full frame.
        let mut caret = DamageSet::new();
        caret.add_rect(DamageRect::new(640, 400, 2, 16));
        assert_eq!(
            partial_present_region(&caret, 1280, 800),
            Some((640, 400, 2, 16))
        );
        // Partially off-frame damage clamps instead of wrapping,
        // on both the far and near edges.
        let mut off = DamageSet::new();
        off.add_rect(DamageRect::new(90, 90, 50, 50));
        assert_eq!(
            partial_present_region(&off, 100, 100),
            Some((90, 90, 10, 10))
        );
        let mut neg = DamageSet::new();
        neg.add_rect(DamageRect::new(-5, 5, 20, 20));
        assert_eq!(partial_present_region(&neg, 100, 100), Some((0, 5, 15, 20)));
        // Entirely off-frame damage has no region to present.
        let mut outside = DamageSet::new();
        outside.add_rect(DamageRect::new(200, 0, 5, 5));
        assert_eq!(partial_present_region(&outside, 100, 100), None);
        // Full damage is never downgraded to a region, even
        // with a small rect coalesced in afterwards.
        let mut full = DamageSet::new();
        full.add_rect(DamageRect::new(0, 0, 100, 100));
        full.add_rect(DamageRect::new(10, 10, 4, 4));
        assert!(full.covers_frame(100, 100));
        assert_eq!(partial_present_region(&full, 100, 100), None);
        // Near-full damage takes the full-present path; the
        // 3/4 threshold is strict (exactly 3/4 is full, just
        // under it is a region).
        let mut near = DamageSet::new();
        near.add_rect(DamageRect::new(0, 0, 100, 80));
        assert_eq!(partial_present_region(&near, 100, 100), None);
        let mut exact = DamageSet::new();
        exact.add_rect(DamageRect::new(0, 0, 100, 75));
        assert_eq!(partial_present_region(&exact, 100, 100), None);
        let mut under = DamageSet::new();
        under.add_rect(DamageRect::new(0, 0, 100, 74));
        assert_eq!(
            partial_present_region(&under, 100, 100),
            Some((0, 0, 100, 74))
        );
        // Degenerate frame dimensions never yield a region.
        assert_eq!(partial_present_region(&dmg, 0, 100), None);
        assert_eq!(partial_present_region(&dmg, 100, 0), None);
        assert_eq!(partial_present_region(&dmg, 0, 0), None);
    }

    #[test]
    fn frame_pacer_coalesces_and_paces() {
        use std::time::{Duration, Instant};
        let t0 = Instant::now();
        let mut pacer = FramePacer::with_interval(Duration::from_millis(16));
        assert!(!pacer.is_due(t0) && pacer.wait_duration(t0).is_none());
        pacer.request_redraw();
        pacer.request_redraw();
        pacer.request_redraw();
        assert_eq!(pacer.coalesced_requests(), 2);
        assert!(pacer.is_due(t0), "first frame immediate");
        assert!(pacer.take_due(t0));
        assert!(!pacer.has_pending());
        pacer.request_redraw();
        assert!(!pacer.is_due(t0 + Duration::from_millis(8)));
        assert_eq!(
            pacer.wait_duration(t0 + Duration::from_millis(8)),
            Some(Duration::from_millis(8))
        );
        assert!(!pacer.take_due(t0 + Duration::from_millis(8)));
        assert!(pacer.take_due(t0 + Duration::from_millis(16)));
        // Late frame: no catch-up spiral.
        pacer.request_redraw();
        assert!(pacer.take_due(t0 + Duration::from_millis(500)));
        pacer.request_redraw();
        assert!(!pacer.is_due(t0 + Duration::from_millis(508)));
        // Hostile fps values clamp instead of panicking.
        assert_eq!(
            FramePacer::with_fps(f64::NAN).interval(),
            FramePacer::with_fps(60.0).interval()
        );
        assert!(FramePacer::with_fps(1e9).interval() >= Duration::from_millis(1));
    }
}
