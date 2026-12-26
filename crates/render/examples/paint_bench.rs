//! Measured paint-workload bench (not a test; run explicitly):
//!
//! ```sh
//! cargo run --release -p render --example paint_bench
//! ```
//!
//! Representative suite frames at 1280x800 and 2560x1440. Each
//! scene repaints into the same framebuffer (steady state, like
//! an app that reuses its buffer) and prints median ms/frame
//! over 5 batches plus the framebuffer checksum, so an
//! optimization can prove pixel-identical output by comparing
//! checksums before/after under identical conditions.
//!
//! Recorded 2026-12-26 (release, this VM, median of 5 batches,
//! 20 iters/batch at 1280x800, 10 at 2560x1440; shared CPU so
//! absolute ms are pessimistic, ratios are the signal).
//! Checksums identical before/after for every scene.
//!
//! | scene | 1280x800 before | after | 2560x1440 before | after |
//! |---|---|---|---|---|
//! | gradient+glass | 33.191 | 26.400 | 92.455 | 76.451 |
//! | 100-cards | 31.596 | 15.889 | 65.912 | 37.137 |
//! | text-list-rows | 5.569 | 2.280 | 19.615 | 8.482 |
//! | image-cover+thumbs | 42.956 | 21.853 | 158.351 | 82.258 |
//! | corners+polygon | 15.768 | 2.057 | 70.729 | 4.616 |
//! | alloc+fill/frame | 0.233 | 0.243 | 1.616 | 1.483 |
//!
//! Checkpoint 2 (same conditions; focused scenes added for
//! the shadow falloff band, glass edge/refraction band and
//! image bilinear path; checksums identical before/after):
//!
//! | scene | 1280x800 before | after | 2560x1440 before | after |
//! |---|---|---|---|---|
//! | gradient+glass | 26.392 | 20.773 | 74.786 | 66.024 |
//! | 100-cards | 16.330 | 9.601 | 37.694 | 24.578 |
//! | image-cover+thumbs | 22.034 | 20.048 | 81.246 | 73.464 |
//! | shadow-only | 16.337 | 9.057 | 37.506 | 24.148 |
//! | glass-edge-grid | 38.403 | 26.170 | 138.236 | 98.165 |
//! | image-full-up | 25.082 | 23.098 | 93.250 | 83.179 |
//! | text-list-rows | 2.267 | 2.304 | 8.329 | 9.196 |
//! | corners+polygon | 3.036 | 2.100 | 4.154 | 4.360 |
//!
//! (text/corners unchanged by checkpoint 2; their deltas
//! are shared-CPU noise. A bilinear row-pair cache for
//! vertical upscale was measured slower and not kept.)

use std::time::Instant;

use crabby_text::AlphaBitmap;
use foundation::{Color, Point, Rect};
use render::image::Image;
use render::{CornerRadii, Framebuffer, Painter};

fn glyph() -> AlphaBitmap {
    // Synthetic 12x16 glyph coverage (diagonal strokes + stem),
    // deterministic and font-independent.
    let (w, h) = (12u32, 16u32);
    let mut data = vec![0u8; (w * h) as usize];
    for y in 0..h {
        for x in 0..w {
            let stem = x == 2 || x == 3;
            let diag = (x as i32 - y as i32 / 2).abs() <= 1;
            let bar = y == 8 && (2..10).contains(&x);
            data[(y * w + x) as usize] = if stem || diag || bar {
                235
            } else if x == 4 || (x as i32 - y as i32 / 2).abs() == 2 {
                110
            } else {
                0
            };
        }
    }
    AlphaBitmap {
        width: w,
        height: h,
        left: 0,
        top: 0,
        data,
    }
}

fn photo(w: u32, h: u32) -> Image {
    let mut pixels = Vec::with_capacity((w * h) as usize);
    for y in 0..h {
        for x in 0..w {
            pixels.push(
                0xff00_0000
                    | (((x * 255 / w.max(1)) & 0xff) << 16)
                    | (((y * 255 / h.max(1)) & 0xff) << 8)
                    | (((x ^ y) & 0xff) as u32),
            );
        }
    }
    Image {
        width: w,
        height: h,
        pixels,
    }
}

fn scene_gradient_glass(fb: &mut Framebuffer, w: f32, h: f32) {
    let mut p = Painter::new(fb);
    p.rounded_rect_gradient(
        Rect::new(0.0, 0.0, w, h),
        0.0,
        Color::rgb(24, 32, 48),
        Color::rgb(10, 14, 24),
    );
    // Sidebar + title + 4 content glass panels.
    p.glass_panel(
        Rect::new(0.0, 0.0, 240.0, h),
        0.0,
        Color::rgba(40, 48, 64, 150),
        7.0,
    );
    p.glass_panel(
        Rect::new(0.0, 0.0, w, 48.0),
        0.0,
        Color::rgba(40, 48, 64, 150),
        7.0,
    );
    for i in 0..4 {
        let x = 264.0 + (i % 2) as f32 * (w - 288.0) / 2.0;
        let y = 72.0 + (i / 2) as f32 * (h - 96.0) / 2.0;
        p.glass_panel(
            Rect::new(x, y, (w - 312.0) / 2.0, (h - 120.0) / 2.0),
            12.0,
            Color::rgba(52, 60, 78, 140),
            7.0,
        );
    }
}

fn scene_cards(fb: &mut Framebuffer, w: f32, h: f32) {
    let mut p = Painter::new(fb);
    p.fill_rect(Rect::new(0.0, 0.0, w, h), Color::rgb(245, 246, 248));
    // 100 rounded cards (10x10) with shadow + border, scaled to fit.
    let cw = (w - 110.0) / 10.0;
    let ch = (h - 110.0) / 10.0;
    for i in 0..100 {
        let x = 10.0 + (i % 10) as f32 * (cw + 10.0);
        let y = 10.0 + (i / 10) as f32 * (ch + 10.0);
        let r = Rect::new(x, y, cw, ch);
        p.shadow(r, 8.0, Point::new(0.0, 2.0), 12.0, Color::rgba(0, 0, 0, 40));
        p.rounded_rect(r, 8.0, Color::WHITE);
        p.border(r, 8.0, 1.0, Color::rgb(210, 214, 220));
    }
}

fn scene_text_rows(fb: &mut Framebuffer, w: f32, h: f32, glyph: &AlphaBitmap) {
    let mut p = Painter::new(fb);
    p.fill_rect(Rect::new(0.0, 0.0, w, h), Color::WHITE);
    // List rows: hover/selected fills + ~60 glyphs of text each.
    let rows = (h / 40.0) as i32;
    for row in 0..rows {
        let y = row as f32 * 40.0 + 2.0;
        if row % 3 == 0 {
            p.rounded_rect(
                Rect::new(8.0, y, w - 16.0, 36.0),
                6.0,
                Color::rgba(240, 100, 35, 36),
            );
        } else if row % 3 == 1 {
            p.rounded_rect(
                Rect::new(8.0, y, w - 16.0, 36.0),
                6.0,
                Color::rgb(238, 240, 244),
            );
        }
        let mut x = 20i32;
        while (x as f32) < w - 40.0 {
            p.glyph(glyph, x, y as i32 + 10, Color::rgb(28, 30, 36));
            x += 13;
        }
    }
}

fn scene_image(fb: &mut Framebuffer, w: f32, h: f32, img: &Image) {
    let mut p = Painter::new(fb);
    p.fill_rect(Rect::new(0.0, 0.0, w, h), Color::rgb(18, 18, 22));
    // Media-style: large cover art + a strip of thumbnails.
    p.image_rect(img, Rect::new(24.0, 24.0, w * 0.55, h - 48.0));
    for i in 0..8 {
        let tw = (w * 0.38) / 2.0;
        let th = (h - 96.0) / 4.0;
        let x = w * 0.60 + (i % 2) as f32 * (tw + 12.0);
        let y = 24.0 + (i / 2) as f32 * (th + 12.0);
        p.image_rect(img, Rect::new(x, y, tw, th));
    }
}

fn scene_corners_polygon(fb: &mut Framebuffer, w: f32, h: f32) {
    let mut p = Painter::new(fb);
    p.fill_rect(Rect::new(0.0, 0.0, w, h), Color::rgb(250, 250, 250));
    // Browser-style per-corner radii: one big surface + border,
    // plus 50 small icon polygons.
    let radii = CornerRadii {
        corners: [(24.0, 16.0), (8.0, 8.0), (32.0, 20.0), (0.0, 0.0)],
    };
    let big = Rect::new(40.0, 40.0, w - 80.0, h - 160.0);
    p.rounded_rect_corners(big, radii, Color::rgb(232, 238, 246));
    p.border_corners(big, radii, 2.0, Color::rgb(160, 170, 185));
    for i in 0..50 {
        let cx = 60.0 + (i % 10) as f32 * (w - 120.0) / 10.0;
        let cy = h - 90.0 + (i / 10) as f32 * 14.0;
        p.polygon(
            &[
                Point::new(cx, cy),
                Point::new(cx + 18.0, cy + 6.0),
                Point::new(cx, cy + 12.0),
            ],
            Color::rgb(240, 100, 35),
        );
    }
}

// Checkpoint-2 focused scenes: isolate the three named hot
// spots (shadow falloff band, glass edge refraction band,
// image bilinear) from the composite scenes above.
fn scene_shadow_only(fb: &mut Framebuffer, w: f32, h: f32) {
    let mut p = Painter::new(fb);
    p.fill_rect(Rect::new(0.0, 0.0, w, h), Color::rgb(245, 246, 248));
    let cw = (w - 110.0) / 10.0;
    let ch = (h - 110.0) / 10.0;
    for i in 0..100 {
        let x = 10.0 + (i % 10) as f32 * (cw + 10.0);
        let y = 10.0 + (i / 10) as f32 * (ch + 10.0);
        p.shadow(
            Rect::new(x, y, cw, ch),
            8.0,
            Point::new(0.0, 2.0),
            12.0,
            Color::rgba(0, 0, 0, 40),
        );
    }
    // One large soft shadow (blur 32) over the centre.
    p.shadow(
        Rect::new(w * 0.3, h * 0.3, w * 0.4, h * 0.4),
        16.0,
        Point::new(0.0, 6.0),
        32.0,
        Color::rgba(0, 0, 0, 60),
    );
}

fn scene_glass_edge(fb: &mut Framebuffer, w: f32, h: f32) {
    let mut p = Painter::new(fb);
    p.rounded_rect_gradient(
        Rect::new(0.0, 0.0, w, h),
        0.0,
        Color::rgb(24, 32, 48),
        Color::rgb(10, 14, 24),
    );
    // Grid of small glass panels: the 12px refraction/rim
    // edge band is most of each panel's area.
    let (pw, ph) = (150.0f32, 100.0f32);
    let mut y = 12.0;
    while y + ph < h {
        let mut x = 12.0;
        while x + pw < w {
            p.glass_panel(
                Rect::new(x, y, pw, ph),
                12.0,
                Color::rgba(52, 60, 78, 140),
                7.0,
            );
            x += pw + 12.0;
        }
        y += ph + 12.0;
    }
}

fn scene_image_up(fb: &mut Framebuffer, w: f32, h: f32, img: &Image) {
    let mut p = Painter::new(fb);
    p.image_rect(img, Rect::new(0.0, 0.0, w, h));
}

fn bench(name: &str, w: u32, h: u32, iters: u32, mut scene: impl FnMut(&mut Framebuffer)) {
    let mut fb = Framebuffer::new(w, h);
    scene(&mut fb); // warmup (caches, scratch buffers)
    let checksum = fb.checksum();
    let mut batch_ms = Vec::new();
    for _ in 0..5 {
        let start = Instant::now();
        for _ in 0..iters {
            scene(&mut fb);
        }
        batch_ms.push(start.elapsed().as_secs_f64() * 1000.0 / f64::from(iters));
    }
    batch_ms.sort_by(|a, b| a.partial_cmp(b).unwrap());
    assert_eq!(fb.checksum(), checksum, "scene not deterministic");
    println!(
        "{name:<22} {w}x{h}  median {:8.3} ms/frame  min {:8.3}  checksum {checksum:016x}",
        batch_ms[2], batch_ms[0]
    );
}

fn main() {
    let glyph = glyph();
    let img = photo(640, 480);
    for (w, h) in [(1280u32, 800u32), (2560, 1440)] {
        let (wf, hf) = (w as f32, h as f32);
        let scale = if w > 1280 { 10 } else { 20 };
        bench("gradient+glass", w, h, scale, |fb| {
            scene_gradient_glass(fb, wf, hf)
        });
        bench("100-cards", w, h, scale, |fb| scene_cards(fb, wf, hf));
        bench("text-list-rows", w, h, scale, |fb| {
            scene_text_rows(fb, wf, hf, &glyph)
        });
        bench("image-cover+thumbs", w, h, scale, |fb| {
            scene_image(fb, wf, hf, &img)
        });
        bench("corners+polygon", w, h, scale, |fb| {
            scene_corners_polygon(fb, wf, hf)
        });
        bench("shadow-only", w, h, scale, |fb| {
            scene_shadow_only(fb, wf, hf)
        });
        bench("glass-edge-grid", w, h, scale, |fb| {
            scene_glass_edge(fb, wf, hf)
        });
        bench("image-full-up", w, h, scale, |fb| {
            scene_image_up(fb, wf, hf, &img)
        });
        // App main-loop pattern audit: fresh framebuffer per frame
        // (allocation + zeroing) vs reusing one buffer.
        bench("alloc+fill/frame", w, h, scale * 2, |fb| {
            let mut fresh = Framebuffer::new(w, h);
            fresh.fill(Color::rgb(245, 246, 248));
            std::hint::black_box(fresh.pixels()[0]);
            fb.fill(Color::rgb(245, 246, 248));
        });
    }
}
