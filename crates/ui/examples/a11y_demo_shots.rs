//! Headless screenshot harness for the accessibility demo surface.
//! Renders Light / Dark / Glass / high-contrast variants to PNG
//! files in the directory given as argv[1] (default: current dir).
//!
//! Run: `cargo run -p ui --example a11y_demo_shots -- screenshots/accessibility-i18n`
//!
//! The PNG encoder is a minimal stored-DEFLATE writer (no
//! compression): screenshot bytes are larger, pixels are exact,
//! and no dependency is added for a dev-only harness.

use std::path::PathBuf;

use render::{Framebuffer, Painter};
use ui::a11y_demo::{
    base_theme, paint_accessibility_settings, paint_keyboard_aids, showcase_settings, DemoText,
};
use ui::{AccessibilitySettings, ContrastMode, HighContrastTheme, SystemPreferences, ThemeKind};

fn crc32(data: &[u8]) -> u32 {
    foundation::checksum::crc32(data)
}

fn adler32(data: &[u8]) -> u32 {
    foundation::checksum::adler32(data)
}

fn chunk(out: &mut Vec<u8>, kind: &[u8; 4], data: &[u8]) {
    out.extend_from_slice(&(data.len() as u32).to_be_bytes());
    out.extend_from_slice(kind);
    out.extend_from_slice(data);
    let mut crc_data = Vec::with_capacity(4 + data.len());
    crc_data.extend_from_slice(kind);
    crc_data.extend_from_slice(data);
    out.extend_from_slice(&crc32(&crc_data).to_be_bytes());
}

fn encode_png(fb: &Framebuffer) -> Vec<u8> {
    let (w, h) = (fb.width(), fb.height());
    // Raw scanlines, filter 0, RGB.
    let mut raw = Vec::with_capacity((w as usize * 3 + 1) * h as usize);
    for y in 0..h as i32 {
        raw.push(0u8);
        for x in 0..w as i32 {
            let c = fb.get_pixel(x, y);
            raw.extend_from_slice(&[c.r, c.g, c.b]);
        }
    }
    // zlib stream of stored DEFLATE blocks.
    let mut zlib = vec![0x78u8, 0x01];
    let mut chunks = raw.chunks(65535).peekable();
    while let Some(block) = chunks.next() {
        let last = chunks.peek().is_none();
        zlib.push(if last { 1 } else { 0 });
        let len = block.len() as u16;
        zlib.extend_from_slice(&len.to_le_bytes());
        zlib.extend_from_slice(&(!len).to_le_bytes());
        zlib.extend_from_slice(block);
    }
    zlib.extend_from_slice(&adler32(&raw).to_be_bytes());

    let mut png = vec![137, 80, 78, 71, 13, 10, 26, 10];
    let mut ihdr = Vec::new();
    ihdr.extend_from_slice(&w.to_be_bytes());
    ihdr.extend_from_slice(&h.to_be_bytes());
    ihdr.extend_from_slice(&[8, 2, 0, 0, 0]); // 8-bit RGB
    chunk(&mut png, b"IHDR", &ihdr);
    chunk(&mut png, b"IDAT", &zlib);
    chunk(&mut png, b"IEND", &[]);
    png
}

fn main() {
    let out_dir = std::env::args()
        .nth(1)
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("."));
    std::fs::create_dir_all(&out_dir).expect("create output dir");
    let text = DemoText::load();
    assert!(text.has_font(), "no UI font available for demo text");
    let system = SystemPreferences::default();

    let shots: Vec<(&str, ThemeKind, AccessibilitySettings)> = vec![
        (
            "a11y-settings-light.png",
            ThemeKind::Light,
            showcase_settings(),
        ),
        (
            "a11y-settings-dark.png",
            ThemeKind::Dark,
            showcase_settings(),
        ),
        (
            "a11y-settings-glass.png",
            ThemeKind::Glass,
            showcase_settings(),
        ),
        (
            "a11y-settings-high-contrast.png",
            ThemeKind::Dark,
            AccessibilitySettings {
                contrast: ContrastMode::Theme(HighContrastTheme::NightSky),
                ..showcase_settings()
            },
        ),
    ];
    for (name, kind, settings) in shots {
        let mut fb = Framebuffer::new(1280, 800);
        {
            let mut p = Painter::new(&mut fb);
            paint_accessibility_settings(&mut p, &text, base_theme(kind), &settings, &system);
        }
        let path = out_dir.join(name);
        std::fs::write(&path, encode_png(&fb)).expect("write png");
        println!("wrote {}", path.display());
    }
    // Keyboard input aids (sticky/slow/bounce wired into the
    // real input path), Light/Dark/Glass.
    for (name, kind) in [
        ("a11y-input-light.png", ThemeKind::Light),
        ("a11y-input-dark.png", ThemeKind::Dark),
        ("a11y-input-glass.png", ThemeKind::Glass),
    ] {
        let mut fb = Framebuffer::new(1280, 800);
        {
            let mut p = Painter::new(&mut fb);
            paint_keyboard_aids(
                &mut p,
                &text,
                base_theme(kind),
                &showcase_settings(),
                &system,
            );
        }
        let path = out_dir.join(name);
        std::fs::write(&path, encode_png(&fb)).expect("write png");
        println!("wrote {}", path.display());
    }
}
