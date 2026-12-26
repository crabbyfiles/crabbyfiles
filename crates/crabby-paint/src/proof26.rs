//! Proof round 26: hostile-input / false-ready depth.
//!
//! Invariants pinned here (same family as rounds 1-25):
//! - parameters outside their documented range refuse
//!   instead of clamping into a different request (CMC
//!   lightness weight, error-level amplification, render
//!   ambient, SVG stroke width, filter sigmas behind a
//!   zero-radius shortcut);
//! - alpha is part of the colour: semi-transparent pixels
//!   must not answer as opaque (CCT, ink coverage, tone
//!   statistics, Poisson guidance/composite, MSE), and
//!   alpha-0 residue must not leak as a colour (wand mean,
//!   flood fill);
//! - forged pub-field metadata must agree with the data
//!   (superpixel centres, seam cost, selection-mask
//!   reports, k-means counts/inertia, refused tone curves
//!   baked into plausible LUTs);
//! - parsers refuse malformed framing instead of
//!   certifying it (PNG ancillary values, compressed iTXt,
//!   empty eXIf, TGA footer offsets, EXIF unknown entries,
//!   cube semantic keywords, empty brush presets);
//! - finite-but-extreme inputs must not panic, overflow
//!   into inf/NaN success, or allocate unboundedly
//!   (span coordinates, symmetry copies, gradient angles,
//!   palette quantize pixel cap, NaN LUT sampling).

#[cfg(test)]
mod tests {
    use crate::brush_engine::BrushPreset;
    use crate::canvas::Canvas;
    use crate::codecs::{decode_tga, encode_tga, parse_png_metadata};
    use crate::color_mgmt::{gamut_report, naive_total_ink, parse_exif_tiff};
    use crate::effects::{apply_effects, LayerEffect, StrokePosition};
    use crate::filters::{anisotropic_diffusion, bilateral};
    use crate::imaging::Lab;
    use crate::imaging::{draw_jittered_stroke, flood_fill_with, wand_report, FillMetric};
    use crate::leap18::{
        argb_to_cct, delta_e_cmc, error_level_canvas, render_mesh, Camera, Mesh, RenderOptions,
        Vec3,
    };
    use crate::lut3d::{parse_cube, Lut3d, LutMethod};
    use crate::paint_ops::{gradient_fill_ex, GradientKind, GradientRepeat, StrokePoint};
    use crate::palette::{hsl_to_argb, rgb_to_hsl, Palette};
    use crate::poisson::{composite_matte, seamless_clone, PoissonMode};
    use crate::quantize::kmeans_palette;
    use crate::raster::{spans_area, Span};
    use crate::restore::mean_squared_error;
    use crate::seam_carve::{insert_vertical_seam, remove_vertical_seam, Seam};
    use crate::selection_mask::SelectionMask;
    use crate::studio::{stamp_symmetric, symmetry_points, SymmetryMode};
    use crate::superpixels::{superpixel_mean_canvas, SuperpixelCenter, SuperpixelMap};
    use crate::svg::parse_svg;
    use crate::tone_curve::{
        estimate_white_balance, histogram_match_luts, ChannelCurves, ToneCurve, WhiteBalanceMethod,
    };

    fn flat(w: u32, h: u32, px: u32) -> Canvas {
        Canvas::from_pixels(w, h, vec![px; (w * h) as usize]).unwrap()
    }

    // --- effect stack guard pin (cross-review candidate) ---

    #[test]
    fn proof26_disabled_effect_revalidates_when_enabled() {
        // Guard pin: disabled entries are documented as
        // unchecked, but flipping `enabled` must revalidate
        // on the next apply instead of applying the forged
        // parameters.
        let layer = flat(4, 4, 0xffff_0000);
        let bg = flat(4, 4, 0xffff_ffff);
        let bad = LayerEffect::Stroke {
            width_px: 0,
            position: StrokePosition::Outside,
            color: 0xff00_00ff,
            opacity: f32::NAN,
            enabled: false,
        };
        assert!(apply_effects(&layer, &bg, &[bad]).is_some());
        let enabled = LayerEffect::Stroke {
            width_px: 0,
            position: StrokePosition::Outside,
            color: 0xff00_00ff,
            opacity: f32::NAN,
            enabled: true,
        };
        assert!(apply_effects(&layer, &bg, &[enabled]).is_none());
    }

    // --- leap18 parameter clamps / alpha ---

    #[test]
    fn proof26_delta_e_cmc_weight_refuses_not_clamps() {
        let reference = Lab {
            l: 50.0,
            a: 10.0,
            b: -20.0,
        };
        let sample = Lab {
            l: 55.0,
            a: 12.0,
            b: -18.0,
        };
        for bad in [0.0, -1.0, 0.05, 10.5, 100.0] {
            assert!(
                delta_e_cmc(reference, sample, bad).is_none(),
                "lightness_weight {bad} clamped"
            );
        }
        assert!(delta_e_cmc(reference, sample, 1.0).is_some());
        assert!(delta_e_cmc(reference, sample, 2.0).is_some());
    }

    #[test]
    fn proof26_error_level_amplify_refuses_not_clamps() {
        let c = flat(16, 16, 0xff80_8080);
        for bad in [0.0, 0.5, -4.0, 257.0, 1.0e6] {
            assert!(
                error_level_canvas(&c, 90, bad).is_none(),
                "amplify {bad} clamped"
            );
        }
        assert!(error_level_canvas(&c, 90, 10.0).is_some());
    }

    #[test]
    fn proof26_render_mesh_ambient_refuses_not_clamps() {
        let mesh = Mesh::cube(2.0, [0xffff_0000; 6]).unwrap();
        let cam = Camera::looking_at(Vec3::new(0.0, 0.0, 5.0), Vec3::ZERO).unwrap();
        for bad in [-0.5, 1.5, 100.0] {
            let options = RenderOptions {
                ambient: bad,
                ..RenderOptions::default()
            };
            assert!(
                render_mesh(&mesh, &cam, 32, 32, options).is_none(),
                "ambient {bad} clamped"
            );
        }
        assert!(render_mesh(&mesh, &cam, 32, 32, RenderOptions::default()).is_some());
    }

    #[test]
    fn proof26_argb_to_cct_semi_transparent_refuses() {
        // Alpha-1 white answered with the opaque white
        // point temperature.
        assert!(argb_to_cct(0x01ff_ffff).is_none());
        assert!(argb_to_cct(0x80ff_ffff).is_none());
        assert!(argb_to_cct(0x00ff_ffff).is_none());
        let cct = argb_to_cct(0xffff_ffff).unwrap();
        assert!((1000.0..=40_000.0).contains(&cct));
    }

    // --- palette / HSL ---

    #[test]
    fn proof26_hsl_refuses_like_hsv() {
        let (h, s, l) = rgb_to_hsl(256, 0, 0);
        assert!(h.is_nan() && s.is_nan() && l.is_nan(), "channel clamped");
        assert_eq!(hsl_to_argb(f32::NAN, 1.0, 0.5), 0);
        assert_eq!(hsl_to_argb(0.0, 2.0, 0.5), 0);
        assert_eq!(hsl_to_argb(0.0, 1.0, 2.0), 0);
        assert_eq!(hsl_to_argb(0.0, f32::NAN, 0.5), 0);
        // Hue wrap stays legal, as in hsv_to_argb.
        assert_eq!(hsl_to_argb(720.0, 1.0, 0.5), 0xffff_0000);
        assert_eq!(rgb_to_hsl(255, 0, 0), (0.0, 1.0, 0.5));
    }

    #[test]
    fn proof26_quantize_to_palette_pixel_cap() {
        // Just past the sibling 16.7M-pixel cap: the dither
        // error plane alone was ~200MB here (805MB at
        // 8192x8192) with no pixel cap at all.
        let mut c = Canvas::new(4097, 4096, 0xff80_8080);
        let palette = Palette::new("one", vec![0xff00_0000]);
        assert_eq!(c.quantize_to_palette(&palette, true), 0);
        assert!(c.pixels.iter().all(|&px| px == 0xff80_8080));
    }

    // --- svg ---

    #[test]
    fn proof26_svg_stroke_width_refuses_not_clamps() {
        let doc = parse_svg(
            r##"<svg viewBox="0 0 10 10"><rect x="1" y="1" width="8" height="8" fill="#ff0000" stroke="#00ff00" stroke-width="20000"/></svg>"##,
        )
        .unwrap();
        assert!(
            doc.shapes.is_empty() && doc.skipped_elements >= 1,
            "stroke-width 20000 clamped into a shape: {:?}",
            doc.shapes
        );
        let doc = parse_svg(
            r##"<svg viewBox="0 0 10 10"><rect x="1" y="1" width="8" height="8" fill="#ff0000" stroke="#00ff00" stroke-width="2"/></svg>"##,
        )
        .unwrap();
        assert_eq!(doc.shapes.len(), 1);
    }

    // --- raster / studio / paint_ops extremes ---

    #[test]
    fn proof26_spans_area_i32_min_refuses_not_panics() {
        assert_eq!(
            spans_area(&[Span {
                y: i32::MIN,
                x0: 0,
                x1: 0
            }]),
            i64::MAX
        );
        assert_eq!(
            spans_area(&[Span {
                y: 0,
                x0: i32::MIN,
                x1: 0
            }]),
            i64::MAX
        );
        assert_eq!(spans_area(&[Span { y: 0, x0: 0, x1: 9 }]), 10);
    }

    #[test]
    fn proof26_symmetry_extreme_copies_refuse() {
        let pts = symmetry_points(SymmetryMode::Vertical, -3.0e38, 0.0, 3.0e38, 0.0);
        assert!(pts.is_empty(), "non-finite copies reported: {pts:?}");
        let mut c = flat(10, 10, 0xffff_ffff);
        let before = c.pixels.clone();
        assert_eq!(
            stamp_symmetric(
                &mut c,
                SymmetryMode::Vertical,
                -3.0e38,
                0.0,
                3.0e38,
                0.0,
                4.0,
                0xff00_0000,
                0.85,
            ),
            0
        );
        assert_eq!(c.pixels, before);
        // Ordinary copies still work.
        assert_eq!(
            symmetry_points(SymmetryMode::Vertical, 5.0, 0.0, 2.0, 3.0).len(),
            2
        );
    }

    #[test]
    fn proof26_gradient_huge_angle_reduces_exactly() {
        // An exact multiple of 360 degrees is a 0-degree
        // gradient; f32 radians at this magnitude pointed
        // somewhere else entirely.
        let stops = [(0.0, 0xff00_0000), (1.0, 0xffff_ffff)];
        let mut a = flat(10, 1, 0);
        gradient_fill_ex(
            &mut a,
            None,
            &stops,
            GradientKind::Linear { angle_deg: 0.0 },
            GradientRepeat::Clamp,
            1.0,
            false,
        );
        let mut b = flat(10, 1, 0);
        gradient_fill_ex(
            &mut b,
            None,
            &stops,
            GradientKind::Linear {
                angle_deg: 360.0 * 2f32.powi(50),
            },
            GradientRepeat::Clamp,
            1.0,
            false,
        );
        assert_eq!(a.pixels, b.pixels);
        let mut c = flat(10, 1, 0);
        gradient_fill_ex(
            &mut c,
            None,
            &stops,
            GradientKind::Conic {
                angle_deg: 360.0 * 2f32.powi(50),
            },
            GradientRepeat::Clamp,
            1.0,
            false,
        );
        let mut d = flat(10, 1, 0);
        gradient_fill_ex(
            &mut d,
            None,
            &stops,
            GradientKind::Conic { angle_deg: 0.0 },
            GradientRepeat::Clamp,
            1.0,
            false,
        );
        assert_eq!(c.pixels, d.pixels);
    }

    // --- poisson / imaging alpha ---

    #[test]
    fn proof26_poisson_semi_transparent_not_opaque() {
        // Alpha-1 white source guidance solved to opaque
        // near-white; premultiplied it is ~1/255 white.
        let mut dst = flat(3, 1, 0xff00_0000);
        let src = Canvas::from_pixels(3, 1, vec![0xff00_0000, 0x01ff_ffff, 0xff00_0000]).unwrap();
        let mask = [false, true, false];
        seamless_clone(&mut dst, &src, &mask, PoissonMode::ImportGradients, 50).unwrap();
        assert!(
            dst.pixels[1] & 0xff < 16,
            "alpha-1 guidance cloned as {:08x}",
            dst.pixels[1]
        );
        // A half-transparent background cannot composite to
        // an opaque result.
        assert!(
            composite_matte(&flat(1, 1, 0xff00_0000), &[0.0], 0x80ff_ffff, 0xff00_0000).is_none()
        );
        assert!(
            composite_matte(&flat(1, 1, 0xff00_0000), &[0.0], 0xffff_ffff, 0x80ff_ffff).is_none()
        );
        assert!(
            composite_matte(&flat(1, 1, 0xff00_0000), &[0.0], 0xffff_ffff, 0xff00_0000).is_some()
        );
    }

    #[test]
    fn proof26_wand_mean_and_flood_fill_alpha0_residue() {
        let mut pixels = vec![0u32; 1000];
        pixels[0] = 0xffff_ffff;
        let c = Canvas::from_pixels(1000, 1, pixels).unwrap();
        let report = wand_report(&c, 0, 0, 255, FillMetric::Chebyshev, true).unwrap();
        assert_eq!(report.mean_color, 0, "mean alpha 0 kept RGB residue");
        let mut c = flat(1, 1, 0xffff_0000);
        flood_fill_with(&mut c, 0, 0, 0x00ff_0000, 0, FillMetric::Chebyshev, true).unwrap();
        assert_eq!(c.pixels[0], 0, "flood fill wrote alpha-0 residue");
    }

    #[test]
    fn proof26_jittered_stroke_off_canvas_counts_zero() {
        let mut c = flat(10, 10, 0xffff_ffff);
        let before = c.pixels.clone();
        let points = [
            StrokePoint {
                x: -100.0,
                y: -100.0,
                pressure: 1.0,
                dt_ms: 16.0,
            },
            StrokePoint {
                x: -90.0,
                y: -100.0,
                pressure: 1.0,
                dt_ms: 16.0,
            },
        ];
        assert_eq!(
            draw_jittered_stroke(
                &mut c,
                &points,
                0xff00_0000,
                6.0,
                0.85,
                4.0,
                0.0,
                7,
                crate::imaging::PressureCurve::Linear,
            ),
            0
        );
        assert_eq!(c.pixels, before);
    }

    // --- brush preset / superpixels / restore / filters ---

    #[test]
    fn proof26_brush_preset_no_known_key_refuses() {
        for text in ["", "# hello\n", "future-key=1\n"] {
            assert!(
                BrushPreset::from_text(text).is_err(),
                "preset {text:?} became the default brush"
            );
        }
        assert!(BrushPreset::from_text("radius=5\n").is_ok());
    }

    #[test]
    fn proof26_superpixel_mean_forged_centres_refuse() {
        let forged = SuperpixelMap {
            width: 1,
            height: 1,
            labels: vec![0],
            centers: vec![SuperpixelCenter {
                x: f32::NAN,
                y: 1.0e30,
                color: 0x80ff_0000,
                count: 999,
            }],
        };
        assert!(superpixel_mean_canvas(&forged).is_none());
        let honest = SuperpixelMap {
            width: 1,
            height: 1,
            labels: vec![0],
            centers: vec![SuperpixelCenter {
                x: 0.0,
                y: 0.0,
                color: 0xffff_0000,
                count: 1,
            }],
        };
        assert_eq!(
            superpixel_mean_canvas(&honest).unwrap().pixels[0],
            0xffff_0000
        );
    }

    #[test]
    fn proof26_mse_includes_alpha() {
        // Premultiplied red is identical; the pixels are
        // visibly different (alpha 128 vs opaque).
        let a = flat(1, 1, 0x80ff_0000);
        let b = flat(1, 1, 0xff80_0000);
        assert!(mean_squared_error(&a, &b).unwrap() > 0.01);
        assert_eq!(mean_squared_error(&a, &a).unwrap(), 0.0);
    }

    #[test]
    fn proof26_filter_zero_shortcut_still_validates() {
        let c = flat(4, 4, 0xff80_8080);
        assert!(bilateral(&c, 0, f32::NAN, 32.0).is_none());
        assert!(bilateral(&c, 0, 1.0, f32::NAN).is_none());
        assert!(anisotropic_diffusion(&c, 0, f32::NAN, 0.2).is_none());
        assert!(anisotropic_diffusion(&c, 0, 30.0, f32::NAN).is_none());
        // Valid parameters keep the pinned identity.
        assert_eq!(bilateral(&c, 0, 1.0, 32.0).unwrap().pixels, c.pixels);
        assert_eq!(
            anisotropic_diffusion(&c, 0, 30.0, 0.2).unwrap().pixels,
            c.pixels
        );
    }

    // --- seam / selection forged metadata ---

    #[test]
    fn proof26_seam_forged_zero_cost_refuses() {
        // Left column white, right black: every producer
        // mode charges this path >= 1530, never 0.
        let c = Canvas::from_pixels(
            2,
            2,
            vec![0xffff_ffff, 0xff00_0000, 0xffff_ffff, 0xff00_0000],
        )
        .unwrap();
        let forged = Seam {
            path: vec![0, 0],
            cost: 0.0,
            mean_energy: 0.0,
        };
        assert!(remove_vertical_seam(&c, &forged).is_none());
        assert!(insert_vertical_seam(&c, &forged).is_none());
        // The same seam on a flat canvas is honest.
        let flat_c = flat(2, 2, 0xff80_8080);
        assert!(remove_vertical_seam(&flat_c, &forged).is_some());
    }

    #[test]
    fn proof26_selection_mask_forged_reports_refuse() {
        let mut mask = SelectionMask {
            width: 10_000,
            height: 1,
            coverage: vec![255],
        };
        assert_eq!(mask.selected_count(), 0);
        assert_eq!(mask.effective_area(), 0.0);
        assert_eq!(mask.coverage_at(0, 0), 0);
        assert!(mask.is_empty());
        mask.invert();
        assert_eq!(mask.coverage, vec![255], "invert mutated a forged mask");
        // Junk tail past width*height is not inverted either.
        let mut mask = SelectionMask {
            width: 1,
            height: 1,
            coverage: vec![0, 200],
        };
        mask.invert();
        assert_eq!(mask.coverage, vec![255, 200]);
    }

    // --- codecs / colour management parsers ---

    fn png_chunk(kind: &[u8; 4], data: &[u8]) -> Vec<u8> {
        let mut out = (data.len() as u32).to_be_bytes().to_vec();
        out.extend_from_slice(kind);
        out.extend_from_slice(data);
        let crc = crate::leap15::crc32(&out[4..]);
        out.extend_from_slice(&crc.to_be_bytes());
        out
    }

    fn png_with(depth: u8, color_type: u8, chunks: &[Vec<u8>]) -> Vec<u8> {
        let mut png = b"\x89PNG\r\n\x1a\n".to_vec();
        let mut ihdr = Vec::new();
        ihdr.extend_from_slice(&1u32.to_be_bytes());
        ihdr.extend_from_slice(&1u32.to_be_bytes());
        ihdr.extend_from_slice(&[depth, color_type, 0, 0, 0]);
        png.extend_from_slice(&png_chunk(b"IHDR", &ihdr));
        for c in chunks {
            png.extend_from_slice(c);
        }
        png.extend_from_slice(&png_chunk(
            b"IDAT",
            &crate::codecs::png_test_idat(1, 1, depth, color_type, false),
        ));
        png.extend_from_slice(&png_chunk(b"IEND", &[]));
        png
    }

    #[test]
    fn proof26_png_ancillary_values_range_checked() {
        // tIME year zero.
        let png = png_with(8, 6, &[png_chunk(b"tIME", &[0, 0, 1, 1, 0, 0, 0])]);
        assert!(parse_png_metadata(&png).is_err(), "tIME year 0 certified");
        // tRNS grey value past the 1-bit sample range.
        let png = png_with(1, 0, &[png_chunk(b"tRNS", &[0xff, 0xff])]);
        assert!(parse_png_metadata(&png).is_err(), "tRNS past bit depth");
        // bKGD RGB sample 256 at depth 8.
        let png = png_with(8, 2, &[png_chunk(b"bKGD", &[0x01, 0x00, 0, 0, 0, 0])]);
        assert!(parse_png_metadata(&png).is_err(), "bKGD past bit depth");
        // In-range controls still parse.
        let png = png_with(8, 6, &[png_chunk(b"tIME", &[0x07, 0xe8, 1, 1, 0, 0, 0])]);
        assert!(parse_png_metadata(&png).is_ok());
        let png = png_with(1, 0, &[png_chunk(b"tRNS", &[0x00, 0x01])]);
        assert!(parse_png_metadata(&png).is_ok());
    }

    #[test]
    fn proof26_png_itxt_compressed_framing_and_empty_exif() {
        // Compressed iTXt: translated keyword is not UTF-8
        // and the compressed payload is empty.
        let mut data = Vec::new();
        data.extend_from_slice(b"Title\x00\x01\x00en\x00");
        data.extend_from_slice(&[0xff, 0xfe, 0x00]);
        let png = png_with(8, 6, &[png_chunk(b"iTXt", &data)]);
        assert!(parse_png_metadata(&png).is_err(), "compressed iTXt framing");
        // Empty eXIf is not an EXIF block.
        let png = png_with(8, 6, &[png_chunk(b"eXIf", &[])]);
        assert!(parse_png_metadata(&png).is_err(), "empty eXIf certified");
        // A complete TIFF block parses (proof29: eXIf must
        // carry one, not just a header fragment).
        let mut tiff = b"II*\0\x08\0\0\0\x01\0".to_vec();
        tiff.extend_from_slice(&0x0112u16.to_le_bytes());
        tiff.extend_from_slice(&3u16.to_le_bytes());
        tiff.extend_from_slice(&1u32.to_le_bytes());
        tiff.extend_from_slice(&[6, 0, 0, 0]);
        tiff.extend_from_slice(&0u32.to_le_bytes());
        let png = png_with(8, 6, &[png_chunk(b"eXIf", &tiff)]);
        assert!(parse_png_metadata(&png).is_ok());
    }

    #[test]
    fn proof26_tga_footer_offsets_checked() {
        let mut bytes = encode_tga(&flat(1, 1, 0xffff_0000)).unwrap();
        // Footer whose extension/developer offsets point
        // past EOF.
        bytes.extend_from_slice(&[0xff; 8]);
        bytes.extend_from_slice(b"TRUEVISION-XFILE.\0");
        assert!(decode_tga(&bytes).is_err(), "footer offsets past EOF");
        // Zero-offset footer still decodes.
        let mut bytes = encode_tga(&flat(1, 1, 0xffff_0000)).unwrap();
        bytes.extend_from_slice(&[0u8; 8]);
        bytes.extend_from_slice(b"TRUEVISION-XFILE.\0");
        assert!(decode_tga(&bytes).is_ok());
    }

    #[test]
    fn proof26_exif_unknown_entries_validated() {
        // One unknown tag with a nonsense type/count/offset.
        let mut b = Vec::new();
        b.extend_from_slice(b"II");
        b.extend_from_slice(&42u16.to_le_bytes());
        b.extend_from_slice(&8u32.to_le_bytes());
        b.extend_from_slice(&1u16.to_le_bytes());
        b.extend_from_slice(&0x9999u16.to_le_bytes());
        b.extend_from_slice(&99u16.to_le_bytes());
        b.extend_from_slice(&u32::MAX.to_le_bytes());
        b.extend_from_slice(&u32::MAX.to_le_bytes());
        b.extend_from_slice(&0u32.to_le_bytes());
        assert!(parse_exif_tiff(&b).is_err(), "unknown entry unvalidated");
        // Next-IFD pointing into the header.
        let mut b = Vec::new();
        b.extend_from_slice(b"II");
        b.extend_from_slice(&42u16.to_le_bytes());
        b.extend_from_slice(&8u32.to_le_bytes());
        b.extend_from_slice(&0u16.to_le_bytes());
        b.extend_from_slice(&4u32.to_le_bytes());
        assert!(parse_exif_tiff(&b).is_err(), "next-IFD into header");
        // A well-formed unknown tag still parses.
        let mut b = Vec::new();
        b.extend_from_slice(b"II");
        b.extend_from_slice(&42u16.to_le_bytes());
        b.extend_from_slice(&8u32.to_le_bytes());
        b.extend_from_slice(&1u16.to_le_bytes());
        b.extend_from_slice(&0x9999u16.to_le_bytes());
        b.extend_from_slice(&3u16.to_le_bytes()); // SHORT
        b.extend_from_slice(&1u32.to_le_bytes());
        b.extend_from_slice(&[7, 0, 0, 0]);
        b.extend_from_slice(&0u32.to_le_bytes());
        assert!(parse_exif_tiff(&b).is_ok());
    }

    #[test]
    fn proof26_ink_scales_with_alpha() {
        assert!(naive_total_ink(0x0100_0000) < 0.01, "alpha-1 black ink");
        assert_eq!(naive_total_ink(0xff00_0000), 1.0);
        let report = gamut_report(&flat(1, 1, 0x80ff_0000), 1.5);
        assert_eq!(report.out_of_gamut, 0, "alpha-128 red ink unscaled");
        assert!(report.max_ink < 1.5, "max_ink {}", report.max_ink);
    }

    // --- lut3d / cube ---

    #[test]
    fn proof26_lut_nan_sample_and_blend_refuse() {
        let lut = Lut3d::identity(2);
        let out = lut.sample([f32::NAN, 0.5, 0.5], LutMethod::Trilinear);
        assert!(out.iter().all(|v| v.is_nan()), "NaN sampled as {out:?}");
        let titled = parse_cube(
            "TITLE \"look\"\nLUT_3D_SIZE 2\n0 0 0\n1 0 0\n0 1 0\n1 1 0\n0 0 1\n1 0 1\n0 1 1\n1 1 1\n",
        )
        .unwrap();
        let blended = titled.blended(f32::NAN);
        assert!(
            !(blended.report().is_identity && blended.title() == Some("look")),
            "NaN blend laundered into a titled identity"
        );
    }

    #[test]
    fn proof26_cube_semantic_keywords_any_spelling_refuse() {
        let rows = "0 0 0\n1 0 0\n0 1 0\n1 1 0\n0 0 1\n1 0 1\n0 1 1\n1 1 1\n";
        for keyword in [
            "INPUT_RANGE 0 2",
            "OUTPUT_RANGE 0 2",
            "COLOR_SPACE LINEAR",
            "GAMMA_VALUE 2.2",
        ] {
            let text = format!("LUT_3D_SIZE 2\n{keyword}\n{rows}");
            assert!(parse_cube(&text).is_err(), "{keyword} ignored");
        }
        let text = format!("lut_3d_size 2\n{rows}");
        assert!(parse_cube(&text).is_err(), "lowercase keyword repaired");
        let text = format!("LUT_3D_SIZE 2\n{rows}");
        assert!(parse_cube(&text).is_ok());
    }

    // --- tone curve / quantize metadata ---

    #[test]
    fn proof26_channel_curves_bake_refused_sentinel() {
        let curves = ChannelCurves {
            master: ToneCurve::new(&[(0.0, 0.0)]), // refused
            red: ToneCurve::lift_gamma_gain(1.0, 1.0, 1.0),
            green: ToneCurve::identity(),
            blue: ToneCurve::identity(),
        };
        assert_eq!(curves.bake_luts(), [[0u8; 256]; 3]);
        let identity = ChannelCurves::default().bake_luts();
        assert_eq!(identity[0][128], 128);
    }

    #[test]
    fn proof26_tone_stats_alpha1_not_opaque() {
        let c = flat(1, 1, 0x0180_4020);
        assert!(estimate_white_balance(&c, WhiteBalanceMethod::GreyWorld).is_none());
        assert!(histogram_match_luts(&c, &flat(1, 1, 0xffff_ffff)).is_none());
        let opaque = flat(1, 1, 0xff80_4020);
        assert!(estimate_white_balance(&opaque, WhiteBalanceMethod::GreyWorld).is_some());
    }

    #[test]
    fn proof26_kmeans_counts_describe_returned_palette() {
        let greys = [255u32, 40, 0, 120, 0, 255, 120, 120, 160, 255];
        let pixels: Vec<u32> = greys
            .iter()
            .map(|&g| 0xff00_0000 | (g << 16) | (g << 8) | g)
            .collect();
        let c = Canvas::from_pixels(10, 1, pixels).unwrap();
        let result = kmeans_palette(&c, 3, 9, 1).unwrap();
        // Recompute nearest-centre counts/inertia from the
        // returned palette; the report must describe it.
        let mut counts = vec![0usize; result.palette.len()];
        let mut inertia = 0f64;
        for &g in &greys {
            let (mut best, mut best_d) = (0usize, f64::INFINITY);
            for (i, &centre) in result.palette.iter().enumerate() {
                let cg = (centre & 0xff) as f64;
                let d = 3.0 * (g as f64 - cg).powi(2);
                if d < best_d {
                    best_d = d;
                    best = i;
                }
            }
            counts[best] += 1;
            inertia += best_d;
        }
        assert_eq!(result.counts, counts, "counts describe a stale assignment");
        let mean_inertia = (inertia / greys.len() as f64) as f32;
        assert!(
            (result.inertia - mean_inertia).abs() < 1.0,
            "inertia {} vs recomputed {mean_inertia}",
            result.inertia
        );
    }
}
