//! Proof round 27: hostile-input / false-ready depth.
//!
//! Invariants pinned here (same family as rounds 1-26):
//! - semi-transparent pixels are premultiplied everywhere,
//!   not only at alpha 0: haze/dehaze identity, Lab /
//!   luminance / palette analysis, morphology, filters and
//!   SLIC centres must not treat alpha-1 (or alpha-128)
//!   colour at full straight-RGB strength, nor store a
//!   premultiplied result back as straight RGB;
//! - requested work/support is honoured or refused, never
//!   silently truncated (Gaussian kernel support, PSF
//!   constructors, SLIC iteration budget, LUT compose size,
//!   palette export/construction);
//! - refusal sentinels stay refused through composition
//!   and blending, and titles do not survive onto identity;
//! - reports describe what actually ran (alpha-matte
//!   iterations, dehaze airlight floor, glyph placements);
//! - parsers refuse malformed framing instead of
//!   certifying it (ICC date/version/class/tag size, EXIF
//!   entry order, value aliasing, empty/truncated IFDs,
//!   out-of-range orientation).

#[cfg(test)]
mod tests {
    use crate::canvas::Canvas;
    use crate::color_mgmt::{parse_exif_tiff, parse_icc};
    use crate::filters::{
        anisotropic_diffusion, bilateral, convolve, convolve_separable, gaussian_kernel_1d,
        high_pass, kuwahara, EdgeMode,
    };
    use crate::imaging::{analyze_palette, argb_to_lab, contrast_ratio, relative_luminance};
    use crate::leap20::ScalarField;
    use crate::leap22::{apply_haze, dehaze, transmission_map, DehazeSpec};
    use crate::lut3d::{parse_cube, Lut3d, LutMethod};
    use crate::morphology::{dilate, morphology, MorphOp, StructuringElement};
    use crate::palette::Palette;
    use crate::poisson::{alpha_matte, Trimap};
    use crate::pro_tools::layout_text_on_path;
    use crate::restore::Psf;
    use crate::superpixels::{
        merge_similar, slic, superpixel_mean_canvas, SuperpixelCenter, SuperpixelMap,
    };

    fn flat(w: u32, h: u32, px: u32) -> Canvas {
        Canvas::from_pixels(w, h, vec![px; (w * h) as usize]).unwrap()
    }

    fn red(px: u32) -> u32 {
        (px >> 16) & 0xff
    }

    // --- haze / dehaze alpha ---

    #[test]
    fn proof27_apply_haze_semi_transparent_identity() {
        let c = flat(1, 1, 0x80ff_0000);
        let out = apply_haze(&c, &[0.0], [1.0, 1.0, 1.0], 1.0).unwrap();
        assert_eq!(out.pixels[0], 0x80ff_0000, "depth-0 haze darkened semi red");
        // Haze colour itself is premultiplied by alpha:
        // t = e^-1, straight result (1, 1-t, 1-t) under a=128.
        let hazy = apply_haze(&c, &[1.0], [1.0, 1.0, 1.0], 1.0).unwrap();
        let px = hazy.pixels[0];
        assert_eq!(px >> 24, 0x80);
        assert!(red(px) >= 253, "hazy red {px:#010x}");
        assert!(
            (158..=164).contains(&((px >> 8) & 0xff)),
            "hazy green {px:#010x}"
        );
    }

    #[test]
    fn proof27_dehaze_uniform_semi_transparent_unchanged() {
        let c = flat(4, 4, 0x80ff_ffff);
        let (out, report) = dehaze(&c, DehazeSpec::default()).unwrap();
        assert!(
            out.pixels.iter().all(|&p| p == 0x80ff_ffff),
            "uniform semi canvas changed: {:#010x}",
            out.pixels[0]
        );
        assert!(
            (report.dark_after - report.dark_before).abs() < 0.01,
            "fabricated dark-channel improvement {} -> {}",
            report.dark_before,
            report.dark_after
        );
    }

    #[test]
    fn proof27_transmission_airlight_floor_is_consistent() {
        // Direct callers below the documented floor refuse
        // instead of silently substituting a brighter
        // airlight; dehaze floors its estimate in the
        // recovery AND the report, not only in the map.
        let c = flat(4, 4, 0xff0a_0a0a);
        assert!(transmission_map(&c, [0.01; 3], 0.95, 0).is_none());
        assert!(transmission_map(&c, [0.05; 3], 0.95, 0).is_some());
        let (_, report) = dehaze(&c, DehazeSpec::default()).unwrap();
        assert!(
            report.airlight.iter().all(|&a| a >= 0.05),
            "report airlight {:?} below the floor actually used",
            report.airlight
        );
    }

    // --- Lab / luminance / palette analysis alpha ---

    #[test]
    fn proof27_argb_to_lab_premultiplies_alpha() {
        let invisible = argb_to_lab(0x00ff_ffff);
        assert!(
            invisible.l.abs() < 0.01,
            "invisible white Lab {invisible:?}"
        );
        let semi = argb_to_lab(0x80ff_0000);
        let premultiplied = argb_to_lab(0xff80_0000);
        assert!(
            (semi.l - premultiplied.l).abs() < 1.0,
            "semi red Lab {semi:?} vs premultiplied {premultiplied:?}"
        );
        assert!(semi.l < argb_to_lab(0xffff_0000).l - 10.0);
    }

    #[test]
    fn proof27_luminance_and_contrast_premultiply_alpha() {
        assert_eq!(relative_luminance(0x00ff_ffff), 0.0);
        assert!(
            (contrast_ratio(0x00ff_ffff, 0xff00_0000) - 1.0).abs() < 0.01,
            "invisible white passes WCAG against black"
        );
        let semi = relative_luminance(0x80ff_ffff);
        assert!(
            (semi - relative_luminance(0xff80_8080)).abs() < 0.01 && semi < 0.3,
            "semi white luminance {semi}"
        );
    }

    #[test]
    fn proof27_analyze_palette_sees_semi_transparency() {
        let semi = analyze_palette(&[0x80ff_ffff, 0xff00_0000]).unwrap();
        let opaque = analyze_palette(&[0xffff_ffff, 0xff00_0000]).unwrap();
        assert!(
            semi.mean_lightness < opaque.mean_lightness - 20.0,
            "semi mean lightness {} vs opaque {}",
            semi.mean_lightness,
            opaque.mean_lightness
        );
    }

    // --- kernel / PSF support truncation ---

    #[test]
    fn proof27_gaussian_kernel_support_matches_sigma() {
        // Documented radius ceil(3 sigma): sigma 8 needs
        // radius 24, not a radius-7 kernel whose edge tap
        // is 68% of centre (effective sigma ~4).
        let k = gaussian_kernel_1d(8.0);
        assert_eq!(k.len(), 49, "sigma-8 kernel truncated to {}", k.len());
        let centre = k[k.len() / 2];
        assert!(k[0] / centre < 0.02, "edge tap {} of centre", k[0] / centre);
        assert_eq!(gaussian_kernel_1d(1.0).len(), 7);
        // The separable consumer accepts the honest kernel.
        let c = flat(4, 4, 0xff40_4040);
        let out = convolve_separable(&c, &k, &k, EdgeMode::Clamp).unwrap();
        assert!(out.pixels.iter().all(|&p| p == 0xff40_4040));
    }

    #[test]
    fn proof27_psf_constructors_refuse_truncated_support() {
        // Radius must fit MAX_PSF_SIDE/2 = 31: gaussian
        // 3 sigma, airy 8 scale, motion length/2.
        assert!(
            Psf::gaussian(16.0).is_none(),
            "sigma 16 truncated to radius 31"
        );
        assert!(Psf::gaussian(10.0).is_some());
        assert!(
            Psf::airy(8.0).is_none(),
            "airy scale 8 loses its first ring"
        );
        assert!(Psf::airy(3.8).is_some());
        assert!(
            Psf::motion(63.0, 0.0).is_none(),
            "motion endpoints splat outside"
        );
        assert!(Psf::motion(62.0, 0.0).is_some());
    }

    #[test]
    fn proof27_scalar_field_gradient_border_and_outside() {
        // values = x per voxel, spacing 1.
        let field = ScalarField {
            width: 3,
            height: 2,
            depth: 2,
            spacing: 1.0,
            values: vec![0.0, 1.0, 2.0, 0.0, 1.0, 2.0, 0.0, 1.0, 2.0, 0.0, 1.0, 2.0],
        };
        let border = field.gradient([0.0, 0.0, 0.0]).unwrap();
        assert!(
            (border[0] - 1.0).abs() < 0.01,
            "border gradient halved by clamp: {border:?}"
        );
        assert!(
            field.gradient([-10.0, 0.0, 0.0]).is_none(),
            "false flat outside"
        );
        assert!(
            field.gradient([3.0, 0.0, 0.0]).is_none(),
            "outside past max x=2"
        );
        assert!(field.gradient([2.0, 1.0, 1.0]).is_some());
    }

    // --- morphology / filters semi-transparent bleed ---

    #[test]
    fn proof27_morphology_dilate_alpha1_does_not_whiten() {
        let c = Canvas::from_pixels(2, 1, vec![0x01ff_ffff, 0xff00_0000]).unwrap();
        let out = dilate(&c, StructuringElement::Cross, 1, 1).unwrap();
        assert!(
            red(out.pixels[1]) <= 1,
            "alpha-1 white dilated to {:#010x}",
            out.pixels[1]
        );
        // Iterated: each pass must not launder the previous
        // neighbour to opaque and spread white canvas-wide.
        let mut px = vec![0xff00_0000; 17];
        px[0] = 0x01ff_ffff;
        let line = Canvas::from_pixels(17, 1, px).unwrap();
        let spread = dilate(&line, StructuringElement::Cross, 1, 16).unwrap();
        assert!(
            spread.pixels[1..].iter().all(|&p| red(p) <= 1),
            "iterated dilate whitened the canvas"
        );
    }

    #[test]
    fn proof27_morphology_gradient_alpha1_no_outline() {
        let c = Canvas::from_pixels(2, 1, vec![0x01ff_ffff, 0xff00_0000]).unwrap();
        let out = morphology(&c, MorphOp::Gradient, StructuringElement::Cross, 1, 1).unwrap();
        assert!(
            red(out.pixels[1]) <= 2,
            "gradient outline from invisible pixel: {:#010x}",
            out.pixels[1]
        );
    }

    #[test]
    fn proof27_convolve_alpha1_neighbour_and_constant_edge() {
        let c = Canvas::from_pixels(2, 1, vec![0x01ff_ffff, 0xff00_0000]).unwrap();
        // Shift-left kernel copies the left neighbour.
        let kernel = [0.0, 0.0, 0.0, 1.0, 0.0, 0.0, 0.0, 0.0, 0.0];
        let out = convolve(&c, &kernel, 3, 3, 1.0, 0.0, EdgeMode::Clamp).unwrap();
        assert!(
            red(out.pixels[1]) <= 1,
            "convolve copied alpha-1 white at full strength"
        );
        let one = flat(1, 1, 0xff00_0000);
        let edge = convolve(
            &one,
            &kernel,
            3,
            3,
            1.0,
            0.0,
            EdgeMode::Constant(0x01ff_ffff),
        )
        .unwrap();
        assert!(
            red(edge.pixels[0]) <= 1,
            "constant edge alpha-1 white at full strength"
        );
        // Identity on a semi pixel stays itself.
        let semi = flat(1, 1, 0x80ff_0000);
        let id = [0.0, 0.0, 0.0, 0.0, 1.0, 0.0, 0.0, 0.0, 0.0];
        let kept = convolve(&semi, &id, 3, 3, 1.0, 0.0, EdgeMode::Clamp).unwrap();
        assert_eq!(kept.pixels[0], 0x80ff_0000);
    }

    #[test]
    fn proof27_convolve_separable_alpha1_not_laundered() {
        let c = Canvas::from_pixels(3, 1, vec![0x01ff_ffff, 0xff00_0000, 0xff00_0000]).unwrap();
        let out = convolve_separable(&c, &[1.0, 1.0, 1.0], &[1.0], EdgeMode::Clamp).unwrap();
        assert!(
            red(out.pixels[1]) <= 2,
            "separable grey {:#010x} from alpha-1",
            out.pixels[1]
        );
    }

    #[test]
    fn proof27_bilateral_and_diffusion_alpha1_no_bleed() {
        let c = Canvas::from_pixels(2, 1, vec![0x01ff_ffff, 0xff00_0000]).unwrap();
        let b = bilateral(&c, 1, 64.0, 512.0).unwrap();
        assert!(
            red(b.pixels[1]) <= 2,
            "bilateral bleed {:#010x}",
            b.pixels[1]
        );
        let d = anisotropic_diffusion(&c, 1, 255.0, 0.25).unwrap();
        assert!(
            red(d.pixels[1]) <= 2,
            "diffusion bleed {:#010x}",
            d.pixels[1]
        );
    }

    #[test]
    fn proof27_high_pass_and_kuwahara_alpha1_ring() {
        let mut px = vec![0x01ff_ffff; 9];
        px[4] = 0xff00_0000;
        let c = Canvas::from_pixels(3, 3, px).unwrap();
        let hp = high_pass(&c, 1).unwrap();
        assert!(
            (126..=130).contains(&red(hp.pixels[4])),
            "high-pass halo from invisible ring: {:#010x}",
            hp.pixels[4]
        );
        let kw = kuwahara(&c, 1).unwrap();
        assert!(red(kw.pixels[4]) <= 2, "kuwahara picked invisible white");
    }

    // --- SLIC centres / budget / merge ---

    #[test]
    fn proof27_slic_transparent_canvas_transparent_centres() {
        let c = flat(4, 4, 0);
        let map = slic(&c, 4, 10.0, 5).unwrap();
        assert!(
            map.centers.iter().all(|ct| ct.color == 0),
            "transparent canvas centres {:?}",
            map.centers.iter().map(|ct| ct.color).collect::<Vec<_>>()
        );
        let mosaic = superpixel_mean_canvas(&map).unwrap();
        assert!(
            mosaic.pixels.iter().all(|&p| p == 0),
            "opaque mosaic from nothing"
        );
    }

    #[test]
    fn proof27_slic_semi_canvas_semi_centres() {
        let c = flat(4, 4, 0x80ff_ffff);
        let map = slic(&c, 4, 10.0, 5).unwrap();
        assert!(
            map.centers.iter().all(|ct| ct.color == 0x80ff_ffff),
            "semi centres {:?}",
            map.centers.iter().map(|ct| ct.color).collect::<Vec<_>>()
        );
        let mosaic = superpixel_mean_canvas(&map).unwrap();
        assert!(mosaic.pixels.iter().all(|&p| p == 0x80ff_ffff));
    }

    #[test]
    fn proof27_merge_similar_preserves_mean_alpha() {
        let map = SuperpixelMap {
            width: 2,
            height: 1,
            labels: vec![0, 1],
            centers: vec![
                SuperpixelCenter {
                    x: 0.0,
                    y: 0.0,
                    color: 0,
                    count: 1,
                },
                SuperpixelCenter {
                    x: 1.0,
                    y: 0.0,
                    color: 0xffff_ffff,
                    count: 1,
                },
            ],
        };
        let unmerged = merge_similar(&map, 0.0);
        assert_eq!(
            unmerged.centers[0].color, 0,
            "identity merge made opaque black"
        );
        let merged = merge_similar(&map, 442.0);
        assert_eq!(merged.centers.len(), 1);
        let colour = merged.centers[0].color;
        assert!(
            (127..=129).contains(&(colour >> 24)) && red(colour) == 255,
            "merged mean colour {colour:#010x} is not semi white"
        );
    }

    #[test]
    fn proof27_slic_iteration_budget_refuses_not_cuts() {
        // 2,097,152 px x 50 iterations is past the work
        // budget; silently running fewer iterations and
        // returning an indistinguishable map is false-ready.
        let c = flat(2048, 1024, 0xff80_8080);
        assert!(slic(&c, 1, 10.0, 50).is_none(), "iterations silently cut");
        let small = flat(512, 512, 0xff80_8080);
        assert!(slic(&small, 1, 10.0, 50).is_some(), "in-budget run refused");
    }

    // --- text on path ---

    #[test]
    fn proof27_layout_text_degenerate_path() {
        // Zero-length first segment must not fabricate a
        // 0-degree heading for a vertical path.
        let placed =
            layout_text_on_path(&[(0.0, 0.0), (0.0, 0.0), (0.0, 10.0)], &[10.0], -5.0, 0.0);
        assert_eq!(placed.len(), 1);
        assert!(placed[0].visible);
        assert!(
            (placed[0].angle_deg - 90.0).abs() < 0.01,
            "fabricated angle {}",
            placed[0].angle_deg
        );
        // No path length at all refuses whole, like
        // point_at_distance, instead of invisible-at-origin.
        assert!(layout_text_on_path(&[(10.0, 20.0)], &[10.0], 0.0, 0.0).is_empty());
        assert!(layout_text_on_path(&[(10.0, 20.0), (10.0, 20.0)], &[10.0], 0.0, 0.0).is_empty());
        assert!(layout_text_on_path(&[], &[10.0], 0.0, 0.0).is_empty());
    }

    #[test]
    fn proof27_layout_text_nonpositive_advance_refuses() {
        let path = [(0.0, 0.0), (100.0, 0.0)];
        // width + tracking <= 0 reverses/stacks glyph order.
        assert!(layout_text_on_path(&path, &[10.0, 10.0], 0.0, -15.0).is_empty());
        assert!(layout_text_on_path(&path, &[100.0, 100.0], 0.0, -100.0).is_empty());
        // Tight but positive advance is legitimate kerning.
        assert_eq!(
            layout_text_on_path(&path, &[10.0, 10.0], 0.0, -5.0).len(),
            2
        );
    }

    // --- alpha matte report ---

    #[test]
    fn proof27_alpha_matte_no_unknown_reports_zero_iterations() {
        let c = flat(2, 1, 0xff80_8080);
        let (alpha, report) =
            alpha_matte(&c, &[Trimap::Foreground, Trimap::Background], 4000).unwrap();
        assert_eq!(alpha, vec![1.0, 0.0]);
        assert_eq!(report.solved_pixels, 0);
        assert_eq!(
            report.iterations, 0,
            "report claims iterations that never ran"
        );
    }

    // --- LUT sentinel / size / blend ---

    fn titled_lut() -> Lut3d {
        parse_cube(
            "TITLE \"look\"\nLUT_3D_SIZE 2\n0 0 0\n1 0 0\n0 1 0\n1 1 0\n0 0 1\n1 0 1\n0 1 1\n1 1 1\n",
        )
        .unwrap()
    }

    #[test]
    fn proof27_lut_compose_propagates_refusal_sentinel() {
        let sentinel = titled_lut().blended(f32::NAN);
        for composed in [
            sentinel.compose(&Lut3d::identity(2), 2),
            Lut3d::identity(2).compose(&sentinel, 2),
        ] {
            assert!(
                !composed.report().is_identity,
                "sentinel laundered to identity"
            );
            assert_eq!(composed.title(), None);
            let s = composed.sample([0.5, 0.5, 0.5], LutMethod::Trilinear);
            assert!(s.iter().all(|v| v.is_nan()), "sentinel composed to {s:?}");
        }
    }

    #[test]
    fn proof27_lut_compose_size_refuses_not_clamps() {
        for size in [0usize, 1, 65, usize::MAX] {
            let composed = Lut3d::identity(2).compose(&Lut3d::identity(2), size);
            assert!(
                !composed.report().is_identity,
                "compose size {size} clamped into a plausible LUT"
            );
            let s = composed.sample([0.5, 0.5, 0.5], LutMethod::Trilinear);
            assert!(
                s.iter().all(|v| v.is_nan()),
                "compose size {size} sampled {s:?}"
            );
        }
        assert!(
            Lut3d::identity(2)
                .compose(&Lut3d::identity(2), 4)
                .report()
                .is_identity
        );
    }

    #[test]
    fn proof27_lut_blended_strength_and_title() {
        let titled = titled_lut();
        for bad in [2.0f32, -1.0, f32::INFINITY, f32::NEG_INFINITY] {
            let out = titled.blended(bad);
            assert!(!out.report().is_identity, "strength {bad} clamped");
            assert_eq!(out.title(), None);
            let s = out.sample([0.5, 0.5, 0.5], LutMethod::Trilinear);
            assert!(s.iter().all(|v| v.is_nan()), "strength {bad} sampled {s:?}");
        }
        // Strength 0 is identity; it must not keep the
        // look's title (proof26 forbade titled identity).
        let zero = titled.blended(0.0);
        assert!(zero.report().is_identity);
        assert_eq!(zero.title(), None, "titled identity look");
        assert_eq!(titled.blended(1.0).title(), Some("look"));
    }

    // --- ICC ---

    fn icc() -> Vec<u8> {
        let mut b = vec![0u8; 132 + 9 * 12 + 9 * 1664];
        let size = b.len() as u32;
        b[0..4].copy_from_slice(&size.to_be_bytes());
        b[8..12].copy_from_slice(&0x0430_0000u32.to_be_bytes());
        b[12..16].copy_from_slice(b"mntr");
        b[16..20].copy_from_slice(b"RGB ");
        b[20..24].copy_from_slice(b"XYZ ");
        b[36..40].copy_from_slice(b"acsp");
        // D50 PCS illuminant + tag element header (proof29).
        for (i, v) in [0x0000_f6d6u32, 0x0001_0000, 0x0000_d32d]
            .iter()
            .enumerate()
        {
            b[68 + i * 4..72 + i * 4].copy_from_slice(&v.to_be_bytes());
        }
        // Required mntr/RGB tag set (proof30), each tag
        // with its own element of the type that tag
        // carries (proof31).
        b[128..132].copy_from_slice(&9u32.to_be_bytes());
        for (i, (sig, ty)) in [
            (b"desc" as &[u8; 4], b"desc" as &[u8; 4]),
            (b"cprt", b"text"),
            (b"wtpt", b"XYZ "),
            (b"rXYZ", b"XYZ "),
            (b"gXYZ", b"XYZ "),
            (b"bXYZ", b"XYZ "),
            (b"rTRC", b"curv"),
            (b"gTRC", b"curv"),
            (b"bTRC", b"curv"),
        ]
        .iter()
        .enumerate()
        {
            let at = 132 + i * 12;
            let off = 240 + i * 1664;
            b[at..at + 4].copy_from_slice(*sig);
            b[at + 4..at + 8].copy_from_slice(&(off as u32).to_be_bytes());
            let element = crate::color_mgmt::icc_test_element(ty);
            b[at + 8..at + 12].copy_from_slice(&(element.len() as u32).to_be_bytes());
            b[off..off + element.len()].copy_from_slice(&element);
        }
        b
    }

    #[test]
    fn proof27_icc_creation_date_must_be_a_date() {
        // All-zero date is the honest "unknown" (fixtures).
        assert!(parse_icc(&icc()).is_ok());
        let mut valid = icc();
        for (i, v) in [2024u16, 2, 29, 23, 59, 59].iter().enumerate() {
            valid[24 + i * 2..26 + i * 2].copy_from_slice(&v.to_be_bytes());
        }
        assert!(parse_icc(&valid).is_ok(), "leap-day profile refused");
        for date in [
            [2023u16, 2, 29, 0, 0, 0],
            [2024, 13, 1, 0, 0, 0],
            [2024, 1, 32, 0, 0, 0],
            [2024, 1, 1, 24, 0, 0],
            [2024, 1, 1, 0, 60, 0],
            [0, 1, 1, 0, 0, 0],
        ] {
            let mut b = icc();
            for (i, v) in date.iter().enumerate() {
                b[24 + i * 2..26 + i * 2].copy_from_slice(&v.to_be_bytes());
            }
            assert!(parse_icc(&b).is_err(), "ICC date {date:?} certified");
        }
    }

    #[test]
    fn proof27_icc_version_must_be_a_known_version() {
        for (version, ok) in [
            (0x0210_0000u32, true), // 2.1
            (0x0400_0000, true),    // 4.0
            (0x0440_0000, true),    // 4.4
            (0x0500_0000, true),    // 5.0
            (0x04f0_0000, false),   // 4.15: minor nibble not a digit
            (0x043f_0000, false),   // bugfix nibble 0xF
            (0x0590_0000, false),   // 5.9 does not exist
            (0x0450_0000, false),   // 4.5 does not exist
            (0x0200_0000, false),   // 2.0 does not exist
        ] {
            let mut b = icc();
            b[8..12].copy_from_slice(&version.to_be_bytes());
            assert_eq!(parse_icc(&b).is_ok(), ok, "ICC version {version:#010x}");
        }
    }

    #[test]
    fn proof27_icc_class_space_tag_and_cmm_sanity() {
        // A CMYK monitor is not a display profile.
        let mut cmyk_mntr = icc();
        cmyk_mntr[16..20].copy_from_slice(b"CMYK");
        assert!(parse_icc(&cmyk_mntr).is_err(), "CMYK monitor certified");
        // Tag element smaller than its 8-byte type/reserved
        // header defines nothing.
        let mut tiny_tag = icc();
        tiny_tag[140..144].copy_from_slice(&4u32.to_be_bytes());
        assert!(parse_icc(&tiny_tag).is_err(), "4-byte tag certified");
        // Non-printable CMM signature, like creator/class.
        let mut cmm = icc();
        cmm[4..8].copy_from_slice(&[0, 1, 2, 3]);
        assert!(parse_icc(&cmm).is_err(), "non-printable CMM certified");
        let mut zero_cmm = icc();
        zero_cmm[4..8].copy_from_slice(&[0, 0, 0, 0]);
        assert!(parse_icc(&zero_cmm).is_ok(), "absent CMM refused");
    }

    // --- EXIF ---

    /// Little-endian TIFF: header, IFD0 at 8, then `extra`.
    fn exif(entries: &[(u16, u16, u32, [u8; 4])], extra: &[u8], next: u32) -> Vec<u8> {
        let mut b = Vec::new();
        b.extend_from_slice(b"II");
        b.extend_from_slice(&42u16.to_le_bytes());
        b.extend_from_slice(&8u32.to_le_bytes());
        b.extend_from_slice(&(entries.len() as u16).to_le_bytes());
        for (tag, ty, count, value) in entries {
            b.extend_from_slice(&tag.to_le_bytes());
            b.extend_from_slice(&ty.to_le_bytes());
            b.extend_from_slice(&count.to_le_bytes());
            b.extend_from_slice(value);
        }
        b.extend_from_slice(&next.to_le_bytes());
        b.extend_from_slice(extra);
        b
    }

    fn extra_offset(entries: usize) -> [u8; 4] {
        ((8 + 2 + entries * 12 + 4) as u32).to_le_bytes()
    }

    #[test]
    fn proof27_exif_entries_must_be_ascending() {
        // Orientation (0x0112) before Make (0x010F) violates
        // the TIFF ordering readers binary-search by.
        let bytes = exif(
            &[
                (0x0112, 3, 1, [6, 0, 0, 0]),
                (0x010f, 2, 5, extra_offset(2)),
            ],
            b"Cano\0",
            0,
        );
        assert!(parse_exif_tiff(&bytes).is_err(), "unsorted IFD certified");
        let sorted = exif(
            &[
                (0x010f, 2, 5, extra_offset(2)),
                (0x0112, 3, 1, [6, 0, 0, 0]),
            ],
            b"Cano\0",
            0,
        );
        assert_eq!(parse_exif_tiff(&sorted).unwrap().orientation, Some(6));
    }

    #[test]
    fn proof27_exif_external_value_must_not_alias_header_or_ifd() {
        // Unknown tag value pointing into the TIFF header.
        let header_alias = exif(&[(0x9999, 1, 16, 0u32.to_le_bytes())], &[7u8; 16], 0);
        assert!(
            parse_exif_tiff(&header_alias).is_err(),
            "value aliases header"
        );
        // XResolution value pointing into its own IFD entry.
        let ifd_alias = exif(&[(0x011a, 5, 1, 10u32.to_le_bytes())], &[0u8; 8], 0);
        assert!(parse_exif_tiff(&ifd_alias).is_err(), "value aliases IFD");
        // The same values placed after the IFD parse fine.
        let ok = exif(
            &[(0x011a, 5, 1, extra_offset(1))],
            &[72, 0, 0, 0, 1, 0, 0, 0],
            0,
        );
        assert_eq!(parse_exif_tiff(&ok).unwrap().x_resolution, Some(72.0));
    }

    #[test]
    fn proof27_exif_empty_ifd_and_truncated_next_ifd_refuse() {
        assert!(
            parse_exif_tiff(&exif(&[], &[], 0)).is_err(),
            "empty IFD certified"
        );
        // Next-IFD target with a single byte cannot frame
        // even its count word.
        let one = [(0x0112u16, 3u16, 1u32, [6u8, 0, 0, 0])];
        let truncated_next = exif(&one, &[0u8; 1], (8 + 2 + 12 + 4) as u32);
        assert!(
            parse_exif_tiff(&truncated_next).is_err(),
            "truncated IFD1 certified"
        );
        // A complete IFD1 with one entry frames; an empty
        // IFD1 refuses like an empty IFD0 (proof30).
        let mut ifd1 = Vec::new();
        ifd1.extend_from_slice(&1u16.to_le_bytes());
        ifd1.extend_from_slice(&0x0112u16.to_le_bytes());
        ifd1.extend_from_slice(&3u16.to_le_bytes());
        ifd1.extend_from_slice(&1u32.to_le_bytes());
        ifd1.extend_from_slice(&[6, 0, 0, 0]);
        ifd1.extend_from_slice(&0u32.to_le_bytes());
        let framed_next = exif(&one, &ifd1, (8 + 2 + 12 + 4) as u32);
        assert!(parse_exif_tiff(&framed_next).is_ok(), "framed IFD1 refused");
        let empty_next = exif(&one, &[0u8; 6], (8 + 2 + 12 + 4) as u32);
        assert!(
            parse_exif_tiff(&empty_next).is_err(),
            "empty IFD1 certified"
        );
    }

    #[test]
    fn proof27_exif_orientation_out_of_range_refuses() {
        for bad in [0u8, 9, 255] {
            let bytes = exif(&[(0x0112, 3, 1, [bad, 0, 0, 0])], &[], 0);
            assert!(
                parse_exif_tiff(&bytes).is_err(),
                "orientation {bad} read as absent"
            );
        }
        let ok = exif(&[(0x0112, 3, 1, [8, 0, 0, 0])], &[], 0);
        assert_eq!(parse_exif_tiff(&ok).unwrap().orientation, Some(8));
    }

    // --- palette export / construction ---

    #[test]
    fn proof27_palette_gpl_export_never_silently_loses() {
        // Empty palette: export is the empty refusal
        // sentinel, not a file our own importer rejects.
        assert_eq!(Palette::new("e", vec![]).to_gpl(), "");
        // Forged oversize palette: no silent truncation of
        // the distinct 1025th colour.
        let mut colors = vec![0xff00_0000; 1025];
        colors[1024] = 0xffff_0000;
        let forged = Palette {
            name: "x".into(),
            colors,
        };
        assert_eq!(forged.to_gpl(), "", "oversize export truncated silently");
        // A normal palette still exports and round-trips.
        let p = Palette::new("p", vec![0xffff_0000]);
        assert_eq!(
            Palette::from_gpl(&p.to_gpl()).unwrap().colors,
            vec![0xffff_0000]
        );
    }

    #[test]
    fn proof27_palette_new_oversize_is_loud() {
        let p = Palette::new("x", vec![0xff00_0000; 1025]);
        assert!(
            p.colors.is_empty(),
            "construction truncated to {} colours silently",
            p.colors.len()
        );
        assert_eq!(
            Palette::new("x", vec![0xff00_0000; 1024]).colors.len(),
            1024
        );
    }
}
