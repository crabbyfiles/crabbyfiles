//! Proof round 28: hostile-input / false-ready depth.
//!
//! Invariants pinned here (same family as rounds 1-27):
//! - semi-transparent pixels are premultiplied in the
//!   leap14-18 analysis surfaces too, not only alpha 0 and
//!   not only in filters/morphology (proof27): OKLab/XYZ/
//!   OKLCh conversion, perceptual report, noise/blockiness,
//!   moments/integral/HOG, gradient/Canny/threshold/GLCM/
//!   LBP/mean-shift, illumination/guided/joint-bilateral/
//!   Bayer, wavelet/defocus must not read alpha-1 (or
//!   alpha-128) colour at full straight-RGB strength;
//! - alpha-preserving reconstruction unpremultiplies, so
//!   identity stays identity (white balance, retinex,
//!   guided smoothing, CAM16 adaptation) and alpha-0
//!   stored RGB never resurrects at gradient/track keys;
//! - fusion stacks premultiplied RGB *and* alpha: a stack
//!   must not report the first frame's alpha with another
//!   frame's colour, nor weight alpha-1 white as white;
//! - requested support is honoured or refused (Gabor
//!   kernel radius), parameters refuse instead of clamping
//!   (OKLCh interpolation `t`), and scalar helpers report
//!   hostile input with a NaN / loud sentinel instead of a
//!   plausible zero/clamped value (transfer functions,
//!   shrinkage, universal threshold, DCT quantisation).

#[cfg(test)]
mod tests {
    use crate::canvas::Canvas;
    use crate::fusion::{
        exposure_weight_map, focus_measure, focus_stack, fuse_exposures, mean_stack, median_stack,
        merge_hdr, sigma_clipped_stack, stack_report, FocusMeasure, FusionWeights,
    };
    use crate::leap14::{
        depth_from_defocus, dequantize_block, entropy_estimate_bits, quantize_block, shrink,
        universal_threshold, wavelet_report, DefocusModel, Shrinkage, WaveletKind,
    };
    use crate::leap15::{
        bayer_mosaic, demosaic_report, gabor_kernel, gabor_response, guided_filter_canvas,
        guided_report, guided_smooth, illumination_field, joint_bilateral, retinex_msr,
        stipple_density, BayerPattern,
    };
    use crate::leap16::{
        canny_detect, glcm, gradient_field, lbp_code, mean_shift_segment, threshold_mask,
        MeanShiftSpec,
    };
    use crate::leap17::{
        hog_cell_histograms, integral_image, local_stats, luma_moments, moments_report, rect_sum,
        HogSpec,
    };
    use crate::leap18::{
        argb_to_oklab, argb_to_oklch, argb_to_xyz, blockiness_report, interpolate_oklch,
        linear_to_srgb, noise_residual, perceptual_gradient, perceptual_report, srgb_to_linear,
        white_balance, ColourKey, ColourTrack, Easing, Oklch, TrackLoopMode, WhitePoint,
    };
    use crate::leap23::{appearance_adapt_argb, cam16_from_argb, Cam16Viewing};

    fn flat(w: u32, h: u32, px: u32) -> Canvas {
        Canvas::from_pixels(w, h, vec![px; (w * h) as usize]).unwrap()
    }

    fn checker(w: u32, h: u32, a: u32, b: u32) -> Canvas {
        let mut px = Vec::new();
        for y in 0..h {
            for x in 0..w {
                px.push(if (x + y) % 2 == 0 { a } else { b });
            }
        }
        Canvas::from_pixels(w, h, px).unwrap()
    }

    fn chan(px: u32, shift: u32) -> u32 {
        (px >> shift) & 0xff
    }

    // --- leap18 colour conversion / report alpha ---

    #[test]
    fn proof28_argb_to_oklab_premultiplies_alpha() {
        let faint = argb_to_oklab(0x01ff_ffff);
        assert!(faint.l < 0.1, "alpha-1 white L {}", faint.l);
        let half = argb_to_oklab(0x80ff_ffff);
        assert!(
            (0.55..=0.65).contains(&half.l),
            "alpha-128 white L {}",
            half.l
        );
        assert!((argb_to_oklab(0xffff_ffff).l - 1.0).abs() < 0.01);
    }

    #[test]
    fn proof28_argb_to_xyz_premultiplies_alpha() {
        let half = argb_to_xyz(0x80ff_ffff);
        assert!(
            (0.18..=0.25).contains(&half.y),
            "alpha-128 white Y {}",
            half.y
        );
        let faint_red = argb_to_xyz(0x01ff_0000);
        assert!(faint_red.x < 0.01, "alpha-1 red X {}", faint_red.x);
        assert!((argb_to_xyz(0xffff_ffff).y - 1.0).abs() < 0.01);
    }

    #[test]
    fn proof28_argb_to_oklch_premultiplies_alpha() {
        let faint = argb_to_oklch(0x01ff_0000);
        assert!(faint.l < 0.1 && faint.c < 0.02, "alpha-1 red {faint:?}");
        let opaque = argb_to_oklch(0xffff_0000);
        assert!(opaque.c > 0.2, "opaque red {opaque:?}");
    }

    #[test]
    fn proof28_perceptual_report_sees_semi_transparency() {
        let report = perceptual_report(&flat(4, 4, 0x80ff_ffff)).unwrap();
        assert!(
            (0.55..=0.65).contains(&report.mean.l),
            "mean L {}",
            report.mean.l
        );
    }

    #[test]
    fn proof28_perceptual_gradient_alpha0_endpoint_canonical() {
        let grad = perceptual_gradient(0x00ff_0000, 0xff00_00ff, 5).unwrap();
        assert_eq!(grad[0], 0, "stored RGB resurrected at endpoint");
        assert_eq!(grad[4], 0xff00_00ff);
        assert!(
            chan(grad[2], 16) < 40,
            "midpoint red from invisible red: {:#010x}",
            grad[2]
        );
        // Semi endpoints still reproduce exactly.
        let semi = perceptual_gradient(0x80ff_0000, 0x8000_00ff, 5).unwrap();
        assert_eq!(semi[0], 0x80ff_0000);
        assert_eq!(semi[4], 0x8000_00ff);
    }

    #[test]
    fn proof28_white_balance_semi_identity_guard() {
        // Guard: alpha-preserving adaptation must not
        // double-darken semi pixels once conversion
        // premultiplies, and alpha-0 stays canonical.
        let c = Canvas::from_pixels(2, 1, vec![0x80ff_0000, 0x00ff_0000]).unwrap();
        let out = white_balance(&c, WhitePoint::D65, WhitePoint::D65).unwrap();
        assert_eq!(chan(out.pixels[0], 24), 0x80);
        assert!(chan(out.pixels[0], 16) >= 250, "{:#010x}", out.pixels[0]);
        assert_eq!(out.pixels[1], 0);
    }

    #[test]
    fn proof28_colour_track_alpha0_key_canonical() {
        let track = ColourTrack::new(vec![
            ColourKey {
                time: 0.0,
                color: 0x00ff_0000,
                easing: Easing::Linear,
            },
            ColourKey {
                time: 1.0,
                color: 0xff00_00ff,
                easing: Easing::Linear,
            },
        ])
        .unwrap();
        assert_eq!(track.sample(0.0, TrackLoopMode::Once), Some(0));
        let mid = track.sample(0.5, TrackLoopMode::Once).unwrap();
        assert!(chan(mid, 16) < 40, "midpoint {:#010x}", mid);
    }

    #[test]
    fn proof28_interpolate_oklch_t_refuses_not_clamps() {
        let a = Oklch {
            l: 0.2,
            c: 0.05,
            h: 10.0,
        };
        let b = Oklch {
            l: 0.8,
            c: 0.05,
            h: 10.0,
        };
        for t in [-0.5, 1.5, 2.0, f32::NAN, f32::INFINITY] {
            assert!(interpolate_oklch(a, b, t).is_none(), "t {t}");
        }
        assert!(interpolate_oklch(a, b, 0.0).is_some());
        assert!(interpolate_oklch(a, b, 1.0).is_some());
    }

    #[test]
    fn proof28_transfer_functions_nonfinite_is_nan() {
        for v in [f32::NAN, f32::INFINITY, f32::NEG_INFINITY] {
            assert!(srgb_to_linear(v).is_nan(), "srgb_to_linear({v})");
            assert!(linear_to_srgb(v).is_nan(), "linear_to_srgb({v})");
        }
        // Finite out-of-range stays documented-clamped.
        assert_eq!(srgb_to_linear(2.0), 1.0);
        assert_eq!(linear_to_srgb(-1.0), 0.0);
    }

    #[test]
    fn proof28_noise_and_blockiness_alpha1_no_signal() {
        let c = checker(16, 16, 0x01ff_ffff, 0xff00_0000);
        let residual = noise_residual(&c).unwrap();
        let max = residual.iter().fold(0f32, |m, v| m.max(v.abs()));
        assert!(max < 2.0, "alpha-1 checker residual {max}");
        let stripes = {
            let mut px = Vec::new();
            for _y in 0..16 {
                for x in 0..16 {
                    px.push(if x % 8 < 4 { 0x01ff_ffff } else { 0xff00_0000 });
                }
            }
            Canvas::from_pixels(16, 16, px).unwrap()
        };
        let report = blockiness_report(&stripes).unwrap();
        assert!(
            report.boundary_step < 2.0 && report.interior_step < 2.0,
            "alpha-1 blockiness {report:?}"
        );
    }

    // --- leap17 moments / integral / HOG alpha ---

    #[test]
    fn proof28_luma_moments_alpha1_mass_tiny() {
        let m = luma_moments(&flat(4, 4, 0x01ff_ffff)).unwrap();
        assert!(m.m00 < 0.1, "alpha-1 white mass {}", m.m00);
        // Alpha-100 white is below a 0.5 luma level.
        assert!(moments_report(&flat(4, 4, 0x64ff_ffff), 0.5).is_none());
        let opaque = luma_moments(&flat(4, 4, 0xffff_ffff)).unwrap();
        assert!((opaque.m00 - 16.0).abs() < 0.01);
    }

    #[test]
    fn proof28_integral_and_local_stats_premultiply() {
        let ii = integral_image(&flat(4, 4, 0x01ff_ffff)).unwrap();
        let sum = rect_sum(&ii, 0, 0, 4, 4).unwrap();
        assert!(sum < 0.1, "alpha-1 integral sum {sum}");
        let stats = local_stats(&flat(4, 4, 0x80ff_ffff), 1).unwrap();
        assert!(
            stats.mean.iter().all(|&v| (0.45..=0.55).contains(&v)),
            "alpha-128 local mean {:?}",
            stats.mean[0]
        );
    }

    #[test]
    fn proof28_hog_alpha1_checker_no_gradient() {
        let spec = HogSpec::default();
        let faint = hog_cell_histograms(&checker(16, 16, 0x01ff_ffff, 0xff00_0000), spec).unwrap();
        let faint_max = faint.iter().fold(0f32, |m, v| m.max(*v));
        let opaque = hog_cell_histograms(&checker(16, 16, 0xffff_ffff, 0xff00_0000), spec).unwrap();
        let opaque_max = opaque.iter().fold(0f32, |m, v| m.max(*v));
        assert!(
            faint_max < opaque_max * 0.05,
            "alpha-1 HOG {faint_max} vs opaque {opaque_max}"
        );
    }

    // --- leap16 gradient / threshold / texture alpha ---

    #[test]
    fn proof28_gradient_and_canny_alpha1_no_edge() {
        let mut px = vec![0xff00_0000; 64];
        for y in 0..8 {
            for x in 4..8 {
                px[y * 8 + x] = 0x01ff_ffff;
            }
        }
        let c = Canvas::from_pixels(8, 8, px).unwrap();
        let grad = gradient_field(&c, 1.0).unwrap();
        let max = grad.gx.iter().fold(0f32, |m, v| m.max(v.abs()));
        assert!(max < 0.02, "alpha-1 edge gradient {max}");
        let canny = canny_detect(&c, 1.0, 0.05, 0.1).unwrap();
        assert_eq!(canny.edge_count, 0, "alpha-1 Canny edges");
    }

    #[test]
    fn proof28_threshold_glcm_lbp_premultiply() {
        let mask = threshold_mask(&flat(2, 2, 0x80ff_ffff), 0.75).unwrap();
        assert!(mask.iter().all(|&v| !v), "alpha-128 white over 0.75");
        let g = glcm(&flat(4, 4, 0x01ff_ffff), 4, 1, 0).unwrap();
        assert!(
            g.matrix[0] > 0.99,
            "alpha-1 GLCM mass not at level 0: {:?}",
            g.matrix
        );
        // Centre opaque grey, neighbours alpha-1 white:
        // premultiplied neighbours are darker than centre.
        let mut px = vec![0x01ff_ffff; 9];
        px[4] = 0xff80_8080;
        let c = Canvas::from_pixels(3, 3, px).unwrap();
        assert_eq!(lbp_code(&c, 1, 1), Some(0));
    }

    #[test]
    fn proof28_mean_shift_alpha1_mean_colour_dark() {
        let result =
            mean_shift_segment(&flat(4, 4, 0x01ff_ffff), MeanShiftSpec::default()).unwrap();
        assert_eq!(result.regions.len(), 1);
        assert!(
            result.regions[0].mean_color.iter().all(|&v| v < 0.05),
            "alpha-1 mean colour {:?}",
            result.regions[0].mean_color
        );
    }

    // --- leap15 guided / Bayer / Gabor alpha + support ---

    #[test]
    fn proof28_illumination_and_guided_report_alpha1() {
        let field = illumination_field(&flat(8, 8, 0x01ff_ffff), 2.0).unwrap();
        assert!(
            field.iter().all(|&v| v < 0.02),
            "alpha-1 illumination {:?}",
            field[0]
        );
        let report = guided_report(&checker(8, 8, 0x01ff_ffff, 0xff00_0000), 2, 0.01).unwrap();
        assert!(
            report.mean_abs_detail < 0.01,
            "alpha-1 guided detail {}",
            report.mean_abs_detail
        );
    }

    #[test]
    fn proof28_guided_smooth_alpha1_no_bleed_semi_identity() {
        let c = checker(8, 8, 0x01ff_ffff, 0xff00_0000);
        // Flat guide: smoothing must mix premultiplied
        // colour, so alpha-1 white cannot whiten opaque
        // black neighbours.
        let out = guided_filter_canvas(&flat(8, 8, 0xff80_8080), &c, 2, 0.01).unwrap();
        for (i, &px) in out.pixels.iter().enumerate() {
            if chan(c.pixels[i], 24) == 0xff {
                assert!(chan(px, 16) < 20, "opaque pixel whitened {px:#010x}");
            }
        }
        // Uniform semi canvas is an identity.
        let semi = guided_smooth(&flat(4, 4, 0x80ff_0000), 2, 0.01).unwrap();
        assert!(
            semi.pixels
                .iter()
                .all(|&px| chan(px, 24) == 0x80 && chan(px, 16) >= 250),
            "semi identity {:#010x}",
            semi.pixels[0]
        );
    }

    #[test]
    fn proof28_joint_bilateral_alpha1_no_bleed() {
        let c = checker(8, 8, 0x01ff_ffff, 0xff00_0000);
        let out = joint_bilateral(&flat(8, 8, 0xff80_8080), &c, 2.0, 0.5).unwrap();
        for (i, &px) in out.pixels.iter().enumerate() {
            if chan(c.pixels[i], 24) == 0xff {
                assert!(chan(px, 16) < 20, "opaque pixel whitened {px:#010x}");
            }
        }
    }

    #[test]
    fn proof28_bayer_and_demosaic_report_premultiply() {
        let mosaic = bayer_mosaic(&flat(4, 4, 0x01ff_ffff), BayerPattern::Rggb).unwrap();
        assert!(
            mosaic.iter().all(|&v| v < 0.02),
            "alpha-1 mosaic {:?}",
            mosaic[0]
        );
        let report = demosaic_report(&flat(4, 4, 0x01ff_ffff), &flat(4, 4, 0xff00_0000)).unwrap();
        assert!(
            report.max_abs_error < 0.02,
            "alpha-1 vs black error {}",
            report.max_abs_error
        );
    }

    #[test]
    fn proof28_stipple_density_semi_guard() {
        // Guard: density is darkness composited over white;
        // alpha-128 white carries none, alpha-128 black half.
        let white = stipple_density(&flat(2, 2, 0x80ff_ffff), 1.0).unwrap();
        assert!(white.iter().all(|&v| v < 0.01), "semi white {white:?}");
        let black = stipple_density(&flat(2, 2, 0x8000_0000), 1.0).unwrap();
        assert!(
            black.iter().all(|&v| (0.45..=0.55).contains(&v)),
            "semi black {black:?}"
        );
    }

    #[test]
    fn proof28_gabor_kernel_refuses_truncated_support() {
        // Sigma from wavelength/bandwidth needs radius > 31
        // (side cap 63): refuse, never truncate the kernel.
        assert!(gabor_kernel(32.0, 0.0, 1.0, 0.5).is_none());
        assert!(gabor_kernel(512.0, 0.0, 4.0, 1.0).is_none());
        assert!(gabor_kernel(8.0, 0.0, 1.0, 0.5).is_some());
        // Alpha-1 texture gives ~no response.
        let kernel = gabor_kernel(4.0, 0.0, 1.0, 0.5).unwrap();
        let (mag, _) = gabor_response(&checker(16, 16, 0x01ff_ffff, 0xff00_0000), &kernel).unwrap();
        let max = mag.iter().fold(0f32, |m, v| m.max(*v));
        assert!(max < 0.05, "alpha-1 Gabor response {max}");
    }

    #[test]
    fn proof28_retinex_semi_uniform_guard() {
        // Guard: uniform semi canvas maps to the offset
        // display value at its own alpha, not blown white.
        let out = retinex_msr(&flat(8, 8, 0x8080_8080), &[2.0], 0.5, 0.5, false).unwrap();
        let px = out.pixels[0];
        assert_eq!(chan(px, 24), 0x80);
        assert!(
            (110..=145).contains(&chan(px, 16)),
            "retinex semi {:#010x}",
            px
        );
    }

    // --- leap14 wavelet / defocus / scalar sentinels ---

    #[test]
    fn proof28_wavelet_and_defocus_alpha1_no_signal() {
        let c = checker(16, 16, 0x01ff_ffff, 0xff00_0000);
        let report = wavelet_report(&c, WaveletKind::Haar, 2).unwrap();
        assert!(
            report.noise_sigma < 0.01,
            "alpha-1 wavelet sigma {}",
            report.noise_sigma
        );
        let depth = depth_from_defocus(
            &c,
            &flat(16, 16, 0xff00_0000),
            DefocusModel {
                focus_depth: 2.0,
                aperture: 1.0,
                pair_sigma: 1.0,
            },
            true,
        )
        .unwrap();
        let max_conf = depth.confidence.iter().fold(0f32, |m, v| m.max(*v));
        assert!(max_conf < 0.1, "alpha-1 defocus confidence {max_conf}");
    }

    #[test]
    fn proof28_shrink_and_universal_threshold_nan_sentinel() {
        assert!(shrink(f64::NAN, 1.0, Shrinkage::Soft).is_nan());
        assert!(shrink(2.5, -1.0, Shrinkage::Soft).is_nan());
        assert!(shrink(2.5, f64::INFINITY, Shrinkage::Hard).is_nan());
        assert_eq!(shrink(2.5, 1.0, Shrinkage::Soft), 1.5);
        assert!(universal_threshold(-0.1, 1024).is_nan());
        assert!(universal_threshold(f64::NAN, 1024).is_nan());
        assert!(universal_threshold(0.1, 0).is_nan());
        assert_eq!(universal_threshold(0.1, 1), 0.0);
        assert_eq!(universal_threshold(0.0, 1000), 0.0);
    }

    #[test]
    fn proof28_quantize_block_hostile_sentinel() {
        let table = [16u16; 64];
        let mut coeffs = [0f64; 64];
        coeffs[0] = f64::NAN;
        assert!(quantize_block(&coeffs, &table)
            .iter()
            .all(|&v| v == i32::MIN));
        coeffs[0] = 1.0e9;
        assert!(quantize_block(&coeffs, &table)
            .iter()
            .all(|&v| v == i32::MIN));
        coeffs[0] = 160.0;
        assert!(quantize_block(&coeffs, &[0u16; 64])
            .iter()
            .all(|&v| v == i32::MIN));
        assert_eq!(quantize_block(&coeffs, &table)[0], 10);
        // Dequantise refuses forged steps / coefficients.
        assert!(dequantize_block(&[0i32; 64], &[0u16; 64])
            .iter()
            .all(|v| v.is_nan()));
        let mut q = [0i32; 64];
        q[0] = 100_000;
        assert!(dequantize_block(&q, &table).iter().all(|v| v.is_nan()));
        assert_eq!(dequantize_block(&[10i32; 64], &table)[0], 160.0);
        // Entropy: values with no blocks is inconsistent.
        assert!(entropy_estimate_bits(&[1, 2, 3], 0).is_nan());
        assert_eq!(entropy_estimate_bits(&[], 3), 3.0);
    }

    // --- fusion premultiplied RGB + alpha ---

    #[test]
    fn proof28_mean_stack_stacks_alpha_and_premultiplies() {
        let out = mean_stack(&[flat(2, 2, 0x01ff_ffff), flat(2, 2, 0xff00_0000)]).unwrap();
        let px = out.pixels[0];
        assert!(
            (120..=136).contains(&chan(px, 24)),
            "mean alpha {:#010x}",
            px
        );
        assert!(chan(px, 16) < 10, "mean colour {:#010x}", px);
    }

    #[test]
    fn proof28_median_and_sigma_stacks_premultiply() {
        let frames = [
            flat(2, 2, 0x01ff_ffff),
            flat(2, 2, 0xffff_ffff),
            flat(2, 2, 0xff00_0000),
        ];
        let median = median_stack(&frames).unwrap();
        let px = median.pixels[0];
        assert_eq!(chan(px, 24), 0xff, "median alpha {:#010x}", px);
        assert!(chan(px, 16) < 10, "median colour {:#010x}", px);
        let sigma =
            sigma_clipped_stack(&[flat(2, 2, 0x01ff_ffff), flat(2, 2, 0xff00_0000)], 2.0).unwrap();
        let px = sigma.pixels[0];
        assert!(
            (120..=136).contains(&chan(px, 24)) && chan(px, 16) < 10,
            "sigma stack {:#010x}",
            px
        );
    }

    #[test]
    fn proof28_fuse_exposures_alpha_not_first_frame() {
        let out = fuse_exposures(
            &[flat(4, 4, 0x01ff_ffff), flat(4, 4, 0xff00_0000)],
            FusionWeights::default(),
        )
        .unwrap();
        let px = out.pixels[0];
        assert!(chan(px, 24) > 64, "fused alpha {:#010x}", px);
        // Premultiplied red stays near black.
        assert!(
            chan(px, 24) * chan(px, 16) / 255 < 20,
            "fused colour {:#010x}",
            px
        );
    }

    #[test]
    fn proof28_focus_measure_and_stack_alpha1() {
        let faint = checker(16, 16, 0x01ff_ffff, 0xff00_0000);
        let measure = focus_measure(&faint, FocusMeasure::Tenengrad, 0).unwrap();
        let max = measure.iter().fold(0f32, |m, v| m.max(*v));
        assert!(max < 0.01, "alpha-1 focus measure {max}");
        // Stripes (a checkerboard cancels under Sobel):
        // opaque stripes must win every pixel over the
        // alpha-1 checkerboard.
        let stripes = {
            let mut px = Vec::new();
            for _y in 0..16 {
                for x in 0..16 {
                    px.push(if x % 4 < 2 { 0xffff_ffff } else { 0xff00_0000 });
                }
            }
            Canvas::from_pixels(16, 16, px).unwrap()
        };
        let (_out, depth) = focus_stack(&[faint, stripes], FocusMeasure::Tenengrad).unwrap();
        assert!(
            depth.iter().all(|&d| d == 1),
            "focus stack chose alpha-1 frame"
        );
    }

    #[test]
    fn proof28_exposure_weight_and_stack_report_alpha1() {
        let weights = FusionWeights {
            contrast: 0.0,
            saturation: 0.0,
            exposedness: 1.0,
        };
        let faint = exposure_weight_map(&flat(2, 2, 0x01ff_ffff), weights).unwrap();
        let black = exposure_weight_map(&flat(2, 2, 0xff00_0000), weights).unwrap();
        let white = exposure_weight_map(&flat(2, 2, 0xffff_ffff), weights).unwrap();
        assert!(
            (faint[0] - black[0]).abs() < (white[0] - black[0]).abs() * 0.1 + 0.01,
            "alpha-1 weight {} black {} white {}",
            faint[0],
            black[0],
            white[0]
        );
        let report = stack_report(&[flat(2, 2, 0x01ff_ffff), flat(2, 2, 0xff00_0000)]).unwrap();
        assert!(report.max_range < 0.05, "stack range {}", report.max_range);
    }

    #[test]
    fn proof28_merge_hdr_alpha1_radiance_dark() {
        let hdr = merge_hdr(&[flat(2, 2, 0x01ff_ffff)], &[1.0], 2.2).unwrap();
        assert!(
            hdr.radiance.iter().all(|&v| v < 0.05),
            "alpha-1 radiance {:?}",
            hdr.radiance[0]
        );
    }

    // --- leap23 CAM16 alpha consistency ---

    #[test]
    fn proof28_cam16_semi_consistent_guard() {
        // Guard: CAM16 report premultiplies exactly once,
        // adaptation preserves semi colour at same viewing.
        let viewing = Cam16Viewing::srgb_average();
        let faint = cam16_from_argb(0x01ff_ffff, &viewing).unwrap();
        let opaque = cam16_from_argb(0xffff_ffff, &viewing).unwrap();
        assert!(
            faint.j < opaque.j * 0.2,
            "alpha-1 J {} vs {}",
            faint.j,
            opaque.j
        );
        let adapted = appearance_adapt_argb(0x80ff_0000, &viewing, &viewing).unwrap();
        assert_eq!(chan(adapted, 24), 0x80);
        assert!(chan(adapted, 16) >= 245, "adapted {:#010x}", adapted);
    }
}
