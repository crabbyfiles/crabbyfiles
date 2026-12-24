//! Proof/depth round 28: hostile and false-ready corpus
//! beyond rounds 1-27, starting from proof27's recorded
//! candidates (leap22b remaining plain forms: axial/pipe
//! modes, radar duty/avg power at subnormal scales) plus
//! the adjacent plain-product, sqrt-of-quotient and
//! cancellation forms in leap22b/leap23 those candidates
//! exposed. Axial modes and radar duty/avg power were
//! checked and not seeded: axial numerator is a small
//! integer times a subnormal-grid speed (exact), the
//! pipe effective-length sum cannot be poisoned because
//! length/speed must be at least MIN_POSITIVE, and duty
//! / avg power are single correctly-rounded products
//! whose underflow is the true result's. String tension likewise: mu * wave_speed is formed
//! first and stays normal, so the square never lands
//! subnormal on its own. Velocity from
//! Doppler, second-order settling and first-order
//! bandwidth were likewise checked: the subnormal
//! intermediate is either exact (integer light speed
//! times a grid multiple) or bounded by the finite
//! result's own magnitude, so no precision is lost.
//!
//! Tests only; fixes live with the code. Each test was
//! seeded and reproduced failing before its fix (guards
//! that already passed are marked as such).

#[cfg(test)]
mod tests {
    fn close_rel(actual: f64, expected: f64, rel: f64) {
        assert!(
            actual.is_finite() && (actual - expected).abs() <= rel * expected.abs(),
            "expected {expected}, got {actual}"
        );
    }

    // ---- leap22b plain forms: an intermediate landed in
    // ---- the subnormal range (or underflowed) although
    // ---- a later factor brings the result back.

    #[test]
    fn proof28_lidar_tof_scaled() {
        use crate::leap22b::lidar_tof_ns22;
        // Two-way seconds for a subnormal range underflow
        // to 0 before the *1e9 to nanoseconds; the true
        // time of flight is about 2e-319 ns, not 0.
        close_rel(
            lidar_tof_ns22(3.0e-320).unwrap(),
            2.001_362_290_140_100_2e-319,
            1.0e-4,
        );
        // Guard: about 6.67 ns per metre.
        close_rel(lidar_tof_ns22(1.0).unwrap(), 6.671_281_9, 1.0e-6);
    }

    #[test]
    fn proof28_fmcw_beat_scaled() {
        use crate::leap22b::fmcw_beat_hz22;
        // 2 R B with subnormal R landed on the subnormal
        // grid although dividing by c T (T = MIN_POSITIVE)
        // brings the beat back to normal range.
        close_rel(
            fmcw_beat_hz22(1.0e-320, 1.234_567_89, f64::MIN_POSITIVE).unwrap(),
            3.701_476_560_305_431_56e-21,
            1.0e-12,
        );
    }

    // ---- leap22b cancellation: 1 - zeta^2 (and kin)
    // ---- formed directly loses the small difference
    // ---- when zeta is within 1e-12 of the boundary;
    // ---- the factored (1 - zeta)(1 + zeta) form does
    // ---- not. Pre-fix relative error is ~2.5e-13.

    #[test]
    fn proof28_damped_freq_factored() {
        use crate::leap22b::damped_freq_rad_s22;
        close_rel(
            damped_freq_rad_s22(0.999_999_999_999, 1.0e6).unwrap(),
            1.414_197_919_867_921_82,
            1.0e-14,
        );
        // Guard: zeta = 0.5, wn = 10.
        close_rel(
            damped_freq_rad_s22(0.5, 10.0).unwrap(),
            8.660_254_037_844_387,
            1.0e-14,
        );
    }

    #[test]
    fn proof28_natural_freq_factored() {
        use crate::leap22b::natural_freq_from_damped22;
        close_rel(
            natural_freq_from_damped22(0.999_999_999_999, 1.0).unwrap(),
            707_114.602_525_645_355,
            1.0e-14,
        );
    }

    #[test]
    fn proof28_log_decrement_factored() {
        use crate::leap22b::log_decrement22;
        close_rel(
            log_decrement22(0.999_999_999_999).unwrap(),
            4_442_932.081_076_825_37,
            1.0e-14,
        );
    }

    #[test]
    fn proof28_overshoot_factored() {
        use crate::leap22b::overshoot_fraction22;
        // The exponent is about -702, so the 1 - zeta^2
        // rounding is amplified ~700-fold in the result.
        close_rel(
            overshoot_fraction22(0.999_99).unwrap(),
            8.288_209_581_424_243_2e-306,
            1.0e-12,
        );
        // Guard: zeta = 0.5 overshoots about 16.3%.
        close_rel(
            overshoot_fraction22(0.5).unwrap(),
            0.163_033_534_821_580_465,
            1.0e-12,
        );
    }

    #[test]
    fn proof28_resonant_freq_factored() {
        use crate::leap22b::resonant_freq_rad_s22;
        // zeta just below 1/sqrt(2): 1 - 2 zeta^2 is
        // about 1.8e-16 and the direct form reads it
        // about 24% high, the frequency about 12% high.
        close_rel(
            resonant_freq_rad_s22(0.707_106_781_186_547_5, 1.0e6).unwrap(),
            0.013_315_491_676_371_419_1,
            1.0e-12,
        );
    }

    #[test]
    fn proof28_gain_crossover_factored() {
        use crate::leap22b::gain_crossover_first_order22;
        // K^2 - 1 with K = 1 + 1e-12 cancels; factored
        // (K - 1)(K + 1) does not.
        close_rel(
            gain_crossover_first_order22(1.0 + 1.0e-12, 1.0).unwrap(),
            1.414_276_423_181_013_86e-6,
            1.0e-14,
        );
    }

    #[test]
    fn proof28_second_order_metrics_factored() {
        use crate::leap22b::second_order_metrics22;
        let metrics = second_order_metrics22(0.999_999_999_999, 1.0e6).unwrap();
        close_rel(
            metrics.damped_freq_rad_s.unwrap(),
            1.414_197_919_867_921_82,
            1.0e-14,
        );
        close_rel(
            metrics.peak_time_secs.unwrap(),
            2.221_466_040_540_634_1,
            1.0e-14,
        );
    }

    // ---- leap23 plain forms: the same subnormal /
    // ---- overflow intermediate pattern in hydraulics,
    // ---- where several caps let a later factor restore
    // ---- normal range.

    #[test]
    fn proof28_pitot_velocity_sqrt_sides() {
        use crate::leap23::pitot_velocity23;
        // 2 dp / rho overflows although its square root
        // is representable; and underflows to a false 0
        // at subnormal dp although the root is normal.
        close_rel(
            pitot_velocity23(1.0e12, f64::MIN_POSITIVE).unwrap(),
            9.480_751_908_109_176_73e159,
            1.0e-12,
        );
        close_rel(
            pitot_velocity23(1.0e-320, 1.0e6).unwrap(),
            1.414_205_690_260_566_73e-163,
            1.0e-12,
        );
        // Guard: sqrt(2*50/1) = 10.
        close_rel(pitot_velocity23(50.0, 1.0).unwrap(), 10.0, 1.0e-12);
    }

    #[test]
    fn proof28_venturi_factored() {
        use crate::leap23::venturi_flow23;
        // Throat within 1e-12 of inlet: 1 - (A2/A1)^2
        // cancels in the direct form.
        close_rel(
            venturi_flow23(1.0, 1.0, 1.0 - 1.0e-12, 1.0, 1.0).unwrap(),
            1_000_011.061_042_828_08,
            1.0e-14,
        );
    }

    #[test]
    fn proof28_tank_head_after_scaled() {
        use crate::leap23::tank_head_after23;
        // Cd * a landed subnormal although t / A brings
        // the drop back to O(1); the grid-rounded drop
        // left the head about 1e-4 low. (An earlier seed
        // with Cd = a = A = MIN_POSITIVE was dropped:
        // the caps bound the true drop to ~1e-296 there,
        // so the tank genuinely does not drain.)
        close_rel(
            tank_head_after23(f64::MIN_POSITIVE, 1.0e-160, 1.234_567_89e-160, 4.0, 1.0e12).unwrap(),
            0.595_034_501_999_975_73,
            1.0e-12,
        );
    }

    #[test]
    fn proof28_darcy_head_loss_scaled() {
        use crate::leap23::darcy_head_loss23;
        // L / D overflows although f (subnormal) brings
        // the loss back; and v^2 underflows although
        // L / D restores it.
        close_rel(
            darcy_head_loss23(1.0e-320, 1.0e9, f64::MIN_POSITIVE, 1.0).unwrap(),
            2.291_395_534_500_891_72e-5,
            1.0e-12,
        );
        close_rel(
            darcy_head_loss23(10.0, 1.0e9, f64::MIN_POSITIVE, 1.0e-200).unwrap(),
            2.291_421_044_472_776_06e-84,
            1.0e-12,
        );
        // Guard: f (L/D) v^2/(2g) = 0.02*100*4/19.6133.
        close_rel(
            darcy_head_loss23(0.02, 100.0, 1.0, 2.0).unwrap(),
            0.407_886_485_191_171_321,
            1.0e-12,
        );
    }

    #[test]
    fn proof28_darcy_pressure_drop_scaled() {
        use crate::leap23::darcy_pressure_drop23;
        // The head loss itself overflows (refused whole)
        // although rho = MIN_POSITIVE brings the pressure
        // drop back to 5e21 Pa.
        close_rel(
            darcy_pressure_drop23(10.0, 1.0e9, f64::MIN_POSITIVE, 1.0e6, f64::MIN_POSITIVE)
                .unwrap(),
            5.0e21,
            1.0e-12,
        );
    }

    #[test]
    fn proof28_hagen_poiseuille_scaled() {
        use crate::leap23::{hagen_poiseuille_flow23, hagen_poiseuille_pressure_drop23};
        // D^4 and mu L both underflow: 0/0 read as None
        // although both directions are representable.
        close_rel(
            hagen_poiseuille_flow23(1.0e-100, 1.0e12, f64::MIN_POSITIVE, f64::MIN_POSITIVE)
                .unwrap(),
            4.957_366_643_537_471_41e225,
            1.0e-12,
        );
        close_rel(
            hagen_poiseuille_pressure_drop23(
                1.0e-100,
                1.0e12,
                f64::MIN_POSITIVE,
                f64::MIN_POSITIVE,
            )
            .unwrap(),
            2.017_200_001_342_691_22e-202,
            1.0e-12,
        );
    }

    #[test]
    fn proof28_pipe_wall_shear_scaled() {
        use crate::leap23::pipe_wall_shear23;
        // dp * D landed subnormal although dividing by
        // 4 L (L = MIN_POSITIVE) restores normal range.
        close_rel(
            pipe_wall_shear23(1.0e-320, 9.876_543_21e5, f64::MIN_POSITIVE).unwrap(),
            1.109_674_766_355_261_96e-7,
            1.0e-12,
        );
    }

    #[test]
    fn proof28_manning_flow_scaled() {
        use crate::leap23::manning_flow23;
        // The velocity itself overflows (n = MIN_POSITIVE)
        // and refused the flow whole, although a subnormal
        // area brings the discharge back to ~1.4e-8.
        close_rel(
            manning_flow23(f64::MIN_POSITIVE, 1.0e-320, 1.0e6, 10.0).unwrap(),
            1.421_185_388_079_848_57e-8,
            1.0e-12,
        );
    }

    #[test]
    fn proof28_hydraulic_radius_scaled() {
        use crate::leap23::hydraulic_radius_rect_channel23;
        // b y underflows although b + 2y is equally tiny
        // and the radius is a third of the depth.
        close_rel(
            hydraulic_radius_rect_channel23(1.0e-200, 1.0e-200).unwrap(),
            3.333_333_333_333_333_27e-201,
            1.0e-12,
        );
        // Guard: 2*1/(2+2) = 0.5.
        close_rel(
            hydraulic_radius_rect_channel23(2.0, 1.0).unwrap(),
            0.5,
            1.0e-12,
        );
    }

    #[test]
    fn proof28_chezy_velocity_sqrt_sides() {
        use crate::leap23::chezy_velocity23;
        // R S underflows although its square root, times
        // C, is representable.
        close_rel(
            chezy_velocity23(1.0e4, 1.0e-200, 1.0e-200).unwrap(),
            9.999_999_999_999_999_82e-197,
            1.0e-12,
        );
    }

    #[test]
    fn proof28_critical_depth_scaled() {
        use crate::leap23::critical_depth_rect23;
        // q^2 underflows although the cube root of
        // q^2/g is representable.
        close_rel(
            critical_depth_rect23(1.0e-200).unwrap(),
            2.168_501_739_230_679_41e-134,
            1.0e-12,
        );
        // Guard: q = sqrt(g) gives depth 1.
        close_rel(
            critical_depth_rect23(9.806_65f64.sqrt()).unwrap(),
            1.0,
            1.0e-12,
        );
    }

    #[test]
    fn proof28_rect_weir_flow_scaled() {
        use crate::leap23::rect_weir_flow23;
        // Cw L landed subnormal although H^1.5 = 1e9
        // brings the flow back to normal range.
        close_rel(
            rect_weir_flow23(1.234_567_89e-158, 1.0e-157, 1.0e6).unwrap(),
            1.234_567_889_999_999_9e-306,
            1.0e-12,
        );
    }

    #[test]
    fn proof28_pump_power_scaled() {
        use crate::leap23::pump_power23;
        // rho g Q landed subnormal although H / eta
        // brings the power back to normal range.
        close_rel(
            pump_power23(1.234_567_89e-160, 1.0e-160, 1.0e6, f64::MIN_POSITIVE).unwrap(),
            5.441_156_549_558_786_36e-6,
            1.0e-12,
        );
    }

    #[test]
    fn proof28_pump_head_scaled() {
        use crate::leap23::pump_head_from_power23;
        // rho g Q underflows to 0, reading inf/None,
        // although the head is representable.
        close_rel(
            pump_head_from_power23(1.0e-320, f64::MIN_POSITIVE, f64::MIN_POSITIVE, 1.0).unwrap(),
            2.059_613_010_813_209_98e294,
            1.0e-12,
        );
    }

    #[test]
    fn proof28_pipe_velocity_flow_scaled() {
        use crate::leap23::{flow_from_velocity23, mean_velocity_from_flow23};
        // Sequential forms still passed through the
        // subnormal grid: pi/4 * v (subnormal v) and
        // 4 Q / pi (subnormal Q) rounded to the grid
        // before the diameter factors restored range.
        close_rel(
            flow_from_velocity23(1.234_567_89e-320, 1.0e6).unwrap(),
            9.697_075_888_528_814_64e-309,
            1.0e-12,
        );
        close_rel(
            mean_velocity_from_flow23(1.0e-320, f64::MIN_POSITIVE).unwrap(),
            2.571_677_000_760_985_7e295,
            1.0e-12,
        );
    }

    #[test]
    fn proof28_washout_time_scaled() {
        use crate::leap23::washout_time23;
        // Residence time V/Q overflows although -ln(f)
        // for f = 1 - EPSILON brings the washout back.
        close_rel(
            washout_time23(1.0e15, f64::MIN_POSITIVE, 1.0 - f64::EPSILON).unwrap(),
            9.979_201_547_673_600_17e306,
            1.0e-12,
        );
    }

    #[test]
    fn proof28_torricelli_sqrt_sides() {
        use crate::leap23::torricelli_velocity23;
        // 2 g h landed subnormal although its square
        // root is a normal tiny velocity.
        close_rel(
            torricelli_velocity23(1.0e-320).unwrap(),
            4.428_665_899_423_224_21e-160,
            1.0e-12,
        );
        // Guard: sqrt(2 g * 5) about 9.9 m/s.
        close_rel(torricelli_velocity23(5.0).unwrap(), 9.902_852_6, 1.0e-6);
    }

    #[test]
    fn proof28_tank_drain_time_scaled() {
        use crate::leap23::tank_drain_time23;
        // 2 A (h0 - h1) underflows although the equally
        // tiny Cd a denominator restores the drain time.
        close_rel(
            tank_drain_time23(
                f64::MIN_POSITIVE,
                f64::MIN_POSITIVE,
                f64::MIN_POSITIVE,
                1.0e-320,
                0.0,
            )
            .unwrap(),
            2.029_587_648_175_466_2e147,
            1.0e-12,
        );
    }

    #[test]
    fn proof28_minor_loss_scaled() {
        use crate::leap23::minor_loss23;
        // The velocity head landed deep subnormal
        // although K = 1e6 brings the loss back toward
        // normal range (result is subnormal, so the
        // tolerance is the grid's, not 1e-12).
        close_rel(
            minor_loss23(1.0e6, 1.0e-160).unwrap(),
            5.098_581_064_889_641_4e-316,
            1.0e-7,
        );
    }
}
