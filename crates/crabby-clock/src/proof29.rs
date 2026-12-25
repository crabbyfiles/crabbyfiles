//! Proof/depth round 29: hostile and false-ready corpus
//! beyond rounds 1-28, starting from proof28's recorded
//! candidates (entrance length and Joukowsky pressure
//! subnormal intermediates) plus the adjacent plain
//! forms in leap23 those candidates exposed: products
//! that land subnormal (or underflow, or overflow)
//! although a later factor restores a representable
//! result, and composite verbs that route through an
//! intermediate (mean velocity, dynamic pressure,
//! Stokes velocity) which under/overflows although the
//! composite itself is representable. Checked and not
//! seeded: angular velocity, velocity head and dynamic
//! pressure at subnormal scales (the subnormal value is
//! the final result and the plain form already rounds
//! it correctly for the probed mantissas), pipe area
//! (true area underflows with the formed product), and
//! the sequential diffusion/membrane lag times (a
//! subnormal intermediate there bounds the final
//! magnitude, so no precision is restored later).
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

    // ---- leap23 plain forms: an intermediate landed in
    // ---- the subnormal range (or under/overflowed)
    // ---- although a later factor brings the result back.

    #[test]
    fn proof29_reynolds_number_scaled() {
        use crate::leap23::reynolds_number23;
        // rho * v landed deep subnormal although D / mu
        // restores range; pre-fix error ~8e-5 relative.
        close_rel(
            reynolds_number23(1.0e-20, 1.0e6, 1.234_567_89e-300, f64::MIN_POSITIVE).unwrap(),
            5.548_435_550_936_136_5e-7,
            1.0e-12,
        );
        // Guard: water-like values give Re = 1e5.
        close_rel(
            reynolds_number23(1.0, 0.1, 1_000.0, 1.0e-3).unwrap(),
            1.0e5,
            1.0e-12,
        );
    }

    #[test]
    fn proof29_reynolds_kinematic_scaled() {
        use crate::leap23::reynolds_kinematic23;
        close_rel(
            reynolds_kinematic23(1.234_567_89e-300, 1.0e-20, f64::MIN_POSITIVE).unwrap(),
            5.548_435_550_936_136_4e-13,
            1.0e-12,
        );
    }

    #[test]
    fn proof29_pipe_transit_time_direct() {
        use crate::leap23::pipe_transit_time23;
        // The mean velocity underflowed to a false zero
        // (and a refusal) although L * pi D^2 / (4 Q) is
        // a tame 9.7e11 s.
        close_rel(
            pipe_transit_time23(1.234_567_89e-320, 1.0e-320, 1.0e6).unwrap(),
            969_718_384_550.505_6,
            1.0e-12,
        );
        // Guard: 10 m at Q = pi/4 m^3/s in a 1 m pipe is
        // 10 s; zero flow still refuses.
        close_rel(
            pipe_transit_time23(10.0, std::f64::consts::PI / 4.0, 1.0).unwrap(),
            10.0,
            1.0e-12,
        );
        assert_eq!(pipe_transit_time23(10.0, 0.0, 1.0), None);
    }

    #[test]
    fn proof29_entrance_length_scaled() {
        use crate::leap23::entrance_length_laminar23;
        // 0.05 * Re landed subnormal although D restores
        // range (proof28 candidate).
        close_rel(
            entrance_length_laminar23(1.234_567_89e-312, 1.0e6).unwrap(),
            6.172_839_450_003_656_3e-308,
            1.0e-12,
        );
        // Guard: 0.05 * 1000 * 0.1 = 5 m.
        close_rel(
            entrance_length_laminar23(1_000.0, 0.1).unwrap(),
            5.0,
            1.0e-12,
        );
    }

    #[test]
    fn proof29_manning_velocity_scaled() {
        use crate::leap23::manning_velocity23;
        // R^(2/3) * sqrt(S) landed deep subnormal
        // although 1/n restores range.
        close_rel(
            manning_velocity23(f64::MIN_POSITIVE, 1.0e-300, 1.0e-240).unwrap(),
            4.494_232_837_155_904_3e-13,
            1.0e-12,
        );
    }

    #[test]
    fn proof29_v_notch_weir_scaled() {
        use crate::leap23::v_notch_weir_flow23;
        // tan(theta/2) itself landed on the subnormal
        // grid for a near-MIN_POSITIVE notch angle, and
        // the formed product went deeper still, although
        // H^2.5 restores range; pre-fix error ~2e-4.
        close_rel(
            v_notch_weir_flow23(2.345_678_9e-11, 2.345_678_9e-308, 1.0e6).unwrap(),
            1.134_118_821_779_767_7e-305,
            1.0e-12,
        );
        // Guard: 90-degree notch, Cd = 0.58, H = 0.2 m.
        close_rel(
            v_notch_weir_flow23(0.58, 90.0, 0.2).unwrap(),
            0.024_506_260_531_418_852,
            1.0e-9,
        );
    }

    #[test]
    fn proof29_joukowsky_pressure_scaled() {
        use crate::leap23::joukowsky_pressure_rise23;
        // rho * a landed subnormal although delta_v
        // restores range (proof28 candidate).
        close_rel(
            joukowsky_pressure_rise23(1.234_567_89e-300, 1.0e-14, 1.0e6).unwrap(),
            1.234_567_89e-308,
            1.0e-12,
        );
        // Guard: 1000 * 1200 * 1 = 1.2 MPa.
        close_rel(
            joukowsky_pressure_rise23(1_000.0, 1_200.0, 1.0).unwrap(),
            1.2e6,
            1.0e-12,
        );
    }

    #[test]
    fn proof29_capillary_rise_scaled() {
        use crate::leap23::capillary_rise23;
        // The formed denominator rho g r landed deep
        // subnormal although the equally tiny numerator
        // makes the rise representable.
        close_rel(
            capillary_rise23(1.234_567_89e-320, 0.0, 1.234_567_89e-200, 1.0e-115).unwrap(),
            2.039_601_186_452_348e-6,
            1.0e-12,
        );
    }

    #[test]
    fn proof29_terminal_velocity_scaled() {
        use crate::leap23::terminal_velocity_sphere23;
        // The formed denominator 3 Cd rho_f underflowed
        // to zero (false inf/None) although the root of
        // the ratio is representable. The density gap is
        // 12345 subnormal ulps above MIN_POSITIVE.
        let fluid = f64::MIN_POSITIVE;
        let particle = fluid + 12_345.0 * f64::from_bits(1);
        close_rel(
            terminal_velocity_sphere23(1.0, particle, fluid, f64::MIN_POSITIVE).unwrap(),
            4.013_498_918_243_705_5e148,
            1.0e-12,
        );
    }

    #[test]
    fn proof29_cavitation_number_direct() {
        use crate::leap23::cavitation_number23;
        // The dynamic pressure underflowed to a false
        // zero denominator although 2 dp / (rho v^2) is
        // representable.
        close_rel(
            cavitation_number23(1.234_567_89e-320, 0.0, f64::MIN_POSITIVE, 1.0e-10).unwrap(),
            110_977_893.541_530_64,
            1.0e-12,
        );
        // Guard: dp = 500 Pa over rho v^2 / 2 = 500 Pa.
        close_rel(
            cavitation_number23(1_500.0, 1_000.0, 1_000.0, 1.0).unwrap(),
            1.0,
            1.0e-12,
        );
    }

    #[test]
    fn proof29_peclet_number_scaled() {
        use crate::leap23::peclet_number23;
        close_rel(
            peclet_number23(1.234_567_89e-300, 1.0e-20, f64::MIN_POSITIVE).unwrap(),
            5.548_435_550_936_136_4e-13,
            1.0e-12,
        );
    }

    #[test]
    fn proof29_diffusion_rms_scaled() {
        use crate::leap23::diffusion_rms_displacement23;
        // 2 d D t landed deep subnormal although its
        // root is normal.
        close_rel(
            diffusion_rms_displacement23(1.234_567_89e-300, 1.0e-20, 3).unwrap(),
            2.721_655_257_375_555_2e-160,
            1.0e-12,
        );
    }

    #[test]
    fn proof29_stokes_einstein_scaled() {
        use crate::leap23::stokes_einstein_diffusivity23;
        // k_B T and 6 pi mu r both underflowed (0/0
        // refusal) although the diffusivity is
        // representable.
        close_rel(
            stokes_einstein_diffusivity23(f64::MIN_POSITIVE, f64::MIN_POSITIVE, f64::MIN_POSITIVE)
                .unwrap(),
            3.291_832_496_327_463_1e283,
            1.0e-12,
        );
    }

    #[test]
    fn proof29_hydrodynamic_radius_scaled() {
        use crate::leap23::hydrodynamic_radius23;
        close_rel(
            hydrodynamic_radius23(f64::MIN_POSITIVE, f64::MIN_POSITIVE, f64::MIN_POSITIVE).unwrap(),
            3.291_832_496_327_463_1e283,
            1.0e-12,
        );
    }

    #[test]
    fn proof29_rotational_diffusivity_scaled() {
        use crate::leap23::rotational_diffusivity23;
        // k_B T underflowed to a false zero although
        // mu r^3 restores range.
        close_rel(
            rotational_diffusivity23(f64::MIN_POSITIVE, f64::MIN_POSITIVE, 1.0e-100).unwrap(),
            5.493_427_825_622_055_5e275,
            1.0e-12,
        );
    }

    #[test]
    fn proof29_membrane_permeability_scaled() {
        use crate::leap23::membrane_permeability23;
        close_rel(
            membrane_permeability23(1.234_567_89e-300, 1.0e-20, f64::MIN_POSITIVE).unwrap(),
            5.548_435_550_936_136_4e-13,
            1.0e-12,
        );
    }

    #[test]
    fn proof29_osmotic_pressure_scaled() {
        use crate::leap23::osmotic_pressure23;
        // c * R landed subnormal although T restores
        // range.
        close_rel(
            osmotic_pressure23(1.234_567_89e-314, 1.0e6).unwrap(),
            1.026_476_857_110_663_7e-307,
            1.0e-12,
        );
        // Guard: 1 mol/m^3 at 300 K is about 2494 Pa.
        close_rel(
            osmotic_pressure23(1.0, 300.0).unwrap(),
            2_494.338_785_445_972,
            1.0e-12,
        );
    }

    #[test]
    fn proof29_dialysis_half_time_scaled() {
        use crate::leap23::dialysis_half_time23;
        // P * A underflowed to a false zero denominator
        // although ln2 V / (P A) is representable.
        close_rel(
            dialysis_half_time23(f64::MIN_POSITIVE, f64::MIN_POSITIVE, f64::MIN_POSITIVE).unwrap(),
            3.115_164_819_854_459_4e307,
            1.0e-12,
        );
    }

    #[test]
    fn proof29_stokes_settling_scaled() {
        use crate::leap23::stokes_settling_velocity23;
        // The sequential form overflowed at the density
        // gap although the final radius factor brings
        // the velocity back into range.
        close_rel(
            stokes_settling_velocity23(3.0e-4, 1.0e7, 1.0, f64::MIN_POSITIVE).unwrap(),
            8.814_672_809_031_393_9e307,
            1.0e-12,
        );
        // Guard: buoyant particle rises (negative).
        assert!(stokes_settling_velocity23(1.0e-5, 500.0, 1_000.0, 1.0e-3).unwrap() < 0.0);
    }

    #[test]
    fn proof29_settling_time_direct() {
        use crate::leap23::settling_time23;
        // Routed through the Stokes velocity, which
        // overflowed in its sequential form, although
        // the settling time itself is representable.
        close_rel(
            settling_time23(1.0e9, 3.0e-4, 1.0e7, 1.0, f64::MIN_POSITIVE).unwrap(),
            1.134_472_057_743_781e-299,
            1.0e-12,
        );
        // Guard: neutrally buoyant still refuses.
        assert_eq!(settling_time23(1.0, 1.0e-5, 1_000.0, 1_000.0, 1.0e-3), None);
    }

    #[test]
    fn proof29_centrifuge_rcf_scaled() {
        use crate::leap23::centrifuge_rcf23;
        // 1.118e-5 * r landed subnormal although rpm^2
        // restores range.
        close_rel(
            centrifuge_rcf23(2.345_678_9e-308, 1.0e7).unwrap(),
            2.622_469_010_199_999_6e-299,
            1.0e-12,
        );
        // Guard: 10 cm at 1000 rpm is about 111.8 g.
        close_rel(centrifuge_rcf23(10.0, 1_000.0).unwrap(), 111.8, 1.0e-12);
    }

    #[test]
    fn proof29_sedimentation_coefficient_scaled() {
        use crate::leap23::sedimentation_coefficient_svedberg23;
        // omega^2 underflowed to a false zero denominator
        // although the coefficient is representable.
        close_rel(
            sedimentation_coefficient_svedberg23(1.234_567_89e-320, f64::MIN_POSITIVE, 1.0e3)
                .unwrap(),
            2.493_802_466_763_632_4e305,
            1.0e-12,
        );
    }

    #[test]
    fn proof29_electrophoretic_mobility_scaled() {
        use crate::leap23::electrophoretic_mobility23;
        // epsilon * zeta landed deep subnormal although
        // 1/mu restores range.
        close_rel(
            electrophoretic_mobility23(f64::MIN_POSITIVE, 1.234_567_89e-10, f64::MIN_POSITIVE)
                .unwrap(),
            1.234_567_89e-10,
            1.0e-12,
        );
    }

    #[test]
    fn proof29_electrophoresis_time_scaled() {
        use crate::leap23::electrophoresis_time23;
        // mu * E landed deep subnormal although the
        // equally tiny distance makes the time tame.
        close_rel(
            electrophoresis_time23(1.0e-320, 1.234_567_89e-300, 1.0e-20).unwrap(),
            0.809_990_989_788_891_3,
            1.0e-12,
        );
    }

    #[test]
    fn proof29_column_void_volume_scaled() {
        use crate::leap23::column_void_volume23;
        // pi r^2 landed deep subnormal although the
        // column length restores range.
        close_rel(
            column_void_volume23(1.234_567_89e-158, 1.0e6, 1.0).unwrap(),
            4.788_283_183_070_890_7e-310,
            1.0e-12,
        );
    }

    #[test]
    fn proof29_mean_free_path_scaled() {
        use crate::leap23::mean_free_path23;
        // k_B T underflowed to a false zero although
        // d^2 p restores range.
        close_rel(
            mean_free_path23(f64::MIN_POSITIVE, 1.0e-160, 1.0e12).unwrap(),
            6.914_532_839_227_839_2e-24,
            1.0e-12,
        );
    }
}
