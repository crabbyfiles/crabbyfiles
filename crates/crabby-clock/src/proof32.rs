//! Proof/depth round 32: hostile and false-ready corpus
//! beyond rounds 1-31, from proof31's recorded candidates
//! (ocean group/phase speed at extreme period, epidemic
//! summary accuracy, remaining astro/geophysical composites
//! at positive-cap edges) plus the adjacent plain forms a
//! fresh audit of leap23 exposed: sequential products that
//! overflow or land deep subnormal although a later factor
//! restores a representable result, exponentials that land
//! subnormal although a prefactor restores range,
//! cancellation in a formed difference (chain product C,
//! epidemic attack rate, zero-order and activation free
//! energy, Hill log-odds), a bisection whose residual
//! cancels near the root (branching extinction near
//! R = 1), a trigonometric factor formed on a coarse grid
//! near its zero (capillary rise near 90 degrees), a
//! correlation fabricating a factor outside its regime
//! (Haaland below the transition band, as Swamee-Jain and
//! Colebrook already refuse), and a drift formula reading
//! NaN at zero generations for a small effective
//! population. Checked and not seeded: chirp mass at
//! subnormal and cap masses (powf error about 4e-14
//! relative, inside tolerance), Eddington accretion and
//! Salpeter time (single correctly-rounded products at
//! their positive caps), ocean kh formation itself (the
//! caps bound kh away from the subnormal grid; the
//! failure was phase/group routing through an overflowing
//! wavenumber), epidemic RK4 accuracy at the dt bound
//! (the step count is the caller's; the summary defect
//! was the attack-rate cancellation), coalescent harmonic
//! sum at the sample cap (naive-sum error about 5e-14
//! relative), and main.rs forged-field draw paths and
//! GTFS multi-row frequency expansion (still candidates;
//! the latter is new pub API, a chief call).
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

    // ---- Epidemic / branching / drift summaries.

    #[test]
    fn proof32_branching_extinction_near_one() {
        use crate::leap23::branching_extinction_probability23;
        // exp(R(q-1)) - q cancelled near q = 1: the
        // bisection sign was rounding noise and q read
        // about 1 - 1.05e-8 for both of these, although
        // 1 - q is about 2(R - 1).
        close_rel(
            branching_extinction_probability23(1.000_000_000_1).unwrap(),
            0.999_999_999_799_999_98,
            1.0e-12,
        );
        close_rel(
            branching_extinction_probability23(1.000_000_000_001).unwrap(),
            0.999_999_999_997_999_82,
            1.0e-12,
        );
        // Guards: subcritical is certain extinction, and
        // R = 2 gives q about 0.2032.
        assert_eq!(branching_extinction_probability23(0.5), Some(1.0));
        close_rel(
            branching_extinction_probability23(2.0).unwrap(),
            0.203_187_869_979_979_9,
            1.0e-12,
        );
    }

    #[test]
    fn proof32_epidemic_attack_rate_tiny_initial() {
        use crate::leap23::{simulate_seir23, simulate_sir23};
        // s = 1 - i0 rounded to exactly 1, so the final
        // attack rate 1 - s read a false zero although
        // every initially infected case is counted.
        let sir = simulate_sir23(0.0, 1.0, f64::MIN_POSITIVE, 1.0, 10).unwrap();
        close_rel(sir.final_attack_rate, f64::MIN_POSITIVE, 1.0e-12);
        close_rel(sir.peak_infected_fraction, f64::MIN_POSITIVE, 1.0e-12);
        let seir = simulate_seir23(0.0, 1.0, 1.0, f64::MIN_POSITIVE, 1.0, 10).unwrap();
        close_rel(seir.final_attack_rate, f64::MIN_POSITIVE, 1.0e-12);
        // Guard: an ordinary epidemic still attacks most
        // of the population at R0 = 3.
        let big = simulate_sir23(0.3, 0.1, 0.001, 200.0, 2_000).unwrap();
        assert!(big.final_attack_rate > 0.9 && big.final_attack_rate < 0.95);
        assert!(big.peak_infected_fraction > 0.2);
    }

    #[test]
    fn proof32_heterozygosity_small_population() {
        use crate::leap23::heterozygosity_after_drift23;
        // ln_1p(-1/(2Ne)) is NaN for Ne < 0.5, so even
        // zero generations (heterozygosity unchanged)
        // read as a refusal.
        assert_eq!(heterozygosity_after_drift23(0.5, 0.25, 0.0), Some(0.5));
        // A negative retention factor is not a
        // heterozygosity at any positive time.
        assert_eq!(heterozygosity_after_drift23(0.5, 0.25, 1.0), None);
        // Guards: Ne = 0.5 loses everything in one
        // generation, and ordinary drift decays.
        assert_eq!(heterozygosity_after_drift23(0.5, 0.5, 1.0), Some(0.0));
        close_rel(
            heterozygosity_after_drift23(0.5, 100.0, 100.0).unwrap(),
            0.5 * (0.995_f64).powi(100),
            1.0e-12,
        );
    }

    // ---- Astro / geophysical composites at cap edges.

    #[test]
    fn proof32_gw_inspiral_time_intermediate_overflow() {
        use crate::leap23::gw_inspiral_time_from_separation23;
        // coeff / m1 overflowed for a minimum-positive
        // mass although the separation and second mass
        // bring the inspiral time back to about 7e8 s;
        // pre-fix a refusal.
        close_rel(
            gw_inspiral_time_from_separation23(f64::MIN_POSITIVE, 1.0e45, 1.0e-70).unwrap(),
            714_943_877.328_761_4,
            1.0e-12,
        );
        // Guard: equal solar masses at 1e9 m.
        close_rel(
            gw_inspiral_time_from_separation23(1.989e30, 1.989e30, 1.0e9).unwrap(),
            1.010_839_112_220_566_6e16,
            1.0e-12,
        );
    }

    #[test]
    fn proof32_alfven_speed_subnormal_field() {
        use crate::leap23::alfven_speed23;
        // B / sqrt(mu0) landed deep subnormal although
        // dividing by sqrt(rho) restores range; pre-fix
        // error about 3.7e-8 relative.
        close_rel(
            alfven_speed23(1.234_567_89e-320, f64::MIN_POSITIVE).unwrap(),
            7.383_695_276_959_216e-164,
            1.0e-12,
        );
        // Guard: ordinary values; zero field is zero.
        close_rel(
            alfven_speed23(1.0e-9, 1.0e-20).unwrap(),
            8_920.620_578_335_771,
            1.0e-12,
        );
        assert_eq!(alfven_speed23(0.0, 1.0e-20), Some(0.0));
    }

    #[test]
    fn proof32_potential_temperature_exp_overflow() {
        use crate::leap23::potential_temperature23;
        // exp(720) overflowed although the
        // minimum-positive temperature brings theta back
        // to about 1.1e5 K; pre-fix a refusal.
        close_rel(
            potential_temperature23(f64::MIN_POSITIVE, 1.0, std::f64::consts::E, 720.0, 1.0)
                .unwrap(),
            109_489.230_054_616_64,
            1.0e-12,
        );
        // Guard: ordinary dry-air values.
        close_rel(
            potential_temperature23(300.0, 50_000.0, 100_000.0, 287.0, 1_004.0).unwrap(),
            365.740_166_162_297_7,
            1.0e-12,
        );
    }

    #[test]
    fn proof32_ocean_phase_group_extreme_period() {
        use crate::leap23::{ocean_group_speed23, ocean_phase_speed23, ocean_wavenumber23};
        // The wavenumber itself overflows at this period
        // (an honest refusal there), but the deep-water
        // phase and group speeds gT/(2 pi) and half of it
        // are representable; routing through the formed
        // wavenumber refused both.
        assert_eq!(ocean_wavenumber23(1.0e-160, 1.0e6), None);
        close_rel(
            ocean_phase_speed23(1.0e-160, 1.0e6).unwrap(),
            1.560_776_822_672_135_3e-160,
            1.0e-12,
        );
        close_rel(
            ocean_group_speed23(1.0e-160, 1.0e6).unwrap(),
            7.803_884_113_360_677e-161,
            1.0e-12,
        );
        // Guards: ordinary period/depth.
        close_rel(
            ocean_phase_speed23(10.0, 100.0).unwrap(),
            15.597_874_599_871_8,
            1.0e-12,
        );
        close_rel(
            ocean_group_speed23(10.0, 100.0).unwrap(),
            7.838_778_489_844_94,
            1.0e-12,
        );
    }

    // ---- Fluid / diffusion sequential forms.

    #[test]
    fn proof32_vortex_shedding_subnormal_velocity() {
        use crate::leap23::vortex_shedding_freq23;
        // St * v landed deep subnormal although dividing
        // by the minimum-positive diameter restores
        // range; pre-fix error about 1.6e-3 relative.
        close_rel(
            vortex_shedding_freq23(0.123_456_789, 1.234_567_89e-320, f64::MIN_POSITIVE).unwrap(),
            6.850_487_193_310_606e-14,
            1.0e-12,
        );
        // Guard: ordinary values.
        close_rel(
            vortex_shedding_freq23(0.2, 10.0, 0.05).unwrap(),
            40.0,
            1.0e-12,
        );
    }

    #[test]
    fn proof32_capillary_rise_near_ninety_degrees() {
        use crate::leap23::capillary_rise23;
        // cos of the formed radian angle is about
        // 6.1e-17 at exactly 90 degrees and rounds on a
        // grid far coarser than the cosine just below
        // it; pre-fix a false nonzero rise at 90 and
        // about 1e-3 relative error a nanodegree below.
        assert_eq!(capillary_rise23(0.0728, 90.0, 1_000.0, 0.001), Some(0.0));
        close_rel(
            capillary_rise23(0.0728, 89.999_999_999_999, 1_000.0, 0.001).unwrap(),
            2.577_723_355_329_807e-16,
            1.0e-12,
        );
        // Guards: wetting and non-wetting extremes.
        close_rel(
            capillary_rise23(0.0728, 30.0, 1_000.0, 0.001).unwrap(),
            0.012_857_938_112_506_746,
            1.0e-12,
        );
        close_rel(
            capillary_rise23(0.0728, 180.0, 1_000.0, 0.001).unwrap(),
            -0.014_847_068_060_958_637,
            1.0e-12,
        );
    }

    #[test]
    fn proof32_diffusion_times_sequential_overflow() {
        use crate::leap23::{diffusion_time23, membrane_lag_time23, time_to_rms_displacement23};
        // L / D overflowed although L^2/(2D) is just
        // inside f64 range; pre-fix refusals.
        close_rel(
            diffusion_time23(1.0e9, 3.333_333_333_333_333_5e-291).unwrap(),
            1.5e308,
            1.0e-12,
        );
        close_rel(
            time_to_rms_displacement23(1.0e9, 1.666_666_666_666_666_7e-291, 3).unwrap(),
            1.0e308,
            1.0e-12,
        );
        close_rel(
            membrane_lag_time23(1_000.0, 1.111_111_111_111_111_2e-303).unwrap(),
            1.5e308,
            1.0e-12,
        );
        // Guard: ordinary values.
        close_rel(diffusion_time23(0.001, 1.0e-9).unwrap(), 500.0, 1.0e-12);
    }

    #[test]
    fn proof32_pelleting_time_sequential_overflow() {
        use crate::leap23::pelleting_time23;
        // ln(r2/r1) / s overflowed although the 1e-13
        // Svedberg factor and omega^2 restore range;
        // pre-fix a refusal.
        close_rel(
            pelleting_time23(f64::MIN_POSITIVE, 1.0e7, 1.0, 1.000_000_000_001).unwrap(),
            4.494_632_377_069_941_5e294,
            1.0e-12,
        );
        // Guard: ordinary values.
        close_rel(
            pelleting_time23(10.0, 1_000.0, 0.05, 0.1).unwrap(),
            693_147.180_559_945_3,
            1.0e-12,
        );
    }

    #[test]
    fn proof32_haaland_laminar_refusal() {
        use crate::leap23::friction_factor_haaland23;
        // Haaland is a turbulent correlation: at Re = 10
        // it fabricated about 11.9 where the laminar
        // factor is 6.4, and near Re = 6.9 its inner
        // term crosses 1 and the factor explodes on
        // rounding noise. Swamee-Jain and Colebrook
        // already refuse below the transition band.
        assert_eq!(friction_factor_haaland23(10.0, 0.0), None);
        assert_eq!(friction_factor_haaland23(6.9 / (1.0 + 1.0e-12), 0.0), None);
        assert_eq!(friction_factor_haaland23(2_299.0, 0.001), None);
        // Guard: turbulent values unchanged.
        close_rel(
            friction_factor_haaland23(1.0e5, 0.0).unwrap(),
            0.017_824_939_200_764_65,
            1.0e-12,
        );
    }

    // ---- Kinetics: exponentials and cancellation.

    #[test]
    fn proof32_consecutive_chain_exp_subnormal() {
        use crate::leap23::consecutive_chain23;
        // exp(-730) landed deep subnormal although the
        // initial concentration restores A to normal
        // range; pre-fix error about 1.8e-7 relative.
        let chain = consecutive_chain23(1.0e15, 730.0, 1.0, 1.0).unwrap();
        close_rel(chain.a, 9.226_313_569_122_114e-303, 1.0e-12);
        close_rel(chain.b, 368_384_076_893_213.85, 1.0e-12);
        // Guard: equal rates at t = 1/k.
        let guard = consecutive_chain23(1.0, 1.0, 1.0, 1.0).unwrap();
        close_rel(guard.a, 0.367_879_441_171_442_33, 1.0e-12);
        close_rel(guard.b, 0.367_879_441_171_442_33, 1.0e-12);
        close_rel(guard.c, 0.264_241_117_657_115_36, 1.0e-12);
    }

    #[test]
    fn proof32_consecutive_chain_product_cancellation() {
        use crate::leap23::consecutive_chain23;
        // C = A0 - A - B cancelled: at equal rates and
        // t = 1e-9 the true C is about 5e-19, far below
        // the f64 spacing at A0 = 1, and read a false 0.
        let chain = consecutive_chain23(1.0, 1.0, 1.0, 1.0e-9).unwrap();
        close_rel(chain.c, 4.999_999_996_666_667e-19, 1.0e-12);
        // Slow first step, fast second: C is about
        // 1e-12 against A near 1; pre-fix error about
        // 2.2e-5 relative.
        let chain = consecutive_chain23(1.0, 1.0e-12, 1.0e12, 1.0).unwrap();
        close_rel(chain.c, 9.999_999_999_985e-13, 1.0e-12);
    }

    #[test]
    fn proof32_hill_coefficient_tiny_response_step() {
        use crate::leap23::hill_coefficient23;
        // The formed odds f/(1-f) rounded the one-ulp
        // response step away entirely; pre-fix n = 0.
        close_rel(
            hill_coefficient23(
                0.123_456_789,
                1.0,
                0.123_456_789_000_000_01,
                std::f64::consts::E,
            )
            .unwrap(),
            1.282_424_880_548_517e-16,
            1.0e-12,
        );
        // Guard: ordinary two-point estimate.
        close_rel(
            hill_coefficient23(0.1, 1.0, 0.9, 100.0).unwrap(),
            0.954_242_509_439_324_9,
            1.0e-12,
        );
    }

    #[test]
    fn proof32_zero_order_and_activation_cancellation() {
        use crate::leap23::{activation_delta_g23, zero_order_conc23};
        // The formed product rounded onto the initial
        // value, so a small positive remainder read as
        // exactly zero in both verbs.
        close_rel(
            zero_order_conc23(
                0.069_999_999_999_999_99,
                0.099_999_999_999_999_98,
                0.700_000_000_000_000_1,
            )
            .unwrap(),
            1.665_334_536_937_736_3e-18,
            1.0e-12,
        );
        close_rel(
            activation_delta_g23(
                9_999_999.999_999_996,
                9_999.999_999_999_998,
                999.999_999_999_999_8,
            )
            .unwrap(),
            3.674_358_595_162_626e-10,
            1.0e-12,
        );
        // Guards: ordinary values, and depletion floors
        // at zero.
        close_rel(zero_order_conc23(10.0, 2.0, 3.0).unwrap(), 4.0, 1.0e-12);
        assert_eq!(zero_order_conc23(1.0, 2.0, 3.0), Some(0.0));
        close_rel(
            activation_delta_g23(50_000.0, 100.0, 300.0).unwrap(),
            20_000.0,
            1.0e-12,
        );
    }

    // ---- Population logistic forms.

    #[test]
    fn proof32_gompertz_population_exp_subnormal() {
        use crate::leap23::gompertz_population23;
        // The outer exp(-730) landed deep subnormal
        // although the carrying capacity restores range;
        // pre-fix error about 1.8e-7 relative.
        close_rel(
            gompertz_population23(1.0e18, 730.0, 0.0, 1.0).unwrap(),
            9.226_313_569_122_114e-300,
            1.0e-12,
        );
        // Guard: ordinary values.
        close_rel(
            gompertz_population23(1_000.0, 2.0, 0.1, 10.0).unwrap(),
            479.141_708_788_015_3,
            1.0e-12,
        );
    }

    #[test]
    fn proof32_logistic_population_exp_subnormal() {
        use crate::leap23::logistic_population23;
        // exp(-log_q) landed deep subnormal at
        // log_q = 730 although the carrying capacity
        // restores range; pre-fix error about 1.8e-7
        // relative.
        close_rel(
            logistic_population23(1.0e18, f64::MIN_POSITIVE, 19.842_950_206_156_956, 1.0).unwrap(),
            9.226_313_569_122_372e-300,
            1.0e-12,
        );
        // Guard: ordinary values.
        close_rel(
            logistic_population23(1_000.0, 10.0, 0.1, 10.0).unwrap(),
            26.723_630_989_395_225,
            1.0e-12,
        );
    }
}
