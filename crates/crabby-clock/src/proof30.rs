//! Proof/depth round 30: hostile and false-ready corpus
//! beyond rounds 1-29, from proof29's recorded candidates:
//! the leap23 enzyme, epidemic, astro, and geophysical
//! sections not audited in round 29. The pattern is the
//! same family: an intermediate lands subnormal (or
//! under/overflows) although a later factor restores a
//! representable result, an exponential factor lands
//! subnormal (or overflows) although its prefactor
//! restores range, a composite verb routes through a
//! rounded intermediate (Coriolis parameter, evaporation
//! lifetime) although the composite is representable, and
//! one bisection whose bracket floor fabricates an answer
//! for a tiny target. Checked and not seeded: zero-order
//! concentration and activation free energy (the formed
//! product and the difference both live on the subnormal
//! grid, so an fma returns the identical f64), van't Hoff
//! reciprocal cancellation at close temperatures (already
//! accurate), epidemic doubling time and its inverse
//! (generation interval is capped below at MIN_POSITIVE,
//! so the formed product is at most shallow-subnormal),
//! Poisson event probability (the subnormal result is
//! already correctly rounded), Gutenberg-Richter return
//! period (the rate exponent is bounded at -250, never
//! subnormal), stress drop (sequential division is
//! already accurate), and the Coriolis parameter itself
//! at a subnormal latitude (correctly rounded; only its
//! composites lose the grid error).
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

    // ---- Enzyme / kinetics / epidemic plain forms.

    #[test]
    fn proof30_first_order_conc_exp_subnormal() {
        use crate::leap23::{exponential_growth23, first_order_conc23};
        // exp(-740) landed subnormal although the initial
        // concentration restores range; pre-fix error
        // ~2.6e-3 relative.
        close_rel(
            first_order_conc23(1.0e15, 740.0, 1.0).unwrap(),
            4.188_739_880_048_049e-307,
            1.0e-12,
        );
        // Same shape in exponential growth at exp(-745).
        close_rel(
            exponential_growth23(1.0e18, -745.0, 1.0).unwrap(),
            2.822_350_730_471_937e-306,
            1.0e-12,
        );
        // Guard: one half-life halves the concentration.
        close_rel(
            first_order_conc23(8.0, std::f64::consts::LN_2, 1.0).unwrap(),
            4.0,
            1.0e-12,
        );
    }

    #[test]
    fn proof30_consecutive_peak_conc_exp_subnormal() {
        use crate::leap23::consecutive_b_peak_conc23;
        // (k2-k1)/k1 overflowed to inf, so the exponent
        // read -inf and the peak concentration a false 0,
        // although B_max is MIN_POSITIVE-scale.
        close_rel(
            consecutive_b_peak_conc23(1.0e15, f64::MIN_POSITIVE, 1.0e15).unwrap(),
            2.225_073_858_507_201_4e-308,
            1.0e-12,
        );
        // Guard: equal rates peak at A0/e.
        close_rel(
            consecutive_b_peak_conc23(2.0, 0.5, 0.5).unwrap(),
            2.0 / std::f64::consts::E,
            1.0e-12,
        );
    }

    #[test]
    fn proof30_reversible_b_conc_scaled() {
        use crate::leap23::reversible_b_conc23;
        // rate * t landed deep subnormal although the
        // initial concentration restores range.
        close_rel(
            reversible_b_conc23(1.0e15, 1.234_567_89e-300, 0.0, 1.0e-20).unwrap(),
            1.234_567_89e-305,
            1.0e-12,
        );
    }

    #[test]
    fn proof30_michaelis_menten_time_scaled() {
        use crate::leap23::michaelis_menten_time23;
        // Km * ln(s0/s) landed deep subnormal although
        // dividing by a MIN_POSITIVE Vmax restores range.
        close_rel(
            michaelis_menten_time23(
                f64::MIN_POSITIVE,
                4.450_147_717_014_403e-308,
                2.225_076_083_581_059_7e-308,
                f64::MIN_POSITIVE,
            )
            .unwrap(),
            2.999_998_999_753_867e-6,
            1.0e-12,
        );
    }

    #[test]
    fn proof30_competitive_apparent_km_scaled() {
        use crate::leap23::competitive_apparent_km23;
        // km/ki landed deep subnormal although the
        // inhibitor concentration restores range.
        close_rel(
            competitive_apparent_km23(f64::MIN_POSITIVE, 1.0e15, 1.0e15).unwrap(),
            4.450_147_717_014_403e-308,
            1.0e-12,
        );
        // Guard: no inhibitor leaves Km unchanged.
        close_rel(
            competitive_apparent_km23(2.0, 0.0, 1.0).unwrap(),
            2.0,
            1.0e-12,
        );
    }

    #[test]
    fn proof30_vant_hoff_exp_subnormal() {
        use crate::leap23::vant_hoff_k23;
        // The exponential factor landed subnormal
        // although K1 = 1e300 restores range.
        close_rel(
            vant_hoff_k23(1.0e300, 1.0e7, 1.0, 0.999_385_108_090_945_2).unwrap(),
            4.188_739_879_498_382_5e-22,
            1.0e-12,
        );
        // Guard: zero enthalpy leaves K unchanged.
        close_rel(vant_hoff_k23(3.0, 0.0, 300.0, 310.0).unwrap(), 3.0, 1.0e-12);
    }

    #[test]
    fn proof30_beer_lambert_scaled() {
        use crate::leap23::beer_lambert_absorbance23;
        // epsilon * c landed deep subnormal although the
        // path length restores range.
        close_rel(
            beer_lambert_absorbance23(1.234_567_89e-300, 1.0e-20, 1.0e6).unwrap(),
            1.234_567_89e-314,
            1.0e-12,
        );
    }

    #[test]
    fn proof30_gompertz_makeham_exp_range() {
        use crate::leap23::gompertz_makeham_hazard23;
        // exp(740) overflowed to inf although a is tiny
        // enough that the hazard is representable.
        close_rel(
            gompertz_makeham_hazard23(1.234_567_89e-300, 7.4, 0.0, 100.0).unwrap(),
            2.947_349_144_024_389e21,
            1.0e-12,
        );
        // exp(-745) landed subnormal although a = 1e9
        // restores range.
        close_rel(
            gompertz_makeham_hazard23(1.0e9, -7.45, 0.0, 100.0).unwrap(),
            2.822_350_73e-315,
            1.0e-12,
        );
    }

    #[test]
    fn proof30_gompertz_survival_exp_range() {
        use crate::leap23::gompertz_survival23;
        // expm1(740) overflowed, so the exponent read inf
        // and survival a false 0, although a is tiny
        // enough that the exponent is about 3.98.
        close_rel(
            gompertz_survival23(1.234_567_89e-320, 7.4, 100.0).unwrap(),
            0.018_625_310_773_056_427,
            1.0e-12,
        );
        // Guard: no mortality hazard means survival 1.
        close_rel(gompertz_survival23(0.0, 0.1, 50.0).unwrap(), 1.0, 1.0e-12);
    }

    #[test]
    fn proof30_lotka_volterra_period_scaled() {
        use crate::leap23::lotka_volterra_period23;
        // alpha * gamma underflowed to a false zero
        // denominator although the period is representable.
        close_rel(
            lotka_volterra_period23(1.234_567_89e-200, 1.234_567_89e-200).unwrap(),
            5.089_380_145_128_824e200,
            1.0e-12,
        );
        // Guard: alpha = gamma = 1 gives period 2 pi.
        close_rel(
            lotka_volterra_period23(1.0, 1.0).unwrap(),
            2.0 * std::f64::consts::PI,
            1.0e-12,
        );
    }

    #[test]
    fn proof30_selection_sweep_log_ratio() {
        use crate::leap23::selection_sweep_time23;
        // Difference of formed logits: each logit is about
        // -690.8, so their f64 grid spacing quantizes the
        // 1e-7 difference (pre-fix error ~2.9e-7 relative).
        close_rel(
            selection_sweep_time23(1.0e-300, 1.000_000_100_000_000_1e-300, 1.0).unwrap(),
            9.999_999_508_188_879e-8,
            1.0e-12,
        );
    }

    #[test]
    fn proof30_mutation_balance_recessive_scaled() {
        use crate::leap23::mutation_selection_balance_recessive23;
        // mu / s landed deep subnormal although its root
        // is normal.
        close_rel(
            mutation_selection_balance_recessive23(1.234_567_89e-320, 100.0).unwrap(),
            1.111_157_076_635_556e-161,
            1.0e-12,
        );
    }

    // ---- Astrophysical plain forms.

    #[test]
    fn proof30_hawking_temperature_scaled() {
        use crate::leap23::hawking_temperature23;
        // The formed denominator landed subnormal although
        // the temperature is representable.
        close_rel(
            hawking_temperature23(4.345_678_9e-285).unwrap(),
            2.823_265_818_931_701_3e307,
            1.0e-12,
        );
    }

    #[test]
    fn proof30_hawking_mass_after_direct() {
        use crate::leap23::hawking_mass_after23;
        // The evaporation lifetime landed subnormal, so
        // the elapsed fraction inherited its grid error.
        close_rel(
            hawking_mass_after23(1.0e-100, 4.0e-317).unwrap(),
            8.064_372_910_964_709e-101,
            1.0e-12,
        );
        // The lifetime underflowed to exactly 0, so zero
        // elapsed time read as fully evaporated.
        close_rel(
            hawking_mass_after23(1.0e-110, 0.0).unwrap(),
            1.0e-110,
            1.0e-12,
        );
    }

    #[test]
    fn proof30_gw_time_and_chirp_log_domain() {
        use crate::leap23::{gw_chirp_rate23, gw_time_to_merger_from_freq23};
        // tau^(-5/3) overflowed although the frequency
        // factor brings the merger time back into range.
        close_rel(
            gw_time_to_merger_from_freq23(1.234_567_89e-165, 1.0e12).unwrap(),
            1.431_856_158_461_143_4e299,
            1.0e-12,
        );
        // tau^(5/3) underflowed to a false zero although
        // f^(11/3) restores range.
        close_rel(
            gw_chirp_rate23(1.234_567_89e-165, 1.0e12).unwrap(),
            2.618_978_154_921_813e-288,
            1.0e-12,
        );
    }

    #[test]
    fn proof30_gw_strain_log_domain() {
        use crate::leap23::gw_strain_amplitude23;
        // (G Mc)^(5/3) underflowed to a false zero
        // although the tiny distance restores range.
        close_rel(
            gw_strain_amplitude23(1.234_567_89e-200, 1.0e12, 1.0e-300).unwrap(),
            7.692_690_552_615_437e-76,
            1.0e-12,
        );
    }

    #[test]
    fn proof30_gw_separation_scaled() {
        use crate::leap23::gw_separation_from_freq23;
        // (pi f)^2 underflowed to a false zero denominator
        // although the separation is representable.
        close_rel(
            gw_separation_from_freq23(1.234_567_89e-300, 1.0e-160).unwrap(),
            941.615_614_838_699_1,
            1.0e-12,
        );
    }

    #[test]
    fn proof30_jeans_length_and_mass_scaled() {
        use crate::leap23::{jeans_length23, jeans_mass23};
        // G * rho landed subnormal and pi / (G rho)
        // overflowed although the sound speed restores
        // range.
        close_rel(
            jeans_length23(1.234_567_89e-160, 1.0e-300).unwrap(),
            2.678_471_635_804_356_6e-5,
            1.0e-12,
        );
        // c_s^3 underflowed to a false zero although the
        // tiny density restores range.
        close_rel(
            jeans_mass23(1.234_567_89e-110, 1.0e-300).unwrap(),
            1.006_143_155_988_938_5e-164,
            1.0e-12,
        );
    }

    #[test]
    fn proof30_kelvin_helmholtz_and_nuclear_scaled() {
        use crate::leap23::{kelvin_helmholtz_time23, nuclear_timescale23};
        // G * M landed deep subnormal although the radius
        // and second mass factor restore range.
        close_rel(
            kelvin_helmholtz_time23(1.234_567_89e-304, f64::MIN_POSITIVE, 1.0).unwrap(),
            4.571_842_353_163_278e-311,
            1.0e-12,
        );
        // eta * M landed deep subnormal although c^2
        // restores range.
        close_rel(
            nuclear_timescale23(1.0e-20, 1.0, 1.234_567_89e-300).unwrap(),
            1.109_574_284_639_685_9e-303,
            1.0e-12,
        );
    }

    #[test]
    fn proof30_bondi_radius_and_cooling_scaled() {
        use crate::leap23::{bondi_radius23, cooling_time23};
        // c_s^2 underflowed to a false zero denominator
        // although the Bondi radius is representable.
        close_rel(
            bondi_radius23(1.234_567_89e-300, 1.0e-160).unwrap(),
            16_479_752_936.453_999,
            1.0e-12,
        );
        // Both k_B T and n * Lambda landed deep subnormal
        // although their ratio is tame.
        close_rel(
            cooling_time23(1.234_567_89e-300, 1.0e-300, 1.0e-20).unwrap(),
            0.002_556_757_384_140_915_5,
            1.0e-12,
        );
    }

    #[test]
    fn proof30_debye_length_scaled() {
        use crate::leap23::debye_length23;
        // Numerator and denominator both underflowed
        // (0/0 refusal) although the length is tame.
        close_rel(
            debye_length23(1.234_567_89e-300, 1.0e-300).unwrap(),
            76.676_644_848_298_8,
            1.0e-12,
        );
    }

    #[test]
    fn proof30_dynamical_time_scaled() {
        use crate::leap23::dynamical_time23;
        // R * sqrt(R) underflowed to a false zero although
        // the tiny mass restores range.
        close_rel(
            dynamical_time23(1.234_567_89e-300, 1.0e-300).unwrap(),
            1.679_073_099_859_037e-295,
            1.0e-12,
        );
    }

    #[test]
    fn proof30_gyro_frequency_and_radius_scaled() {
        use crate::leap23::{gyro_frequency23, gyroradius23};
        // |q| B landed deep subnormal although the tiny
        // mass restores range.
        close_rel(
            gyro_frequency23(1.234_567_89e-300, 1.0e-20, 1.0e-300).unwrap(),
            1.964_875_822_760_313e-21,
            1.0e-12,
        );
        // m v and |q| B both landed deep subnormal
        // although their ratio is tame.
        close_rel(
            gyroradius23(1.234_567_89e-300, 1.0e-20, 1.0e-300, 1.0e-20).unwrap(),
            1.234_567_89,
            1.0e-12,
        );
    }

    // ---- Geophysical plain forms and composites.

    #[test]
    fn proof30_sp_interval_scaled() {
        use crate::leap23::{distance_from_sp_interval23, sp_interval23};
        // distance * (vp - vs) landed deep subnormal
        // although dividing by the tiny speeds restores
        // range.
        close_rel(
            sp_interval23(1.234_567_89e-300, 2.0e-20, 1.0e-20).unwrap(),
            6.172_839_45e-281,
            1.0e-12,
        );
        // dt * vs landed deep subnormal although
        // vp / (vp - vs) restores range.
        close_rel(
            distance_from_sp_interval23(1.234_567_89e-320, 1.0e6, 999_999.5).unwrap(),
            2.469_338_863_244_501_3e-308,
            1.0e-12,
        );
    }

    #[test]
    fn proof30_consolidation_time_tiny_target() {
        use crate::leap23::consolidation_time23;
        // The bisection bracket [0, 10] cannot resolve a
        // time factor of about 1.2e-320, so a tiny target
        // degree read back a bracket-floor time about
        // 1e260 times too large.
        close_rel(
            consolidation_time23(1.0, 1.0, 1.234_567_89e-160).unwrap(),
            1.197_070_795_767_721e-320,
            1.0e-12,
        );
        // Guard: target degree 0.5 is Tv about 0.197, so
        // with cv = H = 1 the time is about 0.197.
        let t = consolidation_time23(1.0, 1.0, 0.5).unwrap();
        assert!((t - 0.197).abs() < 0.01, "guard time {t}");
    }

    #[test]
    fn proof30_potential_temperature_log_domain() {
        use crate::leap23::potential_temperature23;
        // p0/p overflowed to inf although the exponent
        // R/cp is so tiny the factor is 1.
        close_rel(
            potential_temperature23(300.0, f64::MIN_POSITIVE, 1.0e12, f64::MIN_POSITIVE, 1.0e6)
                .unwrap(),
            300.0,
            1.0e-12,
        );
        // p0/p landed deep subnormal and its grid error
        // was amplified by the power.
        close_rel(
            potential_temperature23(300.0, 1.0e12, 2.345_678_9e-308, 1.0, 1_000.0).unwrap(),
            143.711_500_294_466_02,
            1.0e-12,
        );
        // R/cp overflowed to inf and inf * ln(1) read NaN
        // although p0 = p makes theta = T exactly.
        close_rel(
            potential_temperature23(300.0, 1.0, 1.0, 1.0e6, f64::MIN_POSITIVE).unwrap(),
            300.0,
            1.0e-12,
        );
    }

    #[test]
    fn proof30_small_latitude_coriolis_composites() {
        use crate::leap23::{
            ekman_depth23, ekman_transport23, foucault_rate_deg_per_hour23, geostrophic_wind23,
            rossby_deformation_radius23,
        };
        // At a subnormal latitude the formed Coriolis
        // parameter lives on the subnormal grid; every
        // composite that divides by it inherited that
        // grid error although the composite itself is
        // representable.
        let lat = 1.234_567_89e-315;
        close_rel(
            foucault_rate_deg_per_hour23(lat).unwrap(),
            3.240_940_373_142_277e-316,
            1.0e-12,
        );
        close_rel(
            ekman_depth23(1.0e-300, lat).unwrap(),
            25_227_664_464.493_04,
            1.0e-12,
        );
        close_rel(
            ekman_transport23(1.0e-320, 1.0e6, lat).unwrap(),
            3.182_139_845_089_254e-6,
            1.0e-12,
        );
        close_rel(
            geostrophic_wind23(1.0e-320, 1.0e6, lat).unwrap(),
            3.182_139_845_089_254e-6,
            1.0e-12,
        );
        close_rel(
            rossby_deformation_radius23(1.0e-300, lat).unwrap(),
            3.182_175_271_665_224e20,
            1.0e-12,
        );
        // Guard: at 30 degrees f = Omega, so the Rossby
        // radius for c = Omega is 1.
        close_rel(
            rossby_deformation_radius23(7.292_115_9e-5, 30.0).unwrap(),
            1.0,
            1.0e-9,
        );
    }

    #[test]
    fn proof30_beta_parameter_near_pole() {
        use crate::leap23::beta_parameter23;
        // cos(latitude) near the pole: the formed radian
        // argument rounds on a grid far coarser than the
        // cosine itself (pre-fix error about 5.8%).
        close_rel(
            beta_parameter23(89.999_999_999_999_9).unwrap(),
            3.974_399_873_204_682e-26,
            1.0e-12,
        );
        // Guard: at the equator beta = 2 Omega / R_earth.
        close_rel(
            beta_parameter23(0.0).unwrap(),
            2.0 * 7.292_115_9e-5 / 6.371_0e6,
            1.0e-12,
        );
    }

    #[test]
    fn proof30_omori_rate_log_domain() {
        use crate::leap23::omori_rate23;
        // (t + c)^p landed deep subnormal although the
        // equally tiny K makes the rate tame.
        close_rel(
            omori_rate23(1.234_567_89e-320, 1.0e-32, 10.0, 0.0).unwrap(),
            1.234_670_048_957_274_4,
            1.0e-12,
        );
        // Guard: K = 2, c = 1, p = 1, t = 1 gives rate 1.
        close_rel(omori_rate23(2.0, 1.0, 1.0, 1.0).unwrap(), 1.0, 1.0e-12);
    }
}
