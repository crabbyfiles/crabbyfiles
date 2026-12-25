//! Proof/depth round 33: hostile and false-ready corpus
//! beyond rounds 1-32, from proof32's recorded candidates
//! (selection_sweep_time23 complement log ratio taking its
//! difference from formed complements, the remaining
//! log-domain composites whose exponent cancellation bounds
//! accuracy near 1e-13, lineweaver_burk23 centered-sum
//! accuracy with many adversarial points) plus the adjacent
//! plain forms a fresh audit of leap23 exposed: exponent
//! products and quotients formed in f64 at magnitude ~700
//! although a prefactor restores range (their rounding is
//! the result's relative error), a Michaelis-Menten
//! bisection whose formed substrate lands subnormal, an
//! ocean bisection whose ln k grid bounds the phase speed,
//! and naive slice sums (parallel branching, life
//! expectancy) that drop thousands of small terms below
//! the running total's spacing. Checked and not seeded:
//! main.rs forged-field draw paths (timer/focus/alarm/
//! stopwatch/clock tabs audited again: cycle dots and
//! session counts saturate or clamp, lap deltas use
//! checked_sub/get, timer and alarm cards break off-screen,
//! focus plan/goal/set-finish and timer projection are
//! clamped/saturating in the model, and the weekday indexes
//! come from civil_from_unix), GTFS multi-row frequency
//! expansion (new pub API, a chief call), stress_drop23
//! sequential division (the first intermediate is only
//! barely subnormal, so its grid is still f64-fine),
//! coriolis/inertial/Foucault at tiny latitude (whenever
//! the period is representable the sine/Coriolis factor is
//! normal; a subnormal Coriolis result is on its own
//! honest grid), gw_freq_before_merger23 split powers
//! (about 1e-16 relative at the caps), ln/log10 near 1
//! (libm is correctly rounded there), and the coalescent
//! harmonic sum (proof32's check stands).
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

    // ---- Complement log ratios and log-odds cancellation.

    #[test]
    fn proof33_selection_sweep_complement_grid() {
        use crate::leap23::selection_sweep_time23;
        // The complement log ratio took its difference
        // from the formed complements 1 - p, which round
        // on a grid coarser than p itself: a one-ulp step
        // at p = 0.123456789 read about 12% short (the
        // same grid issue fixed in Hill in proof 32).
        close_rel(
            selection_sweep_time23(0.123_456_789, 0.123_456_789_000_000_01, 1.0).unwrap(),
            1.282_424_880_548_517e-16,
            1.0e-12,
        );
        // Guard: an ordinary sweep.
        close_rel(
            selection_sweep_time23(0.01, 0.99, 0.1).unwrap(),
            91.902_397_002_691_8,
            1.0e-12,
        );
    }

    #[test]
    fn proof33_logistic_time_to_fraction_extreme_odds() {
        use crate::leap23::logistic_time_to_fraction23;
        // Log-odds of about +690.8 and -690.8 cancelled:
        // each formed log rounded on the f64 grid at 690
        // (spacing about 1.1e-13), so a one-ulp fraction
        // step past the initial odds read a false zero
        // time instead of about 1.66e-16.
        close_rel(
            logistic_time_to_fraction23(1.0, 1.0e-300, 1.0, 1.000_000_000_000_000_2e-300).unwrap(),
            1.657_809_211_691_619e-16,
            1.0e-12,
        );
        // Guard: halfway from 1% of carrying capacity.
        close_rel(
            logistic_time_to_fraction23(1_000.0, 10.0, 0.1, 0.5).unwrap(),
            45.951_198_501_345_9,
            1.0e-12,
        );
    }

    #[test]
    fn proof33_selection_allele_and_logistic_log_odds() {
        use crate::leap23::{logistic_population23, selection_allele_frequency23};
        // ln(p0) at p0 ~ 1e-300 rounded on the grid at
        // -690, and 690 generations of selection cancelled
        // it back to a tame frequency: the grid error
        // (about 3.1e-14 relative) became the answer's.
        // The shared logistic core had the same defect
        // through ln(K - x0) - ln(x0).
        close_rel(
            selection_allele_frequency23(1.234_567_89e-300, 1.0, 690.0).unwrap(),
            0.362_435_972_540_975_9,
            1.0e-14,
        );
        close_rel(
            logistic_population23(1.0, 1.234_567_89e-300, 1.0, 690.0).unwrap(),
            0.362_435_972_540_975_9,
            1.0e-14,
        );
        // Guards: ordinary values.
        close_rel(
            selection_allele_frequency23(0.01, 0.1, 50.0).unwrap(),
            0.599_859_601_813_034_8,
            1.0e-12,
        );
        close_rel(
            logistic_population23(1_000.0, 10.0, 0.1, 10.0).unwrap(),
            26.723_630_989_395_225,
            1.0e-12,
        );
    }

    // ---- Log-domain composites at exponent cancellation.

    #[test]
    fn proof33_eyring_rate_log_cancellation() {
        use crate::leap23::eyring_rate23;
        // ln T at T ~ 1e-300 and the activation term
        // cancelled to a rate of about 1; the formed
        // logs' grid at 690 bounded the rate to about
        // 3.6e-14 relative.
        close_rel(
            eyring_rate23(1.234_567_89e-300, -6.844_597_252_361_097e-297).unwrap(),
            1.000_000_000_000_036_3,
            1.0e-14,
        );
        // Guard: ordinary values.
        close_rel(
            eyring_rate23(300.0, 50_000.0).unwrap(),
            12_312.469_134_716_292,
            1.0e-12,
        );
    }

    #[test]
    fn proof33_nth_order_log_cancellation() {
        use crate::leap23::{nth_order_conc23, nth_order_half_life23};
        // exp(initial.ln() - ...) formed the exponent on
        // the grid at -690 although the concentration is
        // tame; the half-life's log sum cancelled the
        // same way through -9 * ln(initial).
        close_rel(
            nth_order_conc23(1.234_567_89e-300, 1.0, 0.5, 1.0e-150).unwrap(),
            3.734_567_839_444_445e-301,
            1.0e-14,
        );
        close_rel(
            nth_order_half_life23(1.234_567_89e-35, 1.0e15, 10.0).unwrap(),
            8.522_040_546_484_705e300,
            1.0e-14,
        );
        // Guards: second order and its half-life.
        close_rel(nth_order_conc23(2.0, 0.5, 2.0, 3.0).unwrap(), 0.5, 1.0e-12);
        close_rel(nth_order_half_life23(1.0, 1.0, 3.0).unwrap(), 1.5, 1.0e-12);
    }

    #[test]
    fn proof33_gw_log_domain_composites() {
        use crate::leap23::{
            gw_chirp_rate23, gw_strain_amplitude23, gw_time_to_merger_from_freq23,
        };
        // Each exponent is a sum of logs of magnitude up
        // to about 100 cancelling to a tame result; the
        // formed logs bounded accuracy near 1e-14.
        close_rel(
            gw_time_to_merger_from_freq23(8.123_456_789e28, 1.0e12).unwrap(),
            1.335_127_975_405_941_6e-24,
            1.0e-15,
        );
        close_rel(
            gw_chirp_rate23(2.612_345_678_9e22, 1.0e12).unwrap(),
            4.239_597_767_471_884e24,
            8.0e-16,
        );
        close_rel(
            gw_strain_amplitude23(
                4.043_047_812_965_725e43,
                69_762_701_726.232_28,
                9.600_266_882_716_989e26,
            )
            .unwrap(),
            980.694_299_510_868_5,
            1.0e-14,
        );
    }

    #[test]
    fn proof33_omori_rate_log_cancellation() {
        use crate::leap23::omori_rate23;
        // ln K and ln c at about -690 cancelled to a rate
        // of about 1.25; pre-fix error about 2.7e-14.
        close_rel(
            omori_rate23(1.234_567_89e-300, 9.876_543_21e-301, 1.0, 0.0).unwrap(),
            1.249_999_988_609_375,
            5.0e-15,
        );
        // Guard: ordinary values.
        close_rel(omori_rate23(2.0, 1.0, 1.0, 1.0).unwrap(), 1.0, 1.0e-12);
    }

    #[test]
    fn proof33_hill_response_subnormal_fraction() {
        use crate::leap23::hill_response23;
        // exp(z) at z about -725 landed subnormal and
        // the formed fraction inherited its grid error
        // (about 8.1e-10 relative) although Vmax restores
        // the response to normal range.
        close_rel(
            hill_response23(1.0e15, 1.0e15, 1.0, 1.234_567_89e-300).unwrap(),
            1.234_567_89e-300,
            1.0e-12,
        );
        // Guard: half-maximal at K.
        close_rel(hill_response23(10.0, 2.0, 1.0, 2.0).unwrap(), 5.0, 1.0e-12);
    }

    #[test]
    fn proof33_consecutive_b_peak_conc_log_ratio() {
        use crate::leap23::consecutive_b_peak_conc23;
        // ln(k2/k1) at about 690 rounded on its grid and
        // the scaled exponential inherited about 4.9e-14
        // relative error although B_max is tame.
        close_rel(
            consecutive_b_peak_conc23(1.0e15, 1.234_567_89e-300, 1.0).unwrap(),
            1.234_567_89e-285,
            1.0e-14,
        );
        // Guard: equal rates peak at A0/e.
        close_rel(
            consecutive_b_peak_conc23(100.0, 1.0, 1.0).unwrap(),
            36.787_944_117_144_235,
            1.0e-12,
        );
    }

    #[test]
    fn proof33_potential_temperature_log_ratio() {
        use crate::leap23::potential_temperature23;
        // ln(p0/p) at about 744 rounded on its grid;
        // scaled by R/cp to an exponent of about 675 and
        // exponentiated against a minimum-positive
        // temperature, the grid error read about 8.6e-13
        // relative in theta.
        close_rel(
            potential_temperature23(
                f64::MIN_POSITIVE,
                1.234_567_89e-300,
                1.0e12,
                287.0,
                305.319_148_936_170_2,
            )
            .unwrap(),
            3.477_926_125_022_976e-15,
            1.0e-13,
        );
        // Guard: ordinary dry-air values.
        close_rel(
            potential_temperature23(300.0, 50_000.0, 100_000.0, 287.0, 1_004.0).unwrap(),
            365.740_166_162_297_7,
            1.0e-12,
        );
    }

    #[test]
    fn proof33_ocean_phase_group_extreme_period_accuracy() {
        use crate::leap23::{ocean_group_speed23, ocean_phase_speed23};
        // The bisection ran on ln k at about 738, whose
        // f64 grid (spacing about 1.1e-13) bounded the
        // phase and group speeds to about 2.0e-13
        // relative although both are representable.
        close_rel(
            ocean_phase_speed23(1.234_567_89e-160, 1.0e6).unwrap(),
            1.926_884_948_727_242_3e-160,
            5.0e-14,
        );
        close_rel(
            ocean_group_speed23(1.234_567_89e-160, 1.0e6).unwrap(),
            9.634_424_743_636_211e-161,
            5.0e-14,
        );
        // Guards: ordinary period/depth.
        close_rel(
            ocean_phase_speed23(10.0, 100.0).unwrap(),
            15.597_874_599_871_8,
            1.0e-12,
        );
    }

    // ---- Exponent products/quotients formed in f64.

    #[test]
    fn proof33_exponent_product_rounding() {
        use crate::leap23::{consecutive_chain23, exponential_growth23, first_order_conc23};
        // k * t at about 730 rounded on the f64 grid
        // there (error about 5.7e-14 in the exponent),
        // and the prefactor restored the result to
        // normal range with that relative error intact.
        close_rel(
            first_order_conc23(1.0e15, 73.012_345_678_9, 10.0).unwrap(),
            8.154_767_969_359_233e-303,
            1.0e-14,
        );
        close_rel(
            exponential_growth23(1.0e18, -73.012_345_678_9, 10.0).unwrap(),
            8.154_767_969_359_233e-300,
            1.0e-14,
        );
        let chain = consecutive_chain23(1.0e15, 73.012_345_678_9, 1.0, 10.0).unwrap();
        close_rel(chain.a, 8.154_767_969_359_233e-303, 1.0e-14);
        // Guards: ordinary values.
        close_rel(
            first_order_conc23(10.0, 0.1, 6.931_471_805_599_453).unwrap(),
            5.0,
            1.0e-12,
        );
    }

    #[test]
    fn proof33_equilibrium_and_vant_hoff_exponent_quotient() {
        use crate::leap23::{equilibrium_constant23, vant_hoff_k23};
        // dG/(R T) at about 700 rounded as a formed
        // quotient; exp inherited about 2.6e-14 relative.
        // The van't Hoff exponent had the same formed-
        // quotient rounding at about 700.
        close_rel(
            equilibrium_constant23(5_820.123_832_707_268, 1.0).unwrap(),
            9.859_676_543_759_518e-305,
            5.0e-15,
        );
        close_rel(
            vant_hoff_k23(1.234_567_89e-300, 11_640.247_665_414_536, 1.0, 2.0).unwrap(),
            12_521.383_277_845_912,
            5.0e-15,
        );
        // Guards: ordinary values.
        close_rel(equilibrium_constant23(0.0, 300.0).unwrap(), 1.0, 1.0e-12);
        close_rel(vant_hoff_k23(2.0, 0.0, 300.0, 400.0).unwrap(), 2.0, 1.0e-12);
    }

    #[test]
    fn proof33_michaelis_substrate_after_subnormal() {
        use crate::leap23::michaelis_menten_substrate_after23;
        // The bisection returned s0 * exp(u) with exp(u)
        // subnormal at u about -730: the substrate read
        // about 1.8e-7 relative off although it is
        // representable at normal range, and the formed
        // time residual rounded on the grid at 731.
        close_rel(
            michaelis_menten_substrate_after23(1.0e15, 1.0e15, 1.0e15, 731.0).unwrap(),
            9.226_313_569_122_114e-303,
            1.0e-12,
        );
        // Guard: no elapsed time, no consumption.
        assert_eq!(
            michaelis_menten_substrate_after23(10.0, 2.0, 10.0, 0.0),
            Some(10.0)
        );
    }

    // ---- Base-10 exponent and log10 cancellation.

    #[test]
    fn proof33_gutenberg_and_seismic_exponent_rounding() {
        use crate::leap23::{gutenberg_richter_rate23, seismic_moment23};
        // a - b*M formed the product first: at exponent
        // about -139 its rounding read about 2.0e-14
        // relative in the rate. 1.5*Mw + 9.1 had the
        // same formed-sum rounding at about 30.
        close_rel(
            gutenberg_richter_rate23(100.0, 9.876_543_21, 14.123_456_789).unwrap(),
            3.229_005_233_210_503e-40,
            5.0e-15,
        );
        close_rel(
            seismic_moment23(14.123_456_789).unwrap(),
            1.928_346_986_545_401e30,
            2.0e-15,
        );
        // Guards: ordinary values.
        close_rel(
            gutenberg_richter_rate23(5.0, 1.0, 5.0).unwrap(),
            1.0,
            1.0e-12,
        );
    }

    #[test]
    fn proof33_log10_cancellation() {
        use crate::leap23::{henderson_hasselbalch_ph23, moment_magnitude23};
        // log10(M0) at about 9.1 rounded on its grid, so
        // a moment one step above 10^9.1 read magnitude
        // exactly 0. pKa + log10(ratio) cancelled the
        // same way at about 30.
        close_rel(
            moment_magnitude23(1_258_925_411.794_167_3).unwrap(),
            2.528_941_268_986_174e-16,
            1.0e-12,
        );
        close_rel(
            henderson_hasselbalch_ph23(30.0, 1.000_000_000_002_302_6e-30).unwrap(),
            1.000_002_945_653_408e-12,
            1.0e-12,
        );
        // Guards: ordinary values.
        close_rel(
            henderson_hasselbalch_ph23(4.76, 1.0).unwrap(),
            4.76,
            1.0e-12,
        );
    }

    // ---- Many-point sums and centered sums.

    #[test]
    fn proof33_lineweaver_burk_adversarial_points() {
        use crate::leap23::lineweaver_burk23;
        // 9999 points clustered at s = 1e-12 and one far
        // point: the scaled intercept is about 1e-12,
        // formed by cancelling terms of about 1, so the
        // f64 centered sums read vmax/km about 2.2e-5
        // relative off although the points lie on the
        // vmax = km = 1 line.
        let mut points = vec![(1.0e-12, 1.0e-12 / (1.0 + 1.0e-12)); 9_999];
        points.push((1.0, 0.5));
        let (vmax, km) = lineweaver_burk23(&points).unwrap();
        close_rel(vmax, 1.0, 1.0e-12);
        close_rel(km, 1.0, 1.0e-12);
        // Guard: ordinary points on the same line.
        let (vmax, km) = lineweaver_burk23(&[(1.0, 0.5), (2.0, 2.0 / 3.0), (3.0, 0.75)]).unwrap();
        close_rel(vmax, 1.0, 1.0e-12);
        close_rel(km, 1.0, 1.0e-12);
    }

    #[test]
    fn proof33_parallel_branching_sum_drops_small_rates() {
        use crate::leap23::parallel_branching_fraction23;
        // The naive total added 9999 rates of 0.04 to
        // 1e15 one at a time: each is below half the
        // spacing there (0.125), so every one vanished
        // and the large channel read a false 1.
        let mut rates = vec![1.0e15];
        rates.extend(std::iter::repeat_n(0.04, 9_999));
        close_rel(
            parallel_branching_fraction23(&rates, 0).unwrap(),
            0.999_999_999_999_6,
            1.0e-13,
        );
        close_rel(
            parallel_branching_fraction23(&rates, 1).unwrap(),
            3.999_999_999_998_4e-17,
            1.0e-13,
        );
        // Guard: ordinary values.
        close_rel(
            parallel_branching_fraction23(&[1.0, 3.0], 1).unwrap(),
            0.75,
            1.0e-12,
        );
    }

    #[test]
    fn proof33_life_expectancy_sum_drops_small_terms() {
        use crate::leap23::life_expectancy_from_survival23;
        // After 5000 full-survival steps the running
        // area is about 5e12 (spacing about 9.8e-4); the
        // remaining 4999 trapezoid terms of about 4.8e-4
        // each fell below half the spacing and vanished
        // from the naive sum.
        let mut survival = vec![1.0; 5_000];
        survival.extend(std::iter::repeat_n(4.8e-13, 5_000));
        close_rel(
            life_expectancy_from_survival23(&survival, 1.0e9).unwrap(),
            4_999_500_000_002.4,
            1.0e-13,
        );
        // Guard: a two-point curve.
        close_rel(
            life_expectancy_from_survival23(&[1.0, 0.0], 100.0).unwrap(),
            50.0,
            1.0e-12,
        );
    }
}
