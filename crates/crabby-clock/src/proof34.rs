//! Proof/depth round 34: hostile and false-ready corpus
//! beyond rounds 1-33, from proof33's recorded candidates
//! (the remaining f64 exponent forms whose prefactor
//! restores range -- gompertz_survival23's exponent and
//! branching_generation_size23's powi at the generation
//! cap -- and the bisection solvers still on f64 grids at
//! extreme parameters, SIR final size and branching
//! extinction) plus the adjacent plain forms a fresh audit
//! of leap23 exposed: the Gompertz-Makeham hazard's formed
//! exponent product, exp of a formed product/quotient in
//! the Euler-Lotka and doubling-time inverses, CAGR's
//! formed log ratio amplified by expm1 at a quotient of
//! about 700, Omori cumulative's formed `elapsed + c`
//! inside its log ratio (a tiny elapsed against a huge c
//! rounded the sum back to c and read a false zero), and
//! Colebrook's absolute 1e-12 fixed-point tolerance.
//! Checked and not seeded: reversible_b_conc23's expm1
//! factor (saturates honestly at large rate*t, series
//! truncation about 1e-17 at the small branch, and the
//! formed rate/product errors stay relative), the
//! coalescent harmonic sum (proof32's check stands), and
//! growth_rate_from_counts23's formed log ratio (the value
//! itself is the large log, so its grid error stays
//! relative; only CAGR's expm1 amplifies it).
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

    // ---- Bisection solvers on f64 grids.

    #[test]
    fn proof34_sir_final_size_near_one() {
        use crate::leap23::sir_final_size23;
        // Near R0 = 1 the root z ~ 2(R0 - 1) is tiny and
        // the residual 1 - exp(-R0 z) - z cancels: both
        // formed sides round on the grid at z while the
        // residual's slope there is only R0 - 1, so the
        // bisection sign was rounding noise and the root
        // read about 1e-4 relative short at R0 = 1 + 1e-12
        // (and half the true root at R0 = 1 + EPSILON).
        close_rel(
            sir_final_size23(1.000_000_000_001).unwrap(),
            2.000_177_801_162_014_9e-12,
            1.0e-12,
        );
        close_rel(
            sir_final_size23(1.000_000_000_000_000_2).unwrap(),
            4.440_892_098_500_625e-16,
            1.0e-12,
        );
        // Guard: an ordinary epidemic.
        close_rel(
            sir_final_size23(2.0).unwrap(),
            0.796_812_130_020_02,
            1.0e-12,
        );
    }

    #[test]
    fn proof34_branching_extinction_large_r() {
        use crate::leap23::branching_extinction_probability23;
        // The root q ~ exp(-R) falls below the bisection
        // bracket's floor (1/R) * 2^-200 once R passes
        // about 140: at R = 200 the solver returned the
        // bracket floor about 1.6e-63 for a root of
        // 1.4e-87, and at R = 700 about 4.4e-64 for
        // 9.9e-305.
        close_rel(
            branching_extinction_probability23(200.0).unwrap(),
            1.383_896_526_736_737_5e-87,
            1.0e-12,
        );
        close_rel(
            branching_extinction_probability23(700.0).unwrap(),
            9.859_676_543_759_771e-305,
            1.0e-12,
        );
        // Guard: an ordinary supercritical process.
        close_rel(
            branching_extinction_probability23(2.0).unwrap(),
            0.203_187_869_979_98,
            1.0e-12,
        );
    }

    #[test]
    fn proof34_branching_extinction_near_one() {
        use crate::leap23::branching_extinction_probability23;
        // The same residual cancellation as the SIR root,
        // mirrored: at R = 1 + EPSILON the extinction
        // probability is 1 - 4.44e-16, but the formed
        // expm1 residual's sign noise landed the bisection
        // two ulps low.
        assert_eq!(
            branching_extinction_probability23(1.000_000_000_000_000_2).unwrap(),
            0.999_999_999_999_999_6
        );
    }

    #[test]
    fn proof34_branching_generation_size_powi() {
        use crate::leap23::branching_generation_size23;
        // powi by repeated squaring amplifies each
        // squaring's rounding: at the generation cap the
        // result near exp(700) read about 3.6e-13 relative
        // short, and the mirrored decay about 8e-14 off.
        close_rel(
            branching_generation_size23(1.072_508_181_254_216_5, 10_000).unwrap(),
            1.014_232_054_735_595_9e304,
            1.0e-14,
        );
        close_rel(
            branching_generation_size23(0.932_393_819_905_948_3, 10_000).unwrap(),
            9.859_676_543_764_484e-305,
            1.0e-14,
        );
        // Guard: an ordinary generation.
        close_rel(
            branching_generation_size23(2.0, 10).unwrap(),
            1024.0,
            1.0e-12,
        );
    }

    // ---- Formed exponent products/quotients at magnitude
    // about 700, where the f64 grid spacing is about
    // 1.1e-13 and a prefactor restores a tame result.

    #[test]
    fn proof34_gompertz_exponent_product_grid() {
        use crate::leap23::{gompertz_makeham_hazard23, gompertz_survival23};
        // b * age formed in f64 at about 707 rounded about
        // 5.7e-14 short of the exact product; with a tiny
        // `a` restoring range, both the survival exponent
        // and the hazard inherited that as relative error.
        close_rel(
            gompertz_survival23(7.082_641_071_979_156e-307, 7.585_286_813, 93.201_773_978).unwrap(),
            0.367_879_441_171_421_44,
            1.0e-14,
        );
        close_rel(
            gompertz_makeham_hazard23(
                9.337_341_153_455_943e-308,
                7.585_286_813,
                0.0,
                93.201_773_978,
            )
            .unwrap(),
            1.000_000_000_000_056_8,
            1.0e-14,
        );
        // Guards: ordinary ages.
        close_rel(
            gompertz_survival23(0.01, 0.1, 50.0).unwrap(),
            3.962_122_001_463_429e-7,
            1.0e-12,
        );
        close_rel(
            gompertz_makeham_hazard23(0.0001, 0.1, 0.001, 50.0).unwrap(),
            0.015_841_315_910_257_66,
            1.0e-12,
        );
    }

    #[test]
    fn proof34_exp_of_formed_product_and_quotient() {
        use crate::leap23::{r0_from_rate_and_generation23, r_from_doubling_time23};
        // exp(rate * T) and exp(Tg ln2 / Td) formed their
        // exponent in f64 at magnitude about 700: the
        // exponent's grid bounded the result near 1e-13
        // relative although the exponential itself is
        // representable.
        close_rel(
            r0_from_rate_and_generation23(7.675_242_139, 91.601_009_201).unwrap(),
            2.162_948_703_521_105_2e305,
            1.0e-14,
        );
        close_rel(
            r_from_doubling_time23(0.950_585_207, 969.565_743_208).unwrap(),
            1.098_311_067_879_796_4e307,
            1.0e-14,
        );
        // Guards: ordinary values.
        close_rel(
            r0_from_rate_and_generation23(0.1, 5.0).unwrap(),
            1.648_721_270_700_128_2,
            1.0e-12,
        );
        close_rel(
            r_from_doubling_time23(2.0, 5.0).unwrap(),
            5.656_854_249_492_381,
            1.0e-12,
        );
    }

    #[test]
    fn proof34_cagr_log_ratio_grid() {
        use crate::leap23::cagr23;
        // The formed log ratio at about 708 rounded on its
        // f64 grid; expm1 of the quotient amplified that
        // absolute error into about 5.7e-14 relative in
        // the growth rate.
        close_rel(
            cagr23(4.827_922_665e-308, 1.0, 1.0).unwrap(),
            2.071_284_213_497_235e307,
            1.0e-14,
        );
        // Guard: an ordinary CAGR.
        close_rel(cagr23(100.0, 121.0, 2.0).unwrap(), 0.1, 1.0e-12);
    }

    // ---- Formed sums and solver tolerances.

    #[test]
    fn proof34_omori_cumulative_tiny_elapsed() {
        use crate::leap23::omori_cumulative23;
        // elapsed + c formed in f64: an elapsed of 1e-5
        // against c = 1e12 rounded the sum back to c, the
        // log ratio read zero, and every p reported a
        // false zero cumulative count although K restores
        // a tame result.
        close_rel(
            omori_cumulative23(1.0e15, 1.0e12, 0.0, 1.0e-5).unwrap(),
            1.0e10,
            1.0e-12,
        );
        close_rel(
            omori_cumulative23(1.0e15, 1.0e12, 0.5, 1.0e-5).unwrap(),
            9_999.999_999_999_999,
            1.0e-12,
        );
        close_rel(
            omori_cumulative23(1.0e15, 1.0e12, 1.0, 1.0e-5).unwrap(),
            0.01,
            1.0e-12,
        );
        close_rel(
            omori_cumulative23(1.0e15, 1.0e12, 2.0, 1.0e-5).unwrap(),
            1.0e-14,
            1.0e-12,
        );
        // Guard: an ordinary cumulative count.
        close_rel(
            omori_cumulative23(10.0, 1.0, 0.5, 3.0).unwrap(),
            20.0,
            1.0e-12,
        );
    }

    #[test]
    fn proof34_colebrook_tolerance() {
        use crate::leap23::friction_factor_colebrook23;
        // The fixed-point iteration stopped at an absolute
        // 1e-12 change in 1/sqrt(f): at the transition
        // band edge that left the friction factor about
        // 6.6e-14 relative off the Colebrook root.
        close_rel(
            friction_factor_colebrook23(2300.0, 0.0).unwrap(),
            0.047_283_313_905_224_845,
            1.0e-14,
        );
        // Guard: a rough turbulent pipe.
        close_rel(
            friction_factor_colebrook23(100_000.0, 0.001).unwrap(),
            0.022_174_535_944_515_075,
            1.0e-12,
        );
    }
}
