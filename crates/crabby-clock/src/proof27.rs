//! Proof/depth round 27: hostile and false-ready corpus
//! beyond rounds 1-26, starting from proof26's recorded
//! candidates (leap22 remaining plain-product cluster:
//! sensible heat, internal heating, battery pack energy at
//! subnormal scales; main.rs remaining forged-field draw
//! paths; epidemic summary accuracy) plus the adjacent
//! plain-product, log-ratio, sqrt-of-product and
//! exp-prefactor forms in leap22/leap22b those candidates
//! exposed. Battery pack energy was checked and not
//! seeded: voltage/capacity are single correctly-rounded
//! products and their product only underflows when the
//! true energy does. The GTFS multi-row frequency
//! expansion candidate would be new pub API, so it stays
//! a candidate, not a seed.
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

    // ---- leap22 plain products: the first multiplication
    // ---- landed in the subnormal range (losing most of
    // ---- its precision) although a later factor brings
    // ---- the result back to normal range.

    #[test]
    fn proof27_sensible_heat_scaled() {
        use crate::leap22::sensible_heat_j22;
        // m*cp = 9e-320 (subnormal, ~5 decimal digits
        // lost); times delta_t = 1e4 the heat is 9e-316.
        close_rel(
            sensible_heat_j22(3.0e-160, 3.0e-160, 10_000.0).unwrap(),
            9.0e-316,
            1.0e-12,
        );
        close_rel(
            sensible_heat_j22(3.0e-160, 3.0e-160, -10_000.0).unwrap(),
            -9.0e-316,
            1.0e-12,
        );
        // Guard: ordinary values.
        close_rel(
            sensible_heat_j22(2.0, 4_186.0, 10.0).unwrap(),
            83_720.0,
            1.0e-12,
        );
    }

    #[test]
    fn proof27_internal_heating_scaled() {
        use crate::leap22::internal_heating_w22;
        // I^2 = 9e-320 subnormal; times R = 1e9 the
        // heating is 9e-311, not the subnormal-rounded
        // intermediate scaled up.
        close_rel(
            internal_heating_w22(3.0e-160, 1.0e9).unwrap(),
            9.0e-311,
            1.0e-12,
        );
        close_rel(internal_heating_w22(-2.0, 0.5).unwrap(), 2.0, 1.0e-12);
    }

    // ---- leap22 exp prefactors: exp(-750) underflows to
    // ---- exactly 0 although a large prefactor brings
    // ---- the product back into (sub)normal range.

    #[test]
    fn proof27_cv_taper_exp_prefactor() {
        use crate::leap22::cv_taper_current22;
        // 1e9 * e^-750 = 1.90e-317, not 0.
        close_rel(
            cv_taper_current22(1.0e9, 1.0, 750.0).unwrap(),
            1.901_684_963_475_006_4e-317,
            1.0e-9,
        );
    }

    #[test]
    fn proof27_delayed_trough_exp_prefactor() {
        use crate::leap22::delayed_trough22;
        close_rel(
            delayed_trough22(1.0e12, 1.0, 750.0).unwrap(),
            1.901_684_963_475_006_4e-314,
            1.0e-9,
        );
    }

    #[test]
    fn proof27_capacity_after_cycles_exp_prefactor() {
        use crate::leap22::capacity_after_cycles22;
        // exp(1e7 * ln(1 - 7.5e-5)) = e^-750.03 underflows;
        // times 1e9 Ah the capacity is 1.85e-317, not 0.
        close_rel(
            capacity_after_cycles22(1.0e9, 7.5e-5, 10_000_000).unwrap(),
            1.848_942_602_984_436_2e-317,
            1.0e-9,
        );
    }

    #[test]
    fn proof27_newton_rate_exp_prefactor() {
        use crate::leap22::newton_rate22;
        // -k*gap*e^(-k t) = -5e10 * e^-750.
        close_rel(
            newton_rate22(5_000.0, 0.0, 1.0e7, 7.5e-5).unwrap(),
            -9.508_424_817_375_032e-316,
            1.0e-9,
        );
    }

    #[test]
    fn proof27_steady_state_trough_decay_underflow() {
        use crate::leap22::steady_state_peak_trough22;
        // ke*tau = 750: decay e^-750 underflows, but the
        // peak is 1e308 so the trough is 1.9e-18, not 0.
        let pt = steady_state_peak_trough22(1.0e9, 1.0e-299, 750.0, 1.0, 1.0).unwrap();
        close_rel(pt.peak, 1.0e308, 1.0e-12);
        close_rel(pt.trough, 1.901_684_963_475_006_4e-18, 1.0e-9);
    }

    // ---- leap22 body-size: female factor applied after
    // ---- an overflowing base; sqrt of an underflowing
    // ---- product.

    #[test]
    fn proof27_cockcroft_female_factor_before_overflow() {
        use crate::leap22::cockcroft_gault22;
        // Base = 139*2.2/(72*MIN_POSITIVE) = 1.91e308
        // overflows, but the female 0.85 factor brings
        // the estimate to 1.62e308.
        let mp = f64::MIN_POSITIVE;
        close_rel(
            cockcroft_gault22(1.0, 2.2, mp, true).unwrap(),
            1.622_480_474_113_756_2e308,
            1.0e-12,
        );
        // Guard: male at the same inputs truly overflows.
        assert_eq!(cockcroft_gault22(1.0, 2.2, mp, false), None);
    }

    #[test]
    fn proof27_bsa_sqrt_of_underflowing_product() {
        use crate::leap22::bsa_mosteller22;
        // sqrt(MIN_POSITIVE^2 / 3600) = MIN_POSITIVE/60,
        // not sqrt(0) = 0.
        let mp = f64::MIN_POSITIVE;
        close_rel(bsa_mosteller22(mp, mp).unwrap(), mp / 60.0, 1.0e-12);
    }

    // ---- leap22 exp prefactor in the temperature
    // ---- itself, and FOPDT ratio underflow.

    #[test]
    fn proof27_newton_temp_exp_prefactor() {
        use crate::leap22::newton_temp22;
        // Gap 5000 * e^-750 = 9.5e-323 (subnormal), not
        // the environment exactly.
        close_rel(
            newton_temp22(5_000.0, 0.0, 1.0, 750.0).unwrap(),
            9.508_424_817_375_032e-323,
            1.0e-9,
        );
    }

    #[test]
    fn proof27_fopdt_step_ratio_underflow() {
        use crate::leap22b::fopdt_step22;
        // (t - dead)/tau = 1e-320/1e7 underflows to 0, so
        // the expm1 factor read exactly 0; the response
        // K*(t-dead)/tau is 1e-315.
        close_rel(
            fopdt_step22(1.0e12, 0.0, 1.0e7, 1.0e-320).unwrap(),
            9.999_888_671_826_83e-316,
            1.0e-12,
        );
        // Guard: ordinary step.
        close_rel(
            fopdt_step22(2.0, 1.0, 1.0, 2.0).unwrap(),
            2.0 * (1.0 - (-1.0f64).exp()),
            1.0e-12,
        );
    }

    // ---- leap22b log ratios: the formed ratio overflows
    // ---- although its log is tame.

    #[test]
    fn proof27_spl_at_distance_ratio_overflow() {
        use crate::leap22b::spl_at_distance22;
        // d/d_ref = 1e9/MIN_POSITIVE overflows; the level
        // is -20*log10 of it, about -6333 dB.
        let mp = f64::MIN_POSITIVE;
        close_rel(
            spl_at_distance22(0.0, mp, 1.0e9).unwrap(),
            -6_333.053_111_371_776,
            1.0e-12,
        );
    }

    #[test]
    fn proof27_cents_and_midi_ratio_overflow() {
        use crate::leap22b::{cents_between22, midi_from_freq22};
        let mp = f64::MIN_POSITIVE;
        close_rel(
            cents_between22(mp, 1.0e12).unwrap(),
            1_274_235.764_566_379,
            1.0e-12,
        );
        close_rel(
            midi_from_freq22(1.0e12, mp).unwrap(),
            12_811.357_645_663_78,
            1.0e-12,
        );
        // Guards: ordinary octave / A4.
        close_rel(cents_between22(440.0, 880.0).unwrap(), 1_200.0, 1.0e-12);
        close_rel(midi_from_freq22(440.0, 440.0).unwrap(), 69.0, 1.0e-12);
    }

    // ---- leap22b reverberation denominators: speed*
    // ---- absorption and -S ln(1-alpha) underflow to 0,
    // ---- reading inf/None for a representable RT60.

    #[test]
    fn proof27_sabine_denominator_underflow() {
        use crate::leap22b::sabine_rt60_with_speed22;
        // Denominator MIN_POSITIVE * 1e-100 underflows;
        // RT60 = 24 ln10 * 1e-200 / (MIN_POSITIVE*1e-100).
        let mp = f64::MIN_POSITIVE;
        close_rel(
            sabine_rt60_with_speed22(1.0e-200, 1.0e-100, mp).unwrap(),
            2.483_604_848_467_021_8e209,
            1.0e-12,
        );
    }

    #[test]
    fn proof27_eyring_millington_denominator_underflow() {
        use crate::leap22b::{eyring_rt60_22, millington_sette_rt60_22};
        // -S ln(1-alpha) ~ MIN_POSITIVE^2 underflows;
        // RT60 = 24 ln10 * MIN_POSITIVE/(343*MIN_POSITIVE^2).
        let mp = f64::MIN_POSITIVE;
        close_rel(
            eyring_rt60_22(mp, mp, mp).unwrap(),
            7.240_830_462_002_98e306,
            1.0e-9,
        );
        close_rel(
            millington_sette_rt60_22(mp, &[(mp, mp)]).unwrap(),
            7.240_830_462_002_98e306,
            1.0e-9,
        );
    }

    // ---- leap22b room geometry sqrt/ratio forms.

    #[test]
    fn proof27_room_geometry_scaled() {
        use crate::leap22b::{critical_distance_m22, reflections_per_sec22, schroeder_freq22};
        let mp = f64::MIN_POSITIVE;
        // sqrt(Q*R/(16 pi)) with Q = R = MIN_POSITIVE:
        // product underflows, root is MIN_POSITIVE/(4 sqrt pi).
        close_rel(
            critical_distance_m22(mp, mp).unwrap(),
            3.138_408_733_985_442_8e-309,
            1.0e-9,
        );
        // RT60/V = 1e7/MIN_POSITIVE overflows before the
        // root; 2000*sqrt of it is 4.24e160.
        close_rel(
            schroeder_freq22(1.0e7, mp).unwrap(),
            4.239_921_148_868_591_6e160,
            1.0e-12,
        );
        // Mean free path 4V/S overflows, so 343/mfp read
        // 0; the rate 343*S/(4V) is 1.9e-318.
        close_rel(
            reflections_per_sec22(1.0e12, mp).unwrap(),
            1.908_000_833_669_925_2e-318,
            1.0e-9,
        );
    }

    #[test]
    fn proof27_room_mode_component_overflow() {
        use crate::leap22b::room_mode_freq22;
        // nx/Lx = 1000/MIN_POSITIVE overflows (and its
        // square doubly so), but with c = MIN_POSITIVE
        // the mode is (c/2)(1000/Lx) = 500 Hz.
        let mp = f64::MIN_POSITIVE;
        close_rel(
            room_mode_freq22(mp, 1.0, 1.0, 1_000, 0, 0, mp).unwrap(),
            500.0,
            1.0e-12,
        );
        // Guard: ordinary axial mode.
        close_rel(
            room_mode_freq22(3.43, 1.0, 1.0, 1, 0, 0, 343.0).unwrap(),
            50.0,
            1.0e-12,
        );
    }

    #[test]
    fn proof27_string_freq_ratio_overflow() {
        use crate::leap22b::string_freq22;
        // T/mu = 1e9/MIN_POSITIVE overflows before the
        // root; sqrt of it over 2L is 1.06e152.
        let mp = f64::MIN_POSITIVE;
        close_rel(
            string_freq22(1.0e6, 1.0e9, mp).unwrap(),
            1.059_980_287_217_147_9e152,
            1.0e-12,
        );
    }

    // ---- leap22b plain products underflowing before a
    // ---- compensating division.

    #[test]
    fn proof27_doppler_sound_product_underflow() {
        use crate::leap22b::doppler_sound22;
        // f*(c+v_obs) = MIN_POSITIVE * 2*MIN_POSITIVE
        // underflows; over (c - v_src) = MIN_POSITIVE
        // the shifted frequency is MIN_POSITIVE... times
        // the ratio 2: exactly 2*MIN_POSITIVE.
        let mp = f64::MIN_POSITIVE;
        close_rel(
            doppler_sound22(mp, 2.0 * mp, mp, 0.0).unwrap(),
            2.0 * mp,
            1.0e-12,
        );
    }

    #[test]
    fn proof27_fmcw_range_product_underflow() {
        use crate::leap22b::fmcw_range_m22;
        // beat*c*chirp underflows at chirp =
        // MIN_POSITIVE; over 2B = 2*MIN_POSITIVE the
        // range is c*MIN_POSITIVE/2.
        let mp = f64::MIN_POSITIVE;
        close_rel(
            fmcw_range_m22(mp, mp, mp).unwrap(),
            299_792_458.0 * mp / 2.0,
            1.0e-12,
        );
    }

    #[test]
    fn proof27_samples_for_delay_subnormal_intermediate() {
        use crate::leap22b::samples_for_delay22;
        // delay/1000 flushes a subnormal delay through
        // the subnormal grid (25% error); the sample
        // count delay*rate/1000 is 1e-314.
        close_rel(
            samples_for_delay22(1.0e-320, 1.0e9).unwrap(),
            9.999_888_671_826_83e-315,
            1.0e-9,
        );
    }

    // ---- leap22b control: reciprocal/log and product
    // ---- forms at MIN_POSITIVE scales.

    #[test]
    fn proof27_delay_margin_phase_lag_subnormal_intermediate() {
        use crate::leap22b::{delay_margin_secs22, phase_lag_delay_deg22};
        // to_radians flushes a subnormal phase through
        // the subnormal grid before the division by a
        // MIN_POSITIVE crossover brings it back.
        let mp = f64::MIN_POSITIVE;
        close_rel(
            delay_margin_secs22(1.0e-320, mp).unwrap(),
            7.843_828_711_077_19e-15,
            1.0e-9,
        );
        // 360*freq lands subnormal before delay scales
        // it back: 360 * 1e-320 * 1e9 = 3.6e-309.
        close_rel(
            phase_lag_delay_deg22(1.0e9, 1.0e-320).unwrap(),
            3.599_959_921_857_658_8e-309,
            1.0e-9,
        );
    }

    #[test]
    fn proof27_integrator_windup_product_underflow() {
        use crate::leap22b::integrator_windup_time22;
        // ki*|error| = 1e-400 underflows; limit/(ki*error)
        // = 1e-100/1e-400 = 1e300, not inf/None.
        close_rel(
            integrator_windup_time22(1.0e-200, 1.0e-200, 1.0e-100).unwrap(),
            1.0e300,
            1.0e-12,
        );
    }
}
