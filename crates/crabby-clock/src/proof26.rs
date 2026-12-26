//! Proof/depth round 26: hostile and false-ready corpus
//! beyond rounds 1-25, starting from proof25's recorded
//! candidates (lineweaver_burk23 reciprocal-overflow
//! scaling, leap22 thermal/battery scaled-product cluster,
//! main.rs remaining forged-field paths) plus the adjacent
//! log-ratio and scaled-product forms those candidates
//! exposed. The epidemic clamp candidate was checked: at
//! dt*(beta+gamma) = 1 RK4 neither leaves [0, 1] nor loses
//! conservation in the swept grid, so no seed there. The
//! GTFS multi-row frequency expansion candidate would be
//! new pub API, so it stays a candidate, not a seed.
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

    // ---- lineweaver_burk23: reciprocals of tiny
    // ---- substrates overflowed the centered sums
    // ---- (dx*dx = inf) or the reciprocal itself
    // ---- (1/subnormal = inf), refusing representable
    // ---- (vmax, km).

    #[test]
    fn proof26_lineweaver_tiny_substrate() {
        use crate::leap23::lineweaver_burk23;
        // vmax = 1, km = 1e-200: rates 1/2, 2/3, 3/4.
        let (vmax, km) =
            lineweaver_burk23(&[(1.0e-200, 0.5), (2.0e-200, 2.0 / 3.0), (3.0e-200, 0.75)]).unwrap();
        close_rel(vmax, 1.0, 1.0e-12);
        close_rel(km, 1.0e-200, 1.0e-12);
        // vmax = km = 1e-200: rates scale down with it.
        let (vmax, km) = lineweaver_burk23(&[
            (1.0e-200, 5.0e-201),
            (2.0e-200, 2.0e-200 / 3.0),
            (3.0e-200, 7.5e-201),
        ])
        .unwrap();
        close_rel(vmax, 1.0e-200, 1.0e-12);
        close_rel(km, 1.0e-200, 1.0e-12);
    }

    #[test]
    fn proof26_lineweaver_min_positive_substrate() {
        use crate::leap23::lineweaver_burk23;
        // km = MIN_POSITIVE (the positive-input floor),
        // vmax = 1: reciprocals are ~4.5e307 and their
        // centered squares overflowed. (Subnormal inputs
        // stay refused by the MIN_POSITIVE convention.)
        let mp = f64::MIN_POSITIVE;
        let (vmax, km) =
            lineweaver_burk23(&[(mp, 0.5), (2.0 * mp, 2.0 / 3.0), (3.0 * mp, 0.75)]).unwrap();
        close_rel(vmax, 1.0, 1.0e-12);
        close_rel(km, mp, 1.0e-12);
        // Guard: ordinary points and a negative-slope
        // (rate falling as substrate rises) refusal.
        let (vmax, km) = lineweaver_burk23(&[(1.0, 0.5), (2.0, 2.0 / 3.0), (3.0, 0.75)]).unwrap();
        close_rel(vmax, 1.0, 1.0e-12);
        close_rel(km, 1.0, 1.0e-12);
        assert_eq!(
            lineweaver_burk23(&[(1.0, 0.75), (2.0, 2.0 / 3.0), (3.0, 0.5)]),
            None
        );
    }

    // ---- leap22 thermal scaled products: numerator and
    // ---- denominator products underflowed to 0/0 or a
    // ---- false 0 although the quotients are tame.

    #[test]
    fn proof26_lumped_biot_diffusivity_scaled() {
        use crate::leap22::{biot_number22, lumped_tau_secs22, thermal_diffusivity22};
        let mp = f64::MIN_POSITIVE;
        close_rel(lumped_tau_secs22(mp, mp, mp, mp).unwrap(), 1.0, 1.0e-12);
        close_rel(biot_number22(mp, mp, mp).unwrap(), mp, 1.0e-12);
        // rho*cp underflows; alpha = 1e-100 / 1e-400.
        close_rel(
            thermal_diffusivity22(1.0e-100, 1.0e-200, 1.0e-200).unwrap(),
            1.0e300,
            1.0e-12,
        );
    }

    #[test]
    fn proof26_fourier_conduction_penetration_scaled() {
        use crate::leap22::{conduction_time_secs22, fourier_number22, penetration_depth_m22};
        let mp = f64::MIN_POSITIVE;
        close_rel(fourier_number22(mp, mp, mp).unwrap(), 1.0, 1.0e-12);
        // Fo*L^2 underflows; t = 1e9 * 1e-400 / MIN_POSITIVE.
        close_rel(
            conduction_time_secs22(mp, 1.0e-200, 1.0e9).unwrap(),
            4.494e-84,
            1.0e-3,
        );
        // alpha*t underflows; sqrt(MIN_POSITIVE^2) is
        // MIN_POSITIVE, not 0.
        close_rel(penetration_depth_m22(mp, mp).unwrap(), mp, 1.0e-12);
    }

    #[test]
    fn proof26_newton_log_ratio_and_rate() {
        use crate::leap22::{newton_k_from_reading22, newton_rate22, newton_time_to_temp22};
        // Gap ratio 5000 / 5e-324 overflows; its log is
        // ~753, so the time / fitted k are tame.
        let tiny = f64::from_bits(1);
        let t = newton_time_to_temp22(5_000.0, 0.0, tiny, 1.0).unwrap();
        assert!(t > 750.0 && t < 756.0, "t={t}");
        let k = newton_k_from_reading22(5_000.0, 0.0, 1.0, tiny).unwrap();
        assert!(k > 750.0 && k < 756.0, "k={k}");
        // Gap to a 5000 C environment decayed to 4e-13:
        // the rounded temperature equals the environment,
        // but the rate k*gap is 4e-6, not 0.
        let t = (5_000.0f64 / 4.0e-13).ln() / 1.0e7;
        close_rel(
            newton_rate22(0.0, 5_000.0, 1.0e7, t).unwrap(),
            4.0e-6,
            1.0e-3,
        );
    }

    #[test]
    fn proof26_lethality_integral_and_equivalent_scaled() {
        use crate::leap22::{
            degree_minutes_above22, equivalent_time_at_ref22, lethality_integral22,
        };
        // Rate 1e308 at both ends: r0 + r1 overflowed
        // although dt = 1e-300 makes the integral 1e8.
        close_rel(
            lethality_integral22(&[(0.0, 308.0), (1.0e-300, 308.0)], 0.0, 1.0).unwrap(),
            1.0e8,
            1.0e-12,
        );
        // Rate 1e-330 underflows to 0 although 1e12 minutes
        // at that rate is 1e-318 equivalent minutes.
        let eq = equivalent_time_at_ref22(1.0e12, 0.0, 330.0, 1.0).unwrap();
        assert!(eq > 0.0 && eq < 1.0e-317, "eq={eq}");
        close_rel(eq, 1.0e-318, 1.0e-3);
        // dt * 0.5 flushed a subnormal dt to 0.
        let tiny = f64::from_bits(1);
        let deg = degree_minutes_above22(&[(0.0, 5_000.0), (tiny, 5_000.0)], 0.0).unwrap();
        assert!(deg > 0.0, "deg={deg}");
        close_rel(deg, tiny * 5_000.0, 1.0e-3);
    }

    #[test]
    fn proof26_activation_and_q10_log_ratio() {
        use crate::leap22::{activation_energy_from_rates22, q10_from_rates22};
        let mp = f64::MIN_POSITIVE;
        // k2/k1 overflows; ln(k2/k1) ~ 1399 and the
        // 1/T difference is ~4.49e307, so Ea is tame.
        let ea = activation_energy_from_rates22(mp, mp, 1.0e300, 100_000.0).unwrap();
        close_rel(ea, 2.589e-304, 1.0e-3);
        // Same overflow inside the Q10 power.
        close_rel(
            q10_from_rates22(mp, 0.0, 1.0e300, 5_000.0).unwrap(),
            16.417,
            1.0e-3,
        );
    }

    #[test]
    fn proof26_heating_and_flux_scaled() {
        use crate::leap22::{
            charge_time_from_power22, conduction_flux_w_m2_22, heating_time_secs22,
        };
        let mp = f64::MIN_POSITIVE;
        // efficiency*power underflows to 0: energy/(eta P)
        // read as inf/None although it is 1/MIN_POSITIVE.
        close_rel(heating_time_secs22(mp, mp, mp).unwrap(), 1.0 / mp, 1.0e-12);
        close_rel(
            charge_time_from_power22(mp, mp, mp).unwrap(),
            1.0 / mp,
            1.0e-12,
        );
        // k*delta_T underflows although dividing by the
        // equally tiny thickness brings the flux back.
        close_rel(
            conduction_flux_w_m2_22(1.0e-200, 1.0e-200, 0.0, 1.0e-200).unwrap(),
            1.0e-200,
            1.0e-12,
        );
    }

    #[test]
    fn proof26_radiative_factored_and_scaled() {
        use crate::leap22::{radiative_power_w22, STEFAN_BOLTZMANN22};
        // T_s^4 - T_env^4 cancels at a 1e-10 C difference
        // near 100 C (relative error ~1e-4); the factored
        // form is exact at the same inputs.
        let (surface, env) = (100.0, 100.0 - 1.0e-10);
        let (ts, te) = (surface + 273.15, env + 273.15);
        // (surface - env), not (ts - te): the Kelvin
        // shift rounds at ulp(373) ~ 5.7e-14, a 5.7e-4
        // relative error on a 1e-10 gap.
        let expected = STEFAN_BOLTZMANN22 * (surface - env) * (ts + te) * (ts * ts + te * te);
        close_rel(
            radiative_power_w22(1.0, 1.0, surface, env).unwrap(),
            expected,
            1.0e-12,
        );
        // eps*sigma*A underflows although T^4 brings the
        // power back to a subnormal 4.38e-313.
        let p = radiative_power_w22(1.0e-160, 1.0e-160, 5_000.0, -273.15).unwrap();
        assert!(p > 0.0, "p={p}");
        close_rel(p, 4.384e-313, 1.0e-3);
    }

    // ---- leap22 battery scaled products / log ratios.

    #[test]
    fn proof26_peukert_scaled() {
        use crate::leap22::{peukert_capacity_ah22, peukert_runtime_hours22};
        // Rated current 1e9/1e-300 overflows; the effective
        // capacity is 1e9 * (1e300)^0.5 = 1e159.
        close_rel(
            peukert_capacity_ah22(1.0e9, 1.0e-300, 1.0e9, 1.5).unwrap(),
            1.0e159,
            1.0e-12,
        );
        // Rated current underflows to 0; ratio is 1e-7, so
        // capacity is MIN_POSITIVE * sqrt(1e-7).
        let mp = f64::MIN_POSITIVE;
        let cap = peukert_capacity_ah22(mp, 1.0e7, mp, 1.5).unwrap();
        assert!(cap > 0.0, "cap={cap}");
        close_rel(cap, mp * 1.0e-7f64.sqrt(), 1.0e-9);
        close_rel(
            peukert_runtime_hours22(mp, 1.0e7, mp, 1.5).unwrap(),
            1.0e-7f64.sqrt(),
            1.0e-9,
        );
        // Guard: k = 1 is the ideal battery at any scale.
        close_rel(
            peukert_capacity_ah22(100.0, 20.0, 10.0, 1.0).unwrap(),
            100.0,
            1.0e-12,
        );
    }

    #[test]
    fn proof26_battery_time_scaled() {
        use crate::leap22::{charge_time_cc22, cv_time_to_current22, runtime_from_power22};
        let mp = f64::MIN_POSITIVE;
        // efficiency*energy underflows.
        close_rel(runtime_from_power22(mp, mp, mp).unwrap(), mp, 1.0e-12);
        // efficiency*current underflows in the denominator.
        close_rel(
            charge_time_cc22(mp, 0.0, 1.0, mp, mp).unwrap(),
            1.0 / mp,
            1.0e-12,
        );
        // i0/i_target overflows; tau*ln(ratio) is tame.
        close_rel(
            cv_time_to_current22(1.0e9, mp, mp).unwrap(),
            1.622e-305,
            1.0e-3,
        );
    }

    #[test]
    fn proof26_soc_discharge_and_coulomb_scaled() {
        use crate::leap22::{coulomb_count_soc22, soc_after_discharge22};
        let mp = f64::MIN_POSITIVE;
        // Drawn fraction is MIN_POSITIVE (current*hours
        // underflowed to 0): discharging an empty battery
        // must refuse, not report SOC 0 ready.
        assert_eq!(soc_after_discharge22(0.0, mp, mp, mp), None);
        // Guard: the same draw from half charge is fine.
        assert_eq!(soc_after_discharge22(0.5, mp, mp, mp), Some(0.5));
        // Per-sample delta MIN_POSITIVE/3600 (the current*dt
        // product underflowed to 0).
        let soc = coulomb_count_soc22(0.0, mp, &[(mp, mp)]).unwrap();
        assert!(soc > 0.0, "soc={soc}");
        close_rel(soc, mp / 3_600.0, 1.0e-9);
    }
}
