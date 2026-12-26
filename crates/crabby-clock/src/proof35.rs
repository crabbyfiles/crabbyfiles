//! Proof/depth round 35: hostile and false-ready corpus
//! beyond rounds 1-34, from proof34's recorded candidates
//! (slice-sum accuracy in coalescent/cohort-style verbs
//! beyond parallel-branching/life-expectancy, and remaining
//! formed-sum inputs inside log ratios in other leaps).
//! The slice verbs in leap20/21/22/22b still summed naively:
//! thousands of terms below half the running total's spacing
//! vanished entirely, which is a ~1e-12 relative error in a
//! plain total, a factor-of-two error where a complement
//! (`1 - sigma` in priority waits) amplifies the dropped
//! load, a false refusal where the isochron normal-equation
//! sums cancel, and a missed threshold day in accumulated
//! GDD. The log-of-sum verbs (SPL sum, Leq, mean kinetic
//! temperature, parallel reliability) inherited the same
//! dropped terms inside their logs.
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

    fn close_abs(actual: f64, expected: f64, abs: f64) {
        assert!(
            actual.is_finite() && (actual - expected).abs() <= abs,
            "expected {expected} +- {abs}, got {actual}"
        );
    }

    // ---- Slice sums whose complement/threshold amplifies
    // the dropped terms.

    #[test]
    fn proof35_priority_waits_dropped_load() {
        use crate::leap21::{priority_mean_waits21, PriorityClass21};
        // One class at load 1 - 2e-12 plus 9999 classes at
        // load 5e-17 each: the naive cumulative sigma
        // dropped every tiny load below half its spacing,
        // so 1 - sigma read 2e-12 instead of about
        // 1.5e-12 and the last wait was about 44% short.
        let mut classes = vec![PriorityClass21 {
            arrival: 1.0 - 2.0e-12,
            service_mean: 1.0,
            service_second_moment: 1.0,
        }];
        classes.extend(std::iter::repeat_n(
            PriorityClass21 {
                arrival: 5.0e-17,
                service_mean: 1.0,
                service_second_moment: 1.0,
            },
            9_999,
        ));
        let waits = priority_mean_waits21(&classes).unwrap();
        close_rel(*waits.last().unwrap(), 2.222_131_095_091_479_8e23, 1.0e-12);
        // Guard: two ordinary classes.
        let guard = priority_mean_waits21(&[
            PriorityClass21 {
                arrival: 1.0,
                service_mean: 0.5,
                service_second_moment: 0.25,
            },
            PriorityClass21 {
                arrival: 0.5,
                service_mean: 0.5,
                service_second_moment: 0.25,
            },
        ])
        .unwrap();
        close_rel(guard[0], 0.375, 1.0e-12);
        close_rel(guard[1], 1.5, 1.0e-12);
    }

    #[test]
    fn proof35_isochron_cluster_cancellation() {
        use crate::leap20::{isochron_fit20, DecaySystem20, IsochronPoint20};
        // A tiny-weight outlier as the reference point and
        // 9999 unit-weight points clustered at x ~ 1e8 on
        // the exact line y = x: the naive centered sums
        // cancelled sxx (true value about 2) to -16384 and
        // the fit refused an exact line.
        let mut points = vec![IsochronPoint20 {
            x: 0.0,
            y: 0.0,
            sigma_y: 1.0e8,
        }];
        points.extend(std::iter::repeat_n(
            IsochronPoint20 {
                x: 1.0e8,
                y: 1.0e8,
                sigma_y: 1.0,
            },
            9_998,
        ));
        points.push(IsochronPoint20 {
            x: 1.0e8 + 1.0,
            y: 1.0e8 + 1.0,
            sigma_y: 1.0,
        });
        let fit = isochron_fit20(DecaySystem20::RbSr, &points).unwrap();
        close_rel(fit.slope, 1.0, 1.0e-12);
        close_abs(fit.intercept, 0.0, 1.0e-6);
        assert_eq!(fit.points, 10_000);
        // Guard: an ordinary three-point line.
        let guard = isochron_fit20(
            DecaySystem20::RbSr,
            &[
                IsochronPoint20 {
                    x: 0.0,
                    y: 1.0,
                    sigma_y: 1.0,
                },
                IsochronPoint20 {
                    x: 1.0,
                    y: 3.0,
                    sigma_y: 1.0,
                },
                IsochronPoint20 {
                    x: 2.0,
                    y: 5.0,
                    sigma_y: 1.0,
                },
            ],
        )
        .unwrap();
        close_rel(guard.slope, 2.0, 1.0e-12);
        close_abs(guard.intercept, 1.0, 1.0e-12);
    }

    #[test]
    fn proof35_gdd_accumulation_and_threshold() {
        use crate::leap20::{accumulated_gdd20, gdd_reached_day20, DayTemps20};
        // One 1-degree day plus 9999 days of 1e-16 GDD:
        // the naive total dropped every tiny day, and the
        // threshold search never reached a target the true
        // accumulation crosses at day 5001
        // (the target literal itself rounds above 1 + 5e-13).
        let mut days = vec![DayTemps20 {
            tmax_c: 1.0,
            tmin_c: 1.0,
        }];
        days.extend(std::iter::repeat_n(
            DayTemps20 {
                tmax_c: 1.0e-16,
                tmin_c: 1.0e-16,
            },
            9_999,
        ));
        close_rel(
            accumulated_gdd20(&days, 0.0, None).unwrap(),
            1.000_000_000_000_999_9,
            1.0e-14,
        );
        assert_eq!(
            gdd_reached_day20(&days, 0.0, None, 1.000_000_000_000_5),
            Some(5_001)
        );
        // Guards: an ordinary warm day.
        let guard = [DayTemps20 {
            tmax_c: 30.0,
            tmin_c: 20.0,
        }];
        close_rel(
            accumulated_gdd20(&guard, 10.0, None).unwrap(),
            15.0,
            1.0e-12,
        );
        assert_eq!(gdd_reached_day20(&guard, 10.0, None, 15.0), Some(0));
    }

    // ---- Log-of-sum slice verbs.

    #[test]
    fn proof35_spl_sum_and_leq_dropped_terms() {
        use crate::leap22b::{leq_db22, spl_sum22};
        // A 300 dB source plus 9999 sources at 130 dB: each
        // quiet power is 1e-17 of the loud one and the
        // naive power sum dropped them all, reading exactly
        // 300 dB instead of 300 + 4.34e-13. Leq's scaled
        // weighted sum dropped the same terms against 1.
        let mut levels = vec![300.0];
        levels.extend(std::iter::repeat_n(130.0, 9_999));
        close_abs(spl_sum22(&levels).unwrap(), 300.000_000_000_000_43, 1.0e-13);
        let mut samples = vec![(1.0, 300.0)];
        samples.extend(std::iter::repeat_n((1.0, 140.0), 9_999));
        close_abs(leq_db22(&samples).unwrap(), 260.000_000_000_004_34, 1.0e-13);
        // Guards: two equal sources.
        close_rel(
            spl_sum22(&[80.0, 80.0]).unwrap(),
            83.010_299_956_639_81,
            1.0e-12,
        );
        close_rel(
            leq_db22(&[(1.0, 80.0), (1.0, 80.0)]).unwrap(),
            80.0,
            1.0e-12,
        );
    }

    #[test]
    fn proof35_parallel_reliability_log_sum() {
        use crate::leap21::parallel_reliability21;
        // One component at 0.5 plus 9999 at 5e-17: each
        // ln1p(-r) term fell below half the running log
        // sum's spacing and the reliability read exactly
        // 0.5 instead of 0.5 + 2.5e-13.
        let mut reliabilities = vec![0.5];
        reliabilities.extend(std::iter::repeat_n(5.0e-17, 9_999));
        close_rel(
            parallel_reliability21(&reliabilities).unwrap(),
            0.500_000_000_000_25,
            1.0e-14,
        );
        // Guard: two coin flips.
        close_rel(parallel_reliability21(&[0.5, 0.5]).unwrap(), 0.75, 1.0e-12);
    }

    #[test]
    fn proof35_mean_kinetic_temp_scaled_sum() {
        use crate::leap22::mean_kinetic_temp_c22;
        // One hot reading whose scaled Boltzmann factor is
        // 1 plus 9999 cold readings at about 5e-17 each:
        // the naive scaled sum dropped the cold terms and
        // the MKT read about 6.1e-12 C low.
        let mut temps = vec![1_000.0];
        temps.extend(std::iter::repeat_n(-240.11, 9_999));
        close_abs(
            mean_kinetic_temp_c22(&temps, 10_585.558_082_301_797).unwrap(),
            -148.457_780_777_375_97,
            2.0e-12,
        );
        // Guard: equal readings return that temperature.
        close_abs(
            mean_kinetic_temp_c22(&[25.0, 25.0], 83_144.0).unwrap(),
            25.0,
            1.0e-9,
        );
    }

    #[test]
    fn proof35_millington_scaled_sum() {
        use crate::leap22b::millington_sette_rt60_22;
        // One surface with absorption term ln 2 plus 9999
        // surfaces at 1e-16 of it: the scaled denominator
        // sum dropped the tiny surfaces and the RT60 read
        // about 6.9e-13 relative high.
        let mut surfaces = vec![(1.0, 0.5)];
        surfaces.extend(std::iter::repeat_n((1.0e-16, 0.5), 9_999));
        close_rel(
            millington_sette_rt60_22(1.0, &surfaces).unwrap(),
            0.232_438_117_426_288_6,
            1.0e-13,
        );
        // Guard: a single ordinary surface.
        close_rel(
            millington_sette_rt60_22(100.0, &[(10.0, 0.5)]).unwrap(),
            2.324_381_174_265_21,
            1.0e-12,
        );
    }

    // ---- Plain slice totals and segment integrals.

    #[test]
    fn proof35_u_value_resistance_sum() {
        use crate::leap22::u_value22;
        // A unit resistance plus 9999 resistances of 1e-16:
        // the naive total dropped them and U read exactly
        // 1 instead of 1 - 1e-12.
        let mut resistances = vec![1.0];
        resistances.extend(std::iter::repeat_n(1.0e-16, 9_999));
        close_rel(
            u_value22(&resistances).unwrap(),
            0.999_999_999_999_000_1,
            1.0e-14,
        );
        // Guard: three ordinary layers.
        close_rel(u_value22(&[1.0, 2.0, 3.0]).unwrap(), 1.0 / 6.0, 1.0e-12);
    }

    #[test]
    fn proof35_lethality_and_degree_minutes_segment_sums() {
        use crate::leap22::{degree_minutes_above22, f0_integral22, lethality_integral22};
        // A unit segment, a half-unit transition segment,
        // then 9997 segments of 1e-16: the naive total
        // dropped every tiny segment against 1.5.
        let mut profile = vec![(0.0, 0.0), (1.0, 0.0), (2.0, -16.0)];
        profile.extend((3..10_000).map(|t| (t as f64, -16.0)));
        close_rel(
            lethality_integral22(&profile, 0.0, 1.0).unwrap(),
            1.500_000_000_000_999_6,
            1.0e-14,
        );
        let mut degree_profile = vec![(0.0, 1.0), (1.0, 1.0), (2.0, 1.0e-16)];
        degree_profile.extend((3..10_000).map(|t| (t as f64, 1.0e-16)));
        close_rel(
            degree_minutes_above22(&degree_profile, 0.0).unwrap(),
            1.500_000_000_000_999_6,
            1.0e-14,
        );
        // Guards: ten minutes at the F0 reference, and an
        // ordinary degree-minute trapezoid.
        close_rel(
            f0_integral22(&[(0.0, 121.1), (10.0, 121.1)]).unwrap(),
            10.0,
            1.0e-12,
        );
        close_rel(
            degree_minutes_above22(&[(0.0, 10.0), (2.0, 20.0)], 5.0).unwrap(),
            20.0,
            1.0e-12,
        );
    }

    #[test]
    fn proof35_input_lag_and_startup_lost_sums() {
        use crate::leap21::{input_lag_total_ms21, startup_lost_time_secs21};
        // A 10000 ms component plus 9999 components of
        // 5e-13 ms, and a 600 s headway plus 9999 headways
        // 5e-14 s over the saturation headway: both naive
        // totals dropped the tiny terms.
        let mut components = vec![10_000.0];
        components.extend(std::iter::repeat_n(5.0e-13, 9_999));
        close_rel(
            input_lag_total_ms21(&components).unwrap(),
            10_000.000_000_005,
            1.0e-14,
        );
        let mut headways = vec![600.0];
        headways.extend(std::iter::repeat_n(0.003_600_000_000_05, 9_999));
        close_rel(
            startup_lost_time_secs21(&headways, 1.0e6).unwrap(),
            599.996_400_000_5,
            1.0e-14,
        );
        // Guards: ordinary components and headways.
        close_rel(
            input_lag_total_ms21(&[1.0, 2.0, 3.0]).unwrap(),
            6.0,
            1.0e-12,
        );
        close_rel(
            startup_lost_time_secs21(&[2.0, 3.0], 3_600.0).unwrap(),
            3.0,
            1.0e-12,
        );
    }

    #[test]
    fn proof35_coulomb_count_tiny_deltas() {
        use crate::leap22::coulomb_count_soc22;
        // 9999 one-second samples at 1.8e-13 A into a 1 Ah
        // cell: each delta is 5e-17 of charge, below half
        // the SOC's spacing at 0.5, so the naive gauge
        // never moved although the true charge rose 5e-13.
        let profile = vec![(1.0, 1.8e-13); 9_999];
        close_rel(
            coulomb_count_soc22(0.5, 1.0, &profile).unwrap(),
            0.500_000_000_000_499_9,
            1.0e-14,
        );
        // Guard: an ordinary charge step.
        close_rel(
            coulomb_count_soc22(0.5, 1.0, &[(3_600.0, 0.1)]).unwrap(),
            0.6,
            1.0e-12,
        );
    }
}
