//! Proof/depth round 36: hostile and false-ready corpus
//! beyond rounds 1-35, from proof35's recorded candidates
//! (remaining naive slice sums in leap6-19 stats/fit verbs
//! -- autocorrelation, consistency top-share, Allan/TIE,
//! ring stats, fit_rate centered sums -- and
//! series-reliability product rounding accumulation).
//! The leap12/13/15/18/19 stats verbs still summed naively:
//! thousands of terms below half the running total's
//! spacing vanished, and two verbs formed deviations
//! against a mean/origin whose own grid was coarser than
//! the variation (autocorrelation centred on an outlier
//! first value, ring Pearson against a 1e9 mean whose ulp
//! exceeded the whole variation), so the reported
//! correlation was wrong in the fifth decimal, not the
//! thirteenth. Series reliability multiplied 10,000
//! factors naively and drifted several ulps.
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

    // ---- leap12 time-series analytics.

    #[test]
    fn proof36_autocorrelation_outlier_origin() {
        use crate::leap12::autocorrelation;
        // A +1 spike, 4094 alternating +-5e-9 values and a
        // -1 spike: centring on the first value formed the
        // tiny deviations as (-1 +- 5e-9) + 1, whose grid
        // error is ~2e-8 relative to the variation, and
        // the naive denominator dropped every tiny square.
        // Lag-1 read about 6e-9 relative low.
        let mut series = vec![1.0];
        series.extend((0..4_094).map(|i| if i % 2 == 0 { 5.0e-9 } else { -5.0e-9 }));
        series.push(-1.0);
        let acf = autocorrelation(&series, 1).unwrap();
        close_rel(acf[0], 4.999_948_837_499_744_5e-9, 1.0e-12);
        // Guard: a plain alternating series.
        let guard = autocorrelation(&[1.0, -1.0, 1.0, -1.0, 1.0, -1.0, 1.0, -1.0], 1).unwrap();
        close_rel(guard[0], -0.875, 1.0e-12);
    }

    #[test]
    fn proof36_seasonal_indices_dropped_tiny_phase() {
        use crate::leap12::seasonal_indices;
        // One unit value in phase 0, then 4095 values of
        // 1e-16: the naive phase-0 and overall sums each
        // dropped every tiny term against 1, so index 0
        // read exactly 2 instead of 2 - 4.1e-13.
        let mut series = vec![1.0];
        series.extend(std::iter::repeat_n(1.0e-16, 4_095));
        let indices = seasonal_indices(&series, 2).unwrap();
        close_abs(indices[0], 1.999_999_999_999_590_3, 1.0e-14);
        close_rel(indices[1], 4.095_999_999_998_322_7e-13, 1.0e-13);
        // Guard: a plain two-phase series.
        let guard = seasonal_indices(&[2.0, 1.0, 2.0, 1.0], 2).unwrap();
        close_rel(guard[0], 4.0 / 3.0, 1.0e-12);
        close_rel(guard[1], 2.0 / 3.0, 1.0e-12);
    }

    #[test]
    fn proof36_consistency_mean_and_std_dropped_terms() {
        use crate::leap12::consistency_report;
        // One unit day plus 4095 days of 1e-16: the naive
        // mean dropped every tiny day against 1 and read
        // about 4.1e-13 relative low. Separately, a 2, a 0
        // and 4094 days alternating 1 +- 5e-9: the naive
        // variance sum dropped every (5e-9)^2 term against
        // the two unit squares.
        let mut values = vec![1.0];
        values.extend(std::iter::repeat_n(1.0e-16, 4_095));
        let report = consistency_report(&values).unwrap();
        close_rel(report.mean, 0.000_244_140_625_000_1, 1.0e-14);
        let mut spread = vec![2.0, 0.0];
        spread.extend((0..4_094).map(|i| {
            if i % 2 == 0 {
                1.0 + 5.0e-9
            } else {
                1.0 - 5.0e-9
            }
        }));
        let spread = consistency_report(&spread).unwrap();
        close_rel(spread.std_dev, 0.022_097_086_912_080_174, 5.0e-15);
        // Guard: four ordinary days.
        let guard = consistency_report(&[1.0, 2.0, 3.0, 4.0]).unwrap();
        close_rel(guard.mean, 2.5, 1.0e-12);
        close_rel(guard.std_dev, 1.25f64.sqrt(), 1.0e-12);
    }

    #[test]
    fn proof36_change_point_regime_mean() {
        use crate::leap12::change_points;
        // 2048 ones, then 2048 values alternating +-1e-7:
        // the naive regime-mean sum accumulated rounding
        // against a running total near 2048 and reported
        // mean_after about 1.75e-14 instead of exactly 0.
        let mut series = vec![1.0; 2_048];
        series.extend((0..2_048).map(|i| if i % 2 == 0 { 1.0e-7 } else { -1.0e-7 }));
        let points = change_points(&series, 1.0, 4).unwrap();
        assert_eq!(points.len(), 1);
        assert_eq!(points[0].index, 2_048);
        close_abs(points[0].mean_before, 1.0, 1.0e-12);
        close_abs(points[0].mean_after, 0.0, 1.0e-15);
        // Guard: a plain level shift.
        let mut guard_series = vec![0.0; 16];
        guard_series.extend(std::iter::repeat_n(10.0, 16));
        let guard = change_points(&guard_series, 1.0, 4).unwrap();
        assert_eq!(guard.len(), 1);
        assert_eq!(guard[0].index, 16);
        close_abs(guard[0].mean_before, 0.0, 1.0e-12);
        close_abs(guard[0].mean_after, 10.0, 1.0e-12);
    }

    #[test]
    fn proof36_holt_sse_dropped_tiny_errors() {
        use crate::leap12::holt_forecast;
        // A unit step then 4094 values alternating
        // 1 +- 5e-9: the winning (alpha, beta) SSE is
        // about 1.02, against which the naive sum dropped
        // the tiny squared errors, so residual sigma read
        // about 1.1e-13 relative low.
        let mut series = vec![0.0, 1.0];
        series.extend((0..4_094).map(|i| {
            if i % 2 == 0 {
                1.0 + 5.0e-9
            } else {
                1.0 - 5.0e-9
            }
        }));
        let forecast = holt_forecast(&series, 1).unwrap();
        close_abs(forecast.alpha, 0.95, 1.0e-12);
        close_abs(forecast.beta, 0.95, 1.0e-12);
        close_rel(forecast.residual_sigma, 0.015_803_181_441_693_8, 2.0e-14);
        // Guard: a constant series forecasts itself.
        let guard = holt_forecast(&[5.0; 8], 2).unwrap();
        close_abs(guard.points[0], 5.0, 1.0e-12);
        close_abs(guard.residual_sigma, 0.0, 1.0e-12);
    }

    // ---- Allan / TIE / TDEV timing metrology.

    #[test]
    fn proof36_allan_deviation_dropped_tiny_squares() {
        use crate::leap13::allan_deviation;
        // Exact-binary quadratic phase (second difference
        // 2^-26 throughout) plus a unit spike at sample 1:
        // each tiny ratio square is about 5.6e-17, below
        // half the spacing of the running sum near 1.25,
        // so 65533 of them vanished and the deviation read
        // about 1.45e-12 relative low.
        let c = 2.0f64.powi(-26);
        let mut phase: Vec<f64> = (0..65_536)
            .map(|i| c * (i as f64) * ((i - 1) as f64) / 2.0)
            .collect();
        phase[1] += 1.0;
        let curve = allan_deviation(&phase, 1.0).unwrap();
        close_abs(curve[0].tau_secs, 1.0, 1.0e-12);
        close_rel(curve[0].deviation, 0.006_176_417_781_993_613, 1.0e-13);
        // Guard: unit second differences throughout.
        let guard_phase: Vec<f64> = (0..16)
            .map(|i| (i as f64) * ((i - 1) as f64) / 2.0)
            .collect();
        let guard = allan_deviation(&guard_phase, 1.0).unwrap();
        close_rel(guard[0].deviation, 0.5f64.sqrt(), 1.0e-12);
    }

    #[test]
    fn proof36_tie_stats_mean_and_rms_dropped_terms() {
        use crate::leap15::tie_stats15;
        // One unit sample plus 16383 samples of 1e-16: the
        // naive mean dropped every tiny sample against 1.
        // Separately, a unit sample plus alternating
        // +-5e-9 samples: the naive mean-square dropped
        // every (5e-9)^2 term against 1.
        let mut phase = vec![1.0];
        phase.extend(std::iter::repeat_n(1.0e-16, 16_383));
        let stats = tie_stats15(&phase, 1.0).unwrap();
        close_rel(stats.mean_ns, 6.103_515_625_01e-5, 1.0e-13);
        let mut spread = vec![1.0];
        spread.extend((0..16_383).map(|i| if i % 2 == 0 { 5.0e-9 } else { -5.0e-9 }));
        let spread = tie_stats15(&spread, 1.0).unwrap();
        close_rel(spread.rms_ns, 0.007_812_500_000_001_6, 5.0e-14);
        // Guard: a plain alternating series.
        let guard = tie_stats15(&[1.0, -1.0, 1.0, -1.0], 1.0).unwrap();
        close_abs(guard.mean_ns, 0.0, 1.0e-12);
        close_rel(guard.rms_ns, 1.0, 1.0e-12);
    }

    #[test]
    fn proof36_tdev_dropped_tiny_squares() {
        use crate::leap15::tdev_series15;
        // The Allan construction at TDEV scale: inner
        // second differences are about -2, 1, then 2^-26
        // throughout; the naive sum of squares dropped
        // every (2^-26)^2 term against about 5 and TDEV
        // read about 3.6e-13 relative low.
        let c = 2.0f64.powi(-26);
        let mut phase: Vec<f64> = (0..16_384)
            .map(|i| c * (i as f64) * ((i - 1) as f64) / 2.0)
            .collect();
        phase[1] += 1.0;
        let curve = tdev_series15(&phase, 1.0, &[1]).unwrap();
        close_rel(curve[0].tdev_ns, 0.007_132_239_443_564_504, 5.0e-14);
        // Guard: unit second differences throughout.
        let guard_phase: Vec<f64> = (0..16)
            .map(|i| (i as f64) * ((i - 1) as f64) / 2.0)
            .collect();
        let guard = tdev_series15(&guard_phase, 1.0, &[1]).unwrap();
        close_rel(guard[0].tdev_ns, (1.0f64 / 6.0).sqrt(), 1.0e-12);
    }

    // ---- fit_rate / ring stats / resample / reliability.

    #[test]
    fn proof36_fit_rate_intercept_dropped_tiny_errors() {
        use crate::leap18::{fit_rate18, RateObs18};
        // Errors 0, 1, then 4094 errors of 1e-16 at daily
        // instants: the naive mean error dropped every
        // tiny error against 1, shifting the fitted
        // intercept by about 1e-16 s.
        let mut obs = vec![
            RateObs18 {
                unix: 0,
                error_secs: 0.0,
            },
            RateObs18 {
                unix: 86_400,
                error_secs: 1.0,
            },
        ];
        obs.extend((2..4_096).map(|i| RateObs18 {
            unix: 86_400 * i,
            error_secs: 1.0e-16,
        }));
        let fit = fit_rate18(&obs).unwrap();
        close_rel(fit.rate_s_per_day, -3.573_659_554_789_039e-7, 1.0e-12);
        close_abs(
            fit.error_at_first_secs,
            0.000_975_847_418_843_155_8,
            1.0e-17,
        );
        // Guard: an exact unit rate.
        let guard = fit_rate18(&[
            RateObs18 {
                unix: 0,
                error_secs: 0.0,
            },
            RateObs18 {
                unix: 86_400,
                error_secs: 1.0,
            },
            RateObs18 {
                unix: 172_800,
                error_secs: 2.0,
            },
        ])
        .unwrap();
        close_rel(guard.rate_s_per_day, 1.0, 1.0e-12);
        close_abs(guard.error_at_first_secs, 0.0, 1.0e-12);
    }

    #[test]
    fn proof36_ring_sensitivity_and_pearson_grids() {
        use crate::leap19::{mean_sensitivity19, ring_lag1_autocorr19};
        // 100 full-range jumps (sensitivity term about 2
        // each) then alternating 1 / 1+2^-52 (term 2^-52
        // each): once the running total reached about
        // 200, every tiny term fell below half its spacing
        // and vanished, about 1.1e-13 relative low.
        let mut series: Vec<f64> = (0..100)
            .map(|i| if i % 2 == 0 { 1.0e-9 } else { 1.0 })
            .collect();
        series.push(1.0);
        series.extend((0..(100_000 - 101)).map(|i| {
            if i % 2 == 0 {
                1.0 + 2.0f64.powi(-52)
            } else {
                1.0
            }
        }));
        close_rel(
            mean_sensitivity19(&series).unwrap(),
            0.001_980_019_796_238_184_3,
            1.0e-14,
        );
        // Half the series at 1e9, half one ulp above: the
        // mean's own grid (ulp 1.19e-7 at 1e9) is coarser
        // than the whole variation, so deviations formed
        // against the rounded mean read lag-1 correlation
        // about 1e-5 high (0.99999 for a true 0.99998).
        let ulp = 1.0e9f64.next_up() - 1.0e9;
        let mut block = vec![1.0e9 - ulp; 50_000];
        block.extend(std::iter::repeat_n(1.0e9, 50_000));
        close_abs(ring_lag1_autocorr19(&block).unwrap(), 0.999_98, 1.0e-12);
        // Guards: ordinary sensitivity and alternation.
        close_rel(
            mean_sensitivity19(&[1.0, 2.0, 1.0]).unwrap(),
            2.0 / 3.0,
            1.0e-12,
        );
        let alternating: Vec<f64> = (0..16)
            .map(|i| if i % 2 == 0 { 1.0 } else { 2.0 })
            .collect();
        close_abs(ring_lag1_autocorr19(&alternating).unwrap(), -1.0, 1.0e-12);
    }

    #[test]
    fn proof36_resample_bucket_sum_dropped_tiny_values() {
        use crate::leap14::{resample_series, BucketAgg, TsPoint};
        // One unit sample plus 65535 samples of 5e-17 in
        // a single bucket: the naive bucket sum dropped
        // every tiny sample against 1 and read exactly 1.
        let mut points = vec![TsPoint {
            unix: 0,
            value: 1.0,
        }];
        points.extend((1..65_536).map(|i| TsPoint {
            unix: i,
            value: 5.0e-17,
        }));
        let buckets = resample_series(&points, 0, 65_536, BucketAgg::Sum).unwrap();
        assert_eq!(buckets.len(), 1);
        close_rel(buckets[0].value.unwrap(), 1.000_000_000_003_276_7, 1.0e-14);
        // Guard: an ordinary bucket sum.
        let guard = resample_series(
            &[
                TsPoint {
                    unix: 0,
                    value: 1.0,
                },
                TsPoint {
                    unix: 1,
                    value: 2.0,
                },
                TsPoint {
                    unix: 2,
                    value: 3.0,
                },
            ],
            0,
            10,
            BucketAgg::Sum,
        )
        .unwrap();
        close_rel(guard[0].value.unwrap(), 6.0, 1.0e-12);
    }

    #[test]
    fn proof36_series_reliability_product_drift() {
        use crate::leap21::series_reliability21;
        // 10,000 components at 0.99999: sequential
        // multiplication accumulated rounding to about
        // 6.3e-15 relative low, several ulps of drift.
        let reliabilities = vec![0.999_99; 10_000];
        close_rel(
            series_reliability21(&reliabilities).unwrap(),
            0.904_836_965_614_759_3,
            1.0e-15,
        );
        // Guard: two ordinary components.
        close_rel(series_reliability21(&[0.9, 0.9]).unwrap(), 0.81, 1.0e-12);
    }
}
