//! Shared wall-clock helpers: one owner for the Unix-seconds
//! posture per-crate copies shared, so pre-epoch handling
//! cannot drift between them.

/// Current Unix time in whole seconds; 0 if the system clock
/// is before the epoch.
pub fn now_unix() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// Current Unix time in whole seconds as u64; 0 if the
/// system clock is before the epoch.
pub fn now_unix_u64() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Age of a snapshot in seconds; `None` when unstamped (0) or future.
pub fn snapshot_age_secs(captured_at: i64, now: i64) -> Option<i64> {
    if captured_at <= 0 || now < captured_at {
        None
    } else {
        Some(now - captured_at)
    }
}

pub fn snapshot_is_stale(captured_at: i64, now: i64, max_age_secs: i64) -> bool {
    match snapshot_age_secs(captured_at, now) {
        Some(age) => age > max_age_secs.max(0),
        None => true,
    }
}

/// Human freshness label, e.g. `captured 5s ago` / `stale (2m old)` /
/// `capture time unknown`.
pub fn freshness_label(captured_at: i64, now: i64, max_age_secs: i64) -> String {
    match snapshot_age_secs(captured_at, now) {
        None => "capture time unknown".to_string(),
        Some(age) => {
            let human = if age < 60 {
                format!("{age}s")
            } else if age < 3600 {
                format!("{}m", age / 60)
            } else {
                format!("{}h", age / 3600)
            };
            if age > max_age_secs.max(0) {
                format!("stale ({human} old)")
            } else {
                format!("captured {human} ago")
            }
        }
    }
}

/// Gregorian leap year: divisible by 4, except centuries
/// not divisible by 400.
pub fn is_leap_year(year: i64) -> bool {
    (year % 4 == 0 && year % 100 != 0) || year % 400 == 0
}

/// Days in a Gregorian month; 0 for an invalid month.
pub fn days_in_month(year: i64, month: u32) -> u32 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if is_leap_year(year) => 29,
        2 => 28,
        _ => 0,
    }
}

/// Days since 1970-01-01 for a civil (year, month, day) date
/// (Hinnant algorithm). No clamping: callers that accept
/// hostile input clamp first, as their local copies did.
pub fn days_from_civil(y: i64, m: u32, d: u32) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400; // [0, 399]
    let mp = if m > 2 { m - 3 } else { m + 9 } as i64; // Mar=0..Feb=11
    let doy = (153 * mp + 2) / 5 + d as i64 - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// Days since 1970-01-01 for a civil date whose month may be
/// out of range, preserving the legacy wrapper mapping the
/// per-crate copies shared (`mp = (month + 9) % 12`, with the
/// year shifted only for `month <= 2`): pick the canonical
/// month with the same `mp`, and offset the year so
/// [`days_from_civil`]'s own Jan/Feb shift lands on the same
/// base year.
pub fn days_from_civil_any_month(year: i64, month: u32, day: u32) -> i64 {
    let mp = month.wrapping_add(9) % 12;
    let canonical_month = if mp < 10 { mp + 3 } else { mp - 9 };
    let canonical_year = year + i64::from(canonical_month <= 2) - i64::from(month <= 2);
    days_from_civil(canonical_year, canonical_month, day)
}

/// Civil (year, month, day) for days since 1970-01-01
/// (Hinnant inverse). No clamping, as above.
pub fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097; // [0, 146096]
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153; // Mar=0..Feb=11
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (if m <= 2 { y + 1 } else { y }, m, d)
}

/// iCalendar UTC timestamp (`YYYYMMDDTHHMMSSZ`) from civil
/// date/time fields. No clamping or validation: fields are
/// formatted as given, as the per-crate copies did.
pub fn utc_stamp(year: i32, month: u32, day: u32, hour: u32, minute: u32, second: u32) -> String {
    format!(
        "{:04}{:02}{:02}T{:02}{:02}{:02}Z",
        year, month, day, hour, minute, second
    )
}

#[cfg(test)]
mod tests {
    use super::{
        civil_from_days, days_from_civil, days_from_civil_any_month, days_in_month,
        freshness_label, is_leap_year, now_unix, now_unix_u64, snapshot_age_secs,
        snapshot_is_stale, utc_stamp,
    };

    #[test]
    fn utc_stamp_formats_icalendar_utc() {
        assert_eq!(utc_stamp(2026, 12, 28, 4, 30, 5), "20261228T043005Z");
        assert_eq!(utc_stamp(1970, 1, 1, 0, 0, 0), "19700101T000000Z");
        assert_eq!(utc_stamp(999, 2, 3, 4, 5, 6), "09990203T040506Z");
    }

    #[test]
    fn any_month_preserves_legacy_out_of_range_mapping() {
        assert_eq!(days_from_civil_any_month(1970, 1, 1), 0);
        assert_eq!(
            days_from_civil_any_month(2026, 13, 1),
            days_from_civil(2027, 1, 1)
        );
        assert_eq!(
            days_from_civil_any_month(2026, 0, 1),
            days_from_civil(2025, 12, 1)
        );
        assert_eq!(
            days_from_civil_any_month(2026, 14, 15),
            days_from_civil(2027, 2, 15)
        );
        assert_eq!(
            days_from_civil_any_month(2026, u32::MAX, 15),
            days_from_civil(2026, 11, 15)
        );
    }

    #[test]
    fn snapshot_trio_age_stale_and_labels() {
        assert_eq!(snapshot_age_secs(0, 100), None);
        assert_eq!(snapshot_age_secs(-5, 100), None);
        assert_eq!(snapshot_age_secs(200, 100), None);
        assert_eq!(snapshot_age_secs(100, 100), Some(0));
        assert_eq!(snapshot_age_secs(100, 160), Some(60));
        assert!(snapshot_is_stale(0, 100, 60));
        assert!(snapshot_is_stale(200, 100, 60));
        assert!(!snapshot_is_stale(100, 160, 60));
        assert!(snapshot_is_stale(100, 161, 60));
        assert!(snapshot_is_stale(100, 101, -1));
        assert_eq!(freshness_label(0, 100, 60), "capture time unknown");
        assert_eq!(freshness_label(200, 100, 60), "capture time unknown");
        assert_eq!(freshness_label(100, 105, 60), "captured 5s ago");
        assert_eq!(freshness_label(100, 220, 600), "captured 2m ago");
        assert_eq!(freshness_label(100, 7300, 10_000), "captured 2h ago");
        assert_eq!(freshness_label(100, 220, 60), "stale (2m old)");
        assert_eq!(freshness_label(100, 105, -1), "stale (5s old)");
    }

    #[test]
    fn now_unix_is_plausible_and_monotonic_enough() {
        let a = now_unix();
        // After 2020-01-01 and before 2100-01-01.
        assert!(a > 1_577_836_800 && a < 4_102_444_800);
        assert!(now_unix() >= a);
        assert_eq!(now_unix_u64() as i64, now_unix());
    }

    #[test]
    fn days_in_month_leap_and_invalid() {
        assert!(is_leap_year(2024));
        assert!(!is_leap_year(1900));
        assert!(is_leap_year(2000));
        assert!(!is_leap_year(2026));
        assert!(is_leap_year(0));
        assert!(is_leap_year(-400));
        assert!(!is_leap_year(-100));
        assert_eq!(days_in_month(2024, 2), 29);
        assert_eq!(days_in_month(1900, 2), 28);
        assert_eq!(days_in_month(2000, 2), 29);
        assert_eq!(days_in_month(2026, 4), 30);
        assert_eq!(days_in_month(2026, 0), 0);
        assert_eq!(days_in_month(2026, 13), 0);
    }

    #[test]
    fn civil_pair_epoch_leap_and_round_trip() {
        assert_eq!(days_from_civil(1970, 1, 1), 0);
        assert_eq!(civil_from_days(0), (1970, 1, 1));
        assert_eq!(days_from_civil(2000, 2, 29), 11_016);
        assert_eq!(civil_from_days(11_016), (2000, 2, 29));
        assert_eq!(days_from_civil(1900, 3, 1), -25_508);
        for &(y, m, d) in &[
            (1969, 12, 31),
            (2024, 2, 29),
            (2026, 12, 26),
            (1600, 2, 29),
            (2400, 12, 31),
            (-400, 2, 29),
        ] {
            assert_eq!(civil_from_days(days_from_civil(y, m, d)), (y, m, d));
        }
        for z in [-719_468, -25_508, -1, 0, 11_016, 20_000, 146_097] {
            let (y, m, d) = civil_from_days(z);
            assert_eq!(days_from_civil(y, m, d), z);
        }
    }
}
