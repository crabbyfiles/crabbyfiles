//! Graphical date-picker model for the Remind panel.
//!
//! Pure calendar arithmetic (no timezone database, matching the
//! rest of reminders: every instant here is UTC). The picker is
//! bounded to the reminder range the store accepts
//! (`0..=MAX_REMINDER_AT`, 1970-01-01 ..= 2100-01-01 UTC):
//! navigation clamps at those months instead of wandering into
//! dates `Store::set_reminder` would refuse, and a day cell is
//! only `selectable` when the picked date + time-of-day lands
//! inside the range. Picking writes the same
//! `YYYY-MM-DD HH:MM` text the typed field already consumes, so
//! there is one source of truth for the custom-reminder value.

use crate::model::MAX_REMINDER_AT;

/// First viewable month (inclusive): January 1970.
pub const MIN_PICKER_YEAR: i64 = 1970;
/// Last viewable month (inclusive): January 2100, the month
/// containing `MAX_REMINDER_AT` (2100-01-01 00:00 UTC).
pub const MAX_PICKER_YEAR: i64 = 2100;

pub const MONTH_NAMES: [&str; 12] = [
    "January",
    "February",
    "March",
    "April",
    "May",
    "June",
    "July",
    "August",
    "September",
    "October",
    "November",
    "December",
];

/// Weekday column headers, Monday-first (ISO order).
pub const WEEKDAY_HEADERS: [&str; 7] = ["Mo", "Tu", "We", "Th", "Fr", "Sa", "Su"];

pub fn is_leap_year(year: i64) -> bool {
    foundation::time::is_leap_year(year)
}

pub fn days_in_month(year: i64, month: u32) -> u32 {
    foundation::time::days_in_month(year, month)
}

/// Days from civil date (Howard Hinnant's algorithm); inverse of
/// [`civil_from_days`]. Valid for the full picker range and the
/// adjacent-month spill either side of it.
pub fn days_from_civil(year: i64, month: u32, day: u32) -> i64 {
    foundation::time::days_from_civil_any_month(year, month, day)
}

pub fn civil_from_days(days: i64) -> (i64, u32, u32) {
    foundation::time::civil_from_days(days)
}

/// Monday-first weekday of a civil date: 0 = Monday .. 6 = Sunday.
/// 1970-01-01 (day 0) was a Thursday.
pub fn weekday_monday_first(year: i64, month: u32, day: u32) -> usize {
    (days_from_civil(year, month, day) + 3).rem_euclid(7) as usize
}

/// One cell of the 6x7 month grid.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PickerDay {
    pub year: i64,
    pub month: u32,
    pub day: u32,
    /// False for adjacent-month spill cells.
    pub in_month: bool,
    pub is_today: bool,
    pub is_selected: bool,
    /// The picked instant (this date at the picker's time of
    /// day) is inside the store's reminder range.
    pub selectable: bool,
}

/// Picker state: viewed month, selected date, time of day (UTC).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DatePicker {
    pub view_year: i64,
    pub view_month: u32,
    pub selected: (i64, u32, u32),
    pub hour: u32,
    pub minute: u32,
}

impl DatePicker {
    /// Seed from a Unix instant (UTC), clamped into range.
    pub fn from_unix(at: i64) -> Self {
        let at = at.clamp(0, MAX_REMINDER_AT);
        let days = at.div_euclid(86_400);
        let secs = at.rem_euclid(86_400);
        let (year, month, day) = civil_from_days(days);
        Self {
            view_year: year,
            view_month: month,
            selected: (year, month, day),
            hour: (secs / 3600) as u32,
            minute: ((secs % 3600) / 60) as u32,
        }
    }

    /// Default seed when the note has no reminder yet: tomorrow
    /// at 09:00 UTC (clamped at the range end).
    pub fn default_for(now: i64) -> Self {
        let tomorrow = now.saturating_add(86_400);
        let days = tomorrow.div_euclid(86_400);
        Self::from_unix((days * 86_400 + 9 * 3600).clamp(0, MAX_REMINDER_AT))
    }

    pub fn title(&self) -> String {
        format!(
            "{} {}",
            MONTH_NAMES[(self.view_month.clamp(1, 12) - 1) as usize],
            self.view_year
        )
    }

    fn view_index(&self) -> i64 {
        // Saturating: the fields are public, and a crafted
        // extreme year must clamp in set_view_index, not
        // overflow (debug panic / release wrap).
        self.view_year
            .saturating_mul(12)
            .saturating_add(self.view_month as i64 - 1)
    }

    fn set_view_index(&mut self, index: i64) {
        let min = MIN_PICKER_YEAR * 12;
        let max = MAX_PICKER_YEAR * 12; // January 2100
        let index = index.clamp(min, max);
        self.view_year = index.div_euclid(12);
        self.view_month = (index.rem_euclid(12) + 1) as u32;
    }

    /// Move the viewed month by `delta` months (negative =
    /// earlier), clamped to Jan 1970 ..= Jan 2100. Returns
    /// whether the view actually moved.
    pub fn shift_months(&mut self, delta: i64) -> bool {
        let before = self.view_index();
        self.set_view_index(before.saturating_add(delta));
        self.view_index() != before
    }

    pub fn can_shift_months(&self, delta: i64) -> bool {
        let mut probe = *self;
        probe.shift_months(delta)
    }

    /// Select a date (adjacent-month spill included): the view
    /// follows the selection. Refuses dates whose instant at
    /// the current time of day is outside the reminder range,
    /// and impossible calendar dates.
    pub fn select(&mut self, year: i64, month: u32, day: u32) -> bool {
        if !(1..=12).contains(&month) || day == 0 || day > days_in_month(year, month) {
            return false;
        }
        if !self.instant_in_range(year, month, day) {
            return false;
        }
        self.selected = (year, month, day);
        self.set_view_index(year.saturating_mul(12).saturating_add(month as i64 - 1));
        true
    }

    fn instant_in_range(&self, year: i64, month: u32, day: u32) -> bool {
        (0..=MAX_REMINDER_AT).contains(&self.unix_seconds(year, month, day))
    }

    /// Unix seconds for a date at the picker's time of
    /// day, saturating instead of overflowing on crafted
    /// public-field extremes (the year is clamped far
    /// outside the reminder range first, so the sign and
    /// out-of-range verdict stay honest).
    fn unix_seconds(&self, year: i64, month: u32, day: u32) -> i64 {
        days_from_civil(year.clamp(-100_000, 100_000), month, day)
            .saturating_mul(86_400)
            .saturating_add((self.hour as i64).saturating_mul(3600))
            .saturating_add((self.minute as i64).saturating_mul(60))
    }

    /// Jump selection and view to today (UTC), keeping the time
    /// of day. Refused only if that instant is out of range.
    pub fn go_today(&mut self, now: i64) -> bool {
        let (year, month, day) = civil_from_days(now.div_euclid(86_400));
        self.select(year, month, day)
    }

    /// Step the hour by `delta`, wrapping within the day.
    pub fn step_hour(&mut self, delta: i64) {
        self.hour = (self.hour as i64).saturating_add(delta).rem_euclid(24) as u32;
    }

    /// Step the minute by `delta` (the panel uses 15), wrapping
    /// within the hour; the hour does not carry, so stepping
    /// minutes never silently changes the picked day.
    pub fn step_minute(&mut self, delta: i64) {
        self.minute = (self.minute as i64).saturating_add(delta).rem_euclid(60) as u32;
    }

    /// The picked instant as Unix seconds (UTC). Always inside
    /// the reminder range for a picker built by `from_unix` /
    /// `select`, except after a time step at the very range
    /// edge (2100-01-01 past 00:00), where callers must check
    /// [`Self::in_range`] — the store refuses it either way.
    pub fn to_unix(&self) -> i64 {
        let (year, month, day) = self.selected;
        self.unix_seconds(year, month, day)
    }

    pub fn in_range(&self) -> bool {
        (0..=MAX_REMINDER_AT).contains(&self.to_unix())
    }

    /// `YYYY-MM-DD HH:MM` — exactly what the typed custom-time
    /// field parses, so picker and typing share one value.
    pub fn format_input(&self) -> String {
        let (year, month, day) = self.selected;
        format!(
            "{year:04}-{month:02}-{day:02} {:02}:{:02}",
            self.hour, self.minute
        )
    }

    /// The 42 cells (6 rows x 7, Monday-first) for the viewed
    /// month, including adjacent-month spill so every row is
    /// full. `now` marks today.
    pub fn grid(&self, now: i64) -> [PickerDay; 42] {
        // Crafted public fields clamp to the navigable
        // range instead of overflowing the civil math.
        let view_year = self.view_year.clamp(MIN_PICKER_YEAR, MAX_PICKER_YEAR);
        let view_month = self.view_month.clamp(1, 12);
        let first = days_from_civil(view_year, view_month, 1);
        let lead = weekday_monday_first(view_year, view_month, 1) as i64;
        let start = first - lead;
        let today = civil_from_days(now.div_euclid(86_400));
        std::array::from_fn(|i| {
            let (year, month, day) = civil_from_days(start + i as i64);
            PickerDay {
                year,
                month,
                day,
                in_month: year == view_year && month == view_month,
                is_today: (year, month, day) == today,
                is_selected: (year, month, day) == self.selected,
                selectable: self.instant_in_range(year, month, day),
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // 2026-12-22 15:11 UTC.
    const NOW: i64 = 1_797_952_260;

    #[test]
    fn civil_round_trip_and_weekdays() {
        assert_eq!(civil_from_days(0), (1970, 1, 1));
        assert_eq!(weekday_monday_first(1970, 1, 1), 3); // Thursday
        assert_eq!(weekday_monday_first(2026, 12, 22), 1); // Tuesday
        assert_eq!(weekday_monday_first(2000, 2, 29), 1); // Tuesday, leap
        for (y, m, d) in [
            (1970, 1, 1),
            (2024, 2, 29),
            (2100, 1, 1),
            (1999, 12, 31),
            (2038, 1, 19),
        ] {
            assert_eq!(civil_from_days(days_from_civil(y, m, d)), (y, m, d));
        }
        // Century rules: 2000 leap, 2100 not.
        assert!(is_leap_year(2000) && !is_leap_year(2100) && !is_leap_year(2026));
        assert_eq!(days_in_month(2100, 2), 28);
        assert_eq!(days_in_month(2024, 2), 29);
        assert_eq!(days_in_month(2026, 13), 0);
    }

    #[test]
    fn chief1011_picker_crafted_extremes_do_not_overflow() {
        let mut picker = DatePicker {
            view_year: i64::MAX,
            view_month: u32::MAX,
            selected: (i64::MAX, 12, 31),
            hour: u32::MAX,
            minute: u32::MAX,
        };
        assert!(!picker.in_range());
        assert!(picker.to_unix() > MAX_REMINDER_AT);
        let _ = picker.title();
        let grid = picker.grid(i64::MAX);
        assert_eq!(grid.len(), 42);
        assert!(grid.iter().all(|cell| !cell.selectable));
        picker.step_hour(i64::MAX);
        picker.step_minute(i64::MIN);
        assert!(picker.hour < 24 && picker.minute < 60);
        assert!(!picker.select(i64::MAX, 1, 1));
        assert!(!picker.select(i64::MIN, 1, 1));
        let mut picker = DatePicker::from_unix(NOW);
        assert!(!picker.shift_months(i64::MAX) || picker.view_year == MAX_PICKER_YEAR);
        assert_eq!(picker.view_year, MAX_PICKER_YEAR);
        let _ = DatePicker::default_for(i64::MAX);
        let _ = DatePicker::default_for(i64::MIN);
    }

    #[test]
    fn grid_is_six_full_weeks_with_spill() {
        let picker = DatePicker::from_unix(NOW);
        assert_eq!(picker.title(), "December 2026");
        let grid = picker.grid(NOW);
        // Dec 2026 starts on a Tuesday: one November spill cell.
        assert_eq!((grid[0].year, grid[0].month, grid[0].day), (2026, 11, 30));
        assert!(!grid[0].in_month);
        assert_eq!((grid[1].month, grid[1].day), (12, 1));
        assert_eq!(grid.iter().filter(|c| c.in_month).count(), 31);
        assert_eq!(grid.iter().filter(|c| c.is_today).count(), 1);
        assert_eq!(grid.iter().filter(|c| c.is_selected).count(), 1);
        // Consecutive cells are consecutive days.
        for pair in grid.windows(2) {
            let a = days_from_civil(pair[0].year, pair[0].month, pair[0].day);
            let b = days_from_civil(pair[1].year, pair[1].month, pair[1].day);
            assert_eq!(b, a + 1);
        }
        // February 2026 (28 days, starts Sunday) still fills 42.
        let mut feb = picker;
        assert!(feb.select(2026, 2, 10));
        let grid = feb.grid(NOW);
        assert_eq!(grid.iter().filter(|c| c.in_month).count(), 28);
        assert_eq!((grid[6].month, grid[6].day), (2, 1)); // Sunday column
    }

    #[test]
    fn navigation_clamps_to_reminder_range() {
        let mut picker = DatePicker::from_unix(0);
        assert_eq!(picker.title(), "January 1970");
        assert!(!picker.can_shift_months(-1));
        assert!(!picker.shift_months(-12));
        assert!(picker.shift_months(1));
        assert_eq!(picker.title(), "February 1970");
        let mut end = DatePicker::from_unix(MAX_REMINDER_AT);
        assert_eq!(end.title(), "January 2100");
        assert!(!end.can_shift_months(1));
        assert!(!end.shift_months(12));
        assert!(end.shift_months(-1));
        assert_eq!(end.title(), "December 2099");
        // A huge delta clamps instead of overflowing.
        let mut mid = DatePicker::from_unix(NOW);
        assert!(mid.shift_months(i64::MAX / 2));
        assert_eq!(mid.title(), "January 2100");
        assert!(mid.shift_months(i64::MIN / 2));
        assert_eq!(mid.title(), "January 1970");
    }

    #[test]
    fn select_refuses_impossible_and_out_of_range() {
        let mut picker = DatePicker::from_unix(NOW);
        assert!(!picker.select(2026, 2, 30));
        assert!(!picker.select(2026, 13, 1));
        assert!(!picker.select(2026, 1, 0));
        assert!(!picker.select(1969, 12, 31));
        // 2100-01-01 at 15:11 is past MAX_REMINDER_AT (00:00).
        assert!(!picker.select(2100, 1, 1));
        picker.hour = 0;
        picker.minute = 0;
        assert!(picker.select(2100, 1, 1));
        assert_eq!(picker.to_unix(), MAX_REMINDER_AT);
        assert!(picker.in_range());
        // Time stepping past the edge is visible, not clamped.
        picker.step_minute(15);
        assert!(!picker.in_range());
        // Adjacent-month spill selection moves the view.
        let mut dec = DatePicker::from_unix(NOW);
        assert!(dec.select(2027, 1, 3));
        assert_eq!(dec.title(), "January 2027");
        assert_eq!(dec.selected, (2027, 1, 3));
    }

    #[test]
    fn time_steps_wrap_without_changing_day() {
        let mut picker = DatePicker::from_unix(NOW); // 15:11
        assert_eq!((picker.hour, picker.minute), (15, 11));
        picker.step_hour(10);
        assert_eq!(picker.hour, 1);
        picker.step_hour(-2);
        assert_eq!(picker.hour, 23);
        picker.step_minute(15);
        assert_eq!(picker.minute, 26);
        picker.step_minute(-30);
        assert_eq!(picker.minute, 56);
        assert_eq!(picker.selected, (2026, 12, 22));
        assert_eq!(picker.format_input(), "2026-12-22 23:56");
    }

    #[test]
    fn defaults_and_today() {
        let picker = DatePicker::default_for(NOW);
        assert_eq!(picker.format_input(), "2026-12-23 09:00");
        // At the range end the default clamps, never overflows.
        let end = DatePicker::default_for(MAX_REMINDER_AT);
        assert!(end.in_range());
        let mut picker = DatePicker::from_unix(NOW);
        assert!(picker.select(2027, 6, 15));
        assert!(picker.go_today(NOW));
        assert_eq!(picker.selected, (2026, 12, 22));
        assert_eq!(picker.title(), "December 2026");
        // Seeding clamps hostile instants.
        assert_eq!(DatePicker::from_unix(i64::MIN).selected, (1970, 1, 1));
        assert_eq!(DatePicker::from_unix(i64::MAX).selected, (2100, 1, 1));
    }
}
