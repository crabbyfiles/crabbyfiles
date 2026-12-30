//! Price history + sale alerts (Leap-36): the shared model
//! behind the Store price dialog, the `--price-history`
//! CLI and the `price_history_list` / `price_alert_plan`
//! agent verbs.
//!
//! Records price observations per app (exact cents +
//! currency + source label + time) and sale-alert rules
//! (target price, armed/triggered/paused/expired). A new
//! observation at or below an armed alert's target moves
//! it to triggered — locally, in this record only. Honest
//! scope: there is no store price feed, account or
//! notification backend, so observations are only what was
//! recorded here, alerts notify nobody, and nothing is
//! bought; every surface says so. Illegal transitions
//! (re-arming a triggered alert, pausing an expired one)
//! refuse. Persistence is strict atomic owner-only (0600);
//! symlink / corrupt / oversized files are refused and
//! bounds refuse rather than clamp.

use std::fs;
use std::io::{Read as _, Write as _};
use std::path::{Path, PathBuf};

pub const PRICE_HISTORY_FILE: &str = "price-history.txt";
pub const MAX_PRICE_HISTORY_BYTES: usize = 512 * 1024;
pub const MAX_OBSERVATIONS: usize = 2000;
pub const MAX_ALERTS: usize = 500;
pub const MAX_LABEL_CHARS: usize = 96;
pub const MAX_PRICE_CENTS: u64 = 100_000_000;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AlertState {
    Armed,
    Triggered,
    Paused,
    Expired,
}

impl AlertState {
    pub fn token(&self) -> &'static str {
        match self {
            AlertState::Armed => "armed",
            AlertState::Triggered => "triggered",
            AlertState::Paused => "paused",
            AlertState::Expired => "expired",
        }
    }
    pub fn parse(text: &str) -> Result<AlertState, String> {
        match text {
            "armed" => Ok(AlertState::Armed),
            "triggered" => Ok(AlertState::Triggered),
            "paused" => Ok(AlertState::Paused),
            "expired" => Ok(AlertState::Expired),
            other => Err(format!(
                "unknown alert state {other:?} (armed|triggered|paused|expired)"
            )),
        }
    }
    /// Legal moves. Triggered and Expired are terminal: a
    /// fired or lapsed alert is never silently re-armed
    /// (record a fresh alert instead).
    pub fn can_move_to(&self, next: AlertState) -> bool {
        use AlertState::*;
        *self == next
            || matches!(
                (self, next),
                (Armed, Triggered)
                    | (Armed, Paused)
                    | (Armed, Expired)
                    | (Paused, Armed)
                    | (Paused, Expired)
            )
    }
}

fn valid_label(text: &str, what: &str) -> Result<(), String> {
    if text.trim().is_empty() || text.trim() != text {
        return Err(format!("price history {what} is empty or padded"));
    }
    if text.chars().count() > MAX_LABEL_CHARS {
        return Err(format!(
            "price history {what} over {MAX_LABEL_CHARS} chars; refusing"
        ));
    }
    if text
        .chars()
        .any(|c| c.is_control() || crate::is_format_char(c))
    {
        return Err(format!("price history {what} holds control characters"));
    }
    Ok(())
}

fn valid_currency(text: &str) -> Result<(), String> {
    if text.len() == 3 && text.chars().all(|c| c.is_ascii_uppercase()) {
        Ok(())
    } else {
        Err(format!(
            "price history currency {text:?} is not a 3-letter uppercase code; refusing"
        ))
    }
}

fn valid_price(cents: u64, what: &str) -> Result<(), String> {
    if cents > MAX_PRICE_CENTS {
        return Err(format!(
            "price history {what} {cents} cents over the {MAX_PRICE_CENTS} cap; refusing"
        ));
    }
    Ok(())
}

pub fn money(cents: u64, currency: &str) -> String {
    foundation::text::money(cents, currency)
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PriceObservation {
    pub app_id: String,
    pub currency: String,
    pub price_cents: u64,
    pub source: String,
    pub observed_unix: u64,
}

impl PriceObservation {
    pub fn line(&self) -> String {
        format!(
            "{}: {} (source {}, at {})",
            self.app_id,
            money(self.price_cents, &self.currency),
            self.source,
            self.observed_unix
        )
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SaleAlert {
    pub app_id: String,
    pub currency: String,
    pub target_cents: u64,
    pub state: AlertState,
    pub created_unix: u64,
    pub expires_unix: Option<u64>,
}

impl SaleAlert {
    pub fn line(&self) -> String {
        let expiry = match self.expires_unix {
            Some(at) => format!(", expires {at}"),
            None => String::new(),
        };
        format!(
            "alert {}: {} at or below {}{}",
            self.app_id,
            self.state.token(),
            money(self.target_cents, &self.currency),
            expiry
        )
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PriceHistory {
    pub observations: Vec<PriceObservation>,
    pub alerts: Vec<SaleAlert>,
}

impl PriceHistory {
    pub fn latest(&self, app_id: &str) -> Option<&PriceObservation> {
        self.observations
            .iter()
            .filter(|o| o.app_id == app_id)
            .max_by_key(|o| o.observed_unix)
    }

    pub fn lowest(&self, app_id: &str, currency: &str) -> Option<u64> {
        self.observations
            .iter()
            .filter(|o| o.app_id == app_id && o.currency == currency)
            .map(|o| o.price_cents)
            .min()
    }

    pub fn highest(&self, app_id: &str, currency: &str) -> Option<u64> {
        self.observations
            .iter()
            .filter(|o| o.app_id == app_id && o.currency == currency)
            .map(|o| o.price_cents)
            .max()
    }

    /// Record one observation; returns lines for any armed
    /// alert it triggers (exact app, target and price).
    /// Expired-by-time armed alerts lapse instead of firing.
    pub fn record_observation(
        &mut self,
        observation: PriceObservation,
    ) -> Result<Vec<String>, String> {
        valid_label(&observation.app_id, "app id")?;
        valid_label(&observation.source, "source label")?;
        valid_currency(&observation.currency)?;
        valid_price(observation.price_cents, "price")?;
        if self.observations.len() >= MAX_OBSERVATIONS {
            return Err(format!(
                "price history already records {MAX_OBSERVATIONS} observations; refusing"
            ));
        }
        // A backdated/stale observation is history only:
        // it must not trigger or expire an alert from data
        // predating the alert or older than the newest
        // recorded price for that app/currency.
        let newest_seen = self
            .observations
            .iter()
            .filter(|o| o.app_id == observation.app_id && o.currency == observation.currency)
            .map(|o| o.observed_unix)
            .max();
        let stale = newest_seen.is_some_and(|newest| observation.observed_unix < newest);
        let mut lines = vec![format!("Recorded {}", observation.line())];
        for alert in self.alerts.iter_mut() {
            if stale
                || observation.observed_unix < alert.created_unix
                || alert.app_id != observation.app_id
                || alert.currency != observation.currency
                || alert.state != AlertState::Armed
            {
                continue;
            }
            if let Some(expires) = alert.expires_unix {
                if observation.observed_unix > expires {
                    alert.state = AlertState::Expired;
                    lines.push(format!(
                        "Alert for {} expired before this observation; it did not fire.",
                        alert.app_id
                    ));
                    continue;
                }
            }
            if observation.price_cents <= alert.target_cents {
                alert.state = AlertState::Triggered;
                lines.push(format!(
                    "Sale alert triggered: {} now {} at or below target {} (local record only; nobody was notified and nothing was bought).",
                    alert.app_id,
                    money(observation.price_cents, &observation.currency),
                    money(alert.target_cents, &alert.currency)
                ));
            }
        }
        self.observations.push(observation);
        Ok(lines)
    }

    pub fn record_alert(&mut self, alert: SaleAlert) -> Result<String, String> {
        self.record_alert_inner(alert, false)
    }

    fn record_alert_inner(&mut self, alert: SaleAlert, historical: bool) -> Result<String, String> {
        valid_label(&alert.app_id, "app id")?;
        valid_currency(&alert.currency)?;
        valid_price(alert.target_cents, "alert target")?;
        if let Some(expires) = alert.expires_unix {
            if expires <= alert.created_unix {
                return Err("sale alert expires at or before creation; refusing".into());
            }
        }
        if let Some(existing) = self
            .alerts
            .iter_mut()
            .find(|a| a.app_id == alert.app_id && a.currency == alert.currency)
        {
            if matches!(existing.state, AlertState::Triggered | AlertState::Expired) {
                return Err(format!(
                    "sale alert for {} is {} (terminal); record a fresh alert instead, refusing overwrite",
                    alert.app_id,
                    existing.state.token()
                ));
            }
            if existing.state == alert.state && *existing != alert {
                // Same-state re-record must not silently
                // rewrite target/creation/expiry terms.
                return Err(format!(
                    "sale alert for {} is already {}; refusing to rewrite its terms in place",
                    alert.app_id,
                    existing.state.token()
                ));
            }
            if !existing.state.can_move_to(alert.state) {
                return Err(format!(
                    "sale alert for {} cannot move {} -> {}; record a fresh alert instead, refusing",
                    alert.app_id,
                    existing.state.token(),
                    alert.state.token()
                ));
            }
            *existing = alert;
            return Ok(existing.line());
        }
        if !historical && alert.state != AlertState::Armed {
            return Err(format!(
                "sale alert for {} is new; record it armed first (refusing born-{})",
                alert.app_id,
                alert.state.token()
            ));
        }
        if self.alerts.len() >= MAX_ALERTS {
            return Err(format!(
                "price history already records {MAX_ALERTS} alerts; refusing"
            ));
        }
        let line = alert.line();
        self.alerts.push(alert);
        Ok(line)
    }

    /// The sale-alert plan for one app: exact current/lowest
    /// recorded price, exact target, honest no-backend note.
    /// Planning mutates nothing; applying records the alert.
    pub fn alert_plan(
        &self,
        app_id: &str,
        currency: &str,
        target_cents: u64,
    ) -> Result<Vec<String>, String> {
        valid_label(app_id, "app id")?;
        valid_currency(currency)?;
        valid_price(target_cents, "alert target")?;
        let current = self
            .observations
            .iter()
            .filter(|o| o.app_id == app_id && o.currency == currency)
            .max_by_key(|o| o.observed_unix)
            .map(|o| money(o.price_cents, currency))
            .unwrap_or_else(|| "no recorded price".into());
        let lowest = self
            .lowest(app_id, currency)
            .map(|c| money(c, currency))
            .unwrap_or_else(|| "none recorded".into());
        let highest = self
            .highest(app_id, currency)
            .map(|c| money(c, currency))
            .unwrap_or_else(|| "none recorded".into());
        let existing = self
            .alerts
            .iter()
            .find(|a| a.app_id == app_id && a.currency == currency)
            .map(|a| a.line())
            .unwrap_or_else(|| "no alert recorded".into());
        Ok(vec![
            format!(
                "Sale alert plan: watch {app_id} for {} at or below {}",
                currency,
                money(target_cents, currency)
            ),
            format!("Recorded current: {current}; lowest {lowest}; highest {highest}"),
            format!("Existing: {existing}"),
            "Local record only: no price feed, account or notification backend exists, so prices are only what was recorded here, nobody is notified, and nothing is bought.".into(),
            "A recorded observation at or below the target marks the alert triggered in this record.".into(),
        ])
    }

    pub fn summary(&self) -> String {
        let count = |state: AlertState| self.alerts.iter().filter(|a| a.state == state).count();
        format!(
            "price history: {} observation(s), {} alert(s) ({} armed, {} triggered, {} paused, {} expired)",
            self.observations.len(),
            self.alerts.len(),
            count(AlertState::Armed),
            count(AlertState::Triggered),
            count(AlertState::Paused),
            count(AlertState::Expired)
        )
    }

    pub fn lines(&self, max: usize) -> Vec<String> {
        let mut lines = vec![self.summary()];
        if self.observations.is_empty() && self.alerts.is_empty() {
            lines.push("No price observations or alerts recorded yet.".into());
        }
        // Latest observation per app, then alerts. One
        // aggregate pass instead of a dedup rescan plus
        // latest/lowest/highest rescans per shown app
        // (quadratic in a hand-built book past the entry
        // cap). Semantics unchanged: apps in first-seen
        // order, only the first `max` shown, latest is
        // the last observation at the greatest
        // `observed_unix` (`max_by_key` tie rule), and
        // low/high span only the latest currency.
        struct AppPrices<'a> {
            latest: &'a PriceObservation,
            // (low, high) per currency seen; keyed map so a
            // hand-built book with many distinct currencies
            // stays linear (ranges order is never output).
            ranges: std::collections::HashMap<&'a str, (u64, u64)>,
        }
        let mut apps: Vec<(&str, AppPrices<'_>)> = Vec::new();
        let mut app_index: std::collections::HashMap<&str, usize> =
            std::collections::HashMap::new();
        for observation in &self.observations {
            let i = match app_index.get(observation.app_id.as_str()) {
                Some(&i) => i,
                None => {
                    if apps.len() >= max {
                        // Past the shown apps: their rows
                        // never print, so aggregate nothing.
                        continue;
                    }
                    app_index.insert(observation.app_id.as_str(), apps.len());
                    apps.push((
                        observation.app_id.as_str(),
                        AppPrices {
                            latest: observation,
                            ranges: std::collections::HashMap::new(),
                        },
                    ));
                    apps.len() - 1
                }
            };
            let entry = &mut apps[i].1;
            if observation.observed_unix >= entry.latest.observed_unix {
                entry.latest = observation;
            }
            let range = entry
                .ranges
                .entry(observation.currency.as_str())
                .or_insert((observation.price_cents, observation.price_cents));
            range.0 = range.0.min(observation.price_cents);
            range.1 = range.1.max(observation.price_cents);
        }
        for (app_id, entry) in &apps {
            let latest = entry.latest;
            let (low, high) = entry
                .ranges
                .get(latest.currency.as_str())
                .copied()
                .unwrap_or((0, 0));
            lines.push(format!(
                "{}: current {}, lowest {}, highest {}",
                app_id,
                money(latest.price_cents, &latest.currency),
                money(low, &latest.currency),
                money(high, &latest.currency)
            ));
        }
        for alert in self.alerts.iter().take(max) {
            lines.push(alert.line());
        }
        lines.push(
            "Local records only: no price feed or notification backend exists; nothing here buys anything."
                .into(),
        );
        lines
    }

    /// Labelled demo fixture (in-memory only).
    pub fn demo() -> PriceHistory {
        let mut history = PriceHistory::default();
        let _ = history.record_alert(SaleAlert {
            app_id: "com.example.photo-editor".into(),
            currency: "USD".into(),
            target_cents: 1500,
            state: AlertState::Armed,
            created_unix: 1_700_000_000,
            expires_unix: None,
        });
        for (price, at) in [
            (2499u64, 1_700_000_100u64),
            (1999, 1_700_100_000),
            (1499, 1_700_200_000),
        ] {
            let _ = history.record_observation(PriceObservation {
                app_id: "com.example.photo-editor".into(),
                currency: "USD".into(),
                price_cents: price,
                source: "recorded".into(),
                observed_unix: at,
            });
        }
        let _ = history.record_alert(SaleAlert {
            app_id: "com.crabbyfiles.notes".into(),
            currency: "USD".into(),
            target_cents: 0,
            state: AlertState::Armed,
            created_unix: 1_700_000_000,
            expires_unix: None,
        });
        let _ = history.record_observation(PriceObservation {
            app_id: "com.crabbyfiles.notes".into(),
            currency: "USD".into(),
            price_cents: 0,
            source: "catalog".into(),
            observed_unix: 1_700_200_100,
        });
        history
    }

    pub fn encode(&self) -> String {
        let mut out = String::from("crabby-store-price-history v1\n");
        for o in &self.observations {
            out.push_str(&format!(
                "obs: {}|{}|{}|{}|{}\n",
                esc(&o.app_id),
                o.currency,
                o.price_cents,
                esc(&o.source),
                o.observed_unix
            ));
        }
        for a in &self.alerts {
            out.push_str(&format!(
                "alert: {}|{}|{}|{}|{}|{}\n",
                esc(&a.app_id),
                a.currency,
                a.target_cents,
                a.state.token(),
                a.created_unix,
                a.expires_unix
                    .map(|n| n.to_string())
                    .unwrap_or_else(|| "-".into())
            ));
        }
        out
    }

    pub fn decode(text: &str) -> Result<PriceHistory, String> {
        // Refuse oversized input by name before scanning:
        // the file loader caps reads at the same bound,
        // and a direct decode of unbounded text must not
        // build (or quadratically re-scan) a huge book
        // only to refuse it in validate().
        if text.len() > MAX_PRICE_HISTORY_BYTES {
            return Err("price history file is too large".into());
        }
        let mut lines = text.lines();
        if lines.next() != Some("crabby-store-price-history v1") {
            return Err("price history file has an unknown header".into());
        }
        let mut history = PriceHistory::default();
        for line in lines {
            if let Some(rest) = line.strip_prefix("obs: ") {
                let parts: Vec<&str> = rest.split('|').collect();
                if parts.len() != 5 {
                    return Err(format!("price observation record {line:?} is malformed"));
                }
                // Insert directly: decoding must not re-fire
                // alerts that already fired when recorded.
                let observation = PriceObservation {
                    app_id: unesc(parts[0])?,
                    currency: parts[1].into(),
                    price_cents: crate::parse_canonical_u64(parts[2]).ok_or_else(|| {
                        format!("price observation record {line:?} has a bad price")
                    })?,
                    source: unesc(parts[3])?,
                    observed_unix: crate::parse_canonical_u64(parts[4]).ok_or_else(|| {
                        format!("price observation record {line:?} has a bad time")
                    })?,
                };
                valid_label(&observation.app_id, "app id")?;
                valid_label(&observation.source, "source label")?;
                valid_currency(&observation.currency)?;
                valid_price(observation.price_cents, "price")?;
                if history.observations.len() >= MAX_OBSERVATIONS {
                    return Err("price history file has too many observations; refusing".into());
                }
                history.observations.push(observation);
            } else if let Some(rest) = line.strip_prefix("alert: ") {
                let parts: Vec<&str> = rest.split('|').collect();
                if parts.len() != 6 {
                    return Err(format!("sale alert record {line:?} is malformed"));
                }
                let app_id = unesc(parts[0])?;
                if history
                    .alerts
                    .iter()
                    .any(|a| a.app_id == app_id && a.currency == parts[1])
                {
                    return Err(format!(
                        "price history file repeats the alert for {app_id:?}; refusing"
                    ));
                }
                history.record_alert_inner(
                    SaleAlert {
                        app_id,
                        currency: parts[1].into(),
                        target_cents: crate::parse_canonical_u64(parts[2]).ok_or_else(|| {
                            format!("sale alert record {line:?} has a bad target")
                        })?,
                        state: AlertState::parse(parts[3])?,
                        created_unix: crate::parse_canonical_u64(parts[4])
                            .ok_or_else(|| format!("sale alert record {line:?} has a bad time"))?,
                        expires_unix: if parts[5] == "-" {
                            None
                        } else {
                            Some(crate::parse_canonical_u64(parts[5]).ok_or_else(|| {
                                format!("sale alert record {line:?} has a bad expiry")
                            })?)
                        },
                    },
                    true,
                )?;
            } else {
                return Err(format!("price history file has an unknown record {line:?}"));
            }
        }
        Ok(history)
    }
}

fn esc(text: &str) -> String {
    foundation::text::escape_pipe_field(text)
}

fn unesc(text: &str) -> Result<String, String> {
    crate::unesc_canonical(text, false)
}

pub fn price_history_path(home: &Path) -> PathBuf {
    home.join(PRICE_HISTORY_FILE)
}

pub fn load_price_history(home: &Path) -> Result<Option<PriceHistory>, String> {
    let path = price_history_path(home);
    let meta = match fs::symlink_metadata(&path) {
        Ok(meta) => meta,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("cannot read {}: {e}", path.display())),
    };
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(format!(
            "price history {} is not a regular non-symlink file; refusing",
            path.display()
        ));
    }
    let file = crate::open_regular_nofollow(&path)
        .map_err(|e| format!("cannot read {}: {e}", path.display()))?;
    let mut buf = Vec::new();
    file.take(MAX_PRICE_HISTORY_BYTES as u64 + 1)
        .read_to_end(&mut buf)
        .map_err(|e| format!("cannot read {}: {e}", path.display()))?;
    if buf.len() > MAX_PRICE_HISTORY_BYTES {
        return Err(format!(
            "price history file {} is too large",
            path.display()
        ));
    }
    let text = String::from_utf8(buf)
        .map_err(|_| format!("price history file {} is not UTF-8", path.display()))?;
    PriceHistory::decode(&text).map(Some)
}

pub fn save_price_history(home: &Path, history: &PriceHistory) -> Result<PathBuf, String> {
    // Round-trip first: public fields must never persist a
    // book the strict decoder (and next load) would refuse.
    PriceHistory::decode(&history.encode())?;
    fs::create_dir_all(home).map_err(|e| e.to_string())?;
    let path = price_history_path(home);
    if let Ok(meta) = fs::symlink_metadata(&path) {
        if meta.file_type().is_symlink() || !meta.is_file() {
            return Err(format!(
                "price history {} is not a regular non-symlink file; refusing to overwrite",
                path.display()
            ));
        }
    }
    use std::sync::atomic::{AtomicU64, Ordering};
    static SAVE_COUNTER: AtomicU64 = AtomicU64::new(0);
    let tmp = home.join(format!(
        ".price-history.tmp-{}-{}",
        std::process::id(),
        SAVE_COUNTER.fetch_add(1, Ordering::Relaxed)
    ));
    {
        let mut options = fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut f = options.open(&tmp).map_err(|e| e.to_string())?;
        f.write_all(history.encode().as_bytes())
            .map_err(|e| e.to_string())?;
        f.sync_all().map_err(|e| e.to_string())?;
    }
    match fs::rename(&tmp, &path) {
        Ok(()) => {
            #[cfg(unix)]
            if let Ok(d) = fs::File::open(home) {
                let _ = d.sync_all();
            }
            Ok(path)
        }
        Err(e) => {
            let _ = fs::remove_file(&tmp);
            Err(e.to_string())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn observation_triggers_alert_and_history_stats() {
        let history = PriceHistory::demo();
        assert_eq!(
            history.lowest("com.example.photo-editor", "USD"),
            Some(1499)
        );
        assert_eq!(
            history.highest("com.example.photo-editor", "USD"),
            Some(2499)
        );
        let alert = history
            .alerts
            .iter()
            .find(|a| a.app_id == "com.example.photo-editor")
            .unwrap();
        assert_eq!(alert.state, AlertState::Triggered);
        let text = history.lines(10).join("\n");
        assert!(text.contains("current USD 14.99"), "{text}");
        assert!(text.contains("no price feed"), "{text}");
    }

    #[test]
    fn lines_first_seen_order_latest_tie_and_max_cutoff() {
        // Hand-built book: first-seen app order, a latest
        // tie won by the later observation, low/high in
        // the latest currency only, and aggregates for a
        // shown app still counting observations recorded
        // after an unshown app first appeared.
        let obs = |app: &str, currency: &str, cents: u64, at: u64| PriceObservation {
            app_id: app.into(),
            currency: currency.into(),
            price_cents: cents,
            source: "recorded".into(),
            observed_unix: at,
        };
        let history = PriceHistory {
            observations: vec![
                obs("com.example.b", "USD", 1000, 10),
                obs("com.example.a", "EUR", 300, 10),
                obs("com.example.b", "EUR", 2000, 20),
                // Tie at the greatest time: this later
                // observation is the latest, so the range
                // is USD-only (500..=1000), not EUR.
                obs("com.example.b", "USD", 500, 20),
                obs("com.example.a", "EUR", 900, 30),
            ],
            alerts: Vec::new(),
        };
        let lines = history.lines(10);
        assert_eq!(
            lines[1],
            "com.example.b: current USD 5.00, lowest USD 5.00, highest USD 10.00"
        );
        assert_eq!(
            lines[2],
            "com.example.a: current EUR 9.00, lowest EUR 3.00, highest EUR 9.00"
        );
        // max cuts by first-seen order, not by recency.
        let lines = history.lines(1);
        assert_eq!(lines.len(), 3, "{lines:?}");
        assert!(lines[1].starts_with("com.example.b:"), "{lines:?}");
        assert_eq!(history.lines(0).len(), 2);
    }

    #[test]
    fn transitions_expiry_and_bounds_refuse() {
        let mut history = PriceHistory::demo();
        // Triggered is terminal.
        assert!(history
            .record_alert(SaleAlert {
                app_id: "com.example.photo-editor".into(),
                currency: "USD".into(),
                target_cents: 999,
                state: AlertState::Armed,
                created_unix: 1_700_300_000,
                expires_unix: None,
            })
            .is_err());
        // Expired-by-time alert lapses instead of firing.
        history
            .record_alert(SaleAlert {
                app_id: "com.example.game".into(),
                currency: "EUR".into(),
                target_cents: 500,
                state: AlertState::Armed,
                created_unix: 100,
                expires_unix: Some(200),
            })
            .unwrap();
        let lines = history
            .record_observation(PriceObservation {
                app_id: "com.example.game".into(),
                currency: "EUR".into(),
                price_cents: 100,
                source: "recorded".into(),
                observed_unix: 300,
            })
            .unwrap();
        assert!(lines.join("\n").contains("expired before"), "{lines:?}");
        // Bounds refuse.
        assert!(history
            .record_observation(PriceObservation {
                app_id: "com.example.game".into(),
                currency: "eur".into(),
                price_cents: 100,
                source: "recorded".into(),
                observed_unix: 300,
            })
            .is_err());
        assert!(history
            .alert_plan("com.example.game", "EUR", MAX_PRICE_CENTS + 1)
            .is_err());
    }

    #[test]
    fn alert_plan_names_exact_targets_and_no_backend() {
        let history = PriceHistory::demo();
        let plan = history
            .alert_plan("com.example.photo-editor", "USD", 1200)
            .unwrap()
            .join("\n");
        assert!(plan.contains("com.example.photo-editor"), "{plan}");
        assert!(plan.contains("USD 12.00"), "{plan}");
        assert!(plan.contains("no price feed"), "{plan}");
    }

    #[test]
    fn encode_decode_corrupt_and_persistence_0600() {
        let history = PriceHistory::demo();
        assert_eq!(PriceHistory::decode(&history.encode()).unwrap(), history);
        assert!(PriceHistory::decode("nope\n").is_err());
        assert!(PriceHistory::decode(&format!("{}junk\n", history.encode())).is_err());
        let dir =
            std::env::temp_dir().join(format!("crabby-store-price-history-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        assert_eq!(load_price_history(&dir).unwrap(), None);
        save_price_history(&dir, &history).unwrap();
        assert_eq!(load_price_history(&dir).unwrap(), Some(history.clone()));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(price_history_path(&dir))
                .unwrap()
                .permissions()
                .mode();
            assert_eq!(mode & 0o777, 0o600);
            let target = dir.join("elsewhere.txt");
            fs::write(&target, history.encode()).unwrap();
            fs::remove_file(price_history_path(&dir)).unwrap();
            std::os::unix::fs::symlink(&target, price_history_path(&dir)).unwrap();
            assert!(load_price_history(&dir).is_err());
            assert!(save_price_history(&dir, &history).is_err());
        }
        let _ = fs::remove_dir_all(&dir);
    }
    #[test]
    fn chief1441_decode_refuses_oversized_input_by_name() {
        // One byte over the loader bound: refused by name
        // before any header/record scanning, however the
        // payload is framed.
        let over = "x".repeat(MAX_PRICE_HISTORY_BYTES + 1);
        assert_eq!(
            PriceHistory::decode(&over).unwrap_err(),
            "price history file is too large"
        );
        // Exactly at the bound is not a size refusal (it
        // still fails as malformed content).
        let at = "x".repeat(MAX_PRICE_HISTORY_BYTES);
        assert_ne!(
            PriceHistory::decode(&at).unwrap_err(),
            "price history file is too large"
        );
    }
}
