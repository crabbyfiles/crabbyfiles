//! Depth backends for the Display / Power / Privacy / Accessibility /
//! Recovery Settings pages.
//!
//! Real Linux data, read-only: `/sys/class/power_supply`,
//! `/sys/class/backlight`, `/sys/class/drm`, `/proc` (meminfo,
//! uptime, loadavg, cpuinfo, mounts) and `/etc/os-release`.
//! Writes only ever go to the Crabby config directory (handled by
//! the caller in `settings.rs`); the one exception is a backlight
//! brightness write, attempted only when the sysfs node is already
//! writable by this user (never chmod, never sudo, never a system
//! config file). Windows/macOS have no backend here yet: the pages
//! label that honestly instead of faking values.
//!
//! Roots are injectable (`CRABBY_SYSFS_ROOT` / `CRABBY_PROC_ROOT`)
//! so tests and screenshot QA can point at a fixture tree; the UI
//! says when a fixture root is in use. No telemetry: nothing here
//! leaves the machine.

use std::path::{Path, PathBuf};

pub(crate) fn sysfs_root() -> PathBuf {
    std::env::var_os("CRABBY_SYSFS_ROOT")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("/sys"))
}
pub(crate) fn proc_root() -> PathBuf {
    std::env::var_os("CRABBY_PROC_ROOT")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("/proc"))
}
pub(crate) fn fixture_active() -> bool {
    std::env::var_os("CRABBY_SYSFS_ROOT").is_some()
        || std::env::var_os("CRABBY_PROC_ROOT").is_some()
}

fn read_trim(path: &Path) -> Option<String> {
    // Bounded single-open read: sysfs/proc/os-release values
    // are small (cpuinfo/mounts on a many-core/container host
    // are the largest, hence the generous 16 MiB cap matching
    // the core sidecar cap); a FIFO/device at a fixture-root
    // path refuses promptly instead of hanging the page, and
    // over-cap is the same `None` as unreadable. Symlinks
    // (os-release, sysfs device links) still load.
    let bytes = foundation::fs::read_bytes_bounded(path, 16 * 1024 * 1024, true).ok()??;
    String::from_utf8(bytes)
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}
fn read_i64(path: &Path) -> Option<i64> {
    read_trim(path)?.parse().ok()
}

// ---- power ---------------------------------------------------------------

#[derive(Clone, Debug, Default, PartialEq)]
pub(crate) struct Battery {
    pub name: String,
    pub capacity_pct: Option<i64>,
    pub status: String,
    pub health: String,
    pub cycle_count: Option<i64>,
    pub model: String,
    pub manufacturer: String,
    /// Microwatt-hours (energy_*) or microamp-hours (charge_*).
    pub energy_now: Option<i64>,
    pub energy_full: Option<i64>,
    pub energy_design: Option<i64>,
    /// Microwatts (power_now) when present.
    pub power_now_uw: Option<i64>,
    pub voltage_uv: Option<i64>,
    pub temp_tenths_c: Option<i64>,
}

impl Battery {
    /// Wear: full-charge capacity as % of design capacity.
    pub(crate) fn health_pct(&self) -> Option<i64> {
        match (self.energy_full, self.energy_design) {
            (Some(full), Some(design)) if design > 0 => Some(full * 100 / design),
            _ => None,
        }
    }
    /// Minutes to empty (discharging) or full (charging), from
    /// energy + instantaneous power. None when either is missing
    /// or the battery is idle/full — never guessed.
    pub(crate) fn minutes_remaining(&self) -> Option<i64> {
        let power = self.power_now_uw.filter(|p| *p > 0)?;
        let energy = match self.status.as_str() {
            "Discharging" => self.energy_now?,
            "Charging" => self.energy_full? - self.energy_now?,
            _ => return None,
        };
        if energy < 0 {
            return None;
        }
        Some(energy * 60 / power)
    }
}

#[derive(Clone, Debug, Default)]
pub(crate) struct PowerSnapshot {
    pub batteries: Vec<Battery>,
    pub ac_online: Option<bool>,
    pub ac_name: String,
}

pub(crate) fn parse_battery(name: &str, get: &dyn Fn(&str) -> Option<String>) -> Battery {
    let gi = |k: &str| get(k).and_then(|v| v.trim().parse::<i64>().ok());
    Battery {
        name: name.to_string(),
        capacity_pct: gi("capacity").map(|v| v.clamp(0, 100)),
        status: get("status").unwrap_or_else(|| "Unknown".into()),
        health: get("health").unwrap_or_default(),
        cycle_count: gi("cycle_count"),
        model: get("model_name").unwrap_or_default(),
        manufacturer: get("manufacturer").unwrap_or_default(),
        // Prefer energy_* (uWh); fall back to charge_* (uAh) so
        // health % still works on charge-reporting hardware.
        energy_now: gi("energy_now").or_else(|| gi("charge_now")),
        energy_full: gi("energy_full").or_else(|| gi("charge_full")),
        energy_design: gi("energy_full_design").or_else(|| gi("charge_full_design")),
        power_now_uw: gi("power_now").map(|v| v.abs()),
        voltage_uv: gi("voltage_now"),
        temp_tenths_c: gi("temp"),
    }
}

pub(crate) fn probe_power(sysfs: &Path) -> PowerSnapshot {
    let mut snap = PowerSnapshot::default();
    let dir = sysfs.join("class/power_supply");
    let Ok(entries) = std::fs::read_dir(&dir) else {
        return snap;
    };
    let mut names: Vec<_> = entries.flatten().map(|e| e.path()).collect();
    names.sort();
    for path in names {
        let name = path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default();
        let kind = read_trim(&path.join("type")).unwrap_or_default();
        match kind.as_str() {
            "Battery" => {
                let get = |k: &str| read_trim(&path.join(k));
                snap.batteries.push(parse_battery(&name, &get));
            }
            "Mains" | "USB" | "USB_C" | "Wireless" => {
                if let Some(online) = read_i64(&path.join("online")) {
                    // Any online source wins; keep the first name.
                    if snap.ac_online != Some(true) {
                        snap.ac_name = name;
                    }
                    snap.ac_online = Some(snap.ac_online.unwrap_or(false) || online != 0);
                }
            }
            _ => {}
        }
    }
    snap
}

// ---- display -------------------------------------------------------------

#[derive(Clone, Debug, Default)]
pub(crate) struct Connector {
    pub name: String,
    pub connected: bool,
    pub modes: Vec<String>,
}
impl Connector {
    pub(crate) fn preferred_mode(&self) -> Option<&str> {
        self.modes.first().map(|s| s.as_str())
    }
    pub(crate) fn max_refresh_mode(&self) -> Option<&str> {
        // Modes look like "2560x1440" in sysfs (refresh not exposed
        // there); pick the largest pixel count honestly.
        self.modes
            .iter()
            .max_by_key(|m| {
                let mut it = m.split('x');
                let w: i64 = it.next().and_then(|v| v.parse().ok()).unwrap_or(0);
                let h: i64 = it
                    .next()
                    .map(|v| v.trim_end_matches(|c: char| !c.is_ascii_digit()))
                    .and_then(|v| v.parse().ok())
                    .unwrap_or(0);
                w * h
            })
            .map(|s| s.as_str())
    }
}

#[derive(Clone, Debug, Default)]
pub(crate) struct Backlight {
    pub name: String,
    pub brightness: i64,
    pub max_brightness: i64,
    pub writable: bool,
}
impl Backlight {
    pub(crate) fn pct(&self) -> i64 {
        if self.max_brightness > 0 {
            (self.brightness * 100 / self.max_brightness).clamp(0, 100)
        } else {
            0
        }
    }
    pub(crate) fn raw_for_pct(&self, pct: i64) -> i64 {
        (self.max_brightness * pct.clamp(0, 100) / 100).max(1)
    }
}

#[derive(Clone, Debug, Default)]
pub(crate) struct DisplaySnapshot {
    pub connectors: Vec<Connector>,
    pub backlights: Vec<Backlight>,
    pub session_type: String,
    pub desktop: String,
}

pub(crate) fn parse_modes(text: &str) -> Vec<String> {
    let mut seen = Vec::new();
    for line in text.lines() {
        let m = line.trim().to_string();
        if !m.is_empty() && !seen.contains(&m) {
            seen.push(m);
        }
    }
    seen
}

pub(crate) fn probe_display(sysfs: &Path) -> DisplaySnapshot {
    let mut snap = DisplaySnapshot {
        session_type: std::env::var("XDG_SESSION_TYPE").unwrap_or_else(|_| {
            if std::env::var_os("WAYLAND_DISPLAY").is_some() {
                "wayland".into()
            } else if std::env::var_os("DISPLAY").is_some() {
                "x11".into()
            } else {
                "unknown".into()
            }
        }),
        desktop: std::env::var("XDG_CURRENT_DESKTOP").unwrap_or_default(),
        ..Default::default()
    };
    if let Ok(entries) = std::fs::read_dir(sysfs.join("class/drm")) {
        let mut paths: Vec<_> = entries.flatten().map(|e| e.path()).collect();
        paths.sort();
        for path in paths {
            let name = path
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_default();
            // card0-eDP-1 etc.; skip bare card0 / renderD128.
            if !name.contains('-') {
                continue;
            }
            let Some(status) = read_trim(&path.join("status")) else {
                continue;
            };
            let modes = read_trim(&path.join("modes"))
                .map(|t| parse_modes(&t))
                .unwrap_or_default();
            snap.connectors.push(Connector {
                name,
                connected: status == "connected",
                modes,
            });
        }
    }
    if let Ok(entries) = std::fs::read_dir(sysfs.join("class/backlight")) {
        let mut paths: Vec<_> = entries.flatten().map(|e| e.path()).collect();
        paths.sort();
        for path in paths {
            let (Some(brightness), Some(max)) = (
                read_i64(&path.join("brightness")),
                read_i64(&path.join("max_brightness")),
            ) else {
                continue;
            };
            let writable = std::fs::OpenOptions::new()
                .write(true)
                .open(path.join("brightness"))
                .is_ok();
            snap.backlights.push(Backlight {
                name: path
                    .file_name()
                    .map(|n| n.to_string_lossy().into_owned())
                    .unwrap_or_default(),
                brightness,
                max_brightness: max,
                writable,
            });
        }
    }
    snap
}

/// Apply brightness to the first backlight. Only succeeds when the
/// sysfs node is user-writable; returns an honest status either way.
pub(crate) fn apply_brightness(sysfs: &Path, pct: i64) -> Result<String, String> {
    let snap = probe_display(sysfs);
    let Some(bl) = snap.backlights.first() else {
        return Err("No backlight device found on this system.".into());
    };
    if !bl.writable {
        return Err(format!(
            "{} is not writable by your user; brightness saved as a Crabby preference only.",
            bl.name
        ));
    }
    let path = sysfs
        .join("class/backlight")
        .join(&bl.name)
        .join("brightness");
    std::fs::write(&path, bl.raw_for_pct(pct).to_string())
        .map(|_| format!("{} set to {}%.", bl.name, pct.clamp(0, 100)))
        .map_err(|e| format!("Could not set {}: {e}", bl.name))
}

// ---- system / recovery ---------------------------------------------------

#[derive(Clone, Debug, Default)]
pub(crate) struct SystemSnapshot {
    pub os_name: String,
    pub kernel: String,
    pub cpu_model: String,
    pub cpu_count: usize,
    pub mem_total_kb: i64,
    pub mem_available_kb: i64,
    pub uptime_secs: i64,
    pub load1: String,
    pub mounts: usize,
}

pub(crate) fn parse_os_release(text: &str) -> String {
    for key in ["PRETTY_NAME", "NAME"] {
        for line in text.lines() {
            if let Some(v) = line.strip_prefix(&format!("{key}=")) {
                return v.trim().trim_matches('"').to_string();
            }
        }
    }
    String::new()
}
pub(crate) fn parse_meminfo(text: &str) -> (i64, i64) {
    let get = |key: &str| {
        text.lines()
            .find(|l| l.starts_with(key))
            .and_then(|l| l.split_whitespace().nth(1))
            .and_then(|v| v.parse::<i64>().ok())
            .unwrap_or(0)
    };
    (get("MemTotal:"), get("MemAvailable:"))
}
pub(crate) fn parse_cpuinfo(text: &str) -> (String, usize) {
    let model = text
        .lines()
        .find(|l| l.starts_with("model name"))
        .and_then(|l| l.split(':').nth(1))
        .map(|v| v.trim().to_string())
        .unwrap_or_default();
    let count = text.lines().filter(|l| l.starts_with("processor")).count();
    (model, count)
}
pub(crate) fn fmt_uptime(secs: i64) -> String {
    if secs <= 0 {
        return "—".into();
    }
    let (d, h, m) = (secs / 86400, (secs % 86400) / 3600, (secs % 3600) / 60);
    if d > 0 {
        format!("{d}d {h}h {m}m")
    } else if h > 0 {
        format!("{h}h {m}m")
    } else {
        format!("{m}m")
    }
}
pub(crate) fn fmt_minutes(mins: i64) -> String {
    if mins >= 60 {
        format!("{}h {:02}m", mins / 60, mins % 60)
    } else {
        format!("{mins}m")
    }
}
pub(crate) fn fmt_gb(kb: i64) -> String {
    format!("{:.1} GB", kb as f64 / 1_048_576.0)
}

pub(crate) fn probe_system(proc_: &Path, etc_os_release: &Path) -> SystemSnapshot {
    let (mem_total_kb, mem_available_kb) = read_trim(&proc_.join("meminfo"))
        .map(|t| parse_meminfo(&t))
        .unwrap_or((0, 0));
    let (cpu_model, cpu_count) = read_trim(&proc_.join("cpuinfo"))
        .map(|t| parse_cpuinfo(&t))
        .unwrap_or_default();
    SystemSnapshot {
        os_name: read_trim(etc_os_release)
            .map(|t| parse_os_release(&t))
            .unwrap_or_default(),
        kernel: read_trim(&proc_.join("sys/kernel/osrelease")).unwrap_or_default(),
        cpu_model,
        cpu_count,
        mem_total_kb,
        mem_available_kb,
        uptime_secs: read_trim(&proc_.join("uptime"))
            .and_then(|t| t.split_whitespace().next().map(|s| s.to_string()))
            .and_then(|s| s.parse::<f64>().ok())
            .map(|v| v as i64)
            .unwrap_or(0),
        load1: read_trim(&proc_.join("loadavg"))
            .and_then(|t| t.split_whitespace().next().map(|s| s.to_string()))
            .unwrap_or_default(),
        mounts: read_trim(&proc_.join("mounts"))
            .map(|t| t.lines().count())
            .unwrap_or(0),
    }
}

#[derive(Clone, Debug, Default)]
pub(crate) struct DepthSnapshot {
    pub power: PowerSnapshot,
    pub display: DisplaySnapshot,
    pub system: SystemSnapshot,
    pub fixture: bool,
    pub platform_label: &'static str,
}

pub(crate) fn probe() -> DepthSnapshot {
    let (sysfs, proc_) = (sysfs_root(), proc_root());
    let os_release = if fixture_active() {
        proc_.join("os-release")
    } else {
        PathBuf::from("/etc/os-release")
    };
    DepthSnapshot {
        power: probe_power(&sysfs),
        display: probe_display(&sysfs),
        system: probe_system(&proc_, &os_release),
        fixture: fixture_active(),
        platform_label: if cfg!(target_os = "linux") {
            "Linux backend: sysfs + /proc (read-only)"
        } else if cfg!(windows) {
            "Windows backend not wired yet — Crabby preferences only"
        } else if cfg!(target_os = "macos") {
            "macOS backend not wired yet — Crabby preferences only"
        } else {
            "No OS backend on this platform — Crabby preferences only"
        },
    }
}

/// Count regular files directly inside a directory (crash logs,
/// staged updates, recovery snapshots). Missing dir = 0.
pub(crate) fn count_files(dir: &Path) -> usize {
    std::fs::read_dir(dir)
        .map(|e| {
            e.flatten()
                .filter(|x| x.file_type().map(|t| t.is_file()).unwrap_or(false))
                .count()
        })
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    fn getter<'a>(map: HashMap<&'a str, &'a str>) -> impl Fn(&str) -> Option<String> + 'a {
        move |k| map.get(k).map(|v| v.to_string())
    }

    #[test]
    fn chief1341_read_trim_bounded_and_fifo_refused() {
        let dir =
            std::env::temp_dir().join(format!("crabby-settings-depth-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let small = dir.join("status");
        std::fs::write(&small, "  Charging\n").unwrap();
        assert_eq!(read_trim(&small).as_deref(), Some("Charging"));
        let big = dir.join("cpuinfo");
        let file = std::fs::File::create(&big).unwrap();
        file.set_len(16 * 1024 * 1024 + 1).unwrap();
        drop(file);
        assert_eq!(read_trim(&big), None, "over-cap reads as unreadable");
        #[cfg(unix)]
        {
            let fifo = dir.join("fifo");
            let made = std::process::Command::new("mkfifo").arg(&fifo).status();
            if matches!(made, Ok(status) if status.success()) {
                assert_eq!(read_trim(&fifo), None, "FIFO must refuse, not hang");
            }
            let link = dir.join("link");
            std::os::unix::fs::symlink(&small, &link).unwrap();
            assert_eq!(read_trim(&link).as_deref(), Some("Charging"));
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn battery_parses_and_estimates_discharge() {
        let b = parse_battery(
            "BAT0",
            &getter(HashMap::from([
                ("capacity", "62"),
                ("status", "Discharging"),
                ("energy_now", "31000000"),
                ("energy_full", "48000000"),
                ("energy_full_design", "52000000"),
                ("power_now", "15500000"),
                ("cycle_count", "214"),
            ])),
        );
        assert_eq!(b.capacity_pct, Some(62));
        assert_eq!(b.health_pct(), Some(92));
        assert_eq!(b.minutes_remaining(), Some(120)); // 31Wh / 15.5W
        assert_eq!(fmt_minutes(120), "2h 00m");
    }

    #[test]
    fn battery_charge_fallback_and_idle_has_no_estimate() {
        let b = parse_battery(
            "BAT1",
            &getter(HashMap::from([
                ("status", "Full"),
                ("charge_now", "4000000"),
                ("charge_full", "4000000"),
                ("charge_full_design", "5000000"),
                ("power_now", "0"),
            ])),
        );
        assert_eq!(b.health_pct(), Some(80));
        assert_eq!(b.minutes_remaining(), None);
        let empty = parse_battery("BATX", &getter(HashMap::new()));
        assert_eq!(empty.capacity_pct, None);
        assert_eq!(empty.health_pct(), None);
    }

    #[test]
    fn charging_estimate_uses_headroom() {
        let b = parse_battery(
            "BAT0",
            &getter(HashMap::from([
                ("status", "Charging"),
                ("energy_now", "20000000"),
                ("energy_full", "50000000"),
                ("power_now", "-30000000"),
            ])),
        );
        assert_eq!(b.minutes_remaining(), Some(60));
    }

    #[test]
    fn modes_dedupe_and_largest_wins() {
        let modes = parse_modes("1920x1080\n2560x1440\n1920x1080\n\n1280x720\n");
        assert_eq!(modes.len(), 3);
        let c = Connector {
            name: "card0-eDP-1".into(),
            connected: true,
            modes,
        };
        assert_eq!(c.preferred_mode(), Some("1920x1080"));
        assert_eq!(c.max_refresh_mode(), Some("2560x1440"));
    }

    #[test]
    fn backlight_pct_round_trip() {
        let bl = Backlight {
            name: "intel_backlight".into(),
            brightness: 750,
            max_brightness: 1000,
            writable: false,
        };
        assert_eq!(bl.pct(), 75);
        assert_eq!(bl.raw_for_pct(50), 500);
        assert_eq!(bl.raw_for_pct(0), 1); // never fully black via slider
        assert_eq!(bl.raw_for_pct(150), 1000);
    }

    #[test]
    fn proc_parsers() {
        assert_eq!(
            parse_os_release("NAME=\"Fedora\"\nPRETTY_NAME=\"Fedora Linux 41\"\n"),
            "Fedora Linux 41"
        );
        assert_eq!(
            parse_meminfo("MemTotal: 16384000 kB\nMemAvailable: 8192000 kB\n"),
            (16384000, 8192000)
        );
        let (model, n) = parse_cpuinfo("processor\t: 0\nmodel name\t: Test CPU\nprocessor\t: 1\n");
        assert_eq!((model.as_str(), n), ("Test CPU", 2));
        assert_eq!(fmt_uptime(90061), "1d 1h 1m");
        assert_eq!(fmt_uptime(0), "—");
        assert_eq!(fmt_gb(16_777_216), "16.0 GB");
    }

    #[test]
    fn depth_layout_acts_stay_inside_dialog() {
        for section in 6..=10usize {
            for rtl in [false, true] {
                let (r, acts) = super::super::layout(section, 1280.0, 800.0, 0, rtl, false);
                // 11 sidebar + close + at least 6 depth controls.
                assert!(acts.len() >= 18, "section {section} acts {}", acts.len());
                for (_, rect) in &acts {
                    assert!(
                        rect.left() >= r.left() - 0.5 && rect.right() <= r.right() + 0.5,
                        "section {section} rtl={rtl} rect {rect:?} dialog {r:?}"
                    );
                    assert!(rect.top() >= r.top() - 0.5 && rect.bottom() <= r.bottom() + 0.5);
                }
            }
        }
        assert_eq!(super::super::SECTIONS.len(), 11);
        assert_eq!(super::super::section_label(7), "Power");
    }

    #[test]
    fn probe_reads_fixture_tree() {
        let base = std::env::temp_dir().join(format!("crabby-depth-test-{}", std::process::id()));
        let bat = base.join("sys/class/power_supply/BAT0");
        let ac = base.join("sys/class/power_supply/AC");
        let drm = base.join("sys/class/drm/card0-eDP-1");
        let bl = base.join("sys/class/backlight/intel_backlight");
        for d in [&bat, &ac, &drm, &bl] {
            std::fs::create_dir_all(d).unwrap();
        }
        let w = |p: &Path, v: &str| std::fs::write(p, v).unwrap();
        w(&bat.join("type"), "Battery");
        w(&bat.join("capacity"), "62");
        w(&bat.join("status"), "Discharging");
        w(&ac.join("type"), "Mains");
        w(&ac.join("online"), "0");
        w(&drm.join("status"), "connected");
        w(&drm.join("modes"), "2560x1440\n1920x1080\n");
        w(&bl.join("brightness"), "600");
        w(&bl.join("max_brightness"), "1000");
        let power = probe_power(&base.join("sys"));
        assert_eq!(power.batteries.len(), 1);
        assert_eq!(power.ac_online, Some(false));
        let disp = probe_display(&base.join("sys"));
        assert_eq!(disp.connectors.len(), 1);
        assert_eq!(disp.backlights[0].pct(), 60);
        assert_eq!(count_files(&bat), 3);
        let _ = std::fs::remove_dir_all(&base);
    }
}
