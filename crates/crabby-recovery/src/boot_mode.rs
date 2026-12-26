//! Recovery boot-mode detection from the kernel command line
//! (Leap 6 distro wiring).
//!
//! The distro boot menu (0910 hook) derives a prototype recovery
//! entry carrying `crabby.recovery=1` and explicitly no persistence
//! parameters, and the first-boot hook skips recovery boots. This
//! module is the read-only consumer of that flag: it classifies the
//! current boot, states the safe plan a recovery session would
//! follow, and lists what is refused. It never mounts, writes, or
//! executes anything; restore/reset execution stays disabled and
//! helper-gated exactly as in the rest of this crate.
//!
//! The parser treats the command line as hostile input: it is
//! length-capped, token-capped, quote-aware, and never panics on
//! malformed, duplicated, or contradictory parameters. Ambiguity is
//! reported as `Inconsistent`, never silently resolved in favour of
//! the more powerful mode.

use crate::{escape_json, sanitize_text};

/// Hard cap on command-line bytes considered. Real kernel command
/// lines are far smaller; anything beyond this is truncated and the
/// truncation itself is reported as a finding.
pub const MAX_CMDLINE_BYTES: usize = 16_384;
/// Hard cap on tokens considered.
pub const MAX_CMDLINE_TOKENS: usize = 512;

/// Read a command-line file for [`boot_status_from_cmdline`]
/// without loading it whole. The parser considers at most
/// `MAX_CMDLINE_BYTES` chars and reports truncation beyond
/// `MAX_CMDLINE_BYTES` bytes, so reading `4 * MAX_CMDLINE_BYTES + 1`
/// bytes (the widest UTF-8 encoding of the considered chars, plus
/// one byte proving there was more); when more data exists a
/// NUL sentinel is appended so classification fails closed
/// rather than trusting the prefix. A non-regular file (fifo, device) is refused
/// instead of blocking; `/proc/cmdline` reports as a regular file.
/// A symlink to a regular file is followed, as with a plain read.
pub fn read_cmdline_file(path: &std::path::Path) -> std::io::Result<Vec<u8>> {
    use std::io::Read;
    // Stat before opening: opening a fifo for reading blocks until
    // a writer appears, so the regular-file check must come first.
    // O_NONBLOCK then closes the stat-then-open swap window (it is
    // harmless on a regular file); the fstat re-check refuses a
    // non-regular file swapped in after the stat.
    if !std::fs::metadata(path)?.is_file() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "not a regular file",
        ));
    }
    let mut opts = std::fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        #[cfg(target_os = "linux")]
        const O_NONBLOCK: i32 = 0o4000;
        #[cfg(not(target_os = "linux"))]
        const O_NONBLOCK: i32 = 0x0004;
        opts.custom_flags(O_NONBLOCK);
    }
    let file = opts.open(path)?;
    if !file.metadata()?.is_file() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "not a regular file",
        ));
    }
    let mut bytes = Vec::new();
    file.take(4 * MAX_CMDLINE_BYTES as u64 + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() > 4 * MAX_CMDLINE_BYTES {
        // More data existed past the bounded read: it could
        // hide a persistence/dangerous flag (or non-whitespace
        // after a NUL) the prefix cannot show. Append a NUL
        // sentinel with data after it so the parser fails
        // closed instead of classifying the prefix.
        bytes.truncate(4 * MAX_CMDLINE_BYTES);
        bytes.extend_from_slice(b"\0truncated");
    }
    Ok(bytes)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BootMode {
    /// No recovery flag: an ordinary (live or installed) boot.
    Normal,
    /// `crabby.recovery=1`, consistent with the recovery entry.
    Recovery,
    /// Contradictory or ambiguous parameters; fail closed.
    Inconsistent,
    /// Command line could not be read at all.
    Unknown,
}

impl BootMode {
    pub fn id(self) -> &'static str {
        match self {
            BootMode::Normal => "normal",
            BootMode::Recovery => "recovery",
            BootMode::Inconsistent => "inconsistent",
            BootMode::Unknown => "unknown",
        }
    }
    /// Process exit code for `--boot-status`: 0 for a consistent
    /// classification, 3 when the boot cannot be trusted as either
    /// normal or recovery (mirrors crabby-update-check's incomplete).
    pub fn exit_code(self) -> i32 {
        match self {
            BootMode::Normal | BootMode::Recovery => 0,
            BootMode::Inconsistent | BootMode::Unknown => 3,
        }
    }
}

#[derive(Clone, PartialEq, Eq)]
pub struct BootStatus {
    pub mode: BootMode,
    /// `boot=live` present (live session rather than installed).
    pub live: bool,
    /// Any live-boot persistence parameter present.
    pub persistence: bool,
    /// `crabby.smoke=1` present (boot-smoke harness boot).
    pub smoke: bool,
    /// Every `crabby.recovery` value seen, in order ("" = bare flag).
    pub recovery_values: Vec<String>,
    /// `root=` value if present (first one wins for display; a
    /// second, different value is an inconsistency finding).
    pub root: Option<String>,
    pub findings: Vec<String>,
    /// What a recovery session would do, in order. Plan only.
    pub plan: Vec<String>,
    /// What is refused in this build, always.
    pub refusals: Vec<String>,
}

impl std::fmt::Debug for BootStatus {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // root can carry userinfo/path secrets; findings are
        // already key-only. Never print raw root.
        f.debug_struct("BootStatus")
            .field("mode", &self.mode)
            .field("live", &self.live)
            .field("persistence", &self.persistence)
            .field("smoke", &self.smoke)
            .field("recovery_values", &self.recovery_values)
            .field("root", &self.root.as_ref().map(|r| redact_root(r)))
            .field("findings", &self.findings)
            .field("plan", &self.plan)
            .field("refusals", &self.refusals)
            .finish()
    }
}

fn refusals() -> Vec<String> {
    vec![
        "restore/reset/recovery-drive execution: disabled in this build (privileged helper does not exist yet)".into(),
        "mounting or mutating the persistence volume from a recovery boot: refused".into(),
        "consuming the first-boot done marker from a recovery boot: refused".into(),
    ]
}

fn recovery_plan() -> Vec<String> {
    vec![
        "land on a plain desktop; skip the first-boot wizard without consuming its marker".into(),
        "do not mount persistent storage (recovery entry carries no persistence parameters)".into(),
        "scan restore-point providers read-only and report what is verifiable".into(),
        "present gated restore/reset plans for review; execute nothing".into(),
    ]
}

/// Detailed tokenization result: ambiguity (truncation or an
/// unterminated quote) is reported, never silently resolved.
struct ParsedCmdline {
    params: Vec<(String, Option<String>)>,
    truncated_bytes: bool,
    truncated_tokens: bool,
    unterminated_quote: bool,
    /// A quote appeared in a token's key (or a bare token):
    /// the kernel never strips those, so the flag it seems
    /// to spell is not evidence the kernel saw it.
    quoted_key: bool,
    /// A NUL byte with non-whitespace after it: the kernel
    /// command line is a C string, so everything past the
    /// NUL was never seen by the kernel — and the evidence
    /// was truncated mid-stream, so the mode is not guessed.
    nul_truncated: bool,
}

fn parse_cmdline_detailed(input: &str) -> ParsedCmdline {
    // NUL terminates the kernel string: parse only the prefix.
    // A trailing run of NULs/whitespace is a terminator; any
    // other byte after a NUL means the evidence was truncated
    // and the tail must not invent (or hide) a flag.
    let (input, nul_truncated) = match input.find('\0') {
        Some(i) => (
            &input[..i],
            input[i..]
                .chars()
                .any(|c| c != '\0' && !matches!(c, ' ' | '\t' | '\r' | '\n')),
        ),
        None => (input, false),
    };
    let mut tokens: Vec<String> = Vec::new();
    let mut cur = String::new();
    let mut in_quotes = false;
    let mut has_cur = false;
    let mut truncated_tokens = false;
    let mut stopped = false;
    let mut quoted_key = false;
    for c in input.chars().take(MAX_CMDLINE_BYTES) {
        if in_quotes {
            if c == '"' {
                in_quotes = false;
            } else {
                cur.push(c);
            }
            continue;
        }
        match c {
            '"' => {
                if !cur.contains('=') {
                    quoted_key = true;
                }
                in_quotes = true;
                has_cur = true;
            }
            // Kernel splits on ASCII whitespace only; a Unicode
            // space inside a token must not invent a flag the
            // kernel never saw.
            c if matches!(c, ' ' | '\t' | '\r' | '\n' | '\u{b}' | '\u{c}') => {
                if has_cur {
                    let tok = std::mem::take(&mut cur);
                    has_cur = false;
                    // `--` ends kernel parameters: everything after
                    // it is init arguments, never boot flags.
                    if tok == "--" {
                        stopped = true;
                        break;
                    }
                    if tokens.len() >= MAX_CMDLINE_TOKENS {
                        truncated_tokens = true;
                        break;
                    }
                    tokens.push(tok);
                }
            }
            c => {
                cur.push(c);
                has_cur = true;
            }
        }
    }
    if !stopped && has_cur {
        if cur == "--" {
            // Trailing `--`: nothing after it to classify.
        } else if tokens.len() >= MAX_CMDLINE_TOKENS {
            truncated_tokens = true;
        } else {
            tokens.push(cur);
        }
    }
    ParsedCmdline {
        params: tokens
            .into_iter()
            .map(|t| match t.split_once('=') {
                Some((k, v)) => (k.to_string(), Some(v.to_string())),
                None => (t, None),
            })
            .collect(),
        truncated_bytes: !stopped && input.chars().nth(MAX_CMDLINE_BYTES).is_some(),
        truncated_tokens,
        unterminated_quote: in_quotes && !stopped,
        quoted_key,
        nul_truncated,
    }
}

/// Tokenize a kernel command line into `(key, Option<value>)` pairs.
/// Whitespace separates tokens; double quotes group a value
/// containing spaces (`key="a b"`) and are stripped. Tokenizing
/// stops at a bare `--` (init arguments follow). Never panics;
/// caps are applied by the caller-visible constants above.
pub fn parse_cmdline(input: &str) -> Vec<(String, Option<String>)> {
    parse_cmdline_detailed(input).params
}

/// Dangerous synonyms for a recovery boot: parameters that
/// hand the machine to a different init, a systemd
/// emergency/rescue/single-user target, or a writable
/// persistent overlay — each contradicts the recovery entry's
/// "plain desktop, nothing mounted, nothing executed" plan,
/// however it is spelled. Returns whether the parameter is
/// persistence-like. Matching is case-insensitive and
/// component-wise (`rd.live.overlay=`, `overlayroot=`): with
/// `crabby.recovery=1` present, failing closed on a spelling
/// variant costs nothing, while missing one mounts storage
/// the recovery entry promised never to touch. Without the
/// recovery flag these are ordinary boot parameters and are
/// not, by themselves, an inconsistency.
fn dangerous_synonym(key: &str, value: Option<&str>) -> Option<bool> {
    let key = key.to_ascii_lowercase();
    let value = value.map(|v| v.to_ascii_lowercase());
    // A different init replaces the whole boot.
    if matches!(key.as_str(), "init" | "rdinit") {
        return Some(false);
    }
    // Init-environment injection, hibernation resume,
    // installer/cloud-config execution, namespace control
    // and security-off switches all contradict the plain
    // recovery desktop. Slash-keys are installer answer
    // files (passwd/..., netcfg/..., preseed/...).
    if key.contains('/')
        || key.starts_with("ld_")
        || key.starts_with("inst.")
        || key.starts_with("live-config.")
        || key.starts_with("luks.")
        || key.starts_with("dm-")
        || matches!(
            key.as_str(),
            "resume"
                | "resume_offset"
                | "ds"
                | "cloud-config-url"
                | "autoinstall"
                | "preseed/url"
                | "ks"
                | "oem-config/enable"
                | "debug-ubiquity"
                | "text"
                | "graphical"
                | "cryptdevice"
                | "mount.usr"
                | "usr"
                | "initrd"
                | "toram"
                | "copytoram"
                | "selinux"
                | "apparmor"
                | "enforcing"
                | "lockdown"
                | "mitigations"
                | "nokaslr"
                | "nopti"
                | "nospectre_v2"
        )
    {
        return Some(false);
    }
    // Debug shells / dracut break / live-fetch network
    // filesystems hand the recovery session a shell or
    // attacker-chosen rootfs: never the plain desktop plan.
    if matches!(
        key.as_str(),
        "systemd.debug_shell"
            | "rd.break"
            | "rd.shell"
            | "rd.emergency"
            | "fetch"
            | "netroot"
            | "rootfs"
            | "live-media"
            | "only-ubiquity"
            | "automatic-ubiquity"
            | "ubiquity"
            | "bootfrom"
            | "from"
            | "changes"
            | "rw"
            // Initramfs/casper/live-boot shell, network-fetch
            // and writable-root spellings: each hands the
            // session a shell, a fetched rootfs, or storage
            // the recovery plan promised not to touch.
            | "break"
            | "url"
            | "findiso"
            | "iso-scan/filename"
            | "nfsroot"
            | "home"
            | "changes-ro"
            | "ip"
            | "bootif"
    ) {
        return Some(false);
    }
    // systemd.* / rd.* are open-ended control namespaces
    // (systemd.run=, systemd.wants=, systemd.mask=,
    // rd.neednet=, rd.live.* ...): fail closed on the whole
    // prefix except the unit keys judged below and a small
    // allowlist of inert diagnostics. Enumerating dangerous
    // members one by one kept missing the next spelling.
    if (key.starts_with("systemd.") || key.starts_with("rd."))
        && !matches!(
            key.as_str(),
            "systemd.unit"
                | "systemd.default_unit"
                | "systemd.log_level"
                | "systemd.log_target"
                | "systemd.show_status"
                | "rd.info"
                | "rd.debug"
        )
    {
        // rd.live.overlay-style spellings are persistence.
        let persistence_like = key.split(['.', '-', '_']).any(|part| {
            matches!(
                part,
                "persistent"
                    | "persistence"
                    | "persist"
                    | "overlay"
                    | "overlayfs"
                    | "cow"
                    | "cowdevice"
                    | "cowfile"
                    | "cowlabel"
                    | "union"
                    | "unionfs"
                    | "aufs"
            )
        });
        return Some(persistence_like);
    }
    // rootflags=rw / subvol= mounts the root writable or a
    // different subvolume than the recovery entry planned.
    if key == "rootflags"
        && value.as_deref().is_some_and(|v| {
            v.split(',').any(|f| {
                f == "rw" || f == "bind" || f.starts_with("subvol=") || f.starts_with("subvolid=")
            })
        })
    {
        return Some(false);
    }
    if key == "root"
        && value.as_deref().is_some_and(|v| {
            v.contains("://")
                || v.starts_with("live:")
                || v.starts_with("nfs")
                || v.starts_with("cifs")
                || v.starts_with("9p:")
                || v.starts_with("virtiofs:")
                || v.starts_with("fuse:")
                || v == "/dev/ram0"
                || v.starts_with("/dev/ram")
        })
    {
        return Some(false);
    }
    // systemd emergency/rescue target, however suffixed.
    if matches!(key.as_str(), "systemd.unit" | "systemd.default_unit") {
        let v = value.as_deref().unwrap_or("");
        let unit = v.rsplit('/').next().unwrap_or(v);
        let unit = unit
            .strip_suffix(".target")
            .or_else(|| unit.strip_suffix(".service"))
            .unwrap_or(unit);
        // Only ordinary desktop-ish units are compatible with
        // the recovery plan; poweroff/reboot/kexec or any
        // other named unit is a different boot entirely.
        if matches!(
            unit,
            "graphical" | "multi-user" | "default" | "basic" | "sysinit"
        ) {
            return None;
        }
        return Some(false);
    }
    if key.starts_with("live-media-") {
        // live-media-path/-offset redirect where the live
        // rootfs is sought: not the planned recovery medium.
        return Some(false);
    }
    // Bare runlevel tokens systemd and SysV init honour:
    // single/emergency/rescue/S/1, and 0/6 poweroff/reboot.
    if matches!(
        key.as_str(),
        "single" | "emergency" | "rescue" | "s" | "1" | "0" | "6"
    ) {
        return Some(false);
    }
    // Persistent-overlay vocabulary across live-boot, casper
    // and dracut spellings.
    let persistence_like = key.split(['.', '-', '_']).any(|part| {
        matches!(
            part,
            "persistent"
                | "persistence"
                | "persist"
                | "overlay"
                | "overlayroot"
                | "overlayfs"
                | "cow"
                | "cowdevice"
                | "cowfile"
                | "cowlabel"
                | "union"
                | "unionfs"
                | "aufs"
        )
    }) || (matches!(key.as_str(), "root" | "boot")
        && value
            .as_deref()
            .is_some_and(|v| v.split(['/', ':', '=']).any(|p| p == "overlay")));
    if persistence_like {
        return Some(true);
    }
    None
}

/// Classify a boot from its kernel command line text.
pub fn boot_status_from_cmdline(input: &str) -> BootStatus {
    let mut findings: Vec<String> = Vec::new();
    // Fail closed on ambiguity: a truncated or quote-unterminated
    // command line might hide a recovery/persistence flag beyond
    // the cut, so it is Inconsistent, never assumed Normal.
    let mut inconsistent = false;
    let parsed = parse_cmdline_detailed(input);
    if parsed.truncated_bytes {
        inconsistent = true;
        findings.push(format!(
            "command line truncated at {MAX_CMDLINE_BYTES} chars for classification"
        ));
    }
    if parsed.truncated_tokens {
        inconsistent = true;
        findings.push(format!(
            "command line has more than {MAX_CMDLINE_TOKENS} tokens; extras ignored"
        ));
    }
    if parsed.unterminated_quote {
        inconsistent = true;
        findings
            .push("command line has an unterminated quote; refusing to guess the boot mode".into());
    }
    if parsed.quoted_key {
        inconsistent = true;
        findings.push(
            "command line quotes a parameter name or bare flag; refusing to guess the boot mode"
                .into(),
        );
    }
    if parsed.nul_truncated {
        inconsistent = true;
        findings.push(
            "command line contains a NUL byte with data after it; the kernel string ends at the NUL, so the boot mode is not guessed from a truncated line"
                .into(),
        );
    }
    let params = parsed.params;
    if params.is_empty() && !inconsistent {
        return boot_status_unknown("empty kernel command line");
    }

    let mut live = false;
    let mut boot_values: Vec<String> = Vec::new();
    let mut persistence = false;
    let mut no_persistence = false;
    let mut smoke_values: Vec<String> = Vec::new();
    let mut recovery_values: Vec<String> = Vec::new();
    let mut roots: Vec<String> = Vec::new();
    let mut persistence_options: Vec<(&str, String)> = Vec::new();
    let mut dangerous: Vec<String> = Vec::new();
    for (key, value) in &params {
        if let Some(persistence_like) = dangerous_synonym(key, value.as_deref()) {
            if persistence_like {
                persistence = true;
            }
            // Key name only: values can carry URL userinfo or
            // other secrets (fetch=https://user:pass@...) and
            // findings are rendered to text/JSON verbatim.
            dangerous.push(key.chars().take(64).collect());
        }
        // Persistence keys match case-insensitively (failing
        // closed costs nothing), but boot=/crabby.* are exact:
        // kernel/live-boot/hook matching is case-sensitive, so
        // BOOT=LIVE or CRABBY.RECOVERY=1 invents a recovery
        // boot nothing else honours. A case variant is
        // ambiguous evidence: Inconsistent, never Recovery.
        let canonical = key.to_ascii_lowercase();
        if matches!(
            canonical.as_str(),
            "boot" | "crabby.smoke" | "crabby.recovery"
        ) && key.as_str() != canonical
        {
            inconsistent = true;
            findings.push(format!(
                "{key} is a case variant of {canonical}; boot flags are case-sensitive, refusing to guess the boot mode"
            ));
            continue;
        }
        match canonical.as_str() {
            "boot" => {
                if value.as_deref() == Some("live") {
                    live = true;
                } else if value
                    .as_deref()
                    .is_some_and(|v| v.eq_ignore_ascii_case("live"))
                {
                    inconsistent = true;
                    findings.push(
                        "boot= value is a case variant of live; refusing to guess the boot mode"
                            .into(),
                    );
                }
                boot_values.push(value.clone().unwrap_or_default());
            }
            // persistence/nopersistence/persistence-read-only
            // are bare flags; the other persistence-* options
            // take a value. The opposite spelling (a valued
            // bare flag, an empty/missing option value) is
            // undefined evidence: fail closed, never guess
            // whether persistence was meant on or off.
            "persistence" | "persistence-read-only" => {
                persistence = true;
                if value.is_some() {
                    inconsistent = true;
                    findings.push(format!(
                        "{key} is a bare flag but carries a value; refusing to guess the boot mode"
                    ));
                }
            }
            "persistence-encryption"
            | "persistence-media"
            | "persistence-path"
            | "persistence-label" => {
                persistence = true;
                if value.as_deref().map(|v| v.is_empty()).unwrap_or(true) {
                    inconsistent = true;
                    findings.push(format!(
                        "{key} needs a non-empty value; refusing to guess the boot mode"
                    ));
                }
                if canonical == "persistence-encryption"
                    && !matches!(value.as_deref(), Some("none" | "luks"))
                {
                    inconsistent = true;
                    findings.push(
                        "persistence-encryption is neither none nor luks; refusing to guess the boot mode"
                            .into(),
                    );
                }
                if let Some(v) = value {
                    if persistence_options
                        .iter()
                        .any(|(k, prev)| *k == canonical.as_str() && prev != v)
                    {
                        inconsistent = true;
                        findings.push(format!(
                            "multiple different {key}= values; refusing to guess the boot mode"
                        ));
                    }
                    persistence_options.push((
                        match canonical.as_str() {
                            "persistence-encryption" => "persistence-encryption",
                            "persistence-media" => "persistence-media",
                            "persistence-path" => "persistence-path",
                            _ => "persistence-label",
                        },
                        v.clone(),
                    ));
                }
            }
            "nopersistence" => {
                no_persistence = true;
                if value.is_some() {
                    inconsistent = true;
                    findings.push(
                        "nopersistence is a bare flag but carries a value; refusing to guess the boot mode"
                            .into(),
                    );
                }
            }
            "crabby.smoke" => smoke_values.push(value.clone().unwrap_or_default()),
            "crabby.recovery" => recovery_values.push(match value.as_deref() {
                Some(v @ ("0" | "1")) => v.to_string(),
                // Only 0/1 are defined; anything else is
                // retained as a redacted placeholder, never
                // the raw (possibly secret) value.
                _ => "[redacted]".to_string(),
            }),
            "root" => roots.push(value.clone().unwrap_or_default()),
            _ => {}
        }
    }
    let smoke = smoke_values.iter().any(|v| v == "1");
    if smoke_values.iter().any(|v| v != "1" && v != "0") {
        inconsistent = true;
        findings.push(format!(
            "crabby.smoke has unrecognized value(s); only =1 or =0 are defined"
        ));
    }
    if smoke && smoke_values.iter().any(|v| v == "0") {
        inconsistent = true;
        findings
            .push("crabby.smoke appears as both =1 and =0; refusing to guess the boot mode".into());
    }

    let recovery_on = recovery_values.iter().any(|v| v == "1");
    let recovery_off = recovery_values.iter().any(|v| v == "0");
    let recovery_ambiguous: Vec<&String> = recovery_values
        .iter()
        .filter(|v| v.as_str() != "1" && v.as_str() != "0")
        .collect();
    if !recovery_ambiguous.is_empty() {
        inconsistent = true;
        findings.push(format!(
            "crabby.recovery has unrecognized value(s); only =1 or =0 are defined"
        ));
    }
    if recovery_on && recovery_off {
        inconsistent = true;
        findings.push(
            "crabby.recovery appears as both =1 and =0; refusing to guess the boot mode".into(),
        );
    }
    if recovery_on && persistence {
        inconsistent = true;
        findings.push(
            "recovery boot carries persistence parameters; the recovery entry must never mount persistent storage".into(),
        );
    }
    if recovery_on && !dangerous.is_empty() {
        inconsistent = true;
        findings.push(format!(
            "recovery boot carries dangerous parameter(s) {dangerous:?} (alternate init, emergency/rescue/single-user target, or persistent overlay); refusing to guess the boot mode"
        ));
    }
    if recovery_on && !live {
        inconsistent = true;
        findings.push(
            "crabby.recovery=1 without boot=live; the recovery entry is a live boot, so an installed/writable-root boot is not classified as recovery".into(),
        );
    }
    if boot_values.iter().any(|v| v.is_empty()) {
        inconsistent = true;
        findings.push("boot= with an empty value; refusing to guess the boot mode".into());
    }
    if recovery_on && smoke {
        inconsistent = true;
        findings.push(
            "crabby.recovery=1 and crabby.smoke=1 together; a smoke boot is not a recovery session"
                .into(),
        );
    }
    if boot_values.len() > 1 && boot_values.iter().any(|v| Some(v) != boot_values.first()) {
        inconsistent = true;
        findings.push(format!(
            "multiple different boot= values; refusing to guess the boot mode"
        ));
    }
    if persistence && no_persistence {
        inconsistent = true;
        findings
            .push("persistence and nopersistence together; refusing to guess the boot mode".into());
    }
    if roots.iter().any(|r| r.is_empty()) {
        inconsistent = true;
        findings.push("root= with an empty value; refusing to guess the root device".into());
    }
    let root = roots.first().cloned();
    if roots.len() > 1 && roots.iter().any(|r| Some(r) != root.as_ref()) {
        inconsistent = true;
        findings.push(format!(
            "multiple different root= values; refusing to guess the root device"
        ));
    }

    let mode = if inconsistent {
        BootMode::Inconsistent
    } else if recovery_on {
        BootMode::Recovery
    } else {
        BootMode::Normal
    };
    match mode {
        BootMode::Recovery => findings
            .push("crabby.recovery=1: recovery boot (prototype entry, no persistence)".into()),
        BootMode::Normal => findings.push(if recovery_off {
            "crabby.recovery=0: normal boot".into()
        } else {
            "no crabby.recovery flag: normal boot".into()
        }),
        _ => {}
    }
    if live {
        findings.push("boot=live: live session".into());
    }
    if persistence {
        findings.push("persistence parameters present".into());
    }

    BootStatus {
        mode,
        live,
        persistence,
        smoke,
        recovery_values,
        root,
        findings,
        plan: if mode == BootMode::Recovery {
            recovery_plan()
        } else {
            Vec::new()
        },
        refusals: refusals(),
    }
}

/// Status when the command line cannot be read: honest unknown,
/// never assumed normal.
pub fn boot_status_unknown(reason: &str) -> BootStatus {
    BootStatus {
        mode: BootMode::Unknown,
        live: false,
        persistence: false,
        smoke: false,
        recovery_values: Vec::new(),
        root: None,
        findings: vec![format!("boot mode unknown: {reason}")],
        plan: Vec::new(),
        refusals: refusals(),
    }
}

impl BootStatus {
    pub fn render_text(&self) -> String {
        let mut out = String::new();
        out.push_str(&format!("boot mode: {}\n", self.mode.id()));
        out.push_str(&format!(
            "live session: {}; persistence parameters: {}; smoke boot: {}\n",
            yes_no(self.live),
            yes_no(self.persistence),
            yes_no(self.smoke)
        ));
        if let Some(root) = &self.root {
            out.push_str(&format!("root=: {}\n", sanitize_text(&redact_root(root))));
        }
        for f in &self.findings {
            out.push_str(&format!("finding: {}\n", sanitize_text(f)));
        }
        if !self.plan.is_empty() {
            out.push_str("recovery plan (plan only, nothing executed):\n");
            for (i, step) in self.plan.iter().enumerate() {
                out.push_str(&format!("  {}. {}\n", i + 1, sanitize_text(step)));
            }
        }
        out.push_str("refused in this build:\n");
        for r in &self.refusals {
            out.push_str(&format!("  - {}\n", sanitize_text(r)));
        }
        out
    }

    pub fn render_json(&self) -> String {
        let list = |items: &[String]| -> String {
            items
                .iter()
                .map(|s| format!("\"{}\"", escape_json(s)))
                .collect::<Vec<_>>()
                .join(",")
        };
        format!(
            "{{\"mode\":\"{}\",\"live\":{},\"persistence\":{},\"smoke\":{},\"recovery_values\":[{}],\"root\":{},\"findings\":[{}],\"plan\":[{}],\"refusals\":[{}]}}\n",
            self.mode.id(),
            self.live,
            self.persistence,
            self.smoke,
            list(&self.recovery_values),
            match &self.root {
                Some(r) => format!("\"{}\"", escape_json(&redact_root(r))),
                None => "null".to_string(),
            },
            list(&self.findings),
            list(&self.plan),
            list(&self.refusals),
        )
    }
}

/// Root values can carry URL userinfo (root=nfs://user:pass@h)
/// and unbounded length: render scheme/host/path only, capped.
fn redact_root(root: &str) -> String {
    // Drop query/fragment whole (token=... hides there),
    // strip userinfo with or without a scheme
    // (nfs:user:pass@host), cap length.
    let no_query = root.split(['?', '#']).next().unwrap_or("");
    let mut out = no_query.to_string();
    if let Some((scheme, rest)) = no_query.split_once("://") {
        let host = rest.rsplit_once('@').map(|(_, h)| h).unwrap_or(rest);
        out = format!("{scheme}://{host}");
    } else if let Some((userinfo, host)) = no_query.rsplit_once('@') {
        if let Some((user, _)) = userinfo.rsplit_once(':') {
            out = format!("{user}:[redacted]@{host}");
        }
    }
    crate::redact_secret_text(&out).chars().take(128).collect()
}

fn yes_no(b: bool) -> &'static str {
    if b {
        "yes"
    } else {
        "no"
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normal_live_boot() {
        let s = boot_status_from_cmdline("boot=live quiet splash");
        assert_eq!(s.mode, BootMode::Normal);
        assert!(s.live);
        assert!(!s.persistence);
        assert!(s.plan.is_empty());
        assert_eq!(s.mode.exit_code(), 0);
    }

    #[test]
    fn recovery_boot_has_plan_and_refusals() {
        let s = boot_status_from_cmdline("boot=live crabby.recovery=1 quiet");
        assert_eq!(s.mode, BootMode::Recovery);
        assert_eq!(s.plan.len(), 4);
        assert_eq!(s.refusals.len(), 3);
        assert!(s.render_text().contains("boot mode: recovery"));
        assert!(s.render_json().contains("\"mode\":\"recovery\""));
    }

    #[test]
    fn recovery_with_persistence_is_inconsistent() {
        let s = boot_status_from_cmdline(
            "boot=live persistence persistence-encryption=luks crabby.recovery=1",
        );
        assert_eq!(s.mode, BootMode::Inconsistent);
        assert_eq!(s.mode.exit_code(), 3);
        assert!(s.plan.is_empty(), "no plan for an untrusted boot");
    }

    #[test]
    fn conflicting_and_ambiguous_values_fail_closed() {
        for cmdline in [
            "crabby.recovery=1 crabby.recovery=0",
            "crabby.recovery=0 crabby.recovery=1",
            "crabby.recovery",
            "crabby.recovery=true",
            "crabby.recovery=2",
            "crabby.recovery=",
            "crabby.recovery=1 crabby.smoke=1",
            "root=UUID=a root=UUID=b crabby.recovery=1",
        ] {
            assert_eq!(
                boot_status_from_cmdline(cmdline).mode,
                BootMode::Inconsistent,
                "{cmdline}"
            );
        }
        // Repeated identical values are consistent.
        assert_eq!(
            boot_status_from_cmdline(
                "boot=live crabby.recovery=1 crabby.recovery=1 root=UUID=a root=UUID=a"
            )
            .mode,
            BootMode::Recovery
        );
        assert_eq!(
            boot_status_from_cmdline("crabby.recovery=0").mode,
            BootMode::Normal
        );
    }

    #[test]
    fn hostile_input_never_panics() {
        let huge = "x=".repeat(100_000);
        let s = boot_status_from_cmdline(&huge);
        // Truncation fails closed: a flag could hide past the cut.
        assert_eq!(s.mode, BootMode::Inconsistent);
        assert!(s.findings.iter().any(|f| f.contains("truncated")));
        for cmdline in [
            "",
            "\0\0\0",
            "\"unterminated crabby.recovery=1",
            "crabby.recovery=\"1\"",
            "====",
            "crabby.recovery=1\0persistence",
            "ключ=значение crabby.recovery=1",
        ] {
            let s = boot_status_from_cmdline(cmdline);
            let _ = s.render_text();
            let _ = s.render_json();
        }
        // Quoted value still parses as the flag.
        assert_eq!(
            boot_status_from_cmdline("boot=live crabby.recovery=\"1\"").mode,
            BootMode::Recovery
        );
        // A flag hidden inside another quoted value is not a flag.
        assert_eq!(
            boot_status_from_cmdline("label=\"crabby.recovery=1\"").mode,
            BootMode::Normal
        );
    }

    #[test]
    fn ambiguity_fails_closed_and_dashdash_stops() {
        for cmdline in [
            "crabby.smoke=2",
            "crabby.smoke",
            "crabby.smoke=1 crabby.smoke=0",
            "label=\"unterminated crabby.recovery=1",
            "quiet \"unterminated",
        ] {
            assert_eq!(
                boot_status_from_cmdline(cmdline).mode,
                BootMode::Inconsistent,
                "{cmdline}"
            );
        }
        // Token-cap overflow is inconsistent, exactly at cap is not.
        let at_cap = "quiet ".repeat(MAX_CMDLINE_TOKENS);
        assert_eq!(boot_status_from_cmdline(&at_cap).mode, BootMode::Normal);
        let over_cap = "quiet ".repeat(MAX_CMDLINE_TOKENS + 1);
        assert_eq!(
            boot_status_from_cmdline(&over_cap).mode,
            BootMode::Inconsistent
        );
        // After `--` tokens are init arguments, not boot flags.
        let s = boot_status_from_cmdline("boot=live -- crabby.recovery=1 persistence");
        assert_eq!(s.mode, BootMode::Normal);
        assert!(s.live && !s.persistence && s.recovery_values.is_empty());
        assert_eq!(
            boot_status_from_cmdline("boot=live crabby.recovery=1 -- persistence").mode,
            BootMode::Recovery
        );
        // Quoted recovery value is the flag (first-boot parity).
        assert_eq!(
            boot_status_from_cmdline("boot=live crabby.recovery=\"1\"").mode,
            BootMode::Recovery
        );
    }

    #[test]
    fn render_text_sanitizes_control_chars() {
        let s = boot_status_from_cmdline("root=UUID=\u{1b}[31mred crabby.recovery=1");
        let text = s.render_text();
        assert!(!text.contains('\u{1b}'), "{text:?}");
        assert!(text.contains("\\u{1b}"), "{text:?}");
    }

    #[test]
    fn unknown_is_honest_and_exits_3() {
        let s = boot_status_unknown("/proc/cmdline unreadable");
        assert_eq!(s.mode, BootMode::Unknown);
        assert_eq!(s.mode.exit_code(), 3);
        assert!(s.render_json().contains("\"root\":null"));
    }

    #[test]
    fn json_escapes_hostile_root() {
        let s = boot_status_from_cmdline("root=UUID=\"a\\\"b\" crabby.recovery=1");
        let json = s.render_json();
        assert!(!json.contains("a\"b\""), "{json}");
    }

    #[test]
    fn read_cmdline_file_is_bounded_and_preserves_verdict() {
        let dir = std::env::temp_dir().join(format!(
            "crabby-recovery-cmdline-read-test-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let small = dir.join("cmdline");
        std::fs::write(&small, "boot=live crabby.recovery=1").unwrap();
        let bytes = read_cmdline_file(&small).unwrap();
        assert_eq!(
            boot_status_from_cmdline(&String::from_utf8_lossy(&bytes)).mode,
            BootMode::Recovery
        );
        // Oversized: read is capped, truncation finding preserved.
        let big = dir.join("big-cmdline");
        let mut content = "boot=live crabby.recovery=1 ".to_string();
        content.push_str(&"x".repeat(MAX_CMDLINE_BYTES * 8));
        std::fs::write(&big, &content).unwrap();
        let bytes = read_cmdline_file(&big).unwrap();
        assert!(bytes.len() <= 4 * MAX_CMDLINE_BYTES + 10);
        let status = boot_status_from_cmdline(&String::from_utf8_lossy(&bytes));
        assert_eq!(status.mode, BootMode::Inconsistent);
        assert!(
            status.findings.iter().any(|f| f.contains("truncated")),
            "{:?}",
            status.findings
        );
        // A directory is refused, never read.
        assert!(read_cmdline_file(&dir).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }
}

#[cfg(test)]
mod hostile_audit_tests {
    use super::*;

    #[test]
    fn unicode_space_and_conflicts_fail_closed() {
        // NBSP is not a kernel separator: no recovery flag seen.
        let st = boot_status_from_cmdline("x\u{a0}crabby.recovery=1");
        assert_eq!(st.mode, BootMode::Normal);
        assert_eq!(
            boot_status_from_cmdline("boot=live boot=install crabby.recovery=1").mode,
            BootMode::Inconsistent
        );
        assert_eq!(
            boot_status_from_cmdline("persistence nopersistence crabby.recovery=1").mode,
            BootMode::Inconsistent
        );
        assert_eq!(
            boot_status_from_cmdline("root= crabby.recovery=1").mode,
            BootMode::Inconsistent
        );
    }
}

#[cfg(test)]
mod proof49_tests {
    use super::*;

    #[test]
    fn proof49_valued_bare_persistence_flags_fail_closed() {
        // persistence/nopersistence are bare live-boot flags and
        // the persistence-* options take values; the opposite
        // spelling is undefined evidence, not a guessed mode.
        for cmdline in [
            "persistence=0",
            "persistence=1 crabby.recovery=1",
            "nopersistence=0 crabby.recovery=1",
            "persistence-label= crabby.recovery=1",
            "persistence-encryption crabby.recovery=1",
        ] {
            assert_eq!(
                boot_status_from_cmdline(cmdline).mode,
                BootMode::Inconsistent,
                "{cmdline}"
            );
        }
        // Canonical forms keep classifying.
        assert_eq!(
            boot_status_from_cmdline("boot=live persistence persistence-label=usb").mode,
            BootMode::Normal
        );
        assert_eq!(
            boot_status_from_cmdline("boot=live nopersistence crabby.recovery=1").mode,
            BootMode::Recovery
        );
    }
}

#[cfg(test)]
mod proof65_tests {
    use super::*;
    #[test]
    fn proof65_boot_quoted_keys_and_persistence_values() {
        for cmdline in [
            "crabby.\"recovery\"=1",
            "\"persistence\" crabby.recovery=1",
            "\"--\" crabby.recovery=1",
            "boot=live persistence persistence-encryption=rot13",
            "boot=live persistence persistence-label=a persistence-label=b",
            "boot=live persistence persistence-encryption=none persistence-encryption=luks",
        ] {
            assert_eq!(
                boot_status_from_cmdline(cmdline).mode,
                BootMode::Inconsistent,
                "{cmdline}"
            );
        }
        assert_eq!(
            boot_status_from_cmdline("boot=live root=\"UUID=abc def\" crabby.recovery=1").mode,
            BootMode::Recovery
        );
        assert_eq!(
            boot_status_from_cmdline("boot=live persistence persistence-encryption=luks").mode,
            BootMode::Normal
        );
    }
}

#[cfg(test)]
mod resume2_tests {
    use super::*;

    #[test]
    fn nul_truncation_fails_closed_and_tail_is_ignored() {
        // Data after a NUL was never seen by the kernel: it
        // must neither invent a recovery flag nor hide behind
        // one, and the truncated evidence is inconsistent.
        for cmdline in [
            "quiet\0crabby.recovery=1",
            "crabby.recovery=1\0persistence",
            "crabby.recovery=1\0quiet",
            "\0crabby.recovery=1",
        ] {
            let s = boot_status_from_cmdline(cmdline);
            assert_eq!(s.mode, BootMode::Inconsistent, "{cmdline:?}");
            assert!(
                s.findings.iter().any(|f| f.contains("NUL")),
                "{cmdline:?}: {:?}",
                s.findings
            );
        }
        // The tail is not parsed at all.
        assert!(boot_status_from_cmdline("quiet\0crabby.recovery=1")
            .recovery_values
            .is_empty());
        // A trailing terminator run is just a terminator.
        assert_eq!(
            boot_status_from_cmdline("boot=live crabby.recovery=1\0\0\n").mode,
            BootMode::Recovery
        );
        assert_eq!(boot_status_from_cmdline("\0\0\0").mode, BootMode::Unknown);
    }

    #[test]
    fn dangerous_synonyms_fail_closed_with_recovery() {
        for cmdline in [
            "crabby.recovery=1 init=/bin/sh",
            "crabby.recovery=1 init=",
            "crabby.recovery=1 rdinit=/bin/sh",
            "crabby.recovery=1 systemd.unit=emergency.target",
            "crabby.recovery=1 systemd.unit=rescue.target",
            "crabby.recovery=1 systemd.unit=emergency",
            "crabby.recovery=1 single",
            "crabby.recovery=1 emergency",
            "crabby.recovery=1 rescue",
            "crabby.recovery=1 persistent",
            "crabby.recovery=1 boot=casper persistent",
            "crabby.recovery=1 overlayroot=tmpfs",
            "crabby.recovery=1 rd.live.overlay=/dev/sda2",
            "crabby.recovery=1 cowdevice=/dev/sda2",
            "crabby.recovery=1 union=aufs",
            "crabby.recovery=1 PERSISTENT",
            "crabby.recovery=1 root=overlay",
        ] {
            assert_eq!(
                boot_status_from_cmdline(cmdline).mode,
                BootMode::Inconsistent,
                "{cmdline}"
            );
        }
        // Without the recovery flag these are ordinary boots,
        // and after `--` they are init arguments, not flags.
        for cmdline in [
            "single",
            "systemd.unit=rescue.target",
            "boot=casper persistent",
            "boot=live crabby.recovery=1 -- single init=/bin/sh persistent",
            "crabby.recovery=0 single",
            "boot=live crabby.recovery=1 systemd.unit=graphical.target",
        ] {
            assert_ne!(
                boot_status_from_cmdline(cmdline).mode,
                BootMode::Inconsistent,
                "{cmdline}"
            );
        }
        assert_eq!(
            boot_status_from_cmdline("boot=live crabby.recovery=1 -- single").mode,
            BootMode::Recovery
        );
        // Persistent-overlay spellings report as persistence.
        assert!(boot_status_from_cmdline("boot=live persistent").persistence);
        assert!(boot_status_from_cmdline("boot=live overlayroot=tmpfs").persistence);
    }
}

#[cfg(test)]
mod recovery4_tests {
    use super::*;

    #[test]
    fn shell_network_and_writable_root_params_fail_closed() {
        for cmdline in [
            "boot=live crabby.recovery=1 systemd.debug_shell=1",
            "boot=live crabby.recovery=1 rd.break=pre-mount",
            "boot=live crabby.recovery=1 fetch=https://example.invalid/fs.squashfs",
            "boot=live crabby.recovery=1 systemd.unit=poweroff.target",
            "boot=live crabby.recovery=1 root=/dev/sda2 rw",
            "boot=live crabby.recovery=1 Persistence",
            "crabby.recovery=1",
            "boot= crabby.recovery=1",
        ] {
            assert_eq!(
                boot_status_from_cmdline(cmdline).mode,
                BootMode::Inconsistent,
                "{cmdline}"
            );
        }
        assert_eq!(
            boot_status_from_cmdline("boot=live crabby.recovery=1 quiet").mode,
            BootMode::Recovery
        );
    }
}

#[cfg(test)]
mod recovery5_tests {
    use super::*;
    #[test]
    fn dangerous_synonyms_prefixes_and_case_variants() {
        for p in [
            "systemd.run=/bin/sh",
            "systemd.wants=evil.service",
            "systemd.mask=display-manager.service",
            "break=top",
            "url=https://example.invalid/fs.squashfs",
            "findiso=/x.iso",
            "iso-scan/filename=/x.iso",
            "nfsroot=10.0.0.1:/srv",
            "rd.neednet=1 ip=dhcp",
            "home=/dev/sda2",
            "changes-ro=/x",
            "root=/dev/sda2 rootflags=rw,subvol=@",
        ] {
            let st = boot_status_from_cmdline(&format!("boot=live crabby.recovery=1 {p}"));
            assert_eq!(st.mode, BootMode::Inconsistent, "{p}");
        }
        for p in ["systemd.log_level=debug", "rd.info"] {
            let st = boot_status_from_cmdline(&format!("boot=live crabby.recovery=1 {p}"));
            assert_eq!(st.mode, BootMode::Recovery, "{p}");
        }
        for c in [
            "boot=live CRABBY.RECOVERY=1",
            "BOOT=LIVE crabby.recovery=1",
            "boot=LIVE crabby.recovery=1",
            "boot=live crabby.recovery=1 PERSISTENCE-ENCRYPTION=rot13",
            "boot=live crabby.recovery=1 persistence-label=b Persistence-Label=a",
        ] {
            assert_eq!(
                boot_status_from_cmdline(c).mode,
                BootMode::Inconsistent,
                "{c}"
            );
        }
        let st = boot_status_from_cmdline(
            "boot=live crabby.recovery=1 fetch=https://user:secret@example.invalid/x",
        );
        assert!(
            !st.findings.join(" ").contains("secret"),
            "{:?}",
            st.findings
        );
        let st = boot_status_from_cmdline("root=https://user:secret@example.invalid/x");
        assert!(!st.render_text().contains("secret"));
        assert!(!st.render_json().contains("secret"));
    }
}

#[cfg(test)]
mod recovery6_tests {
    use super::*;

    #[test]
    fn poweroff_installer_live_media_and_secret_rendering() {
        for cmdline in [
            "boot=live crabby.recovery=1 0",
            "boot=live crabby.recovery=1 6",
            "boot=live crabby.recovery=1 only-ubiquity",
            "boot=live crabby.recovery=1 automatic-ubiquity",
            "boot=live crabby.recovery=1 live-media-path=/evil",
        ] {
            assert_eq!(
                boot_status_from_cmdline(cmdline).mode,
                BootMode::Inconsistent,
                "{cmdline}"
            );
        }
        let s = boot_status_from_cmdline(
            "boot=live crabby.recovery=SECRET root=https://example.invalid/x?token=SECRET",
        );
        assert!(!s.render_text().contains("SECRET"));
        assert!(!s.render_json().contains("SECRET"));
        let s = boot_status_from_cmdline("root=nfs:user:SECRET@host");
        assert!(!s.render_text().contains("SECRET"));
        assert!(!s.render_json().contains("SECRET"));
    }
}

#[cfg(test)]
mod recovery7_tests {
    use super::*;
    #[test]
    fn installer_env_resume_and_empty_fail_closed() {
        for p in [
            "LD_PRELOAD=/tmp/evil.so",
            "resume=/dev/sda2",
            "ds=nocloud-net;s=https://example.invalid",
            "autoinstall",
            "passwd/user-password=hunter2",
            "inst.ks=https://example.invalid/ks",
            "live-config.username=root",
            "selinux=0",
            "root=9p:host",
            "rootflags=bind",
            "initrd=/evil.img",
        ] {
            let cmd = format!("boot=live crabby.recovery=1 {p}");
            assert_eq!(
                boot_status_from_cmdline(&cmd).mode,
                BootMode::Inconsistent,
                "{p}"
            );
        }
        assert_eq!(boot_status_from_cmdline("").mode, BootMode::Unknown);
        assert_eq!(boot_status_from_cmdline("  ").mode, BootMode::Unknown);
        let s = boot_status_from_cmdline(
            "boot=live crabby.recovery=1 root=https://host/password=hunter2",
        );
        assert!(!format!("{s:?}").contains("hunter2"));
    }
}
