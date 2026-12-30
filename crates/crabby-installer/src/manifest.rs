//! Install manifest + preflight refusal gate (morning6).
//!
//! The wizard model (`model`), the generated config bundle
//! (`configgen`) and the job plan each describe part of an
//! install. This module binds them into ONE deterministic,
//! digest-sealed manifest: the exact artefact a future
//! privileged helper would have to receive, re-validate and
//! match against the user's typed confirmation before it may
//! touch a disk. If any choice changes after the Summary step,
//! the digest changes, so an approved plan can never silently
//! become a different plan.
//!
//! What is in the manifest: schema version, partition mode,
//! target-disk identity, locale/time-zone/keyboard, the user
//! account (never the password), detailed partition geometry,
//! the ordered job list with destructive flags, every generated
//! config file with its SHA-256, and all validation warnings.
//! Placeholder partition UUIDs stay labelled as placeholders.
//!
//! Safety contract is unchanged and now explicit in code:
//! [`evaluate_preflight`] enumerates every unmet gate (typed
//! device confirmation, approved-digest match, mounted target,
//! unprobed/boot-medium target, missing privileged helper,
//! QEMU install gate, real-hardware gate) and
//! [`execute_real`] always refuses in this prototype build,
//! even if a caller claims every gate passed. Nothing here
//! opens, partitions, formats or writes a disk.

use crate::configgen::{build_config_bundle, LocaleProfile};
use crate::model::{json_str, InstallerState, PartitionMode};

pub const MANIFEST_SCHEMA: u32 = 1;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ManifestFile {
    pub path: String,
    pub mode: String,
    pub bytes: usize,
    /// Lowercase hex SHA-256 of the generated content.
    pub sha256_hex: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InstallManifest {
    pub schema: u32,
    pub mode: PartitionMode,
    pub disk_device: String,
    pub disk_model: String,
    /// Sealed hardware serial/WWN of the target, empty when the
    /// probe exposed none. The helper binds its re-probe to
    /// this value; see `helper::validate_request`.
    pub disk_serial: String,
    pub disk_size_gib: u32,
    pub disk_removable: bool,
    pub disk_is_boot_medium: bool,
    pub locale: String,
    pub timezone: String,
    pub keyboard: String,
    pub username: String,
    pub hostname: String,
    pub admin: bool,
    pub autologin: bool,
    pub encrypt_root: bool,
    pub bootloader: String,
    /// Canonical partition lines (see `canonical_body`).
    pub partitions: Vec<String>,
    /// Canonical job lines, in execution order.
    pub jobs: Vec<String>,
    pub destructive_jobs: usize,
    pub files: Vec<ManifestFile>,
    pub warnings: Vec<String>,
    /// SHA-256 (hex) of `canonical_body()`.
    pub digest_hex: String,
}

pub fn sha256_hex(data: &[u8]) -> String {
    foundation::crypto::sha256(data)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// Options the wizard can set that a given mode would silently
/// ignore. A manifest must refuse these instead of sealing a
/// plan that does not mean what the user picked.
pub fn option_errors(state: &InstallerState) -> Vec<String> {
    let mut e = Vec::new();
    if state.separate_home
        && state.mode != PartitionMode::EraseDisk
        && !(state.mode == PartitionMode::Manual && state.manual_home.is_some())
    {
        e.push(
            "separate /home is only honoured in erase-disk mode or by choosing a manual home partition; \
             turn it off, choose one, or change the partition mode"
                .into(),
        );
    }
    if state.swap && state.mode == PartitionMode::Manual && state.manual_swap.is_none() {
        e.push(
            "manual partitioning ignores the swap toggle; \
             choose a swap partition explicitly or turn swap off"
                .into(),
        );
    }
    e
}

fn option_warnings(state: &InstallerState) -> Vec<String> {
    let mut w = Vec::new();
    if state.encrypt_root && state.user.autologin {
        w.push(
            "LUKS root still asks for its passphrase at boot, so \
             autologin only skips the second (login) prompt"
                .into(),
        );
    }
    if state.mode == PartitionMode::Alongside && state.encrypt_root {
        w.push(
            "alongside + LUKS: the shared EFI partition stays \
             unencrypted, as on every dual-boot install"
                .into(),
        );
    }
    w
}

/// Build the sealed manifest. Fails with every blocking error
/// (wizard validation, config-bundle validation, ignored
/// options) so the Summary step can show them all at once.
pub fn build_manifest(state: &InstallerState) -> Result<InstallManifest, Vec<String>> {
    let mut errors = option_errors(state);
    let plan = match state.build_plan() {
        Ok(p) => Some(p),
        Err(es) => {
            errors.extend(es);
            None
        }
    };
    let bundle = match build_config_bundle(state) {
        Ok(b) => Some(b),
        Err(report) => {
            errors.extend(report.errors().iter().map(|i| i.message.clone()));
            None
        }
    };
    if !errors.is_empty() {
        return Err(errors);
    }
    let plan = plan.expect("plan present when no errors");
    let bundle = bundle.expect("bundle present when no errors");
    let disk = state
        .selected_disk()
        .expect("disk present when plan builds");
    let profile = LocaleProfile::from_state(state);

    // Seal only what the helper's strict parser would accept:
    // a manifest the helper is guaranteed to refuse (hostile
    // device/model/serial spellings, undersized disk) must
    // fail here, at Summary time, not after approval.
    let serial = disk.serial.as_deref().unwrap_or_default();
    let device_ok = disk.device.len() <= 128
        && disk.device.strip_prefix("/dev/").is_some_and(|base| {
            !base.is_empty()
                && !base.starts_with('.')
                && !base.ends_with('.')
                && base
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
        });
    if !device_ok {
        errors.push(format!(
            "target device {:?} is not a plain /dev node",
            disk.device
        ));
    }
    if disk.model.is_empty()
        || disk.model.chars().count() > 128
        || disk.model.chars().any(|c| c.is_control())
    {
        errors.push("disk model is empty, over-long, or contains control characters".into());
    }
    if !serial.is_empty()
        && (serial.len() > 64
            || !serial.bytes().all(|b| (0x20..=0x7e).contains(&b))
            || serial.starts_with(' ')
            || serial.ends_with(' ')
            || serial.contains("  "))
    {
        errors.push("disk serial is not in probe-normalised form".into());
    }
    if disk.size_gib < 16 {
        errors.push(format!(
            "target disk is {} GiB, below the 16 GiB install floor",
            disk.size_gib
        ));
    }
    if bundle.partitions.len() > 64 || bundle.files.len() > 512 {
        errors.push("plan exceeds the helper's partition/file caps".into());
    }
    {
        let mut seen_paths: Vec<&str> = Vec::new();
        for f in &bundle.files {
            if seen_paths.contains(&f.path.as_str()) {
                errors.push(format!("generated file {:?} appears twice", f.path));
            }
            seen_paths.push(&f.path);
            if f.content.is_empty() || f.content.len() > 1_048_576 {
                errors.push(format!(
                    "generated file {:?} has an unsealable size ({} bytes)",
                    f.path,
                    f.content.len()
                ));
            }
        }
        for j in &plan.jobs {
            if j.module.is_empty()
                || !j
                    .module
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
                || j.title.chars().count() > 128
                || j.title.chars().any(|c| c.is_control())
            {
                errors.push(format!(
                    "job {:?} is not in the helper's job vocabulary",
                    j.module
                ));
            }
        }
    }
    if !errors.is_empty() {
        return Err(errors);
    }

    let partitions = bundle
        .partitions
        .iter()
        .map(|p| {
            format!(
                "{} mount={} start_mib={} size_mib={} fs={} role={} format={} uuid=placeholder:{}",
                p.device_node,
                p.mount,
                p.start_mib
                    .map(|s| s.to_string())
                    .unwrap_or_else(|| "existing".into()),
                p.size_mib,
                p.fs,
                p.role,
                p.format,
                p.uuid_placeholder
            )
        })
        .collect();
    let jobs = plan
        .jobs
        .iter()
        .map(|j| {
            format!(
                "{} destructive={} weight={} title={}",
                j.module,
                j.destructive,
                j.weight,
                json_str(&j.title)
            )
        })
        .collect();
    let mut files: Vec<ManifestFile> = bundle
        .files
        .iter()
        .map(|f| ManifestFile {
            path: f.path.clone(),
            mode: f.mode.to_string(),
            bytes: f.content.len(),
            sha256_hex: sha256_hex(f.content.as_bytes()),
        })
        .collect();
    // Canonical order independent of generation order.
    files.sort_by(|a, b| a.path.cmp(&b.path).then(a.mode.cmp(&b.mode)));
    let mut warnings: Vec<String> = bundle
        .report
        .warnings()
        .iter()
        .map(|i| i.message.clone())
        .collect();
    warnings.extend(option_warnings(state));

    let mut manifest = InstallManifest {
        schema: MANIFEST_SCHEMA,
        mode: state.mode,
        disk_device: disk.device.clone(),
        disk_model: disk.model.clone(),
        disk_serial: disk.serial.clone().unwrap_or_default(),
        disk_size_gib: disk.size_gib,
        disk_removable: disk.removable,
        disk_is_boot_medium: disk.is_boot_medium,
        locale: profile.locale,
        timezone: profile.timezone,
        keyboard: profile.keyboard,
        username: state.user.username.clone(),
        hostname: state.user.hostname.clone(),
        admin: state.user.admin,
        autologin: state.user.autologin,
        encrypt_root: state.encrypt_root,
        bootloader: bundle.bootloader.label().to_string(),
        partitions,
        destructive_jobs: plan.jobs.iter().filter(|j| j.destructive).count(),
        jobs,
        files,
        warnings,
        digest_hex: String::new(),
    };
    manifest.digest_hex = sha256_hex(manifest.canonical_body().as_bytes());
    Ok(manifest)
}

impl InstallManifest {
    pub fn mode_slug(&self) -> &'static str {
        match self.mode {
            PartitionMode::EraseDisk => "erase-disk",
            PartitionMode::Alongside => "alongside",
            PartitionMode::Manual => "manual",
        }
    }

    /// Deterministic canonical text the digest seals. String
    /// values are JSON-quoted so no field can smuggle a newline
    /// and forge an extra line.
    pub fn canonical_body(&self) -> String {
        let mut out = String::new();
        let mut kv = |k: &str, v: String| out.push_str(&format!("{k}={v}\n"));
        kv("schema", self.schema.to_string());
        kv("prototype", "true".into());
        kv("dry_run", "true".into());
        kv("mode", self.mode_slug().into());
        kv("disk_device", json_str(&self.disk_device));
        kv("disk_model", json_str(&self.disk_model));
        kv("disk_serial", json_str(&self.disk_serial));
        kv("disk_size_gib", self.disk_size_gib.to_string());
        kv("disk_removable", self.disk_removable.to_string());
        kv("disk_is_boot_medium", self.disk_is_boot_medium.to_string());
        kv("locale", json_str(&self.locale));
        kv("timezone", json_str(&self.timezone));
        kv("keyboard", json_str(&self.keyboard));
        kv("username", json_str(&self.username));
        kv("hostname", json_str(&self.hostname));
        kv("admin", self.admin.to_string());
        kv("autologin", self.autologin.to_string());
        kv("encrypt_root", self.encrypt_root.to_string());
        kv("bootloader", json_str(&self.bootloader));
        kv("destructive_jobs", self.destructive_jobs.to_string());
        for p in &self.partitions {
            kv("partition", p.clone());
        }
        for j in &self.jobs {
            kv("job", j.clone());
        }
        for f in &self.files {
            kv(
                "file",
                format!(
                    "{} mode={} bytes={} sha256={}",
                    json_str(&f.path),
                    f.mode,
                    f.bytes,
                    f.sha256_hex
                ),
            );
        }
        for w in &self.warnings {
            kv("warning", json_str(w));
        }
        out
    }

    /// Canonical body plus its digest line: the text form a
    /// helper (or a bug report) can carry and re-verify.
    pub fn render_text(&self) -> String {
        format!(
            "{}digest_sha256={}\n",
            self.canonical_body(),
            self.digest_hex
        )
    }

    pub fn short_digest(&self) -> &str {
        // Char-boundary safe: digest_hex is a pub field, a
        // hostile multibyte value must not panic the slice.
        let mut end = self.digest_hex.len().min(12);
        while end > 0 && !self.digest_hex.is_char_boundary(end) {
            end -= 1;
        }
        &self.digest_hex[..end]
    }

    pub fn render_json(&self) -> String {
        let files: Vec<String> = self
            .files
            .iter()
            .map(|f| {
                format!(
                    "    {{\"path\": {}, \"mode\": {}, \"bytes\": {}, \"sha256\": {}}}",
                    json_str(&f.path),
                    json_str(&f.mode),
                    f.bytes,
                    json_str(&f.sha256_hex)
                )
            })
            .collect();
        let partitions: Vec<String> = self.partitions.iter().map(|p| json_str(p)).collect();
        let jobs: Vec<String> = self.jobs.iter().map(|j| json_str(j)).collect();
        let warnings: Vec<String> = self.warnings.iter().map(|w| json_str(w)).collect();
        format!(
            "{{\n  \"schema\": {},\n  \"prototype\": true,\n  \"dry_run\": true,\n  \"mode\": {},\n  \"disk_device\": {},\n  \"locale\": {},\n  \"timezone\": {},\n  \"keyboard\": {},\n  \"username\": {},\n  \"hostname\": {},\n  \"bootloader\": {},\n  \"destructive_jobs\": {},\n  \"partitions\": [{}],\n  \"jobs\": [{}],\n  \"files\": [\n{}\n  ],\n  \"warnings\": [{}],\n  \"digest_sha256\": {}\n}}\n",
            self.schema,
            json_str(self.mode_slug()),
            json_str(&self.disk_device),
            json_str(&self.locale),
            json_str(&self.timezone),
            json_str(&self.keyboard),
            json_str(&self.username),
            json_str(&self.hostname),
            json_str(&self.bootloader),
            self.destructive_jobs,
            partitions.join(", "),
            jobs.join(", "),
            files.join(",\n"),
            warnings.join(", "),
            json_str(&self.digest_hex)
        )
    }
}

/// Hard cap on a rendered manifest presented for
/// verification (matching the 1 MiB read cap callers
/// apply): a sealed manifest is a few KiB, and hashing an
/// unbounded presented text is a CPU/memory sink.
pub const MAX_RENDERED_MANIFEST_BYTES: usize = 1_048_576;

/// Re-verify a rendered manifest: the digest line must be the
/// SHA-256 of everything before it. Any edit, truncation or
/// extra line fails.
pub fn verify_rendered(text: &str) -> bool {
    if text.len() > MAX_RENDERED_MANIFEST_BYTES {
        return false;
    }
    // Strict shape, not just a matching hash somewhere: the
    // digest line is the final line, LF-terminated exactly
    // once, at a line boundary, lowercase hex, and there is
    // exactly one such line. Trimming here would let trailing
    // blank lines/spaces (or a second digest) ride along on a
    // "verified" rendering the strict parser then rejects —
    // or worse, a lenient consumer accepts.
    if !text.ends_with('\n') || text.ends_with("\n\n") || text.contains('\r') {
        return false;
    }
    if text
        .lines()
        .filter(|l| l.starts_with("digest_sha256="))
        .count()
        != 1
    {
        return false;
    }
    let Some(pos) = text.rfind("\ndigest_sha256=") else {
        return false;
    };
    let (body, digest_line) = text.split_at(pos + 1);
    let Some(claimed) = digest_line
        .strip_suffix('\n')
        .and_then(|l| l.strip_prefix("digest_sha256="))
    else {
        return false;
    };
    claimed.len() == 64
        && claimed
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        && sha256_hex(body.as_bytes()) == claimed
}

/// The sealed digest of a rendered manifest, but only when
/// the rendering actually verifies ([`verify_rendered`]):
/// `Some(digest)` for an intact manifest, `None` for a
/// tampered, truncated or malformed one (including a missing
/// digest line). Callers binding identity to a presented
/// manifest must use this rather than scraping the
/// `digest_sha256=` line themselves, so an edited manifest
/// can never present the digest it was sealed with before
/// the edit.
pub fn rendered_digest(text: &str) -> Option<String> {
    if !verify_rendered(text) {
        return None;
    }
    let claimed = text.lines().last()?.strip_prefix("digest_sha256=")?;
    Some(claimed.to_string())
}

// ---------- preflight refusal gate ----------

/// Facts only the privileged helper could establish. The GUI
/// alone establishes none of them, so the defaults are all
/// "not established" and every gate refuses until the helper
/// (`helper.rs`, gate 1) validates the sealed plan itself.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PreflightFacts {
    /// Device string the user typed to confirm destruction.
    pub typed_device: Option<String>,
    /// Manifest digest the user approved on the Summary step.
    pub approved_digest: Option<String>,
    /// `None` = target not probed (demo data), `Some(true)` =
    /// probed and it IS the live boot medium.
    pub target_is_boot_medium: Option<bool>,
    pub target_mounted: bool,
    pub helper_available: bool,
    pub qemu_gate_passed: bool,
    pub hardware_gate_passed: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Refusal {
    pub code: &'static str,
    pub message: String,
}

/// Every reason real execution must refuse right now. Never
/// empty in this prototype build: the final gate is the build
/// itself, so no combination of claimed facts can talk it into
/// writing a disk.
pub fn evaluate_preflight(manifest: &InstallManifest, facts: &PreflightFacts) -> Vec<Refusal> {
    let mut r = Vec::new();
    let mut push = |code: &'static str, message: String| r.push(Refusal { code, message });
    // Integrity first: every field is pub, so a manifest
    // mutated after sealing (different disk, jobs, files)
    // must not inherit the approved digest. Recompute the
    // seal over the canonical body and cross-check the
    // counts the body merely asserts.
    if manifest.schema != MANIFEST_SCHEMA {
        push(
            "manifest-schema",
            format!(
                "manifest schema {} is not {MANIFEST_SCHEMA}",
                manifest.schema
            ),
        );
    }
    if manifest.digest_hex.len() != 64
        || !manifest
            .digest_hex
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        || sha256_hex(manifest.canonical_body().as_bytes()) != manifest.digest_hex
    {
        push(
            "manifest-integrity",
            "manifest digest does not seal its current contents; the plan changed after sealing"
                .into(),
        );
    }
    let destructive = manifest
        .jobs
        .iter()
        .filter(|j| j.contains(" destructive=true "))
        .count();
    if destructive != manifest.destructive_jobs {
        push(
            "manifest-integrity",
            format!(
                "manifest asserts destructive_jobs={} but lists {destructive} destructive jobs",
                manifest.destructive_jobs
            ),
        );
    }
    for (label, lines) in [
        ("partition", &manifest.partitions),
        ("job", &manifest.jobs),
        ("warning", &manifest.warnings),
    ] {
        let mut seen: Vec<&str> = Vec::new();
        for line in lines {
            if line.contains(['\n', '\r']) {
                push(
                    "manifest-integrity",
                    format!("{label} line contains a newline; canonical form is ambiguous"),
                );
            }
            if seen.contains(&line.as_str()) {
                push("manifest-integrity", format!("{label} line appears twice"));
            }
            seen.push(line);
        }
    }
    {
        let mut seen: Vec<&str> = Vec::new();
        for f in &manifest.files {
            if seen.contains(&f.path.as_str()) {
                push(
                    "manifest-integrity",
                    format!("generated file {:?} appears twice", f.path),
                );
            }
            seen.push(&f.path);
            if f.bytes == 0
                || f.bytes > 1_048_576
                || f.sha256_hex.len() != 64
                || !f
                    .sha256_hex
                    .bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
                || f.mode.len() != 4
                || !f.mode.bytes().all(|b| (b'0'..=b'7').contains(&b))
            {
                push(
                    "manifest-integrity",
                    format!(
                        "generated file {:?} has an unsealable mode/size/hash",
                        f.path
                    ),
                );
            }
        }
    }
    match &facts.typed_device {
        None => push(
            "typed-confirmation-missing",
            format!(
                "type the target device ({}) to confirm the destructive jobs",
                manifest.disk_device
            ),
        ),
        Some(t) if t != &manifest.disk_device => push(
            "typed-confirmation-mismatch",
            format!(
                "typed confirmation {t:?} does not match target {}",
                manifest.disk_device
            ),
        ),
        Some(_) => {}
    }
    match &facts.approved_digest {
        None => push(
            "digest-not-approved",
            "no approved manifest digest; approve the Summary plan first".into(),
        ),
        Some(d) if d != &manifest.digest_hex => push(
            "digest-mismatch",
            "choices changed after approval (manifest digest differs); review the plan again"
                .into(),
        ),
        Some(_) => {}
    }
    match facts.target_is_boot_medium {
        None => push(
            "target-unprobed",
            "target disk identity is unprobed demo data; a real helper must probe lsblk/udev first"
                .into(),
        ),
        Some(true) => push(
            "boot-medium",
            format!("{} is the live boot medium", manifest.disk_device),
        ),
        Some(false) => {}
    }
    if manifest.disk_is_boot_medium {
        push(
            "boot-medium",
            format!("{} is marked as the live boot medium", manifest.disk_device),
        );
    }
    if facts.target_mounted {
        push(
            "target-mounted",
            format!(
                "{} has mounted filesystems; unmount before installing",
                manifest.disk_device
            ),
        );
    }
    if !facts.helper_available {
        push(
            "helper-missing",
            "privileged helper not invoked/authorised for this plan (docs/DISTRO_HELPER.md)".into(),
        );
    }
    if !facts.qemu_gate_passed {
        push(
            "qemu-gate",
            "QEMU install-to-virtual-disk test has not passed (gate 3)".into(),
        );
    }
    if !facts.hardware_gate_passed {
        push(
            "hardware-gate",
            "real-hardware install test has not passed (gate 5)".into(),
        );
    }
    push(
        "prototype-build",
        "this is a prototype build: real installation is refused in code, not just in prose".into(),
    );
    r
}

/// The only execution entry point, and it always refuses,
/// listing every unmet gate.
pub fn execute_real(manifest: &InstallManifest, facts: &PreflightFacts) -> Result<(), String> {
    let refusals = evaluate_preflight(manifest, facts);
    Err(format!(
        "real installation refused ({} gate(s)): {}",
        refusals.len(),
        refusals
            .iter()
            .map(|x| format!("[{}] {}", x.code, x.message))
            .collect::<Vec<_>>()
            .join("; ")
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::RootFs;

    fn ready() -> InstallerState {
        let mut s = InstallerState::demo();
        s.erase_acknowledged = true;
        s
    }

    #[test]
    fn manifest_is_deterministic_and_digest_sealed() {
        let a = build_manifest(&ready()).unwrap();
        let b = build_manifest(&ready()).unwrap();
        assert_eq!(a, b, "same choices, same manifest");
        assert_eq!(a.digest_hex.len(), 64);
        assert_eq!(a.short_digest().len(), 12);
        assert!(verify_rendered(&a.render_text()));
        // Any tampering breaks verification.
        let tampered = a.render_text().replace("erase-disk", "alongside");
        assert!(!verify_rendered(&tampered));
        assert!(!verify_rendered("digest_sha256=00\n"));
        assert!(!verify_rendered(&a.canonical_body()));
    }

    #[test]
    fn rendered_digest_only_for_verified_rendered_manifest() {
        let m = build_manifest(&ready()).unwrap();
        // Valid rendered manifest round-trips to its digest.
        assert_eq!(
            rendered_digest(&m.render_text()),
            Some(m.digest_hex.clone())
        );
        // Tampered body: the claimed digest line is still
        // present, but it no longer seals the body.
        let tampered = m.render_text().replace("erase-disk", "alongside");
        assert_eq!(rendered_digest(&tampered), None);
        // Missing digest line (canonical body alone).
        assert_eq!(rendered_digest(&m.canonical_body()), None);
        // Truncated and malformed renderings yield nothing.
        let rendered = m.render_text();
        assert_eq!(rendered_digest(&rendered[..rendered.len() - 10]), None);
        assert_eq!(rendered_digest("digest_sha256=00\n"), None);
        assert_eq!(rendered_digest(""), None);
    }

    #[test]
    fn any_choice_change_changes_digest() {
        let base = build_manifest(&ready()).unwrap();
        let mut s = ready();
        s.timezone = 6; // Kolkata
        assert_ne!(build_manifest(&s).unwrap().digest_hex, base.digest_hex);
        let mut s = ready();
        s.root_fs = RootFs::Btrfs;
        assert_ne!(build_manifest(&s).unwrap().digest_hex, base.digest_hex);
        let mut s = ready();
        s.user.hostname = "other-pc".into();
        assert_ne!(build_manifest(&s).unwrap().digest_hex, base.digest_hex);
    }

    #[test]
    fn manifest_covers_files_jobs_partitions_without_password() {
        let s = ready();
        let m = build_manifest(&s).unwrap();
        assert!(m.files.iter().any(|f| f.path == "etc/fstab"));
        assert!(m
            .files
            .iter()
            .all(|f| f.sha256_hex.len() == 64 && f.bytes > 0));
        // Files are canonically sorted.
        let paths: Vec<&str> = m.files.iter().map(|f| f.path.as_str()).collect();
        let mut sorted = paths.clone();
        sorted.sort_unstable();
        assert_eq!(paths, sorted);
        assert!(m.jobs.iter().any(|j| j.starts_with("unpackfs")));
        assert!(m.destructive_jobs >= 2, "partition + grub");
        assert!(m.partitions.iter().any(|p| p.contains("mount=/ ")));
        assert!(m.partitions.iter().all(|p| p.contains("uuid=placeholder:")));
        let text = m.render_text();
        let json = m.render_json();
        assert!(!text.contains(&s.user.password));
        assert!(!json.contains(&s.user.password));
        assert!(json.contains("\"dry_run\": true"));
        assert!(json.contains(&m.digest_hex));
    }

    #[test]
    fn ignored_options_are_refused_not_sealed() {
        let mut s = ready();
        s.mode = PartitionMode::Alongside;
        s.separate_home = true;
        let errs = build_manifest(&s).unwrap_err();
        assert!(
            errs.iter().any(|e| e.contains("separate /home")),
            "{errs:?}"
        );
        s.separate_home = false;
        assert!(build_manifest(&s).is_ok());

        let mut s = ready();
        s.mode = PartitionMode::Manual;
        s.manual_root = Some(2);
        s.manual_esp = Some(0);
        // Demo default has swap on: manual must refuse it.
        let errs = build_manifest(&s).unwrap_err();
        assert!(errs.iter().any(|e| e.contains("swap toggle")), "{errs:?}");
        s.swap = false;
        assert!(build_manifest(&s).is_ok());
    }

    #[test]
    fn invalid_state_and_boot_medium_refuse_manifest() {
        let mut s = ready();
        s.disk = 2; // live USB
        assert!(build_manifest(&s).is_err());
        let mut s = InstallerState::demo(); // erase not acknowledged
        s.erase_acknowledged = false;
        assert!(build_manifest(&s).is_err());
    }

    #[test]
    fn luks_autologin_warns_but_seals() {
        let mut s = ready();
        s.encrypt_root = true;
        s.user.autologin = true;
        let m = build_manifest(&s).unwrap();
        assert!(
            m.warnings.iter().any(|w| w.contains("LUKS")),
            "{:?}",
            m.warnings
        );
    }

    #[test]
    fn preflight_enumerates_every_unmet_gate() {
        let m = build_manifest(&ready()).unwrap();
        let codes: Vec<&str> = evaluate_preflight(&m, &PreflightFacts::default())
            .iter()
            .map(|r| r.code)
            .collect();
        for want in [
            "typed-confirmation-missing",
            "digest-not-approved",
            "target-unprobed",
            "helper-missing",
            "qemu-gate",
            "hardware-gate",
            "prototype-build",
        ] {
            assert!(codes.contains(&want), "{want} missing from {codes:?}");
        }
    }

    #[test]
    fn preflight_mismatches_and_mounted_target_refuse() {
        let m = build_manifest(&ready()).unwrap();
        let facts = PreflightFacts {
            typed_device: Some("/dev/sda".into()),
            approved_digest: Some("0".repeat(64)),
            target_is_boot_medium: Some(true),
            target_mounted: true,
            ..Default::default()
        };
        let codes: Vec<&str> = evaluate_preflight(&m, &facts)
            .iter()
            .map(|r| r.code)
            .collect();
        for want in [
            "typed-confirmation-mismatch",
            "digest-mismatch",
            "boot-medium",
            "target-mounted",
        ] {
            assert!(codes.contains(&want), "{want} missing from {codes:?}");
        }
    }

    #[test]
    fn even_all_gates_claimed_still_refuses() {
        let m = build_manifest(&ready()).unwrap();
        let facts = PreflightFacts {
            typed_device: Some(m.disk_device.clone()),
            approved_digest: Some(m.digest_hex.clone()),
            target_is_boot_medium: Some(false),
            target_mounted: false,
            helper_available: true,
            qemu_gate_passed: true,
            hardware_gate_passed: true,
        };
        let refusals = evaluate_preflight(&m, &facts);
        assert_eq!(refusals.len(), 1);
        assert_eq!(refusals[0].code, "prototype-build");
        let err = execute_real(&m, &facts).unwrap_err();
        assert!(
            err.contains("refused") && err.contains("prototype-build"),
            "{err}"
        );
    }

    #[test]
    fn verify_rendered_rejects_trailing_and_duplicate_digest_shapes() {
        let m = build_manifest(&ready()).unwrap();
        let rendered = m.render_text();
        assert!(verify_rendered(&rendered));
        // Trailing blank line / spaces / missing final LF:
        // a lenient trim once called all of these verified.
        assert!(!verify_rendered(&format!("{rendered}\n")));
        assert!(!verify_rendered(&format!("{rendered}  \n")));
        assert!(!verify_rendered(rendered.trim_end_matches('\n')));
        assert!(!verify_rendered(&rendered.replace('\n', "\r\n")));
        // A second digest line resealed into the body.
        let body = format!("{}digest_sha256={}\n", m.canonical_body(), "0".repeat(64));
        let resealed = format!("{body}digest_sha256={}\n", sha256_hex(body.as_bytes()));
        assert!(!verify_rendered(&resealed));
        assert_eq!(rendered_digest(&resealed), None);
    }

    #[test]
    fn mutated_manifest_does_not_inherit_approved_digest() {
        let mut m = build_manifest(&ready()).unwrap();
        let facts = PreflightFacts {
            typed_device: Some(m.disk_device.clone()),
            approved_digest: Some(m.digest_hex.clone()),
            target_is_boot_medium: Some(false),
            target_mounted: false,
            helper_available: true,
            qemu_gate_passed: true,
            hardware_gate_passed: true,
        };
        // Swap the target after approval, keep the digest:
        // preflight must see the seal no longer matches.
        m.disk_device = "/dev/sdz".into();
        let mut facts = facts;
        facts.typed_device = Some("/dev/sdz".into());
        let codes: Vec<&str> = evaluate_preflight(&m, &facts)
            .iter()
            .map(|r| r.code)
            .collect();
        assert!(codes.contains(&"manifest-integrity"), "{codes:?}");
        // Lying about the destructive count likewise.
        let mut m = build_manifest(&ready()).unwrap();
        m.destructive_jobs = 0;
        m.digest_hex = sha256_hex(m.canonical_body().as_bytes());
        let codes: Vec<&str> = evaluate_preflight(&m, &PreflightFacts::default())
            .iter()
            .map(|r| r.code)
            .collect();
        assert!(codes.contains(&"manifest-integrity"), "{codes:?}");
    }

    #[test]
    fn hostile_disk_identity_refuses_at_build_time() {
        let mut s = ready();
        s.disks[0].model = "Evil\nmode=\"alongside\"".into();
        assert!(build_manifest(&s).is_err());
        let mut s = ready();
        s.disks[0].device = "/dev/nvme0n1 --force".into();
        assert!(build_manifest(&s).is_err());
        let mut s = ready();
        s.disks[0].serial = Some("WD  ABC\n123".into());
        assert!(build_manifest(&s).is_err());
    }

    #[test]
    fn short_digest_multibyte_hostile_value_does_not_panic() {
        let mut s = InstallerState::demo();
        s.erase_acknowledged = true;
        let mut m = build_manifest(&s).unwrap();
        m.digest_hex = "\u{1f600}".repeat(10);
        // 12 bytes lands inside the 4th emoji; backs off to
        // the previous boundary (3 emoji = 12 bytes exactly,
        // so use a 3-byte char to force the backoff).
        m.digest_hex = "\u{20ac}".repeat(10);
        assert_eq!(m.short_digest(), "\u{20ac}\u{20ac}\u{20ac}\u{20ac}");
        m.digest_hex = "a\u{20ac}".repeat(10);
        assert!(m.short_digest().len() <= 12);
    }

    #[test]
    fn chief1241_verify_rendered_refuses_oversize_before_hashing() {
        // A correctly sealed but oversize rendering refuses:
        // the cap binds before the digest comparison.
        let body = format!("key={}\n", "x".repeat(MAX_RENDERED_MANIFEST_BYTES));
        let sealed = format!("{body}digest_sha256={}\n", sha256_hex(body.as_bytes()));
        assert!(sealed.len() > MAX_RENDERED_MANIFEST_BYTES);
        assert!(!verify_rendered(&sealed));
        assert_eq!(rendered_digest(&sealed), None);
        // Ordinary sealed text still verifies.
        let body = "key=value\n";
        let sealed = format!("{body}digest_sha256={}\n", sha256_hex(body.as_bytes()));
        assert!(verify_rendered(&sealed));
    }
}
