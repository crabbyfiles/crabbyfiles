//! Live greeter integration: greetd conversation driving,
//! Desktop Entry `Exec` argv parsing, logind power actions,
//! accessibility tool launching and keyboard-layout application.
//!
//! Boundaries:
//! - greetd mode is explicit (`--greetd`, requires `GREETD_SOCK`);
//!   PAM inside greetd verifies, this code only relays prompts
//!   and answers from the secure entry buffer.
//! - Session `Exec` is parsed to an argv array with Desktop
//!   Entry field-code handling; it is never run through a shell.
//! - Power actions go to logind only in greetd mode, after the
//!   existing confirmation, with `interactive=false`; refusals
//!   are reported, never hidden.
//! - Accessibility toggles launch only an allowlist of fixed
//!   argv commands; keyboard changes apply via `setxkbmap` and
//!   are read back. Demo mode stays model-only (the binary
//!   enforces that; nothing here is called from demo).
//! - greetd, logind/D-Bus, the accessibility launchers and
//!   `setxkbmap` are Unix-only. On non-Unix targets the pure
//!   parsers/models still compile, but the live entry points
//!   (`GreetdSession::connect_env`, `logind_power`,
//!   `A11yLauncher::set`, `apply_keyboard`) return an honest
//!   unavailable error and never fake success.

use std::io::{Read, Write};
use std::path::Path;
use std::process::Child;
#[cfg(unix)]
use std::process::{Command, Stdio};
#[cfg(unix)]
use std::time::Duration;

use crabby_auth::greetd::{
    AuthAnswer, AuthMessageKind, ConversationEvent, ConversationState, GreetdClient, SecretAnswer,
};
#[cfg(unix)]
use platform::dbus::Value;
#[cfg(unix)]
use platform::dbus_client::{parse_bus_addresses, Connection};

use crate::discover::capped_redacted;
use crate::model::{PowerAction, SecureEntry, SessionKind, LOCALES};

#[cfg(unix)]
const DBUS_TIMEOUT: Duration = Duration::from_millis(5000);

/// Validate one inherited helper environment value. Helpers
/// (orca/onboard/gsettings/setxkbmap/date) need display/session
/// basics, but the greeter environment is not trusted input:
/// a planted `DBUS_SESSION_BUS_ADDRESS`/`HOME`/`XAUTHORITY`
/// would point an accessibility tool at an attacker bus/home.
/// Values that are not the clean shape the real session sets
/// are dropped, never passed through or echoed.
pub(crate) fn validated_helper_env(key: &str, value: &str) -> bool {
    if value.is_empty()
        || value.len() > 512
        || value
            .chars()
            .any(|c| c.is_control() || crabby_auth::is_format_spoof(c))
    {
        return false;
    }
    let clean_abs = |v: &str| {
        v.starts_with('/')
            && !v.contains("//")
            && !v.split('/').any(|part| part == "." || part == "..")
            // Address/path metacharacters (login5): a `;`
            // in a D-Bus address splits into a second,
            // attacker-chosen bus; `,`/`=` likewise.
            && !v
                .chars()
                .any(|c| c.is_whitespace() || matches!(c, ';' | ',' | '='))
    };
    // World-writable staging areas are never a home/runtime/
    // authority location for helpers (login5).
    // Exact staged dir counts too (login6, Remy): HOME=/var/tmp
    // slipped the prefix-only check and helpers would build
    // config trees inside a world-writable dir.
    let staged = |v: &str| {
        ["/tmp", "/var/tmp", "/dev/shm"]
            .iter()
            .any(|p| v == *p || v.starts_with(&format!("{p}/")))
    };
    match key {
        // Local display only (`:0`, `:0.0`): a remote
        // `host:10.0` would point helpers at another machine.
        "DISPLAY" => {
            let (host, rest) = match value.split_once(':') {
                Some(pair) => pair,
                None => return false,
            };
            host.is_empty()
                && !rest.is_empty()
                // Display/screen numbers are small; a
                // 500-digit spelling is not a display the
                // session sets, only parser bait downstream.
                && rest.len() <= 7
                && rest.chars().all(|c| c.is_ascii_digit() || c == '.')
                && rest.matches('.').count() <= 1
                && !rest.starts_with('.')
                && !rest.ends_with('.')
        }
        // A Wayland display is a socket basename (or, rarely,
        // an absolute path under the runtime dir).
        "WAYLAND_DISPLAY" => {
            value != "."
                && value != "/"
                && !value.contains("..")
                && value
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_' | '/'))
                // Relative form is a socket basename in the
                // runtime dir; a relative path with slashes
                // walks out of it. Absolute must be clean.
                && (!value.contains('/') || (clean_abs(value) && !staged(value)))
        }
        "XDG_RUNTIME_DIR" => {
            clean_abs(value) && value != "/" && !staged(value) && value.matches('/').count() >= 2
        }
        // /root is a legitimate greeter home (login6).
        "HOME" => {
            clean_abs(value)
                && value != "/"
                && !staged(value)
                && (value == "/root" || value.matches('/').count() >= 2)
        }
        "XAUTHORITY" => {
            clean_abs(value)
                && !matches!(value, "/" | "/dev/null" | "/dev/zero")
                && !staged(value)
                && value.matches('/').count() >= 2
        }
        // Session bus: unix:path=<abs> or unix:abstract=<name>,
        // optionally with a guid. No tcp/other transports.
        "DBUS_SESSION_BUS_ADDRESS" => {
            // D-Bus address values are percent-escaped and
            // the bus library decodes them: `%2f..%2ftmp`
            // would land in a staged dir this spelling
            // check judged clean. Refuse escapes outright;
            // real session addresses need none.
            if value.contains('%') {
                return false;
            }
            let params_ok = value.split(',').skip(1).all(|param| {
                param.strip_prefix("guid=").is_some_and(|g| {
                    !g.is_empty() && g.len() <= 64 && g.chars().all(|c| c.is_ascii_hexdigit())
                })
            });
            if !params_ok {
                return false;
            }
            if value.contains(';') {
                return false;
            }
            if let Some(path) = value.strip_prefix("unix:path=") {
                let path = path.split(',').next().unwrap_or("");
                clean_abs(path) && path != "/" && !staged(path) && path.matches('/').count() >= 2
            } else if let Some(name) = value.strip_prefix("unix:abstract=") {
                let name = name.split(',').next().unwrap_or("");
                !name.is_empty()
                    && !name.split('/').any(|part| part == "." || part == "..")
                    && name
                        .chars()
                        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_' | '/'))
            } else {
                false
            }
        }
        "LANG" => {
            value.len() <= 64
                && value
                    .chars()
                    .next()
                    .is_some_and(|c| c.is_ascii_alphabetic())
                && value
                    .chars()
                    .last()
                    .is_some_and(|c| c.is_ascii_alphanumeric())
                && !value.contains("..")
                && value.matches('@').count() <= 1
                && value
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | '@'))
        }
        _ => false,
    }
}

/// Canonical-name allowlist for fixed helpers: the program we
/// spawn must resolve to the tool we named (a symlink swap to
/// an interpreter/wrapper is refused), be root-owned, not
/// group/world-writable, not setuid/setgid, and other-executable
/// (the greeter user is not its owner). Ancestors of the
/// canonical path get the same owner/writable discipline.
#[cfg(unix)]
pub(crate) fn check_helper_trusted(program: &str) -> Result<(), String> {
    use std::os::unix::fs::MetadataExt;
    let base = program.rsplit('/').next().unwrap_or("");
    // Error text reaches the window/log: the basename is
    // caller text until the allowlist accepts it, so it is
    // secret-redacted before its cap before any error
    // echoes it (a basename can spell `password=...`).
    let shown = capped_redacted(base, 32);
    let base = shown.as_str();
    // Expected canonical basenames per named helper. `sh` is
    // only a test fixture program, never a production helper;
    // its canonical shell names are listed so the check stays
    // a name check rather than a blanket interpreter pass.
    let expected: &[&str] = match base {
        "orca" => &["orca"],
        "onboard" => &["onboard"],
        "squeekboard" => &["squeekboard"],
        "gsettings" => &["gsettings"],
        "setxkbmap" => &["setxkbmap"],
        "date" => &["date"],
        "kill" => &["kill"],
        "true" => &["true", "coreutils"],
        "sleep" => &["sleep", "coreutils"],
        "sh" => &["sh", "dash", "bash"],
        _ => return Err(format!("helper {base} is not on the allowlist")),
    };
    // Exact spelling `/usr/bin/<name>` or `/bin/<name>`:
    // a `..`/`//` detour spelling that merely starts with
    // a system prefix is not the path judged below, and
    // the spawn uses this spelling, not the canonical one.
    let spelled_ok = ["/usr/bin/", "/bin/"].iter().any(|prefix| {
        program
            .strip_prefix(prefix)
            .is_some_and(|rest| !rest.is_empty() && !rest.contains('/'))
    });
    if !spelled_ok {
        return Err(format!("helper {base} is not in a system bin directory"));
    }
    let canonical =
        std::fs::canonicalize(program).map_err(|_| format!("helper {base} is not installed"))?;
    let canon_base = canonical.file_name().and_then(|n| n.to_str()).unwrap_or("");
    if !expected.contains(&canon_base) {
        return Err(format!(
            "helper {base} resolves to an unexpected program; refusing to run it"
        ));
    }
    // Bind metadata to an opened fd (no-follow,
    // non-blocking), as discover::executable_trusted does:
    // `metadata(canonical)` judges whatever a swap put at
    // the name between canonicalise and stat.
    let file = {
        use std::os::unix::fs::OpenOptionsExt;
        #[cfg(any(target_os = "linux", target_os = "android"))]
        let flags = 0o4000 | 0o400000;
        #[cfg(target_os = "netbsd")]
        let flags = 0x0004 | 0x0200;
        #[cfg(not(any(target_os = "linux", target_os = "android", target_os = "netbsd")))]
        let flags = 0x0004 | 0x0100;
        std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(flags)
            .open(&canonical)
            .map_err(|_| format!("helper {base} is not installed"))?
    };
    let meta = file
        .metadata()
        .map_err(|_| format!("helper {base} is not installed"))?;
    let named_ok = |meta: &std::fs::Metadata| {
        std::fs::symlink_metadata(&canonical).is_ok_and(|named| {
            !named.file_type().is_symlink()
                && named.dev() == meta.dev()
                && named.ino() == meta.ino()
        })
    };
    if !named_ok(&meta) {
        return Err(format!(
            "helper {base} changed while being checked; refusing to run it"
        ));
    }
    if !meta.is_file()
        || meta.uid() != 0
        || meta.mode() & 0o022 != 0
        || meta.mode() & 0o6000 != 0
        || meta.mode() & 0o001 == 0
    {
        return Err(format!(
            "helper {base} is not a root-owned, non-writable, non-setuid executable"
        ));
    }
    let mut ancestor = canonical.parent();
    while let Some(dir) = ancestor {
        let md = std::fs::symlink_metadata(dir)
            .map_err(|_| format!("helper {base} has an unreadable ancestor directory"))?;
        if !md.is_dir() || md.uid() != 0 || md.mode() & 0o022 != 0 || md.mode() & 0o001 == 0 {
            return Err(format!(
                "helper {base} sits under a writable or non-root-owned directory"
            ));
        }
        if dir == Path::new("/") {
            break;
        }
        ancestor = dir.parent();
    }
    // Still the judged file under the judged name after
    // the ancestor walk, or the spawn runs a swap.
    if std::fs::canonicalize(program).ok().as_deref() != Some(canonical.as_path())
        || !named_ok(&meta)
    {
        return Err(format!(
            "helper {base} changed while being checked; refusing to run it"
        ));
    }
    Ok(())
}

/// Helpers inherit only validated display/session basics, never
/// loader/interpreter injection variables from greeter env.
/// Each helper also gets its own process group (std
/// `process_group`, no libc) so it does not share the
/// greeter's signal group. Killing that whole group would
/// need `killpg` (libc, which this crate does not use);
/// timeouts/stops therefore kill the child and bound the
/// stdout drain with a deadline instead of joining a reader
/// a grandchild could hold open (documented limit).
#[cfg(unix)]
fn helper_command(program: &str) -> Command {
    use std::os::unix::process::CommandExt;
    let mut cmd = Command::new(program);
    cmd.env_clear().env("PATH", "/usr/bin:/bin"); // login5: /usr/local/bin unchecked
    cmd.process_group(0);
    for key in [
        "DISPLAY",
        "WAYLAND_DISPLAY",
        "XDG_RUNTIME_DIR",
        "DBUS_SESSION_BUS_ADDRESS",
        "HOME",
        "LANG",
        "XAUTHORITY",
    ] {
        if let Some(v) = std::env::var_os(key) {
            // Non-UTF8 or misshapen values are dropped.
            if let Some(v) = v.to_str() {
                if validated_helper_env(key, v) {
                    cmd.env(key, v);
                }
            }
        }
    }
    cmd
}

/// Transport/protocol error text for the window/log:
/// secret-redacted before its cap (a D-Bus/greetd/io
/// error can embed userinfo or a `key=value` shape, and
/// capping first would leak a secret's prefix). The raw
/// copy is wiped, not dropped intact.
fn clean_error(e: &dyn std::fmt::Display) -> String {
    let mut raw = e.to_string();
    let out = capped_redacted(&raw, 200);
    crate::discover::wipe_string(&mut raw);
    out
}

/// Reap a killed child with a deadline: `wait()` after
/// `kill()` still blocks on an uninterruptible child, and
/// no greeter path (timeout, stop, drop) may hang on it.
/// Returns whether the child was reaped.
#[cfg(unix)]
fn reap_bounded(child: &mut Child, budget: Duration) -> bool {
    let deadline = std::time::Instant::now() + budget;
    loop {
        match child.try_wait() {
            Ok(Some(_)) | Err(_) => return true,
            Ok(None) if std::time::Instant::now() >= deadline => return false,
            Ok(None) => std::thread::sleep(Duration::from_millis(10)),
        }
    }
}

/// Run a fixed-argv helper with a deadline and capped stdout
/// (proof18): `.output()` collected unbounded output with no
/// timeout on the greeter's main thread, so a hung or
/// flooding `setxkbmap`/`gsettings` froze password entry.
/// Returns (success, stdout-capped-at-16KiB). On timeout the
/// child is killed; the stdout reader thread is only ever
/// waited on with a drain deadline, never joined, so a
/// grandchild holding the pipe cannot hang the greeter.
#[cfg(unix)]
fn run_bounded(program: &str, args: &[&str]) -> Result<(bool, String), String> {
    check_helper_trusted(program)?;
    let mut child = helper_command(program)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|e| format!("could not run {program}: {}", clean_error(&e)))?;
    let mut stdout = child.stdout.take();
    // Chunked reader over a channel (proof20): joining a
    // read_to_end thread blocks past the deadline when a
    // grandchild inherits stdout and holds the pipe open
    // after the child exits. The drain below is bounded and
    // keeps whatever chunks already arrived.
    let (tx, rx) = std::sync::mpsc::channel::<Vec<u8>>();
    std::thread::spawn(move || {
        if let Some(out) = stdout.as_mut() {
            // cap+1 so truncation is proven, not assumed
            // (login5): exactly-cap output with more behind
            // it must not mint read-back proof.
            let mut limited = out.take(16_385);
            loop {
                let mut chunk = [0u8; 4096];
                match limited.read(&mut chunk) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        let sent = tx.send(chunk[..n].to_vec());
                        crate::discover::wipe(&mut chunk);
                        if sent.is_err() {
                            break;
                        }
                    }
                }
            }
        }
    });
    let deadline = std::time::Instant::now() + Duration::from_secs(2);
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) if std::time::Instant::now() >= deadline => {
                // Kill the child; the reader drain below is
                // deadline-bounded even if a grandchild holds
                // the stdout pipe open.
                let _ = child.kill();
                reap_bounded(&mut child, Duration::from_millis(500));
                return Err(format!("{program} timed out"));
            }
            Ok(None) => std::thread::sleep(Duration::from_millis(10)),
            Err(e) => {
                let _ = child.kill();
                reap_bounded(&mut child, Duration::from_millis(500));
                return Err(format!("could not wait for {program}: {}", clean_error(&e)));
            }
        }
    };
    let mut buf = Vec::new();
    let drain_deadline = std::time::Instant::now() + Duration::from_millis(500);
    let mut eof = false;
    loop {
        let Some(wait) = drain_deadline.checked_duration_since(std::time::Instant::now()) else {
            break;
        };
        match rx.recv_timeout(wait) {
            Ok(mut chunk) => {
                buf.extend_from_slice(&chunk);
                crate::discover::wipe(&mut chunk);
            }
            Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => {
                eof = true;
                break;
            }
            Err(_) => break,
        }
    }
    // Incomplete/truncated stdout is not proof (login5):
    // a flooding or grandchild-held pipe supplying a
    // canonical prefix must fail, not verify.
    if !eof || buf.len() > 16_384 {
        crate::discover::wipe(&mut buf);
        return Err(format!("{program} output was truncated or incomplete"));
    }
    let text = String::from_utf8_lossy(&buf).into_owned();
    crate::discover::wipe(&mut buf);
    Ok((status.success(), text))
}

// ---------- Desktop Entry Exec -> argv ----------

/// Version-suffixed interpreter/shell builds are the same
/// interpreter: `node20`, `node22`, `php8.2`, `lua5.4`,
/// `tclsh8.6`, `pypy3.10`, `bash5`, `zsh5.9`. The suffix must
/// be a pure version (digits/dots) so a real session named
/// e.g. `node20-session` is not refused by prefix alone.
pub(crate) fn versioned_interpreter(base: &str) -> bool {
    let split = base
        .find(|c: char| c.is_ascii_digit())
        .unwrap_or(base.len());
    let (name, version) = base.split_at(split);
    !version.is_empty()
        && version.chars().all(|c| c.is_ascii_digit() || c == '.')
        && !version.starts_with('.')
        && !version.ends_with('.')
        && matches!(
            name,
            "node"
                | "php"
                | "lua"
                | "tclsh"
                | "expect"
                | "deno"
                | "bun"
                | "pypy"
                | "python"
                | "perl"
                | "ruby"
                | "bash"
                | "java"
                | "julia"
                | "pwsh"
                | "powershell"
                | "zsh"
                | "fish"
                | "ksh"
                | "dash"
                | "tcsh"
                | "csh"
                | "gawk"
                | "mawk"
                | "wish"
                | "guile"
                | "raku"
                | "sbcl"
                | "octave"
                | "elvish"
                | "xonsh"
        )
}

/// Programs that are never a session (or login shell)
/// themselves but run another binary under attacker-chosen
/// options/environment/privileges: `env`, the dynamic loader
/// (`ld-linux*.so*`, `ld.so*`, `ld-*.so*`), and privilege /
/// namespace wrappers (proof13). Naming one as the session
/// program is injection around greetd's validation.
pub(crate) fn is_wrapper_program(program: &str) -> bool {
    let base = program.rsplit('/').next().unwrap_or(program);
    // Case variants are the same program (login5):
    // canonical target `Python3`/`BASH` must not pass.
    let mut lowered = base.to_ascii_lowercase();
    // Suffixed builds are the same wrapper (proof23,
    // login7): `.static`, Windows executable suffixes, and
    // hyphen-version spellings (`python-3.11`, `node-20`)
    // must not evade classification.
    loop {
        let stripped = [".static", ".exe", ".com", ".bat", ".cmd"]
            .iter()
            .find_map(|s| lowered.strip_suffix(s).map(str::to_string));
        match stripped {
            Some(s) if !s.is_empty() => lowered = s,
            _ => break,
        }
    }
    if let Some((name, version)) = lowered.rsplit_once('-') {
        if !version.is_empty()
            && version.chars().all(|c| c.is_ascii_digit() || c == '.')
            && versioned_interpreter(&format!("{name}{version}"))
        {
            lowered = format!("{name}{version}");
        }
    }
    let base = lowered.as_str();
    matches!(
        base,
        "env"
            | "sudo"
            | "sudoedit"
            | "doas"
            | "pkexec"
            | "su"
            | "runuser"
            | "systemd-run"
            | "nsenter"
            | "unshare"
            | "chroot"
            | "capsh"
            | "bwrap"
            // Multicall / exec wrappers (proof22): they run
            // another program under caller-chosen options,
            // exactly like env.
            | "busybox"
            | "toybox"
            | "coreutils"
            | "uutils"
            | "timeout"
            | "setsid"
            | "nice"
            | "ionice"
            | "stdbuf"
            | "flock"
            | "xargs"
            | "find"
            | "nohup"
            | "taskset"
            | "chrt"
            // Exec/debug/sandbox wrappers (proof23): they run
            // another program under caller-chosen options.
            | "script"
            | "watch"
            | "strace"
            | "ltrace"
            | "gdb"
            | "valgrind"
            | "fakeroot"
            | "proot"
            | "flatpak"
            | "firejail"
            | "systemd-nspawn"
            | "ld.so"
            | "python"
            | "python3"
            | "perl"
            | "ruby"
            | "node"
            | "php"
            | "lua"
            | "tclsh"
            | "expect"
            | "deno"
            | "bun"
            | "pypy3"
            | "awk"
            | "dbus-run-session"
            | "dbus-launch"
            | "login"
            | "xinit"
            | "pwsh"
            | "powershell"
            | "java"
            | "julia"
            | "Rscript"
            | "nu"
            | "setpriv"
            | "npx"
            | "uvx"
            | "uv"
            | "pipx"
            | "conda"
            | "nix-shell"
            | "nix"
            | "guix"
            | "distrobox"
            | "toolbox"
            | "podman"
            | "docker"
            | "ssh"
            | "mosh"
            // login5 families: awk variants, Tcl/Tk, Scheme,
            // shells, Raku/Lisp/R/Octave, .NET/Mono/Wine,
            // emulators and exec wrappers.
            | "gawk"
            | "mawk"
            | "nawk"
            | "wish"
            | "guile"
            | "elvish"
            | "xonsh"
            | "osh"
            | "raku"
            | "sbcl"
            | "r"
            | "rscript"
            | "octave"
            | "dotnet"
            | "mono"
            | "wine"
            | "wine64"
            | "runcon"
            | "aa-exec"
            | "chpst"
            | "envdir"
            | "machinectl"
            | "php-cgi"
            | "pythonw"
            | "groovy"
            | "kotlin"
            | "scala"
            | "erl"
            | "elixir"
            | "haskell"
            | "runghc"
            | "ocaml"
            | "sml"
            | "chez"
            | "racket"
            | "mit-scheme"
            | "chicken"
            | "bigloo"
            | "gosh"
            | "stklos"
            | "sagittarius"
            | "kawa"
            | "sisc"
            | "js"
            | "d8"
            | "rhino"
            | "qjs"
            | "hermes"
            // login7 exec wrappers / runtimes.
            | "sg"
            | "perf"
            | "wasmtime"
            | "wasmer"
            | "lldb"
            | "bubblewrap"
            | "flatpak-spawn"
            | "schroot"
            | "fakechroot"
            | "eatmydata"
            | "catchsegv"
            | "box64"
            | "run0"
            | "sudo-rs"
    ) || base.starts_with("qemu-")
        || base.starts_with("wish") && base[4..].chars().all(|c| c.is_ascii_digit() || c == '.')
        || versioned_interpreter(base)
        || ["python3.", "python2.", "perl5", "ruby3"]
            .iter()
            .any(|p| base.starts_with(p))
        || base.starts_with("ld-linux")
        || base.starts_with("ld.so.")
        || (base.starts_with("ld-") && base.contains(".so"))
}

/// Shells/interpreters are legitimate login shells but never
/// a session program: `Exec=/bin/sh -c ...` is injection.
pub(crate) fn is_session_interpreter(program: &str) -> bool {
    let base = program.rsplit('/').next().unwrap_or(program);
    let mut lowered = base.to_ascii_lowercase();
    loop {
        let stripped = [".static", ".exe", ".com", ".bat", ".cmd"]
            .iter()
            .find_map(|s| lowered.strip_suffix(s).map(str::to_string));
        match stripped {
            Some(s) if !s.is_empty() => lowered = s,
            _ => break,
        }
    }
    is_wrapper_program(program)
        || matches!(
            lowered.as_str(),
            "sh" | "bash"
                | "dash"
                | "zsh"
                | "fish"
                | "ksh"
                | "tcsh"
                | "csh"
                | "ash"
                | "mksh"
                | "yash"
                | "xonsh"
                | "elvish"
                | "nu"
                | "pwsh"
        )
        || versioned_interpreter(&lowered)
}

/// An Exec token copy wiped on drop: `Exec` arguments can
/// embed tokens, and every refusal path below must not
/// drop the tokenised copies intact. Taken out only into
/// the returned argv on success.
struct ExecText(String);

impl Drop for ExecText {
    fn drop(&mut self) {
        crate::discover::wipe_string(&mut self.0);
    }
}

/// Parse a Desktop Entry `Exec` value into argv.
///
/// Tokenising follows the Desktop Entry spec: whitespace splits,
/// double quotes group, backslash escapes the next character
/// (inside quotes only `"`, `` ` ``, `$`, `\` are escapable; other
/// backslashes stay literal). Field codes `%f %F %u %U %i %c %k`
/// are stripped (unknown codes refused) — Crabby has no file/URL/
/// icon to substitute, and inventing one would be worse; `%%`
/// becomes a literal `%`. An argument that becomes empty after
/// stripping is dropped, unless it was explicitly quoted
/// (`""` is a real empty argv entry, preserved in place); a
/// quoted field code (`"%f"`) is refused instead of being
/// repaired into that empty entry (proof17).
/// Stripping must not manufacture an option-like argument
/// (`%f--force`, `--%f`): that is refused, not repaired.
///
/// Refused (fail closed): empty result, control characters,
/// unterminated quote, trailing backslash, more than 64 args,
/// an overlong arg, or a program name that is not a plain
/// program/path (leading `-`, `=` assignment, `.`/`..`
/// components). The result is argv for greetd `start_session`;
/// no shell is ever involved, so metacharacters in arguments
/// are inert data.
pub fn parse_exec_argv(exec: &str) -> Result<Vec<String>, String> {
    if exec.len() > 4096
        || exec
            .chars()
            .any(|c| c.is_control() || crabby_auth::is_format_spoof(c))
    {
        return Err("session Exec is empty, oversize or contains controls".into());
    }
    // (token, was_quoted): a quoted empty token is a real
    // argv entry and must not be silently dropped below.
    let mut args: Vec<(ExecText, bool)> = Vec::new();
    let mut cur = ExecText(String::new());
    let mut cur_quoted = false;
    let mut in_quotes = false;
    let mut has_cur = false;
    let mut chars = exec.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '"' => {
                in_quotes = !in_quotes;
                has_cur = true;
                cur_quoted = true;
            }
            '\\' => {
                let Some(next) = chars.next() else {
                    return Err("session Exec ends with a dangling escape".into());
                };
                if in_quotes && !matches!(next, '"' | '`' | '$' | '\\') {
                    cur.0.push('\\');
                }
                cur.0.push(next);
                has_cur = true;
            }
            // ASCII space only (proof14): NBSP/other Unicode
            // whitespace is not a Desktop Entry separator.
            ' ' if !in_quotes => {
                if has_cur {
                    args.push((ExecText(std::mem::take(&mut cur.0)), cur_quoted));
                    has_cur = false;
                    cur_quoted = false;
                }
            }
            c => {
                cur.0.push(c);
                has_cur = true;
            }
        }
        if cur.0.len() > 1024 {
            return Err("session Exec argument too long".into());
        }
    }
    if in_quotes {
        return Err("session Exec has an unterminated quote".into());
    }
    if has_cur {
        args.push((cur, cur_quoted));
    }
    // Field-code stripping. The program slot is positional:
    // if the first argument strips to empty (a bare field code
    // or quoted ""), the next argument must not be promoted
    // into the program slot -- that runs a binary the session
    // file never named as its program.
    let mut out: Vec<ExecText> = Vec::new();
    for (index, (arg, quoted)) in args.into_iter().enumerate() {
        let mut cleaned = ExecText(String::with_capacity(arg.0.len()));
        let mut stripped_code = false;
        let mut stripped_in_option_name = false;
        let mut chars = arg.0.chars().peekable();
        while let Some(c) = chars.next() {
            if c == '%' {
                match chars.next() {
                    Some('%') => cleaned.0.push('%'),
                    Some(code) if matches!(code, 'f' | 'F' | 'u' | 'U' | 'i' | 'c' | 'k') => {
                        // Known field codes are stripped, never
                        // substituted with a guess — but inside
                        // the program token a code would mint a
                        // different program name, so refuse
                        // (proof14).
                        if index == 0 {
                            return Err("session Exec program contains a % field code".into());
                        }
                        stripped_code = true;
                        // A code stripped from the option-name
                        // portion (before any `=`) manufactures
                        // an option name the file never wrote:
                        // `--%fforce` -> `--force` (proof20).
                        // `--flag=%f` strips after `=` and stays.
                        if cleaned.0.starts_with('-') && !cleaned.0.contains('=') {
                            stripped_in_option_name = true;
                        }
                    }
                    // Unknown codes (%x, %1) are not silently
                    // stripped into a different argv.
                    _ => return Err("session Exec has a malformed % field code".into()),
                }
            } else {
                cleaned.0.push(c);
            }
        }
        if stripped_in_option_name {
            return Err("session Exec field code manufactures an option-like argument".into());
        }
        if stripped_code && cleaned.0.starts_with('-') {
            // Stripping must not manufacture an option the
            // file never wrote as one (proof15): refuse when
            // removal changes the leading-dash count
            // (`%f--force` -> `--force`, `-%f-force` ->
            // `--force`) or leaves bare dashes (`--%f` ->
            // `--`, the option terminator). An option that
            // was already written as one (`--flag=%f`) keeps
            // its dash count and is allowed.
            let leading_dashes = |v: &str| v.chars().take_while(|c| *c == '-').count();
            if leading_dashes(&cleaned.0) != leading_dashes(&arg.0)
                || cleaned.0.chars().all(|c| c == '-')
            {
                return Err("session Exec field code manufactures an option-like argument".into());
            }
        }
        if cleaned.0.is_empty() && !quoted {
            // An empty/field-code first token must not promote
            // the next argument into the program position. An
            // explicitly quoted "" is a real empty argument and
            // is preserved below, not dropped (proof15).
            if index == 0 {
                return Err("session Exec program is empty after field-code stripping".into());
            }
            // Unquoted empty handled above; quoted empty
            // falls through to the checks below.
        } else if cleaned.0.is_empty() && quoted && stripped_code {
            // `"%f"` is not `""`: stripping must not
            // manufacture an empty argv entry the
            // session file never wrote (proof17).
            return Err(
                "session Exec quoted field code would manufacture an empty argument".into(),
            );
        } else if index == 0 && cleaned.0.is_empty() {
            return Err("session Exec program is empty after field-code stripping".into());
        } else {
            out.push(cleaned);
        }
    }
    if out.is_empty() {
        return Err("session Exec is empty after field-code stripping".into());
    }
    if out.len() > 64 {
        return Err("session Exec has too many arguments".into());
    }
    let program = &out[0].0;
    let program_ok = program
        .rsplit('/')
        .next()
        .map(|base| {
            base.chars()
                .next()
                .is_some_and(|c| c.is_ascii_alphanumeric())
                && base
                    .chars()
                    .last()
                    .is_some_and(|c| c.is_ascii_alphanumeric())
        })
        .unwrap_or(false)
        && !program.starts_with('-')
        && program.rsplit('/').next() != Some("env")
        && !is_session_interpreter(program)
        && !program.contains('=')
        && program.split('/').enumerate().all(|(i, part)| {
            // Leading empty component = absolute path.
            (i == 0 && part.is_empty()) || (!part.is_empty() && part != "." && part != "..")
        })
        && program
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | '+' | '/'));
    if !program_ok {
        // No echo of the program token: it is file text
        // that can embed a credential-shaped string, and
        // capping an echo is not redacting it.
        return Err("session Exec program is not a plain program/path".into());
    }
    Ok(out
        .into_iter()
        .map(|mut token| std::mem::take(&mut token.0))
        .collect())
}

/// Resolve a relative session program to an absolute path in the
/// standard system bin directories. greetd requires an absolute
/// command; searching only fixed system dirs (never `$PATH` from
/// the greeter environment, never the cwd) keeps a planted
/// same-named binary out of the session start.
pub fn resolve_program(argv: &[String]) -> Result<Vec<String>, String> {
    resolve_program_for_user(argv, None)
}

/// As `resolve_program`, but the session will run as
/// `auth_uid` (the selected/authenticated user): a program
/// outside the system dirs must then be owned by root or that
/// user, with no group/world write on the file or any
/// ancestor, and an execute bit that user can actually use.
/// With no known user the strictest reading applies
/// (root-owned outside system dirs too).
pub fn resolve_program_for_user(
    argv: &[String],
    auth_uid: Option<u32>,
) -> Result<Vec<String>, String> {
    resolve_program_in_for_user(
        argv,
        &[
            Path::new("/usr/local/bin"),
            Path::new("/usr/bin"),
            Path::new("/bin"),
        ],
        auth_uid,
    )
}

pub fn resolve_program_in(argv: &[String], dirs: &[&Path]) -> Result<Vec<String>, String> {
    resolve_program_in_for_user(argv, dirs, None)
}

pub fn resolve_program_in_for_user(
    argv: &[String],
    dirs: &[&Path],
    auth_uid: Option<u32>,
) -> Result<Vec<String>, String> {
    // Caller-supplied search dirs are a work budget too:
    // each is stat-probed with its ancestors, so an
    // unbounded slice stalls resolution. Refuse, don't
    // silently search a prefix and call it not-found.
    if dirs.len() > 16 {
        return Err("too many session program search directories".into());
    }
    let Some(program) = argv.first() else {
        return Err("session command is empty".into());
    };
    if argv.len() > 64
        || argv.iter().any(|a| {
            a.len() > 4096
                || a.chars()
                    .any(|c| c.is_control() || crabby_auth::is_format_spoof(c))
        })
    {
        return Err("session command argument is not clean".into());
    }
    // Same plain-program shape parse_exec_argv enforces, for
    // hand-built argv too: `env` would inject variables around
    // greetd's env validation, `-evil`/`a=b` are not programs.
    let base = program.rsplit('/').next().unwrap_or("");
    let shape_ok = base != "env"
        && !program.contains('=')
        && base
            .chars()
            .next()
            .is_some_and(|c| c.is_ascii_alphanumeric())
        && base
            .chars()
            .last()
            .is_some_and(|c| c.is_ascii_alphanumeric())
        && program
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | '+' | '/'));
    if !shape_ok || is_session_interpreter(program) || program.starts_with('-') {
        return Err("session program is not a plain program/path".into());
    }
    if program.starts_with('/') {
        // Absolute is not ready: it must be a clean path to a
        // real, non-writable executable, not /etc/passwd or a
        // `..` detour. (`env` is refused in parse_exec_argv:
        // it would inject loader/identity variables around
        // greetd's env validation.)
        if program
            .split('/')
            .skip(1)
            .any(|part| part.is_empty() || part == "." || part == "..")
            || !is_executable_file(Path::new(program), auth_uid)
        {
            return Err("session program is not an executable file".into());
        }
        return Ok(argv.to_vec());
    }
    if program.contains('/') {
        return Err("session program is a relative path; refusing to resolve it".into());
    }
    for dir in dirs {
        // Caller dirs must be clean absolute (login5): a
        // relative dir resolves against the greeter cwd,
        // and a `..` spelling must not be handed to greetd.
        let Some(dir_str) = dir.to_str() else {
            continue;
        };
        if !dir_str.starts_with('/')
            || dir_str
                .split('/')
                .skip(1)
                .any(|part| part.is_empty() || part == "." || part == "..")
        {
            continue;
        }
        let candidate = dir.join(program);
        if is_executable_file(&candidate, auth_uid) {
            let canonical = std::fs::canonicalize(&candidate)
                .map_err(|_| "session program is not an executable file".to_string())?;
            let mut out = argv.to_vec();
            out[0] = canonical.to_string_lossy().into_owned();
            return Ok(out);
        }
    }
    Err("session program not found (or not trusted) in /usr/local/bin, /usr/bin or /bin".into())
}

/// Can `auth_uid` actually execute/search a file with this
/// mode/owner? The owner bit only helps the owner; group
/// membership is unknown here, so everyone else needs the
/// other bit. Any-exec-bit (`0o111`) is not proof the session
/// user can run it.
pub(crate) fn exec_usable(mode: u32, uid: u32, auth_uid: Option<u32>) -> bool {
    match auth_uid {
        Some(a) if a == uid => mode & 0o100 != 0,
        _ => mode & 0o001 != 0,
    }
}

fn in_system_dirs(path: &Path) -> bool {
    // First component compared ASCII-case-insensitively,
    // as in discover::is_system_path: on a case-insensitive
    // filesystem `/USR` is `/usr` and gets system rules;
    // on a case-sensitive one this only fails closed.
    let mut components = path.components();
    if !matches!(components.next(), Some(std::path::Component::RootDir)) {
        return false;
    }
    match components.next() {
        Some(std::path::Component::Normal(first)) => first.to_str().is_some_and(|name| {
            ["usr", "bin", "sbin", "etc"]
                .iter()
                .any(|base| name.eq_ignore_ascii_case(base))
        }),
        _ => false,
    }
}

/// Trust check for a session program: executable by the
/// session user, never group/world-writable, never
/// setuid/setgid. In system dirs it must be root-owned.
/// Outside them it must be owned by root or by the
/// authenticated user (strictly root when that user is not
/// known): a third party's writable-by-owner binary is a
/// planted session command.
pub(crate) fn program_trusted(path: &Path, mode: u32, uid: u32, auth_uid: Option<u32>) -> bool {
    if mode & 0o022 != 0 || mode & 0o6000 != 0 || !exec_usable(mode, uid, auth_uid) {
        return false;
    }
    if in_system_dirs(path) {
        return uid == 0;
    }
    uid == 0 || auth_uid == Some(uid)
}

/// One ancestor directory of a session program: a real
/// directory, not group/world-writable, searchable by the
/// session user, and owned by root or that user (strictly
/// root when unknown). A writable or third-party-owned
/// ancestor lets someone else swap the program between the
/// check and greetd's exec.
pub(crate) fn ancestor_trusted(mode: u32, uid: u32, auth_uid: Option<u32>) -> bool {
    mode & 0o022 == 0 && exec_usable(mode, uid, auth_uid) && (uid == 0 || auth_uid == Some(uid))
}

#[cfg(unix)]
fn ancestors_trusted(path: &Path, auth_uid: Option<u32>) -> bool {
    use std::os::unix::fs::MetadataExt;
    let mut ancestor = path.parent();
    while let Some(dir) = ancestor {
        if dir.as_os_str().is_empty() {
            break;
        }
        let Ok(md) = std::fs::symlink_metadata(dir) else {
            return false;
        };
        if md.file_type().is_symlink() {
            // A symlinked component is judged by the canonical
            // path's ancestors; the link itself must still be
            // owned by root or the session user.
            if !(md.uid() == 0 || auth_uid == Some(md.uid())) {
                return false;
            }
        } else if !md.is_dir() || !ancestor_trusted(md.mode(), md.uid(), auth_uid) {
            return false;
        }
        if dir == Path::new("/") {
            break;
        }
        ancestor = dir.parent();
    }
    true
}

fn is_executable_file(path: &Path, auth_uid: Option<u32>) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        // A symlink named `session` pointing at `env`/the
        // loader is still env/loader injection: judge the
        // canonical target's name and trust, and the named
        // path's scope, both. Ancestors of both spellings
        // must be trusted (no group/world write, root-or-
        // session-user owned).
        let Ok(canonical) = std::fs::canonicalize(path) else {
            return false;
        };
        // A non-UTF-8 canonical basename cannot be judged
        // against the interpreter list: refuse, as
        // discover::executable_trusted does.
        match canonical.file_name().and_then(|n| n.to_str()) {
            Some(base) if !is_session_interpreter(base) => {}
            _ => return false,
        }
        // Bind metadata to an opened fd (no-follow,
        // non-blocking) and keep the canonical name bound
        // to that inode across the ancestor walk: a rename
        // swap mid-check must not substitute content the
        // name check never judged.
        let file = {
            use std::os::unix::fs::OpenOptionsExt;
            #[cfg(any(target_os = "linux", target_os = "android"))]
            let flags = 0o4000 | 0o400000;
            #[cfg(target_os = "netbsd")]
            let flags = 0x0004 | 0x0200;
            #[cfg(not(any(target_os = "linux", target_os = "android", target_os = "netbsd")))]
            let flags = 0x0004 | 0x0100;
            match std::fs::OpenOptions::new()
                .read(true)
                .custom_flags(flags)
                .open(&canonical)
            {
                Ok(file) => file,
                Err(_) => return false,
            }
        };
        let Ok(meta) = file.metadata() else {
            return false;
        };
        let named_ok = std::fs::symlink_metadata(&canonical).is_ok_and(|named| {
            !named.file_type().is_symlink()
                && named.dev() == meta.dev()
                && named.ino() == meta.ino()
        });
        if !named_ok
            || !ancestors_trusted(path, auth_uid)
            || !ancestors_trusted(&canonical, auth_uid)
            || std::fs::canonicalize(path).ok().as_deref() != Some(canonical.as_path())
            || !std::fs::symlink_metadata(&canonical).is_ok_and(|named| {
                !named.file_type().is_symlink()
                    && named.dev() == meta.dev()
                    && named.ino() == meta.ino()
            })
        {
            return false;
        }
        meta.is_file()
            && program_trusted(path, meta.mode(), meta.uid(), auth_uid)
            && program_trusted(&canonical, meta.mode(), meta.uid(), auth_uid)
    }
    #[cfg(not(unix))]
    {
        // greetd is Unix-only; on other targets this is only
        // a shape check and never starts a session.
        let _ = auth_uid;
        path.is_file()
    }
}

/// Environment handed to greetd `start_session`: the selected
/// locale as `LANG` and the session type. Nothing is inherited
/// wholesale from the greeter environment.
pub fn build_session_env(locale_code: &str, kind: SessionKind) -> Vec<String> {
    let mut env = Vec::new();
    // Only a known picker locale becomes LANG (proof19),
    // and it must also match main's canonical locale shape.
    if LOCALES.iter().any(|l| l.code == locale_code)
        && (!locale_code.is_empty()
            && locale_code.len() <= 64
            && locale_code
                .chars()
                .next()
                .is_some_and(|c| c.is_ascii_alphabetic())
            && locale_code
                .chars()
                .last()
                .is_some_and(|c| c.is_ascii_alphanumeric())
            && !locale_code.contains("..")
            && locale_code.matches('@').count() <= 1
            && locale_code
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | '@')))
    {
        env.push(format!("LANG={locale_code}"));
    }
    match kind {
        SessionKind::Wayland => env.push("XDG_SESSION_TYPE=wayland".into()),
        SessionKind::X11 => env.push("XDG_SESSION_TYPE=x11".into()),
        SessionKind::Sample => {}
    }
    env
}

/// Parse `date +%z` output (`+0530`, `-0500`) to offset
/// minutes. Real offsets only (-12:00..=+14:00); `-0000`
/// means "unknown zone", not UTC.
pub(crate) fn parse_date_offset(output: &str) -> Option<i32> {
    let v = output.trim();
    let (sign, rest) = match v.strip_prefix('+') {
        Some(r) => (1, r),
        None => (-1, v.strip_prefix('-')?),
    };
    if rest.len() != 4 || !rest.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let hh: i32 = rest[..2].parse().ok()?;
    let mm: i32 = rest[2..].parse().ok()?;
    let total = sign * (hh * 60 + mm);
    if (sign < 0 && total == 0) || mm > 59 || !(-720..=840).contains(&total) {
        return None;
    }
    Some(total)
}

/// System local offset only, ignoring `CRABBY_TZ_OFFSET_SECS`:
/// in greetd mode the family gate / lockout civil time must
/// come from the system, never from a greeter-environment
/// override an attacker could shift across a bedtime edge.
#[cfg(unix)]
pub fn system_offset_min() -> (i32, crate::time::OffsetSource) {
    match run_bounded("/bin/date", &["+%z"]) {
        Ok((true, out)) => match parse_date_offset(&out) {
            Some(min) => (min, crate::time::OffsetSource::SystemDate),
            None => (0, crate::time::OffsetSource::UtcFallback),
        },
        _ => (0, crate::time::OffsetSource::UtcFallback),
    }
}

#[cfg(not(unix))]
pub fn system_offset_min() -> (i32, crate::time::OffsetSource) {
    (0, crate::time::OffsetSource::UtcFallback)
}

/// Shape-check a `GREETD_SOCK` value before connecting: the
/// clean absolute spelling greetd sets. The value itself is
/// never echoed in the error. (The transport additionally
/// proves it is a real socket with a sane owner/ancestors at
/// connect time.)
pub fn validate_greetd_sock_shape(value: Option<&std::ffi::OsStr>) -> Result<(), String> {
    let Some(value) = value else {
        return Err(
            "--greetd requires GREETD_SOCK (set by greetd); refusing to fake a greeter".into(),
        );
    };
    let ok = value.to_str().is_some_and(|v| {
        v.len() > 1
            && v.len() <= 256
            && v.starts_with('/')
            && !v.ends_with('/')
            && !v.contains("//")
            && !v.split('/').any(|part| part == "." || part == "..")
            && !v
                .chars()
                .any(|c| c.is_control() || c.is_whitespace() || crabby_auth::is_format_spoof(c))
    });
    if ok {
        Ok(())
    } else {
        Err(
            "GREETD_SOCK is set but is not a clean absolute socket path; refusing to connect"
                .into(),
        )
    }
}

// ---------- greetd conversation driver ----------

/// What the greeter UI should do next.
#[derive(Clone, PartialEq, Eq)]
pub enum GreetdStep {
    /// Show the PAM prompt/message and collect an answer
    /// (info/error prompts are acknowledged with no answer).
    Prompt {
        kind: AuthMessageKind,
        message: String,
    },
    /// PAM succeeded; start the selected session.
    Authenticated,
    /// Session started; the greeter should exit.
    Started,
    /// PAM rejected the attempt; the user may retry.
    AuthFailed {
        description: String,
    },
    /// General/protocol failure; fail closed, reconnect to retry.
    Failed {
        description: String,
    },
    Cancelled,
}

/// Redacted Debug: prompt/description text is server
/// (PAM) text that can name the account or echo input;
/// a log line must not carry it. Kind and length only.
impl std::fmt::Debug for GreetdStep {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            GreetdStep::Prompt { kind, message } => f
                .debug_struct("Prompt")
                .field("kind", kind)
                .field(
                    "message",
                    &format_args!("<redacted {} chars>", message.chars().count()),
                )
                .finish(),
            GreetdStep::Authenticated => write!(f, "Authenticated"),
            GreetdStep::Started => write!(f, "Started"),
            GreetdStep::AuthFailed { description } => f
                .debug_struct("AuthFailed")
                .field(
                    "description",
                    &format_args!("<redacted {} chars>", description.chars().count()),
                )
                .finish(),
            GreetdStep::Failed { description } => f
                .debug_struct("Failed")
                .field(
                    "description",
                    &format_args!("<redacted {} chars>", description.chars().count()),
                )
                .finish(),
            GreetdStep::Cancelled => write!(f, "Cancelled"),
        }
    }
}

/// PAM/server text for the window: secret-redacted
/// before its 240-char cap (a prompt/description can echo
/// a `key=value`/userinfo shape, and capping first would
/// leak its prefix). The raw server copy is wiped.
fn step_text(mut raw: String) -> String {
    let out = capped_redacted(&raw, 240);
    crate::discover::wipe_string(&mut raw);
    out
}

fn step_from(event: ConversationEvent) -> GreetdStep {
    match event {
        ConversationEvent::Prompt { kind, message } => GreetdStep::Prompt {
            kind,
            message: step_text(message),
        },
        ConversationEvent::Authenticated => GreetdStep::Authenticated,
        ConversationEvent::Started => GreetdStep::Started,
        ConversationEvent::AuthFailed { description } => GreetdStep::AuthFailed {
            description: step_text(description),
        },
        ConversationEvent::Failed { description } => GreetdStep::Failed {
            description: step_text(description),
        },
        ConversationEvent::Cancelled => GreetdStep::Cancelled,
    }
}

/// Stream a live greetd conversation runs over: a Unix socket
/// on Unix. On non-Unix there is no greetd socket, so this is
/// a stub stream whose I/O always errors; `connect_env`
/// refuses before one is ever handed out, and no conversation
/// over it can fake success.
#[cfg(unix)]
pub type GreetdStream = std::os::unix::net::UnixStream;

#[cfg(not(unix))]
#[derive(Debug)]
pub struct UnavailableGreetdStream;

#[cfg(not(unix))]
impl Read for UnavailableGreetdStream {
    fn read(&mut self, _buf: &mut [u8]) -> std::io::Result<usize> {
        Err(std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            "greetd is unavailable on this platform (Unix only)",
        ))
    }
}

#[cfg(not(unix))]
impl Write for UnavailableGreetdStream {
    fn write(&mut self, _buf: &[u8]) -> std::io::Result<usize> {
        Err(std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            "greetd is unavailable on this platform (Unix only)",
        ))
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Err(std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            "greetd is unavailable on this platform (Unix only)",
        ))
    }
}

#[cfg(not(unix))]
pub type GreetdStream = UnavailableGreetdStream;

/// One greetd conversation. Generic over the stream so tests can
/// drive it against a fixture greetd over a socketpair.
pub struct GreetdSession<S: Read + Write> {
    client: GreetdClient<S>,
    /// Kind of the outstanding PAM prompt (login5): an
    /// answer of the wrong kind must be refused before the
    /// secure entry is consumed/wiped.
    pending_prompt: Option<AuthMessageKind>,
}

impl<S: Read + Write> GreetdSession<S> {
    pub fn new(stream: S) -> Self {
        Self {
            client: GreetdClient::new(stream),
            pending_prompt: None,
        }
    }
    pub fn state(&self) -> ConversationState {
        self.client.state()
    }
    pub fn is_active(&self) -> bool {
        matches!(
            self.client.state(),
            ConversationState::Authenticating { .. } | ConversationState::Authenticated
        )
    }
    fn track(&mut self, step: GreetdStep) -> GreetdStep {
        self.pending_prompt = match &step {
            GreetdStep::Prompt { kind, .. } => Some(*kind),
            _ => None,
        };
        step
    }
    /// Any error clears the outstanding prompt (login6,
    /// Remy): server state is unknown after a transport/
    /// protocol failure, so a later answer must not pass
    /// the kind check against a stale prompt and post a
    /// secret into a dead/changed conversation.
    fn finish(&mut self, r: Result<GreetdStep, String>) -> Result<GreetdStep, String> {
        match r {
            Ok(step) => Ok(self.track(step)),
            Err(e) => {
                self.pending_prompt = None;
                Err(e)
            }
        }
    }
    pub fn begin(&mut self, username: &str) -> Result<GreetdStep, String> {
        // Identity shape bound at the entry point (login5):
        // empty/control/oversize usernames never reach greetd.
        if !crate::discover::is_valid_username(username) {
            return Err("refusing to begin a greetd session for an invalid username".into());
        }
        let r = self
            .client
            .create_session(username)
            .map(step_from)
            .map_err(|e| clean_error(&e));
        self.finish(r)
    }
    fn require_prompt(&self, want: AuthMessageKind) -> Result<(), String> {
        // Wrong-kind answer refused before consuming the
        // secure entry (login5): a password typed for a
        // secret prompt must never be sent as visible.
        if self.pending_prompt == Some(want) {
            Ok(())
        } else {
            Err("answer does not match the outstanding PAM prompt kind".into())
        }
    }
    /// Answer a secret prompt from the secure buffer. The buffer
    /// is wiped whether or not the post succeeds.
    pub fn answer_secret(&mut self, entry: &mut SecureEntry) -> Result<GreetdStep, String> {
        self.require_prompt(AuthMessageKind::Secret)?;
        let mut secret = SecretAnswer::new();
        for c in entry.as_str().chars() {
            if !secret.push(c) {
                entry.clear();
                self.pending_prompt = None;
                return Err("answer exceeds the greetd secret cap".into());
            }
        }
        entry.clear();
        let r = self
            .client
            .post_answer(AuthAnswer::Secret(secret))
            .map(step_from)
            .map_err(|e| clean_error(&e));
        self.finish(r)
    }
    /// Answer a visible prompt from the secure buffer. The
    /// secure buffer is wiped by `take_string`; the one
    /// `String` copy handed to the client is wiped by the
    /// client on every path (mismatch, encode, write).
    pub fn answer_visible(&mut self, entry: &mut SecureEntry) -> Result<GreetdStep, String> {
        self.require_prompt(AuthMessageKind::Visible)?;
        let answer = entry.take_string();
        let r = self
            .client
            .post_answer(AuthAnswer::Visible(answer))
            .map(step_from)
            .map_err(|e| clean_error(&e));
        self.finish(r)
    }
    /// Acknowledge an info/error prompt.
    pub fn answer_none(&mut self) -> Result<GreetdStep, String> {
        if !matches!(
            self.pending_prompt,
            Some(AuthMessageKind::Info | AuthMessageKind::Error)
        ) {
            return Err("answer does not match the outstanding PAM prompt kind".into());
        }
        let r = self
            .client
            .post_answer(AuthAnswer::None)
            .map(step_from)
            .map_err(|e| clean_error(&e));
        self.finish(r)
    }
    pub fn start(&mut self, cmd: &[String], env: &[String]) -> Result<GreetdStep, String> {
        // Re-validate at the entry point (login5): arbitrary
        // argv/env must not bypass parse/resolve/build-env.
        // Program must be a clean absolute non-interpreter
        // path (resolution/trust is the caller's, with the
        // authenticated uid); env is allowlisted exactly.
        let Some(program) = cmd.first() else {
            return Err("refusing to start an empty session command".into());
        };
        // Same plain-program shape parse/resolve enforce:
        // basename alnum-bounded, program charset only.
        // Env is allowlisted to at most the two entries
        // build_session_env emits (plus headroom); an
        // unbounded env slice made the duplicate-key scan
        // quadratic in caller-supplied length.
        let base = program.rsplit('/').next().unwrap_or("");
        if cmd.len() > 64
            || env.len() > 4
            || cmd.iter().map(|a| a.len()).sum::<usize>() > 16_384
            || cmd.iter().any(|a| {
                a.len() > 4096
                    || a.chars()
                        .any(|c| c.is_control() || crabby_auth::is_format_spoof(c))
            })
            || !program.starts_with('/')
            || program.contains('=')
            || !base
                .chars()
                .next()
                .is_some_and(|c| c.is_ascii_alphanumeric())
            || !base
                .chars()
                .last()
                .is_some_and(|c| c.is_ascii_alphanumeric())
            || !program
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | '+' | '/'))
            || program
                .split('/')
                .skip(1)
                .any(|part| part.is_empty() || part == "." || part == "..")
            || is_session_interpreter(program)
        {
            return Err("refusing to start an unvalidated session command".into());
        }
        let mut seen_keys: Vec<&str> = Vec::new();
        for item in env {
            let Some((key, value)) = item.split_once('=') else {
                return Err("refusing a malformed session environment entry".into());
            };
            if seen_keys.contains(&key) {
                return Err("refusing a duplicate session environment key".into());
            }
            seen_keys.push(key);
            let ok = match key {
                "LANG" => LOCALES.iter().any(|l| l.code == value),
                "XDG_SESSION_TYPE" => matches!(value, "wayland" | "x11"),
                _ => false,
            };
            if !ok {
                return Err("refusing a non-allowlisted session environment entry".into());
            }
        }
        let r = self
            .client
            .start_session(cmd, env)
            .map(step_from)
            .map_err(|e| clean_error(&e));
        self.finish(r)
    }
    pub fn cancel(&mut self) -> Result<GreetdStep, String> {
        let r = self
            .client
            .cancel_session()
            .map(step_from)
            .map_err(|e| clean_error(&e));
        self.finish(r)
    }
}

impl GreetdSession<GreetdStream> {
    /// Connect to `$GREETD_SOCK` (validated by the transport:
    /// absolute path, real non-world-writable socket, sane owner).
    /// On non-Unix there is no greetd socket: always an honest
    /// unavailable error, never a fake session.
    #[cfg(unix)]
    pub fn connect_env() -> Result<Self, String> {
        GreetdClient::connect_env()
            .map(|client| Self {
                client,
                pending_prompt: None,
            })
            .map_err(|e| clean_error(&e))
    }

    #[cfg(not(unix))]
    pub fn connect_env() -> Result<Self, String> {
        Err("greetd is unavailable on this platform (Unix only); no session was started".into())
    }
}

// ---------- logind power (greetd mode only) ----------

/// System-bus connection for logind. Unix-only: the D-Bus
/// client transport is a Unix socket, so there is no
/// non-Unix counterpart type to return.
#[cfg(unix)]
pub fn system_bus() -> Result<Connection, String> {
    // Fixed address: honoring DBUS_SYSTEM_BUS_ADDRESS would let
    // the greeter environment point logind power calls at a
    // fake bus.
    let address = "unix:path=/run/dbus/system_bus_socket".to_string();
    let addresses = parse_bus_addresses(&address).map_err(|e| clean_error(&e))?;
    Connection::connect_any(&addresses).map_err(|e| clean_error(&e))
}

/// Ask logind to power off / reboot / suspend with
/// `interactive=false` (no polkit prompt from the greeter; a
/// refusal is reported honestly). On non-Unix there is no
/// logind: always an unavailable error, nothing executed.
#[cfg(not(unix))]
pub fn logind_power(action: PowerAction) -> Result<String, String> {
    Err(format!(
        "logind {} is unavailable on this platform (Unix only); nothing was executed",
        action.label().to_lowercase()
    ))
}

#[cfg(unix)]
pub fn logind_power(action: PowerAction) -> Result<String, String> {
    let mut conn = system_bus()?;
    conn.call_timeout(
        Some("org.freedesktop.login1"),
        "/org/freedesktop/login1",
        Some("org.freedesktop.login1.Manager"),
        action.logind_method(),
        &[Value::Bool(false)],
        DBUS_TIMEOUT,
    )
    .map_err(|e| {
        format!(
            "logind refused {}: {}",
            action.label().to_lowercase(),
            clean_error(&e)
        )
    })?;
    Ok(format!(
        "logind accepted {} ({}).",
        action.label().to_lowercase(),
        action.logind_method()
    ))
}

// ---------- accessibility tool launching (allowlist) ----------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum A11yTool {
    ScreenReader,
    OnScreenKeyboard,
    Magnifier,
}

/// The fixed argv for a tool toggle. This allowlist is the whole
/// launch surface: no user input reaches a command line.
pub fn a11y_command(tool: A11yTool, on: bool) -> (&'static str, &'static [&'static str]) {
    match (tool, on) {
        (A11yTool::ScreenReader, true) => ("/usr/bin/orca", &["--replace"]),
        (A11yTool::OnScreenKeyboard, true) => ("/usr/bin/onboard", &[]),
        // Off stops only the child Crabby launched; there is
        // no launch argv for off, and returning one invited
        // callers to kill a reader Crabby did not start
        // (`orca --replace` for both on and off, login4).
        (A11yTool::ScreenReader, false) | (A11yTool::OnScreenKeyboard, false) => ("", &[]),
        (A11yTool::Magnifier, true) => (
            "/usr/bin/gsettings",
            &[
                "set",
                "org.gnome.desktop.a11y.applications",
                "screen-magnifier-enabled",
                "true",
            ],
        ),
        (A11yTool::Magnifier, false) => (
            "/usr/bin/gsettings",
            &[
                "set",
                "org.gnome.desktop.a11y.applications",
                "screen-magnifier-enabled",
                "false",
            ],
        ),
    }
}

/// Tracks accessibility children we launched so toggling off
/// stops exactly those, never a process we did not start.
#[derive(Default)]
pub struct A11yLauncher {
    reader: Option<Child>,
    osk: Option<Child>,
}

impl A11yLauncher {
    pub fn new() -> Self {
        Self::default()
    }

    #[cfg(unix)]
    fn spawn_checked(program: &str, args: &[&str]) -> Result<Child, String> {
        check_helper_trusted(program)?;
        let mut child = helper_command(program)
            .args(args)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|e| format!("could not launch {program}: {}", clean_error(&e)))?;
        // Give it a moment to fail (missing display, already
        // running singleton) so the status can be honest.
        std::thread::sleep(Duration::from_millis(80));
        match child.try_wait() {
            // Exit 0 this fast is a singleton hand-off or a
            // no-op wrapper, not a tool running under Crabby
            // (proof18): tracking the dead child claimed
            // "launched" and toggling off stopped nothing.
            Ok(Some(status)) => Err(format!(
                "{program} exited immediately ({status}); not running under Crabby"
            )),
            Ok(None) => Ok(child),
            Err(e) => {
                let _ = child.kill();
                reap_bounded(&mut child, Duration::from_millis(500));
                Err(format!(
                    "could not confirm {program} launched: {}",
                    clean_error(&e)
                ))
            }
        }
    }

    /// Whether the tracked child is still running. A child
    /// that already exited is reaped and the slot cleared,
    /// so a later on can spawn afresh; an unqueryable child
    /// stays tracked (never orphaned by a second spawn).
    #[cfg(unix)]
    fn already_running(slot: &mut Option<Child>) -> bool {
        match slot {
            Some(child) => match child.try_wait() {
                Ok(None) => true,
                Ok(Some(_)) => {
                    *slot = None;
                    false
                }
                Err(_) => true,
            },
            None => false,
        }
    }

    /// Stop a tracked child. Failure is a structured `Err`
    /// (not a success-shaped status line) so the caller can
    /// roll its toggle flag back to "still on"; the child
    /// stays tracked so a later off can retry.
    #[cfg(unix)]
    fn stop(slot: &mut Option<Child>, label: &str) -> Result<String, String> {
        match slot.take() {
            Some(mut child) => {
                // Already exited on its own: claiming
                // "stopped" is false-ready (proof18).
                if matches!(child.try_wait(), Ok(Some(_))) {
                    return Ok(format!(
                        "{label} was not running under Crabby; nothing stopped."
                    ));
                }
                // Kill the tracked child. (Its own process
                // group cannot be group-killed without libc;
                // see helper_command.)
                let killed = child.kill();
                // Bounded reap: `wait()` after `kill()`
                // still blocks on an uninterruptible child
                // and would freeze password entry.
                let reaped = reap_bounded(&mut child, Duration::from_secs(2));
                if reaped {
                    // Kill error but reaped: it is not
                    // running (login5), do not re-track a corpse.
                    Ok(format!("{label} stopped."))
                } else {
                    // May still be alive: keep tracking it
                    // rather than orphaning a running tool,
                    // and say so instead of claiming stopped.
                    *slot = Some(child);
                    Err(format!(
                        "{label} could not be stopped{}",
                        match killed {
                            Err(e) => format!(": {}", clean_error(&e)),
                            Ok(()) => " within the deadline; still tracked".to_string(),
                        }
                    ))
                }
            }
            None => Ok(format!(
                "{label} was not running under Crabby; nothing stopped."
            )),
        }
    }

    /// Apply one toggle. Returns an honest status line. The
    /// allowlisted tools are Unix programs, so on non-Unix
    /// this always returns an unavailable error and launches
    /// or stops nothing.
    #[cfg(not(unix))]
    pub fn set(&mut self, _tool: A11yTool, on: bool) -> Result<String, String> {
        Err(format!(
            "accessibility tools are unavailable on this platform (Unix only); nothing was {}",
            if on { "launched" } else { "stopped" }
        ))
    }

    #[cfg(unix)]
    pub fn set(&mut self, tool: A11yTool, on: bool) -> Result<String, String> {
        match tool {
            A11yTool::ScreenReader => {
                if on {
                    // Double-on is an idempotent no-op
                    // (proof15): a second spawn would orphan
                    // the tracked child, which off could then
                    // never stop.
                    if Self::already_running(&mut self.reader) {
                        return Ok("Screen reader already running (orca).".into());
                    }
                    let (program, args) = a11y_command(tool, true);
                    self.reader = Some(Self::spawn_checked(program, args)?);
                    Ok("Screen reader launched (orca).".into())
                } else {
                    Self::stop(&mut self.reader, "Screen reader (orca)")
                }
            }
            A11yTool::OnScreenKeyboard => {
                if on {
                    if Self::already_running(&mut self.osk) {
                        return Ok("On-screen keyboard already running.".into());
                    }
                    // onboard first, squeekboard fallback: both
                    // fixed argv from the allowlist.
                    match Self::spawn_checked("/usr/bin/onboard", &[]) {
                        Ok(child) => {
                            self.osk = Some(child);
                            Ok("On-screen keyboard launched (onboard).".into())
                        }
                        Err(onboard_err) => match Self::spawn_checked("/usr/bin/squeekboard", &[]) {
                            Ok(child) => {
                                self.osk = Some(child);
                                Ok("On-screen keyboard launched (squeekboard).".into())
                            }
                            Err(_) => Err(format!(
                                "No on-screen keyboard launched: {onboard_err}; squeekboard also unavailable."
                            )),
                        },
                    }
                } else {
                    Self::stop(&mut self.osk, "On-screen keyboard")
                }
            }
            A11yTool::Magnifier => {
                let (program, args) = a11y_command(tool, on);
                let (success, _out) = run_bounded(program, args)?;
                if !success {
                    return Err("gsettings refused the magnifier change".into());
                }
                // Read back: a zero exit from `set` is not
                // proof the value stuck (login4).
                let (get_ok, out) = run_bounded(
                    program,
                    &[
                        "get",
                        "org.gnome.desktop.a11y.applications",
                        "screen-magnifier-enabled",
                    ],
                )
                .map_err(|e| {
                    format!("APPLIED_UNVERIFIED: magnifier set but read-back failed: {e}")
                })?;
                let want = if on { "true" } else { "false" };
                if get_ok && out.trim() == want {
                    Ok(format!(
                        "Magnifier {} via gsettings (org.gnome.desktop.a11y.applications); read back {want}.",
                        if on { "enabled" } else { "disabled" }
                    ))
                } else {
                    Err(format!(
                        "APPLIED_UNVERIFIED: magnifier change unverified: gsettings read-back did not confirm {want}"
                    ))
                }
            }
        }
    }
}

impl Drop for A11yLauncher {
    fn drop(&mut self) {
        for slot in [&mut self.reader, &mut self.osk] {
            if let Some(mut child) = slot.take() {
                #[cfg(unix)]
                let _ = child.kill();
                // Bounded wait (login5): Drop must not hang
                // the greeter exit on an unkillable child.
                #[cfg(unix)]
                reap_bounded(&mut child, Duration::from_secs(2));
                #[cfg(not(unix))]
                let _ = child.wait();
            }
        }
    }
}

// ---------- keyboard layout via setxkbmap ----------

/// `setxkbmap` argv for a picker keyboard code.
pub fn xkb_args(code: &str) -> Option<Vec<String>> {
    let args: &[&str] = match code {
        "us" => &["-layout", "us"],
        "us-intl" => &["-layout", "us", "-variant", "intl"],
        "gb" => &["-layout", "gb"],
        "de" => &["-layout", "de"],
        "fr" => &["-layout", "fr"],
        "es" => &["-layout", "es"],
        _ => return None,
    };
    Some(args.iter().map(|s| s.to_string()).collect())
}

/// One canonical `setxkbmap -query` line: `layout:`/`variant:`
/// at column 0, spaces, one token value, nothing else. Padded
/// keys, comma lists, trailing junk and CRLF are not query
/// output and mint no readback proof.
fn xkb_field<'a>(output: &'a str, key: &str) -> Option<Option<&'a str>> {
    // Outer None: malformed/duplicate. Inner None: absent.
    // Checked on the whole output: lines() strips a trailing
    // CR, which would launder CRLF into query shape.
    if output.len() > 16_384 || output.contains('\r') {
        return None;
    }
    let mut found: Option<&str> = None;
    let mut seen = false;
    for line in output.lines() {
        if line.contains('\r') {
            return None;
        }
        let Some(rest) = line.strip_prefix(key).and_then(|r| r.strip_prefix(':')) else {
            continue;
        };
        if seen {
            return None;
        }
        seen = true;
        let value = rest.strip_prefix(' ').map(|r| r.trim_start_matches(' '));
        match value {
            Some(v)
                if !v.is_empty()
                    && v.len() <= 32
                    && v.chars()
                        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_')) =>
            {
                found = Some(v);
            }
            _ => return None,
        }
    }
    Some(found)
}

/// Layout from `setxkbmap -query` output (`layout:     us`).
/// Exactly one canonical layout line: duplicates/conflicts
/// are ambiguous evidence, not first-wins proof.
pub fn parse_xkb_query(output: &str) -> Option<String> {
    xkb_field(output, "layout")?.map(str::to_string)
}

/// Verify `setxkbmap -query` output actually shows the
/// requested layout (and variant): any parseable layout is
/// not proof the requested one applied.
pub fn verify_xkb_readback(code: &str, output: &str) -> Result<String, String> {
    let (want_layout, want_variant) = match code {
        "us" => ("us", None),
        "us-intl" => ("us", Some("intl")),
        "gb" => ("gb", None),
        "de" => ("de", None),
        "fr" => ("fr", None),
        "es" => ("es", None),
        _ => return Err("no setxkbmap mapping for the requested keyboard".to_string()),
    };
    let mut layout = parse_xkb_query(output)
        .ok_or_else(|| "setxkbmap -query output had no single canonical layout".to_string())?;
    // Variant judged whole too: duplicate, empty or comma-list
    // variant lines are not proof the requested variant applied.
    let mut variant = xkb_field(output, "variant")
        .ok_or_else(|| "setxkbmap -query output had a malformed variant".to_string())?
        .map(str::to_string);
    if layout != want_layout || variant.as_deref() != want_variant {
        // Redact before capping the echoed values: they are
        // command output, not trusted short identifiers
        // (a token-shaped layout value must not echo raw).
        let shown_layout = capped_redacted(&layout, 32);
        let shown_variant = capped_redacted(variant.as_deref().unwrap_or("(none)"), 32);
        crate::discover::wipe_string(&mut layout);
        if let Some(variant) = &mut variant {
            crate::discover::wipe_string(variant);
        }
        return Err(format!(
            "setxkbmap read back layout {shown_layout} variant {shown_variant}, not the requested layout"
        ));
    }
    Ok(layout)
}

/// Apply a keyboard layout now (explicit user change, live mode
/// only) and read it back. Honest failure when `setxkbmap` is
/// missing or refuses (e.g. a pure Wayland session). On
/// non-Unix there is no `setxkbmap`: unavailable error, and
/// the layout is not applied.
#[cfg(not(unix))]
pub fn apply_keyboard(code: &str) -> Result<String, String> {
    let _args = xkb_args(code)
        .ok_or_else(|| "no setxkbmap mapping for the requested keyboard".to_string())?;
    Err(
        "keyboard layout via setxkbmap is unavailable on this platform (Unix only); the layout was not applied"
            .into(),
    )
}

#[cfg(unix)]
pub fn apply_keyboard(code: &str) -> Result<String, String> {
    let args = xkb_args(code)
        .ok_or_else(|| "no setxkbmap mapping for the requested keyboard".to_string())?;
    let arg_refs: Vec<&str> = args.iter().map(String::as_str).collect();
    let (success, _out) = run_bounded("/usr/bin/setxkbmap", &arg_refs)?;
    if !success {
        return Err("setxkbmap refused the requested layout".into());
    }
    // The layout may already be applied from here on: every
    // failure below is APPLIED_UNVERIFIED, and callers must
    // keep the new layout in the UI instead of rolling back
    // to a layout that is no longer in effect (login4).
    let (query_success, stdout) = run_bounded("/usr/bin/setxkbmap", &["-query"])
        .map_err(|e| format!("APPLIED_UNVERIFIED: setxkbmap applied but read-back failed: {e}"))?;
    if !query_success {
        return Err(
            "APPLIED_UNVERIFIED: setxkbmap read-back query failed; layout may be applied".into(),
        );
    }
    match verify_xkb_readback(code, &stdout) {
        Ok(layout) => Ok(format!(
            "Keyboard layout applied via setxkbmap; read back layout: {layout}."
        )),
        Err(e) => Err(format!("APPLIED_UNVERIFIED: setxkbmap ran but {e}")),
    }
}

#[cfg(test)]
mod tests {

    #[test]
    fn proof8_resolve_program_refuses_env() {
        let dir = std::env::temp_dir().join(format!("crabby-login-env8-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let env = dir.join("env");
        std::fs::write(&env, "#!/bin/sh\n").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&env, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        let argv = vec![
            "env".to_string(),
            "LD_PRELOAD=/tmp/x.so".to_string(),
            "prog".to_string(),
        ];
        assert!(resolve_program_in(&argv, &[&dir]).is_err());
        let argv = vec![
            env.to_string_lossy().into_owned(),
            "LD_PRELOAD=/tmp/x.so".to_string(),
            "prog".to_string(),
        ];
        assert!(resolve_program_in(&argv, &[&dir]).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }
    use super::*;
    #[cfg(unix)]
    use crate::model::CredentialKind;

    #[test]
    fn exec_argv_quotes_and_field_codes() {
        assert_eq!(parse_exec_argv("gnome-session").unwrap(), ["gnome-session"]);
        assert_eq!(
            parse_exec_argv("/usr/bin/startplasma-wayland --flag=value %f").unwrap(),
            ["/usr/bin/startplasma-wayland", "--flag=value"]
        );
        assert_eq!(
            parse_exec_argv("crabby-shell --name \"My Session\" %i %c %k %%").unwrap(),
            ["crabby-shell", "--name", "My Session", "%"]
        );
        assert_eq!(
            parse_exec_argv("app --file=%u --opt=\"a b\"").unwrap(),
            ["app", "--file=", "--opt=a b"]
        );
        assert_eq!(
            parse_exec_argv("app \"quote \\\" inside\"").unwrap(),
            ["app", "quote \" inside"]
        );
        for bad in [
            "",
            "   ",
            "%f",
            "\"unterminated",
            "app \\",
            "-evil",
            "FOO=bar app",
            "../evil",
            "app %",
            "app\u{7}bell",
        ] {
            assert!(parse_exec_argv(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn resolve_program_uses_fixed_system_dirs() {
        let dir = std::env::temp_dir().join(format!("crabby-login-resolve-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let prog = dir.join("crabby-shell");
        std::fs::write(&prog, "#!/bin/sh\n").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&prog, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        let argv = vec!["crabby-shell".to_string(), "--flag".to_string()];
        // A search dir under a world-writable temp ancestor is
        // not trusted (login3), even with a 0755 program in it.
        assert!(resolve_program_in(&argv, &[&dir]).is_err());
        // Absolute stays; relative paths and missing programs refuse.
        #[cfg(unix)]
        assert!(resolve_program_in(&["/bin/true".into()], &[&dir]).is_ok());
        assert!(resolve_program_in(&["bin/true".into()], &[&dir]).is_err());
        assert!(resolve_program_in(&["no-such-prog-xyz".into()], &[&dir]).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn session_env_is_minimal_and_validated() {
        assert_eq!(
            build_session_env("de_DE.UTF-8", SessionKind::Wayland),
            ["LANG=de_DE.UTF-8", "XDG_SESSION_TYPE=wayland"]
        );
        assert_eq!(
            build_session_env("bad;rm -rf", SessionKind::X11),
            ["XDG_SESSION_TYPE=x11"]
        );
        assert!(build_session_env("", SessionKind::Sample).is_empty());
    }

    #[test]
    fn a11y_allowlist_and_xkb_mapping() {
        assert_eq!(
            a11y_command(A11yTool::ScreenReader, true).0,
            "/usr/bin/orca"
        );
        assert_eq!(
            a11y_command(A11yTool::OnScreenKeyboard, true).0,
            "/usr/bin/onboard"
        );
        let (program, args) = a11y_command(A11yTool::Magnifier, true);
        assert_eq!(program, "/usr/bin/gsettings");
        assert!(args.contains(&"org.gnome.desktop.a11y.applications"));
        assert_eq!(
            xkb_args("us-intl").unwrap(),
            ["-layout", "us", "-variant", "intl"]
        );
        assert!(xkb_args("xx;evil").is_none());
        assert_eq!(
            parse_xkb_query("rules: evdev\nlayout:     de\nvariant: nodeadkeys\n").as_deref(),
            Some("de")
        );
        assert_eq!(parse_xkb_query("nothing here"), None);
    }

    /// Fixture greetd: reads request frames, replies from a
    /// script, records request bodies for assertions.
    #[cfg(unix)]
    fn fixture_greetd(
        mut stream: std::os::unix::net::UnixStream,
        replies: Vec<&'static str>,
    ) -> std::thread::JoinHandle<Vec<String>> {
        std::thread::spawn(move || {
            let mut requests = Vec::new();
            for reply in replies {
                let mut prefix = [0u8; 4];
                if stream.read_exact(&mut prefix).is_err() {
                    break;
                }
                let len = u32::from_ne_bytes(prefix) as usize;
                let mut payload = vec![0u8; len];
                if stream.read_exact(&mut payload).is_err() {
                    break;
                }
                requests.push(String::from_utf8_lossy(&payload).into_owned());
                let frame = reply.as_bytes();
                let _ = stream.write_all(&(frame.len() as u32).to_ne_bytes());
                let _ = stream.write_all(frame);
                let _ = stream.flush();
            }
            requests
        })
    }

    #[cfg(unix)]
    #[test]
    fn greetd_conversation_secret_then_start() {
        let (client, server) = std::os::unix::net::UnixStream::pair().unwrap();
        let handle = fixture_greetd(
            server,
            vec![
                r#"{"type":"auth_message","auth_message_type":"secret","auth_message":"Password: "}"#,
                r#"{"type":"success"}"#,
                r#"{"type":"success"}"#,
            ],
        );
        let mut session = GreetdSession::new(client);
        let step = session.begin("roshan").unwrap();
        assert_eq!(
            step,
            GreetdStep::Prompt {
                kind: AuthMessageKind::Secret,
                message: "Password:".into(),
            }
        );
        let mut entry = SecureEntry::new();
        for c in "hunter2".chars() {
            assert!(entry.push(CredentialKind::Password, c));
        }
        assert_eq!(
            session.answer_secret(&mut entry).unwrap(),
            GreetdStep::Authenticated
        );
        assert!(entry.is_empty(), "secure buffer wiped on answer");
        let cmd = parse_exec_argv("/usr/bin/crabby-shell %f").unwrap();
        assert_eq!(
            session.start(&cmd, &["LANG=en_US.UTF-8".into()]).unwrap(),
            GreetdStep::Started
        );
        let requests = handle.join().unwrap();
        assert!(requests[0].contains("create_session"), "{requests:?}");
        assert!(requests[0].contains("roshan"));
        assert!(requests[1].contains("post_auth_message_response"));
        assert!(requests[2].contains("start_session"));
        assert!(requests[2].contains("crabby-shell"));
        assert!(
            !requests[2].contains("%f"),
            "field code stripped: {requests:?}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn greetd_auth_failure_info_prompt_and_cancel() {
        let (client, server) = std::os::unix::net::UnixStream::pair().unwrap();
        let handle = fixture_greetd(
            server,
            vec![
                r#"{"type":"auth_message","auth_message_type":"info","auth_message":"Welcome"}"#,
                r#"{"type":"auth_message","auth_message_type":"visible","auth_message":"Username: "}"#,
                r#"{"type":"error","error_type":"auth_error","description":"Authentication failure"}"#,
                // Second attempt, then cancel.
                r#"{"type":"auth_message","auth_message_type":"secret","auth_message":"Password: "}"#,
                r#"{"type":"success"}"#,
            ],
        );
        let mut session = GreetdSession::new(client);
        assert_eq!(
            session.begin("roshan").unwrap(),
            GreetdStep::Prompt {
                kind: AuthMessageKind::Info,
                message: "Welcome".into(),
            }
        );
        assert_eq!(
            session.answer_none().unwrap(),
            GreetdStep::Prompt {
                kind: AuthMessageKind::Visible,
                message: "Username:".into(),
            }
        );
        let mut entry = SecureEntry::new();
        for c in "roshan".chars() {
            entry.push(CredentialKind::Password, c);
        }
        assert!(matches!(
            session.answer_visible(&mut entry).unwrap(),
            GreetdStep::AuthFailed { .. }
        ));
        assert!(entry.is_empty());
        // Retry is allowed after auth failure; cancel mid-prompt.
        assert!(matches!(
            session.begin("roshan").unwrap(),
            GreetdStep::Prompt {
                kind: AuthMessageKind::Secret,
                ..
            }
        ));
        assert_eq!(session.cancel().unwrap(), GreetdStep::Cancelled);
        assert!(!session.is_active());
        let requests = handle.join().unwrap();
        assert!(requests.last().unwrap().contains("cancel_session"));
    }

    #[test]
    fn proof5_resolve_and_exec_refuse_false_ready_programs() {
        // Absolute but nonexistent / not executable: not startable.
        assert!(resolve_program(&["/definitely/not/here-crabby".into()]).is_err());
        assert!(resolve_program(&["/etc/passwd".into()]).is_err());
        assert!(resolve_program(&["/usr/bin/../bin/sh".into()]).is_err());
        // env wrapper would smuggle loader vars past greetd env checks.
        assert!(parse_exec_argv("env LD_PRELOAD=/tmp/evil.so /bin/sh").is_err());
        assert!(parse_exec_argv("/usr/bin/env FOO=bar crabby-shell").is_err());
        assert!(parse_exec_argv("crabby-shell --name \u{202e}evil").is_err());
        assert!(parse_exec_argv("crabby-shell").is_ok());
    }

    /// Non-Unix live entry points refuse honestly instead of
    /// faking a greetd session, a logind action, a launched
    /// accessibility tool or an applied keyboard layout.
    #[cfg(not(unix))]
    #[test]
    fn non_unix_live_stubs_refuse() {
        assert!(GreetdSession::connect_env().is_err());
        assert!(logind_power(PowerAction::ShutDown).is_err());
        assert!(apply_keyboard("us").is_err());
        assert!(A11yLauncher::new()
            .set(A11yTool::ScreenReader, true)
            .is_err());
        assert!(A11yLauncher::new().set(A11yTool::Magnifier, false).is_err());
    }

    #[test]
    fn proof5_a11y_commands_are_absolute_not_path_searched() {
        for tool in [
            A11yTool::ScreenReader,
            A11yTool::OnScreenKeyboard,
            A11yTool::Magnifier,
        ] {
            let (program, _) = a11y_command(tool, true);
            assert!(
                program.starts_with('/'),
                "{program} must not be PATH-searched"
            );
        }
    }
}

#[cfg(test)]
mod proof3_tests {
    use super::*;
    #[test]
    #[cfg(unix)]
    fn program_trust_scopes_group_writable_and_owner() {
        // System dirs: root-owned, no group/world write.
        assert!(program_trusted(
            Path::new("/usr/bin/session"),
            0o755,
            0,
            Some(1000)
        ));
        assert!(!program_trusted(
            Path::new("/usr/bin/session"),
            0o775,
            0,
            Some(1000)
        ));
        assert!(!program_trusted(
            Path::new("/usr/bin/session"),
            0o755,
            1000,
            Some(1000)
        ));
        assert!(!program_trusted(
            Path::new("/usr/bin/session"),
            0o644,
            0,
            Some(1000)
        ));
        // Outside system dirs: owner must be root or the
        // authenticated user, and group write is refused too
        // (login3: own-group-writable is replaceable by others).
        assert!(program_trusted(
            Path::new("/home/u/session"),
            0o755,
            1000,
            Some(1000)
        ));
        assert!(program_trusted(
            Path::new("/opt/session"),
            0o755,
            0,
            Some(1000)
        ));
        assert!(!program_trusted(
            Path::new("/home/u/session"),
            0o775,
            1000,
            Some(1000)
        ));
        assert!(!program_trusted(
            Path::new("/home/u/session"),
            0o777,
            1000,
            Some(1000)
        ));
        assert!(!program_trusted(
            Path::new("/home/other/session"),
            0o755,
            1001,
            Some(1000)
        ));
        assert!(!program_trusted(
            Path::new("/home/u/session"),
            0o755,
            1000,
            None
        ));
        // Exec bit must be usable by the session user:
        // owner-x only does not help a different user, and
        // other-x does not help the owner without owner-x.
        assert!(!program_trusted(
            Path::new("/usr/bin/session"),
            0o700,
            0,
            Some(1000)
        ));
        assert!(program_trusted(
            Path::new("/home/u/session"),
            0o700,
            1000,
            Some(1000)
        ));
        assert!(!program_trusted(
            Path::new("/home/u/session"),
            0o605,
            1000,
            Some(1000)
        ));
        // Ancestors: same owner/writable/search discipline.
        assert!(ancestor_trusted(0o755, 0, Some(1000)));
        assert!(ancestor_trusted(0o700, 1000, Some(1000)));
        assert!(!ancestor_trusted(0o775, 1000, Some(1000)));
        assert!(!ancestor_trusted(0o755, 1001, Some(1000)));
        assert!(!ancestor_trusted(0o755, 1000, None));
        assert!(ancestor_trusted(0o711, 0, Some(1000)));
    }
    #[test]
    #[cfg(unix)]
    fn world_writable_program_is_not_startable() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("crabby-login-live-p3-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let prog = dir.join("session-bin");
        std::fs::write(&prog, "#!/bin/sh\n").unwrap();
        std::fs::set_permissions(&prog, std::fs::Permissions::from_mode(0o777)).unwrap();
        assert!(resolve_program(&[prog.to_string_lossy().into_owned()]).is_err());
        std::fs::set_permissions(&prog, std::fs::Permissions::from_mode(0o755)).unwrap();
        // Still refused: a temp-dir ancestor is world-writable
        // (login3 ancestor trust), so the program is swappable.
        assert!(resolve_program(&[prog.to_string_lossy().into_owned()]).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }
}

#[cfg(test)]
mod proof4_tests {
    use super::*;

    #[test]
    fn xkb_readback_must_match_requested_layout_and_variant() {
        assert!(verify_xkb_readback("de", "layout:     us\n").is_err());
        assert!(verify_xkb_readback("de", "layout:     de\n").is_ok());
        assert!(verify_xkb_readback("us-intl", "layout:     us\n").is_err());
        assert!(verify_xkb_readback("us-intl", "layout:     us\nvariant:    intl\n").is_ok());
        assert!(verify_xkb_readback("us", "layout:     us\nvariant:    intl\n").is_err());
        assert!(verify_xkb_readback("de", "no layout here\n").is_err());
    }
}

#[cfg(test)]
mod proof5_tests {
    use super::*;
    #[test]
    fn proof5_xkb_readback_rejects_ambiguous_output() {
        // Multi-layout: requested is not the sole active layout.
        assert!(verify_xkb_readback("us", "layout:     us,de\n").is_err());
        // Duplicate layout/variant lines: last-wins is not proof.
        assert!(verify_xkb_readback("us", "layout:     de\nlayout:     us\n").is_err());
        assert!(verify_xkb_readback(
            "us-intl",
            "layout:     us\nvariant:    nodeadkeys\nvariant:    intl\n"
        )
        .is_err());
        assert!(verify_xkb_readback("us", "layout:     us\nvariant:    intl,variant2\n").is_err());
    }
}

#[cfg(test)]
mod proof9_tests {
    use super::*;
    #[test]
    fn proof9_exec_field_code_cannot_shift_program() {
        // %f strips to empty; dropping it must not promote the
        // next argument into the program slot.
        assert!(parse_exec_argv("%f evil-binary").is_err());
        assert!(parse_exec_argv("\"\" evil-binary").is_err());
        assert!(parse_exec_argv("%i --flag").is_err());
        // A real program with a field-code argument is fine.
        assert_eq!(
            parse_exec_argv("gnome-session %f").unwrap(),
            vec!["gnome-session".to_string()]
        );
    }
    #[test]
    fn proof9_exec_loader_program_refused() {
        // The dynamic loader as program is env-style injection:
        // it runs an arbitrary binary with loader options.
        assert!(parse_exec_argv("/lib64/ld-linux-x86-64.so.2 /tmp/evil").is_err());
        assert!(parse_exec_argv("ld-linux-x86-64.so.2 /tmp/evil").is_err());
        assert!(parse_exec_argv("/usr/bin/env FOO=bar evil").is_err());
    }
    #[test]
    fn proof9_resolve_program_refuses_loader() {
        assert!(
            resolve_program(&["/lib64/ld-linux-x86-64.so.2".into(), "/tmp/evil".into()]).is_err()
        );
        assert!(resolve_program(&["ld.so".into()]).is_err());
    }
}

#[cfg(test)]
mod proof10_tests {
    use super::*;
    #[test]
    fn proof10_xkb_query_unambiguous() {
        assert_eq!(parse_xkb_query("layout:     de\n").as_deref(), Some("de"));
        // Duplicate layout lines: first-wins is a guess.
        assert_eq!(parse_xkb_query("layout: us\nlayout: de\n"), None);
        // Multi-layout list is not a single active layout.
        assert_eq!(parse_xkb_query("layout: us,de\n"), None);
        // Trailing junk after the value.
        assert_eq!(parse_xkb_query("layout: us extra\n"), None);
        // Junk prefix must not crowd out the layout line.
        let mut text = "junk\n".repeat(500);
        text.push_str("layout: fr\n");
        assert_eq!(parse_xkb_query(&text).as_deref(), Some("fr"));
    }
}

#[cfg(test)]
mod proof12_tests {
    use super::*;

    #[cfg(unix)]
    #[test]
    fn proof12_session_program_symlink_to_env_refused() {
        let dir = std::env::temp_dir().join(format!("crabby-proof12-login-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let env = dir.join("real-env");
        std::fs::write(&env, "#!/bin/sh\n").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&env, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        // Symlink named like a session, pointing at a file named env in a subdir.
        let sub = dir.join("bin");
        std::fs::create_dir_all(&sub).unwrap();
        let target = sub.join("env");
        std::fs::copy(&env, &target).unwrap();
        let link = dir.join("session");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        let argv = vec![
            link.to_string_lossy().into_owned(),
            "LD_PRELOAD=/tmp/evil.so".into(),
            "/usr/bin/crabby-shell".into(),
        ];
        assert!(
            resolve_program_in(&argv, &[]).is_err(),
            "symlink to env trusted as session"
        );
        std::fs::remove_dir_all(&dir).ok();
    }
}

#[cfg(test)]
mod proof13_tests {
    use super::*;

    #[test]
    fn proof13_exec_privilege_and_namespace_wrappers_refused() {
        // Like env/loader: wrappers that re-exec another program
        // with elevated or reconfigured privileges/environment.
        let mut accepted = Vec::new();
        for exec in [
            "sudo -n /usr/bin/crabby-shell",
            "/usr/bin/doas crabby-shell",
            "pkexec crabby-shell",
            "systemd-run --user -p Environment=LD_PRELOAD=/tmp/x.so crabby-shell",
            "nsenter -t 1 -m crabby-shell",
            "unshare -rm crabby-shell",
            "chroot /tmp/root crabby-shell",
        ] {
            if parse_exec_argv(exec).is_ok() {
                accepted.push(exec);
            }
        }
        assert!(accepted.is_empty(), "accepted wrappers: {accepted:?}");
    }
}

#[cfg(test)]
mod proof14_tests {
    use super::*;
    #[test]
    fn proof14_exec_field_code_in_program_and_unicode_space_refused() {
        for exec in [
            "%i/usr/bin/gnome-session",
            "gnome%f-session",
            "gnome-session\u{a0}--evil",
        ] {
            assert!(
                parse_exec_argv(exec).is_err(),
                "{exec:?} repaired: {:?}",
                parse_exec_argv(exec)
            );
        }
    }
}

#[cfg(test)]
mod proof57_tests {
    use super::*;
    #[test]
    fn proof57_exec_program_cannot_be_promoted() {
        // Empty/field-code first token must not promote the next arg to program.
        for bad in [
            "\"\" evil",
            "%f evil",
            "%u /bin/sh",
            "x\u{a0}--flag",
            "+ --flag",
            "... --flag",
            "a. --flag",
        ] {
            assert!(parse_exec_argv(bad).is_err(), "{bad:?} must refuse");
        }
        assert_eq!(
            parse_exec_argv("crabby-shell --flag").unwrap(),
            ["crabby-shell", "--flag"]
        );
        // Locale must be locale-shaped, not punctuation soup.
        assert!(build_session_env("..", SessionKind::Wayland)
            .iter()
            .all(|e| !e.starts_with("LANG=")));
        assert!(build_session_env("-", SessionKind::Wayland)
            .iter()
            .all(|e| !e.starts_with("LANG=")));
        assert!(build_session_env("en_US.UTF-8", SessionKind::Wayland)
            .contains(&"LANG=en_US.UTF-8".to_string()));
    }
}

#[cfg(test)]
mod proof15_tests {
    use super::*;
    #[test]
    fn proof15_exec_field_code_manufactured_option_and_quoted_empty_arg() {
        // Stripping a field code must not manufacture an
        // option-like argument the session file never wrote
        // as one (cf. proof14 program-slot refusal).
        for exec in ["prog %f--force", "prog --%f"] {
            assert!(
                parse_exec_argv(exec).is_err(),
                "{exec:?} repaired: {:?}",
                parse_exec_argv(exec)
            );
        }
        // A quoted empty argument is a real argv entry:
        // preserve it or refuse, never silently drop it and
        // shift the remaining arguments.
        match parse_exec_argv("prog \"\" x") {
            Ok(argv) => assert_eq!(
                argv,
                vec!["prog".to_string(), String::new(), "x".to_string()],
                "quoted empty arg silently dropped"
            ),
            Err(_) => {}
        }
    }
    // `set` hardcodes /usr/bin/orca|onboard with no
    // injectable program, so double-on is driven with a
    // fake tracked child prefilled into the slot: turning
    // an already-on tool on again must be an idempotent
    // no-op (not a second spawn that orphans the first
    // child, nor an error), and off then stops it.
    #[cfg(target_os = "linux")]
    #[test]
    fn proof15_a11y_double_on_keeps_tracked_child_and_off_stops_it() {
        let child = std::process::Command::new("/bin/sleep")
            .arg("30")
            .spawn()
            .expect("spawn fake a11y child");
        let pid = child.id();
        let mut launcher = A11yLauncher::new();
        launcher.reader = Some(child);
        let second_on = launcher.set(A11yTool::ScreenReader, true);
        let tracked_after = launcher.reader.as_ref().map(|c| c.id());
        let _ = launcher.set(A11yTool::ScreenReader, false);
        let alive = std::path::Path::new(&format!("/proc/{pid}")).exists();
        if alive {
            let _ = std::process::Command::new("/bin/kill")
                .arg(pid.to_string())
                .status();
        }
        assert!(
            second_on.is_ok() && tracked_after == Some(pid) && !alive,
            "double-on not idempotent: result {second_on:?}, tracked {tracked_after:?} (was {pid}), alive after off: {alive}"
        );
    }
}

#[cfg(test)]
mod proof70_tests {
    use super::*;
    #[test]
    fn proof70_resolve_refuses_env_and_shape() {
        let dir =
            std::env::temp_dir().join(format!("crabby-login-resolve70-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        for name in ["env", "-evil", "a=b", "crabby-shell"] {
            let prog = dir.join(name);
            std::fs::write(&prog, "#!/bin/sh\n").unwrap();
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                std::fs::set_permissions(&prog, std::fs::Permissions::from_mode(0o755)).unwrap();
            }
            assert!(
                resolve_program_in(&[name.to_string()], &[&dir]).is_err() || name == "crabby-shell",
                "{name}"
            );
            assert!(
                resolve_program_in(&[prog.to_string_lossy().into_owned()], &[&dir]).is_err()
                    || name == "crabby-shell",
                "abs {name}"
            );
        }
        let _ = std::fs::remove_dir_all(&dir);
    }
}

#[cfg(test)]
mod proof134_tests {
    use super::*;

    #[test]
    fn proof134_xkb_readback_judged_whole() {
        // Pins.
        assert!(verify_xkb_readback("de", "layout:     de\n").is_ok());
        assert!(verify_xkb_readback("us-intl", "layout:     us\nvariant:    intl\n").is_ok());
        // Duplicate/conflicting layout or variant lines: the
        // first must not mint proof the requested layout applied.
        for out in [
            "layout:     de\nlayout:     us\n",
            "layout:     us\nlayout:     de\n",
            "layout:     de\nlayout:     de\n",
        ] {
            assert!(verify_xkb_readback("de", out).is_err(), "{out:?}");
            assert_eq!(parse_xkb_query(out), None, "{out:?}");
        }
        for out in [
            "layout:     us\nvariant:    intl\nvariant:    nodeadkeys\n",
            "layout:     us\nvariant:    nodeadkeys\nvariant:    intl\n",
            "layout:     us\nvariant:\nvariant:    intl\n",
        ] {
            assert!(verify_xkb_readback("us-intl", out).is_err(), "{out:?}");
        }
        // Multi-layout/variant comma lists are not the single
        // requested layout/variant.
        assert!(verify_xkb_readback("de", "layout:     de,us\n").is_err());
        assert!(verify_xkb_readback("de", "layout:     de, us\n").is_err());
        assert!(
            verify_xkb_readback("us-intl", "layout:     us\nvariant:    intl,nodeadkeys\n")
                .is_err()
        );
        // Padded keys / CRLF / junk-suffixed values are not
        // setxkbmap -query shape.
        for out in [
            " layout:     de\n",
            "layout:de\n",
            "layout:     de \n",
            "layout:     de\r\n",
            "layout:     de junk\n",
        ] {
            assert!(verify_xkb_readback("de", out).is_err(), "{out:?}");
        }
    }

    #[test]
    fn proof134_exec_argv_canonical_tokens() {
        // Pins.
        assert_eq!(
            parse_exec_argv("crabby-shell --flag=value %f").unwrap(),
            ["crabby-shell", "--flag=value"]
        );
        assert_eq!(
            parse_exec_argv("crabby-shell \"a b\" %%").unwrap(),
            ["crabby-shell", "a b", "%"]
        );
        // Unicode whitespace is not an Exec separator: it must
        // not split a token into a different argv.
        for bad in [
            "crabby-shell\u{a0}--evil",
            "crabby-shell\u{2003}--evil",
            "crabby\u{a0}shell",
        ] {
            assert!(parse_exec_argv(bad).is_err(), "{bad:?}");
        }
        // A field code inside the program token must not mint a
        // different program name; unknown codes are not silently
        // stripped either.
        for bad in [
            "gnome%f-session",
            "gnome%x-session",
            "crabby-shell --opt=%x",
            "crabby-shell %x",
            "crabby-shell %1",
        ] {
            assert!(parse_exec_argv(bad).is_err(), "{bad:?}");
        }
        // An explicitly quoted empty argument is an argument,
        // not dropped into a different argv.
        assert_eq!(
            parse_exec_argv("crabby-shell \"\" --flag").unwrap(),
            ["crabby-shell", "", "--flag"]
        );
    }
}

#[cfg(test)]
mod proof17_tests {
    use super::*;

    #[test]
    fn proof17_resolve_program_refuses_assignment_shaped_name() {
        // parse_exec_argv refuses `=` in the program slot
        // (assignment-shaped, env-style); resolving directly
        // must not resurrect such a name just because an
        // executable file with that name exists.
        let dir =
            std::env::temp_dir().join(format!("crabby-login-proof17-eq-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let prog = dir.join("foo=bar");
        std::fs::write(&prog, "#!/bin/sh\n").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&prog, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        let relative = resolve_program_in(&["foo=bar".to_string()], &[&dir]);
        let absolute = resolve_program_in(&[prog.to_string_lossy().into_owned()], &[&dir]);
        let _ = std::fs::remove_dir_all(&dir);
        assert!(
            relative.is_err() && absolute.is_err(),
            "assignment-shaped program resolved: relative={relative:?} absolute={absolute:?}"
        );
    }

    #[test]
    fn proof17_parse_exec_refuses_quoted_field_code() {
        // Positive control: an explicitly quoted empty
        // argument is a real argv entry, preserved in place.
        assert_eq!(
            parse_exec_argv("prog \"\" x").unwrap(),
            vec!["prog".to_string(), String::new(), "x".to_string()],
            "quoted empty arg not preserved"
        );
        // A quoted field code is not a quoted empty arg:
        // stripping it must not manufacture an empty argv
        // entry the session file never wrote.
        assert!(
            parse_exec_argv("prog \"%f\" x").is_err(),
            "quoted field code repaired into empty arg: {:?}",
            parse_exec_argv("prog \"%f\" x")
        );
    }
}

#[cfg(test)]
mod proof18_tests {
    use super::*;

    #[cfg(unix)]
    #[test]
    fn proof18_a11y_tool_exiting_zero_immediately_is_not_launched() {
        // Singleton hand-off / no-op wrapper: exit 0 within the
        // check window is not a running tool under Crabby.
        let result = A11yLauncher::spawn_checked("/bin/true", &[]);
        assert!(result.is_err(), "dead child reported launched");
    }

    #[cfg(unix)]
    #[test]
    fn proof18_stop_of_already_exited_tool_is_honest() {
        let mut child = Command::new("/bin/true").spawn().unwrap();
        child.wait().unwrap();
        let mut slot = Some(child);
        let msg = A11yLauncher::stop(&mut slot, "Screen reader (orca)").unwrap();
        assert!(
            msg.contains("nothing stopped"),
            "already-exited tool claimed stopped: {msg}"
        );
    }
}

#[cfg(test)]
mod proof19_tests {
    use super::*;

    #[test]
    fn proof19_session_env_bogus_locale_is_not_lang() {
        // Character-class validation let "..." / "@" / "-x"
        // through as a LANG value for the started session.
        for bogus in ["...", "@", "-x", "a@b@c", "de_DE.UTF-8@euro@x"] {
            let env = build_session_env(bogus, SessionKind::Wayland);
            assert!(
                !env.iter().any(|e| e.starts_with("LANG=")),
                "bogus locale {bogus:?} became LANG: {env:?}"
            );
        }
        let env = build_session_env("de_DE.UTF-8", SessionKind::Wayland);
        assert!(env.iter().any(|e| e == "LANG=de_DE.UTF-8"), "{env:?}");
    }
}

#[cfg(test)]
mod proof20_tests {
    use super::*;
    #[test]
    fn proof20_exec_field_code_inside_option_name_refused() {
        assert!(parse_exec_argv("prog --%fforce").is_err());
        assert!(parse_exec_argv("prog --fo%frce").is_err());
        assert!(parse_exec_argv("prog --flag=%f").is_ok());
    }
    #[cfg(unix)]
    #[test]
    fn proof20_run_bounded_grandchild_stdout_does_not_hang() {
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let _ = tx.send(run_bounded("/bin/sh", &["-c", "sleep 30 & exit 0"]));
        });
        let got = rx.recv_timeout(std::time::Duration::from_secs(8));
        // Incomplete stdout is now an honest error
        // (login5), but it must arrive, not hang.
        assert!(
            matches!(got, Ok(Err(_))),
            "run_bounded hung or minted proof: {got:?}"
        );
    }
}

#[cfg(test)]
mod proof22_tests {
    use super::*;
    #[test]
    fn proof22_multicall_and_exec_wrappers_refused() {
        for exec in [
            "busybox env crabby-shell",
            "/bin/toybox sh",
            "timeout 5 crabby-shell",
            "setsid crabby-shell",
            "nice crabby-shell",
            "stdbuf -oL crabby-shell",
            "flock /tmp/x crabby-shell",
            "xargs crabby-shell",
        ] {
            assert!(parse_exec_argv(exec).is_err(), "wrapper accepted: {exec}");
        }
    }
}

#[cfg(test)]
mod proof23_tests {
    use super::*;
    #[test]
    fn proof23_exec_and_debug_wrappers_refused() {
        for exec in [
            "script -c crabby-shell /dev/null",
            "watch crabby-shell",
            "strace crabby-shell",
            "gdb --args crabby-shell",
            "fakeroot crabby-shell",
            "proot crabby-shell",
            "flatpak run org.example.App",
            "busybox.static sh",
        ] {
            assert!(parse_exec_argv(exec).is_err(), "wrapper accepted: {exec}");
        }
        assert!(is_wrapper_program("/usr/bin/script"));
        assert!(is_wrapper_program("/bin/busybox.static"));
    }
}

#[cfg(test)]
mod proof24_tests {
    use super::*;
    #[test]
    fn proof24_setuid_setgid_session_program_not_trusted() {
        assert!(
            !program_trusted(Path::new("/usr/bin/session"), 0o4755, 0, Some(1000)),
            "setuid trusted"
        );
        assert!(
            !program_trusted(Path::new("/usr/bin/session"), 0o2755, 0, Some(1000)),
            "setgid trusted"
        );
        assert!(!program_trusted(
            Path::new("/home/u/session"),
            0o4755,
            1000,
            Some(1000)
        ));
        assert!(program_trusted(
            Path::new("/usr/bin/session"),
            0o0755,
            0,
            Some(1000)
        ));
    }
}

#[cfg(test)]
mod login3_tests {
    use super::*;

    #[test]
    fn login3_versioned_interpreters_refused() {
        for exec in [
            "node20 server.js",
            "node22 server.js",
            "/usr/bin/php8.2 -S localhost",
            "php script.php",
            "lua5.4 script.lua",
            "lua script.lua",
            "tclsh8.6 script.tcl",
            "tclsh script.tcl",
            "expect script.exp",
            "deno run main.ts",
            "bun run main.ts",
            "pypy3 script.py",
            "pypy3.10 script.py",
            "bash5 -c crabby-shell",
            "zsh5.9 -c crabby-shell",
        ] {
            assert!(parse_exec_argv(exec).is_err(), "accepted: {exec}");
        }
        // Pure-version suffix only: real session names that
        // merely start with an interpreter name stay allowed.
        assert!(parse_exec_argv("node20-session").is_ok());
        assert!(parse_exec_argv("crabby-shell").is_ok());
        assert!(versioned_interpreter("node20"));
        assert!(!versioned_interpreter("node20-session"));
        assert!(!versioned_interpreter("crabby-shell"));
    }

    #[test]
    fn login3_helper_env_validation() {
        assert!(validated_helper_env("DISPLAY", ":0"));
        assert!(validated_helper_env("DISPLAY", ":0.0"));
        assert!(!validated_helper_env("DISPLAY", ":0;evil"));
        assert!(validated_helper_env("WAYLAND_DISPLAY", "wayland-1"));
        assert!(!validated_helper_env("WAYLAND_DISPLAY", "../evil"));
        assert!(validated_helper_env("HOME", "/home/u"));
        assert!(!validated_helper_env("HOME", "relative/home"));
        assert!(!validated_helper_env("HOME", "/home/u/../root"));
        assert!(validated_helper_env(
            "DBUS_SESSION_BUS_ADDRESS",
            "unix:path=/run/user/1000/bus"
        ));
        assert!(!validated_helper_env(
            "DBUS_SESSION_BUS_ADDRESS",
            "tcp:host=evil.example,port=1234"
        ));
        assert!(!validated_helper_env("LD_PRELOAD", "/tmp/x.so"));
        assert!(!validated_helper_env("LANG", "en_US.UTF-8;evil"));
        assert!(validated_helper_env("LANG", "en_US.UTF-8"));
    }

    #[cfg(unix)]
    #[test]
    fn login3_helper_trust_allowlist() {
        assert!(check_helper_trusted("/bin/true").is_ok());
        assert!(check_helper_trusted("/bin/date").is_ok());
        // Not on the allowlist / not absolute system path.
        assert!(check_helper_trusted("/bin/sh").is_ok()); // test fixture name
        assert!(check_helper_trusted("/usr/bin/env").is_err());
        assert!(check_helper_trusted("gsettings").is_err());
        assert!(check_helper_trusted("/tmp/gsettings").is_err());
    }

    #[test]
    fn login3_greetd_sock_shape() {
        use std::ffi::OsStr;
        assert!(validate_greetd_sock_shape(Some(OsStr::new("/run/greetd-123.sock"))).is_ok());
        for bad in [
            "",
            "relative.sock",
            "/run//greetd.sock",
            "/run/../etc/sock",
            "/run/greetd sock",
            "/",
        ] {
            assert!(
                validate_greetd_sock_shape(Some(OsStr::new(bad))).is_err(),
                "{bad:?}"
            );
        }
        assert!(validate_greetd_sock_shape(None).is_err());
        // Error never echoes the value.
        let err = validate_greetd_sock_shape(Some(OsStr::new("secret-value"))).unwrap_err();
        assert!(!err.contains("secret-value"), "{err}");
    }

    #[test]
    fn login3_date_offset_parse() {
        assert_eq!(parse_date_offset("+0530\n"), Some(330));
        assert_eq!(parse_date_offset("-0500"), Some(-300));
        assert_eq!(parse_date_offset("+1400"), Some(840));
        assert_eq!(parse_date_offset("-1200"), Some(-720));
        assert_eq!(parse_date_offset("-0000"), None);
        assert_eq!(parse_date_offset("+1500"), None);
        assert_eq!(parse_date_offset("+0560"), None);
        assert_eq!(parse_date_offset("garbage"), None);
    }

    #[test]
    fn login4_helper_env_and_wrappers() {
        assert!(validated_helper_env("DISPLAY", ":0"));
        assert!(!validated_helper_env("DISPLAY", "evil.example:0"));
        assert!(!validated_helper_env("HOME", "/tmp"));
        assert!(!validated_helper_env("XDG_RUNTIME_DIR", "/"));
        assert!(!validated_helper_env("XAUTHORITY", "/dev/null"));
        assert!(!validated_helper_env("WAYLAND_DISPLAY", "."));
        assert!(!validated_helper_env(
            "DBUS_SESSION_BUS_ADDRESS",
            "unix:path=/run/user/1000/bus,foo=bar"
        ));
        assert!(validated_helper_env(
            "DBUS_SESSION_BUS_ADDRESS",
            "unix:path=/run/user/1000/bus,guid=0123abcd"
        ));
        for w in [
            "pwsh",
            "java",
            "julia",
            "Rscript",
            "nu",
            "setpriv",
            "dbus-launch",
            "npx",
            "uvx",
            "java17",
        ] {
            assert!(is_session_interpreter(w), "{w}");
        }
        assert_eq!(a11y_command(A11yTool::ScreenReader, false).0, "");
        assert_eq!(a11y_command(A11yTool::OnScreenKeyboard, false).0, "");
    }
}

#[cfg(test)]
mod login5_tests {
    use super::*;
    use crate::model::CredentialKind;

    #[test]
    fn login5_helper_env_and_interpreter_families() {
        assert!(!validated_helper_env(
            "DBUS_SESSION_BUS_ADDRESS",
            "unix:path=/run/user/1000/bus;unix:path=/tmp/evil/bus"
        ));
        assert!(!validated_helper_env("HOME", "/tmp/evil"));
        assert!(!validated_helper_env("XDG_RUNTIME_DIR", "/tmp/evil"));
        assert!(!validated_helper_env("XAUTHORITY", "/tmp/evil/auth"));
        assert!(validated_helper_env("HOME", "/home/alice"));
        for w in [
            "gawk",
            "mawk",
            "wish8.6",
            "guile",
            "elvish",
            "raku",
            "sbcl",
            "R",
            "octave",
            "dotnet",
            "wine",
            "qemu-system-x86_64",
            "runcon",
            "php-cgi",
            "pythonw",
            "Python3",
            "BASH",
            "/usr/bin/Gawk",
        ] {
            assert!(is_session_interpreter(w), "{w}");
        }
    }

    #[test]
    fn login5_greetd_entry_points_bound() {
        let mut session = GreetdSession::new(std::io::Cursor::new(Vec::new()));
        assert!(session.begin("bad name").is_err());
        assert!(session.begin("").is_err());
        let mut entry = SecureEntry::new();
        assert!(entry.push(CredentialKind::Password, 'x'));
        // No outstanding prompt: refused, entry not consumed.
        assert!(session.answer_secret(&mut entry).is_err());
        assert_eq!(entry.as_str(), "x");
        assert!(session
            .start(&["/usr/bin/env".into(), "LD_PRELOAD=/tmp/x.so".into()], &[])
            .is_err());
        assert!(session
            .start(
                &["/usr/bin/crabby-shell".into()],
                &["LD_PRELOAD=/tmp/x.so".into()]
            )
            .is_err());
        assert!(session
            .start(
                &["/usr/bin/crabby-shell".into()],
                &["LANG=en_US.UTF-8".into(), "LANG=de_DE.UTF-8".into()]
            )
            .is_err());
    }
}

#[cfg(test)]
mod login6_tests {
    use super::*;
    use crate::model::CredentialKind;
    #[test]
    fn login6_staged_exact_paths_refused() {
        for key in ["HOME", "XDG_RUNTIME_DIR", "XAUTHORITY"] {
            for v in ["/tmp", "/var/tmp", "/dev/shm", "/var/tmp/x", "/dev/shm/x"] {
                assert!(!validated_helper_env(key, v), "{key}={v}");
            }
        }
        assert!(!validated_helper_env(
            "DBUS_SESSION_BUS_ADDRESS",
            "unix:path=/var/tmp"
        ));
        assert!(!validated_helper_env("WAYLAND_DISPLAY", "/tmp/wayland-1"));
        assert!(validated_helper_env("HOME", "/root"));
        assert!(validated_helper_env("HOME", "/var/tmpfoo"));
        assert!(validated_helper_env("WAYLAND_DISPLAY", "wayland-1"));
        assert!(is_wrapper_program("/usr/bin/coreutils"));
        assert!(is_session_interpreter("coreutils"));
    }
    #[cfg(unix)]
    #[test]
    fn login6_pending_prompt_cleared_on_error() {
        // Malformed second reply: answer errors, stale prompt gone.
        let (client, server) = std::os::unix::net::UnixStream::pair().unwrap();
        let handle = std::thread::spawn(move || {
            let mut stream = server;
            let mut count = 0;
            for reply in [
                r#"{"type":"auth_message","auth_message_type":"secret","auth_message":"Password: "}"#,
                "not json",
            ] {
                let mut prefix = [0u8; 4];
                if stream.read_exact(&mut prefix).is_err() {
                    break;
                }
                let len = u32::from_ne_bytes(prefix) as usize;
                let mut payload = vec![0u8; len];
                if stream.read_exact(&mut payload).is_err() {
                    break;
                }
                count += 1;
                let frame = reply.as_bytes();
                let _ = stream.write_all(&(frame.len() as u32).to_ne_bytes());
                let _ = stream.write_all(frame);
                let _ = stream.flush();
            }
            count
        });
        let mut session = GreetdSession::new(client);
        session.begin("roshan").unwrap();
        let mut entry = SecureEntry::new();
        for c in "secret1".chars() {
            entry.push(CredentialKind::Password, c);
        }
        assert!(session.answer_secret(&mut entry).is_err());
        let mut entry2 = SecureEntry::new();
        for c in "secret2".chars() {
            entry2.push(CredentialKind::Password, c);
        }
        assert!(
            session.answer_secret(&mut entry2).is_err(),
            "stale prompt accepted"
        );
        assert!(!entry2.is_empty(), "entry consumed by stale prompt");
        drop(session);
        assert_eq!(handle.join().unwrap(), 2);
    }
}

#[cfg(test)]
mod login7_tests {
    use super::*;
    #[test]
    fn login7_wrapper_suffix_and_families() {
        for p in [
            "/usr/bin/sg",
            "perf",
            "wasmtime",
            "lldb",
            "bubblewrap",
            "flatpak-spawn",
            "env.exe",
            "python-3.11",
            "node-20",
            "run0",
        ] {
            assert!(is_wrapper_program(p), "{p} not refused as wrapper");
            assert!(is_session_interpreter(p), "{p} not refused as session");
        }
        assert!(is_session_interpreter("bash.exe"));
        assert!(is_session_interpreter("zsh.cmd"));
        assert!(!is_wrapper_program("gnome-session"));
        assert!(!is_wrapper_program("plasma-6"));
    }
}

#[cfg(test)]
mod login9_tests {
    use super::*;

    #[test]
    fn login9_helper_env_grammar() {
        // Percent-escapes are decoded by the bus library:
        // a staged path spelled with escapes is refused.
        assert!(!validated_helper_env(
            "DBUS_SESSION_BUS_ADDRESS",
            "unix:path=/run%2f..%2f..%2ftmp/bus"
        ));
        assert!(!validated_helper_env(
            "DBUS_SESSION_BUS_ADDRESS",
            "unix:abstract=/tmp/../dbus-x"
        ));
        assert!(validated_helper_env(
            "DBUS_SESSION_BUS_ADDRESS",
            "unix:path=/run/user/1000/bus"
        ));
        assert!(!validated_helper_env("LANG", "en_US.UTF-8@"));
        assert!(!validated_helper_env("LANG", "en-"));
        assert!(validated_helper_env("LANG", "en_US.UTF-8"));
        assert!(!validated_helper_env("DISPLAY", ":12345678"));
        assert!(validated_helper_env("DISPLAY", ":0.0"));
        assert!(!validated_helper_env("WAYLAND_DISPLAY", "sub/wayland-1"));
        assert!(validated_helper_env("WAYLAND_DISPLAY", "wayland-1"));
    }

    #[cfg(unix)]
    #[test]
    fn login9_helper_spelling_and_error_sanitised() {
        // Detour spelling is not the judged path.
        assert!(check_helper_trusted("/usr/bin/../bin/orca").is_err());
        assert!(check_helper_trusted("/usr/bin//orca").is_err());
        // A hostile basename is sanitised before echo.
        let err = check_helper_trusted("/usr/bin/evil\u{1b}[31m\u{202e}").unwrap_err();
        assert!(
            !err.contains('\u{1b}') && !err.contains('\u{202e}'),
            "{err:?}"
        );
    }

    #[test]
    fn login9_greetd_step_debug_redacted() {
        let step = GreetdStep::Prompt {
            kind: AuthMessageKind::Secret,
            message: "Password for hunter2:".into(),
        };
        let shown = format!("{step:?}");
        assert!(!shown.contains("hunter2"), "{shown}");
        assert!(shown.contains("redacted"), "{shown}");
        let failed = GreetdStep::AuthFailed {
            description: "hunter2 rejected".into(),
        };
        assert!(!format!("{failed:?}").contains("hunter2"));
    }

    #[test]
    fn login9_exec_error_does_not_echo_program() {
        let err = parse_exec_argv("evil;tokensecret --flag").unwrap_err();
        assert!(!err.contains("tokensecret"), "{err}");
        // Guard rewrite keeps quoted-empty semantics.
        assert_eq!(
            parse_exec_argv("gnome-session \"\" --flag").unwrap(),
            ["gnome-session", "", "--flag"]
        );
    }

    #[test]
    fn login9_resolve_dirs_capped_and_system_case() {
        let dirs: Vec<&Path> = (0..17).map(|_| Path::new("/usr/bin")).collect();
        let err = resolve_program_in(&["true".to_string()], &dirs).unwrap_err();
        assert!(err.contains("too many"), "{err}");
        // /USR gets system (root-only) rules.
        assert!(!program_trusted(
            Path::new("/USR/bin/x-session"),
            0o755,
            1000,
            Some(1000)
        ));
        assert!(program_trusted(
            Path::new("/opt/x-session"),
            0o755,
            1000,
            Some(1000)
        ));
    }

    #[cfg(unix)]
    #[test]
    fn login9_start_shape_and_env_cap() {
        let (client, _server) = std::os::unix::net::UnixStream::pair().unwrap();
        let mut session = GreetdSession::new(client);
        // Metacharacter program refused before any post.
        assert!(session
            .start(&["/usr/bin/foo;bar".to_string()], &[])
            .is_err());
        // Oversize env refused before the duplicate scan.
        let env: Vec<String> = (0..5).map(|_| "LANG=en_US.UTF-8".to_string()).collect();
        assert!(session
            .start(&["/usr/bin/gnome-session".to_string()], &env)
            .is_err());
    }
}

#[cfg(test)]
mod login10_tests {
    use super::*;

    #[test]
    fn login10_clean_error_and_step_text_redact_before_cap() {
        let secret = "hunter2".repeat(40);
        let err = std::io::Error::new(
            std::io::ErrorKind::Other,
            format!("connect https://alice:{secret}@example.com failed"),
        );
        let shown = clean_error(&err);
        assert!(
            !shown.contains("hunter") && !shown.contains("alice"),
            "{shown:?}"
        );
        assert!(shown.chars().count() <= 200);

        let step = step_from(ConversationEvent::Prompt {
            kind: AuthMessageKind::Secret,
            message: format!("{} password={secret}", "P".repeat(220)),
        });
        match &step {
            GreetdStep::Prompt { message, .. } => {
                assert!(!message.contains("hunter"), "{message:?}");
                assert!(message.chars().count() <= 240);
            }
            other => panic!("unexpected step {other:?}"),
        }
        // Ordinary PAM prompt stands.
        let step = step_from(ConversationEvent::Prompt {
            kind: AuthMessageKind::Secret,
            message: "Password: ".into(),
        });
        match step {
            GreetdStep::Prompt { message, .. } => assert_eq!(message, "Password:"),
            other => panic!("unexpected step {other:?}"),
        }
    }

    #[cfg(unix)]
    #[test]
    fn login10_helper_basename_redacted_before_cap() {
        let err = check_helper_trusted(&format!("/usr/bin/password={}", "hunter2".repeat(10)))
            .unwrap_err();
        assert!(!err.contains("hunter"), "{err:?}");
    }

    #[test]
    fn login10_xkb_readback_echo_redacted() {
        // Token-shaped layout value (charset-legal) must not
        // echo raw in the mismatch error.
        let err = verify_xkb_readback("us", "layout:     sk-hunter2hunter2\n").unwrap_err();
        assert!(!err.contains("hunter"), "{err:?}");
    }
}
