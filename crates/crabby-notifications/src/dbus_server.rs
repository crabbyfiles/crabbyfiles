//! Real freedesktop.org notification server (`org.freedesktop.Notifications`)
//! over Crabby's own pure-Rust D-Bus wire codec (`platform::dbus` /
//! `platform::dbus_client`) — the transport `platform_bridge`
//! used to call a stub.
//!
//! Implemented: `Notify` (actions as flat key/label pairs,
//! `replaces_id`, urgency/category/desktop-entry/transient/resident
//! hints, expire_timeout semantics), `CloseNotification`,
//! `GetCapabilities`, `GetServerInformation`, standard
//! `Introspectable.Introspect` + `Properties.GetAll`, and the two
//! signals clients actually wait on: `ActionInvoked(id, action_key)`
//! and `NotificationClosed(id, reason)` (1 expired, 2 dismissed,
//! 3 closed by call / action, 4 undefined).
//!
//! Honest limits:
//! - Owning the name is opt-in and polite: [`serve`] requests it
//!   with `DO_NOT_QUEUE` and never `REPLACE_EXISTING`, so a running
//!   GNOME/KDE/mako daemon keeps the name and we report that
//!   instead of stealing notifications from the user's desktop.
//! - Icons/image-data hints are accepted and ignored; capabilities
//!   do not advertise `icon-static`/`body-markup`.
//!   `suppress-sound`/`sound-name` hints feed the recorded
//!   per-app sound decision, which the sound engine
//!   (`crate::sound`) plays when one is attached
//!   (`--serve-dbus` attaches it unless `--no-sound`); the
//!   `sound` capability is advertised only then, and only
//!   when an allowlisted player exists on the host.
//! - A suppressed notification (per-app permission) returns id 0;
//!   there is no live notification to close or invoke.
//! - `resident` notifications stay live after a non-default action
//!   (signal only); other actions close into history, per spec.
//! - The GUI binary does not serve yet (its center is separate);
//!   `crabby-notifications --serve-dbus` runs this server headless
//!   so the wire path is exercised end to end. Merging the GUI
//!   center and the server center is the next slice.
//! - Sender identity: `Notify`/`CloseNotification` require the
//!   bus-authenticated unique sender name (`:1.N`, set by the
//!   bus daemon in the header, not claimable in the body).
//!   The creating connection owns its notification: only it
//!   may `replaces_id` or `CloseNotification` that id, so one
//!   bus client cannot close or hijack another's notification
//!   by guessing ids or copying its `app_name`.
//! - App identity for *new* notifications is verified against
//!   the sender connection's credentials: the transport asks
//!   the bus daemon for the sender's PID
//!   (`org.freedesktop.DBus.GetConnectionUnixProcessID`, set by
//!   the daemon from the socket credentials, not claimable in
//!   the body) and reads that process's executable
//!   (`/proc/<pid>/exe` on Linux, start-time checked against
//!   PID reuse). Only when the executable name matches the
//!   claimed `app_name`/`desktop-entry` does the notification
//!   keep the claimed app identity (and with it that app's
//!   permission row). A mismatch, a known proxy/interpreter
//!   executable (`notify-send`, `python3`, portals — the real
//!   app behind them is not knowable from the connection), or
//!   unavailable credentials fail closed: the notification is
//!   still delivered, but under an `unverified-<exe>` app id
//!   with `(unverified)` in the display name, so it neither
//!   inherits the claimed app's privileges (focus allow-list,
//!   banner settings) nor pollutes its permission row, and
//!   the user can block the unverified identity itself.
//!   Honest limits: this is name matching, not authentication
//!   — a same-user process can copy/rename its executable to
//!   match a claim, legitimate variants (`firefox-esr`
//!   claiming `firefox`) and proxy-posted notifications land
//!   as unverified, there is no `.desktop` file / package
//!   ownership check, and on non-Linux Unix there is no
//!   `/proc`, so identity there is always unverified. The
//!   freedesktop spec has no app authentication; this stops
//!   casual impersonation and privilege inheritance, it does
//!   not prove provenance.
//!   Notifications loaded from the shared store have no owner
//!   connection, so bus clients cannot close/replace them.

use crate::model::{sanitize_text, Center, CloseReason, NewNotification};

/// Caps for sender-controlled Notify payloads and server-side
/// queues: a hostile bus client must not grow server memory
/// or flood the event log / signal queue.
pub const MAX_NOTIFY_ACTIONS: usize = 16; // flat key/label strings
/// Hard cap on hint entries scanned per Notify (consumed
/// hints buried past it are rejected whole, never defaulted).
pub const MAX_NOTIFY_HINTS: usize = 4096;
/// Notify flood caps (per rolling minute): per sender
/// connection, and across all senders so rotating fresh
/// connections cannot reset the budget.
pub const MAX_NOTIFY_PER_SENDER_PER_MINUTE: usize = 120;
pub const MAX_NOTIFY_GLOBAL_PER_MINUTE: usize = 600;
pub const MAX_EVENT_LOG: usize = 256;
pub const MAX_PENDING_SIGNALS: usize = 1024;
use crate::platform_bridge::{
    dbus_capabilities, dbus_notify_to_new, DBusNotifyParams, DBUS_INTERFACE, DBUS_OBJECT_PATH,
    SERVER_NAME, SERVER_VENDOR, SERVER_VERSION, SPEC_VERSION,
};
use platform::dbus::{Message, MessageType, Value};
use std::collections::{HashMap, HashSet, VecDeque};

pub const INTROSPECTION_XML: &str = r#"<!DOCTYPE node PUBLIC "-//freedesktop//DTD D-BUS Object Introspection 1.0//EN"
 "http://www.freedesktop.org/standards/dbus/1.0/introspect.dtd">
<node>
  <interface name="org.freedesktop.Notifications">
    <method name="Notify">
      <arg name="app_name" type="s" direction="in"/>
      <arg name="replaces_id" type="u" direction="in"/>
      <arg name="app_icon" type="s" direction="in"/>
      <arg name="summary" type="s" direction="in"/>
      <arg name="body" type="s" direction="in"/>
      <arg name="actions" type="as" direction="in"/>
      <arg name="hints" type="a{sv}" direction="in"/>
      <arg name="expire_timeout" type="i" direction="in"/>
      <arg name="id" type="u" direction="out"/>
    </method>
    <method name="CloseNotification">
      <arg name="id" type="u" direction="in"/>
    </method>
    <method name="GetCapabilities">
      <arg name="capabilities" type="as" direction="out"/>
    </method>
    <method name="GetServerInformation">
      <arg name="name" type="s" direction="out"/>
      <arg name="vendor" type="s" direction="out"/>
      <arg name="version" type="s" direction="out"/>
      <arg name="spec_version" type="s" direction="out"/>
    </method>
    <signal name="NotificationClosed">
      <arg name="id" type="u"/>
      <arg name="reason" type="u"/>
    </signal>
    <signal name="ActionInvoked">
      <arg name="id" type="u"/>
      <arg name="action_key" type="s"/>
    </signal>
  </interface>
  <interface name="org.freedesktop.DBus.Introspectable">
    <method name="Introspect">
      <arg name="xml_data" type="s" direction="out"/>
    </method>
  </interface>
  <interface name="org.freedesktop.DBus.Properties">
    <method name="Get">
      <arg name="interface_name" type="s" direction="in"/>
      <arg name="property_name" type="s" direction="in"/>
      <arg name="value" type="v" direction="out"/>
    </method>
    <method name="GetAll">
      <arg name="interface_name" type="s" direction="in"/>
      <arg name="properties" type="a{sv}" direction="out"/>
    </method>
  </interface>
</node>
"#;

/// A signal the transport must emit, in order.
#[derive(Clone, PartialEq)]
pub struct OutgoingSignal {
    pub member: &'static str,
    pub args: Vec<Value>,
}

/// Redacted: signal args carry sender-chosen action keys,
/// which must not ride into logs via a derived `Debug`.
impl std::fmt::Debug for OutgoingSignal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OutgoingSignal")
            .field("member", &self.member)
            .field("args_len", &self.args.len())
            .finish()
    }
}

/// What to reply to one method call. The transport assigns the
/// outgoing serial; dispatch stays pure and unit-testable.
#[derive(Clone, PartialEq)]
pub enum Reply {
    Return(Vec<Value>),
    Error {
        name: &'static str,
        message: String,
    },
    /// Not a method call for us (signal, stray reply, other path
    /// with no-reply semantics handled by the caller).
    None,
}

/// Redacted: error messages can echo sanitized sender
/// strings (object paths, interface/member names); the
/// error name and message length are enough for logs.
impl std::fmt::Debug for Reply {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Reply::Return(values) => f
                .debug_struct("Reply::Return")
                .field("values_len", &values.len())
                .finish(),
            Reply::Error { name, message } => f
                .debug_struct("Reply::Error")
                .field("name", name)
                .field("message_len", &message.len())
                .finish(),
            Reply::None => write!(f, "Reply::None"),
        }
    }
}

fn invalid_args(message: impl Into<String>) -> Reply {
    Reply::Error {
        name: "org.freedesktop.DBus.Error.InvalidArgs",
        message: message.into(),
    }
}

fn access_denied(message: impl Into<String>) -> Reply {
    Reply::Error {
        name: "org.freedesktop.DBus.Error.AccessDenied",
        message: message.into(),
    }
}

/// A bus-assigned unique connection name (`:1.42`). The bus
/// daemon sets the sender header itself; a well-known name or
/// free-form string there is a forgery attempt (or a direct
/// in-process caller that never went through a bus).
pub fn is_unique_sender_name(name: &str) -> bool {
    if name.len() > 64 {
        return false;
    }
    let Some(rest) = name.strip_prefix(':') else {
        return false;
    };
    let mut parts = rest.split('.');
    let (Some(major), Some(minor), None) = (parts.next(), parts.next(), parts.next()) else {
        return false;
    };
    // Canonical bus spelling only: no leading zeros, and the
    // major component is never 0 (`:01.042` is not a name the
    // bus daemon stamps).
    let canonical = |part: &str| {
        !part.is_empty()
            && part.bytes().all(|b| b.is_ascii_digit())
            && (part.len() == 1 || !part.starts_with('0'))
            // Bus/connection numbers are u32-sized; a longer
            // digit string is not a name the daemon stamps.
            && part.parse::<u32>().is_ok()
    };
    canonical(major) && canonical(minor) && major != "0"
}

fn as_str(v: &Value) -> Option<&str> {
    match v {
        Value::String(s) => Some(s),
        _ => None,
    }
}

/// Bus-daemon-reported credentials for one sender connection:
/// the PID the daemon recorded from the socket credentials
/// (`GetConnectionUnixProcessID`) and, where the OS exposes
/// it, that process's executable path (`/proc/<pid>/exe`).
/// `exe_path: None` means the executable could not be read
/// (process exited, hidepid, non-Linux Unix) — identity is
/// then unverified, never assumed.
#[derive(Clone, PartialEq, Eq)]
pub struct SenderCredentials {
    pub pid: u32,
    pub exe_path: Option<String>,
}

/// Redacted: the executable path commonly embeds the
/// username (`/home/<user>/...`); presence only in logs.
impl std::fmt::Debug for SenderCredentials {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SenderCredentials")
            .field("pid", &self.pid)
            .field("exe_path_present", &self.exe_path.is_some())
            .finish()
    }
}

/// Outcome of checking a claimed app identity against the
/// sender connection's executable.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IdentityVerdict {
    /// Executable name matches the claimed app identity.
    Verified,
    /// Executable is known and is a different app than claimed.
    Mismatch,
    /// No usable credentials, or the executable is a known
    /// proxy/interpreter whose real client is unknowable.
    Unverified,
}

impl IdentityVerdict {
    pub fn label(self) -> &'static str {
        match self {
            IdentityVerdict::Verified => "verified",
            IdentityVerdict::Mismatch => "mismatch",
            IdentityVerdict::Unverified => "unverified",
        }
    }
}

/// Slug of an executable path's file name: `/usr/lib/firefox/firefox`
/// -> `firefox`, `/usr/bin/notify-send` -> `notify-send`.
/// A trailing ` (deleted)` (Linux `/proc/<pid>/exe` for a
/// replaced binary) and a `.exe` suffix are stripped.
///
/// This is the *labelling* slug (unverified app ids, proxy
/// detection): it folds punctuation, so `python3.12` labels as
/// `python3-12`. It is not, by itself, verification -- see
/// [`exe_exact_slug`]. A basename carrying control/format
/// characters or U+FFFD (the scar of a lossy non-UTF-8 decode)
/// yields `None`: `firefox\u{fffd}` must not label, let alone
/// verify, as `firefox`.
/// Strip a trailing `.exe` in any case (`Firefox.EXE`).
fn strip_exe_suffix(base: &str) -> &str {
    // Byte comparison first: slicing at len-4 panics when
    // that offset lands inside a multi-byte character.
    if base.len() >= 4 && base.as_bytes()[base.len() - 4..].eq_ignore_ascii_case(b".exe") {
        &base[..base.len() - 4]
    } else {
        base
    }
}

pub fn exe_slug(exe_path: &str) -> Option<String> {
    // Cap before scanning/allocating: real exe paths are
    // PATH_MAX-bounded, and the sanitize check below would
    // otherwise materialize a copy of a hostile basename.
    if exe_path.len() > 4096 {
        return None;
    }
    let base = exe_path.rsplit('/').next().unwrap_or(exe_path);
    if base.len() > 1024 {
        return None;
    }
    let base = base.strip_suffix(" (deleted)").unwrap_or(base);
    let base = strip_exe_suffix(base);
    if base.trim().is_empty()
        || base.contains('\u{fffd}')
        || sanitize_text(base, base.chars().count(), false) != base
    {
        return None;
    }
    let slug = crate::platform_bridge::slugify_app_id(&crate::platform_bridge::bounded(base, 256));
    if slug == "unknown-app" {
        None
    } else {
        Some(slug)
    }
}

/// The basename an identity claim may verify against: the
/// exact final component of a clean absolute path, lowercased,
/// with only the documented ` (deleted)` / `.exe` suffixes
/// stripped (`Firefox.exe` -> `firefox`). Anything slugifying
/// would fold -- `firefox `, `.firefox`, `firefox!`,
/// `fire_fox` claiming `fire-fox`, `fire--fox`, a basename
/// long enough to truncate, a relative or non-canonical path
/// (`firefox`, `//usr/bin/firefox`, `/usr/./bin/firefox`) --
/// is not an exact basename and cannot verify, however close
/// its slug lands to the claim. Distinct executable names
/// must not become the same verified identity by folding.
fn exe_exact_slug(exe_path: &str) -> Option<String> {
    if exe_path.len() > 4096
        || !exe_path.starts_with('/')
        || exe_path.contains("//")
        || exe_path.ends_with('/')
        || exe_path.split('/').any(|c| c == "." || c == "..")
    {
        return None;
    }
    let base = exe_path.rsplit('/').next()?;
    let base = base.strip_suffix(" (deleted)").unwrap_or(base);
    let base = strip_exe_suffix(base);
    if base.is_empty()
        || base.len() > 128
        || base.starts_with('-')
        || base.ends_with('-')
        || base.contains("--")
        || !base.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
    {
        return None;
    }
    Some(base.to_ascii_lowercase())
}

/// Executables that post on behalf of other apps/scripts, so
/// their name proves nothing about the claimed app. Exact
/// slugs, plus interpreter families matched by prefix
/// (`python3`, `python3-12` after slugifying `python3.12`).
fn is_proxy_exe(slug: &str) -> bool {
    const PROXIES: &[&str] = &[
        "notify-send",
        "gdbus",
        "dbus-send",
        "busctl",
        "xdg-desktop-portal",
        "xdg-desktop-portal-gtk",
        "xdg-desktop-portal-kde",
        "snapd-desktop-integration",
        "sh",
        "bash",
        "zsh",
        "fish",
        "dash",
        "env",
        "flatpak",
        "snap",
        // Launchers/interpreters/runtimes whose name proves
        // nothing about the app behind them.
        "deno",
        "bun",
        "java",
        "javaw",
        "dotnet",
        "mono",
        "wine",
        "wine64",
        "electron",
        "systemd-run",
        "gio",
        "kdialog",
        "zenity",
        "sudo",
        "pkexec",
        "doas",
        "ssh",
        "docker",
        "podman",
        "setsid",
        "nohup",
    ];
    if PROXIES.contains(&slug) {
        return true;
    }
    ["python", "perl", "ruby", "node", "php", "lua", "tclsh"]
        .iter()
        .any(|family| {
            slug == *family
                || slug
                    .strip_prefix(family)
                    .is_some_and(|rest| rest.chars().all(|c| c.is_ascii_digit() || c == '-'))
        })
}

/// Check a claimed identity against sender credentials.
/// Verified only when the executable matches the retained
/// identity: the desktop-entry slug or its last component
/// when a well-formed desktop-entry is present, otherwise
/// both the claimed app id and the `app_name` slug.
/// Suffix/prefix lookalikes do not verify.
fn desktop_slugs(entry: &str) -> Option<(String, String)> {
    let stripped = entry.strip_suffix(".desktop").unwrap_or(entry);
    let well_formed = !stripped.is_empty()
        && stripped.len() <= 255
        && !stripped.ends_with(".desktop")
        && stripped.split('.').all(|segment| {
            !segment.is_empty()
                && !segment.starts_with('-')
                && !segment.ends_with('-')
                && segment
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
        });
    well_formed.then(|| {
        (
            crate::platform_bridge::slugify_app_id(stripped),
            crate::platform_bridge::slugify_app_id(stripped.rsplit('.').next().unwrap_or(stripped)),
        )
    })
}

pub fn classify_sender_identity(
    claimed_app_id: &str,
    claimed_app_name: &str,
    desktop_entry: Option<&str>,
    credentials: Option<&SenderCredentials>,
) -> IdentityVerdict {
    let Some(credentials) = credentials else {
        return IdentityVerdict::Unverified;
    };
    if credentials.pid == 0 {
        return IdentityVerdict::Unverified;
    }
    let Some(exe_path) = credentials.exe_path.as_deref() else {
        return IdentityVerdict::Unverified;
    };
    let Some(loose) = exe_slug(exe_path) else {
        return IdentityVerdict::Unverified;
    };
    // Verification binds to the exact basename; the folded
    // slug only decides proxy-ness below.
    let exe = exe_exact_slug(exe_path);
    // Verification must bind to the identity that will be
    // retained, not to any one of several claims: matching
    // app_name while retaining a desktop-entry app_id let a
    // sender inherit another app's permission row.
    let bound = match (exe.as_deref(), desktop_entry) {
        // A desktop-entry was claimed: verification binds to
        // it or fails. Falling back to app_name when the
        // entry is malformed (`com.bank.app `, `x.desktop
        // .desktop`) would verify an identity the retained
        // desktop-entry app_id never earned. The claimed app
        // id must also be the retained one (full slug, or
        // the exe slug a last-component match retains).
        (Some(exe), Some(entry)) => match desktop_slugs(entry) {
            Some((full, last)) => {
                (exe == full || exe == last) && (claimed_app_id == full || claimed_app_id == exe)
            }
            None => false,
        },
        (Some(exe), None) => {
            exe == claimed_app_id && exe == crate::platform_bridge::slugify_app_id(claimed_app_name)
        }
        (None, _) => false,
    };
    if bound {
        IdentityVerdict::Verified
    } else if is_proxy_exe(&loose) {
        IdentityVerdict::Unverified
    } else {
        IdentityVerdict::Mismatch
    }
}

/// Apply the identity verdict. Verified via a desktop-entry
/// last component (`org.mozilla.firefox`, exe `firefox`)
/// retains the exe slug as app_id, not the full claimed id;
/// a display name that does not match the verified identity
/// is marked `(unverified)` (a proxy exe claiming "Bank"
/// must not display as the bank). Anything else is rewritten
/// to `unverified-<exe>`.
fn apply_sender_identity(
    new: &mut NewNotification,
    desktop_entry: Option<&str>,
    credentials: Option<&SenderCredentials>,
) -> IdentityVerdict {
    let verdict = classify_sender_identity(&new.app_id, &new.app_name, desktop_entry, credentials);
    let exe = credentials
        .and_then(|c| c.exe_path.as_deref())
        .and_then(|path| exe_exact_slug(path).or_else(|| exe_slug(path)))
        .unwrap_or_else(|| "unknown".to_string());
    if verdict == IdentityVerdict::Verified {
        if let Some((full, _last)) = desktop_entry.and_then(desktop_slugs) {
            if exe != full {
                new.app_id = exe.clone();
            }
        }
        let name_slug = crate::platform_bridge::slugify_app_id(&new.app_name);
        let full_slug = desktop_entry.and_then(desktop_slugs).map(|(full, _)| full);
        if name_slug != exe && Some(&name_slug) != full_slug.as_ref() {
            let claimed: String = new.app_name.trim().chars().take(47).collect();
            new.app_name = format!("{claimed} (unverified)");
        }
        return verdict;
    }
    // Truncating a long exe slug to fit would collapse
    // distinct executables sharing the retained prefix onto
    // one unverified permission row; hash the full slug into
    // the tail instead (same FNV-1a + splitmix shape as
    // `slugify_app_id`).
    let app_id = format!("unverified-{exe}");
    new.app_id = if app_id.len() <= 128 {
        app_id
    } else {
        let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
        for b in exe.bytes() {
            hash ^= u64::from(b);
            hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
        }
        hash ^= exe.len() as u64;
        hash = (hash ^ (hash >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        hash = (hash ^ (hash >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        hash ^= hash >> 31;
        format!("{}-{:016x}", &app_id[..111], hash)
    };
    let claimed: String = new.app_name.trim().chars().take(47).collect();
    new.app_name = if claimed.is_empty() {
        "Unknown app (unverified)".to_string()
    } else {
        format!("{claimed} (unverified)")
    };
    verdict
}

/// Upper bound on cached per-connection credentials; unique
/// sender names are never reused within a bus lifetime, so a
/// cached verdict stays valid for that connection. Cleared
/// wholesale when full (next posts re-resolve), never grown
/// by a connection flood.
pub const MAX_CACHED_CREDENTIALS: usize = 512;

/// Who created a live notification, bound to the item's
/// identity at creation/last owner replace. The identity
/// check matters after a shared-store merge reassigns a
/// colliding local id: the old id may then name a different
/// (disk) notification, which the original sender must not
/// suddenly own.
#[derive(Clone)]
struct OwnerRecord {
    sender: String,
    app_id: String,
    title: String,
    // Body/actions are part of the identity: a merge collision
    // that keeps app/title/created but swaps the body (or its
    // actions) is a different notification, and ownership must
    // not transfer to it. Urgency/expiry/source/category/
    // group/transient bind too: differing only there is still
    // a different notification.
    body: String,
    actions: Vec<(String, String)>,
    created_unix: i64,
    urgency: crate::model::Urgency,
    expires_unix: Option<i64>,
    source: crate::model::Source,
    category: Option<String>,
    group_key: Option<String>,
    transient: bool,
    // Display name, sound name/decision, read and snooze
    // state bind too. Read/snooze changing under the owner
    // (user acted in the GUI, or a merge swapped in a handled
    // copy) ends bus ownership fail-closed rather than
    // letting the sender close/replace an item whose state
    // is no longer the one it created.
    app_name: String,
    sound_name: Option<String>,
    sound: crate::model::SoundDecision,
    read: bool,
    snoozed_until_unix: Option<i64>,
}

impl OwnerRecord {
    fn of(sender: &str, item: &crate::model::Notification) -> Self {
        OwnerRecord {
            sender: sender.to_string(),
            app_id: item.app_id.clone(),
            title: item.title.clone(),
            body: item.body.clone(),
            actions: item
                .actions
                .iter()
                .map(|a| (a.id.clone(), a.label.clone()))
                .collect(),
            created_unix: item.created_unix,
            urgency: item.urgency,
            expires_unix: item.expires_unix,
            source: item.source,
            category: item.category.clone(),
            group_key: item.group_key.clone(),
            transient: item.transient,
            app_name: item.app_name.clone(),
            sound_name: item.sound_name.clone(),
            sound: item.sound.clone(),
            read: item.read,
            snoozed_until_unix: item.snoozed_until_unix,
        }
    }

    fn matches(&self, item: &crate::model::Notification) -> bool {
        self.app_id == item.app_id
            && self.title == item.title
            && self.body == item.body
            && self.actions.len() == item.actions.len()
            && self
                .actions
                .iter()
                .zip(item.actions.iter())
                .all(|((id, label), a)| id == &a.id && label == &a.label)
            && self.created_unix == item.created_unix
            && self.urgency == item.urgency
            && self.expires_unix == item.expires_unix
            && self.source == item.source
            && self.category == item.category
            && self.group_key == item.group_key
            && self.transient == item.transient
            && self.app_name == item.app_name
            && self.sound_name == item.sound_name
            && self.sound == item.sound
            && self.read == item.read
            && self.snoozed_until_unix == item.snoozed_until_unix
    }
}

pub struct NotificationServer {
    pub center: Center,
    pending_signals: VecDeque<OutgoingSignal>,
    /// Monotonic count of center mutations made through this
    /// server's methods. `serve_once` compares it before/after
    /// instead of diffing `event_log.len()`, which stops
    /// changing once the bounded log is full (and conflates
    /// log lines with state changes).
    mutation_seq: u64,
    resident_ids: HashMap<u64, OwnerRecord>,
    /// Live notification id -> bus-authenticated unique sender
    /// name of the connection that created it. Session-scoped:
    /// unique names are meaningless across server restarts, so
    /// this is deliberately not persisted.
    owners: HashMap<u64, OwnerRecord>,
    /// Sender unique name -> resolved credentials (`None` =
    /// resolution failed; cached too, so a sender cannot force
    /// a bus round-trip per notification — fail-closed either
    /// way). Bounded by [`MAX_CACHED_CREDENTIALS`].
    credentials: HashMap<String, Option<SenderCredentials>>,
    /// Human log lines (Notify/close/action) for the headless
    /// `--serve-dbus` CLI; drained by the caller.
    pub event_log: Vec<String>,
    /// Sound engine honouring each post's recorded decision.
    /// `None` (the default) plays nothing and does not
    /// advertise the `sound` capability; `--serve-dbus`
    /// attaches one unless `--no-sound`.
    sound: Option<crate::sound::SoundEngine>,
    /// Per-sender Notify timestamps (monotonic) for the
    /// flood cap; bounded senders, pruned on use.
    notify_times: HashMap<String, VecDeque<std::time::Instant>>,
    /// All-sender Notify timestamps: rotating fresh bus
    /// connections must not reset the flood cap, since each
    /// new unique name would otherwise get its own budget.
    global_notify_times: VecDeque<std::time::Instant>,
    /// Signals evicted from the bounded queue before they
    /// could be sent (or unrepresentable ids): counted, so
    /// the loss is observable instead of silent.
    dropped_signals: u64,
}

impl Default for NotificationServer {
    fn default() -> Self {
        NotificationServer {
            center: Center::default(),
            pending_signals: VecDeque::new(),
            mutation_seq: 0,
            resident_ids: HashMap::new(),
            owners: HashMap::new(),
            credentials: HashMap::new(),
            event_log: Vec::new(),
            sound: None,
            notify_times: HashMap::new(),
            global_notify_times: VecDeque::new(),
            dropped_signals: 0,
        }
    }
}

impl NotificationServer {
    pub fn new(center: Center) -> Self {
        NotificationServer {
            center,
            ..Default::default()
        }
    }

    /// Attach the sound engine that plays each Notify post's
    /// recorded sound decision (theme sound or chime).
    pub fn with_sound(mut self, sound: crate::sound::SoundEngine) -> Self {
        self.sound = Some(sound);
        self
    }

    /// Whether the `sound` capability claim is honest here.
    pub fn sound_capability(&self) -> bool {
        self.sound
            .as_ref()
            .map(|engine| engine.capability_honest())
            .unwrap_or(false)
    }

    pub fn drain_signals(&mut self) -> Vec<OutgoingSignal> {
        self.pending_signals.drain(..).collect()
    }

    /// The oldest queued signal, without removing it. Pair
    /// with [`NotificationServer::pop_signal`] after a
    /// successful send so a failed send drops nothing.
    pub fn pending_signal(&self) -> Option<&OutgoingSignal> {
        self.pending_signals.front()
    }

    /// Remove and return the oldest queued signal.
    pub fn pop_signal(&mut self) -> Option<OutgoingSignal> {
        self.pending_signals.pop_front()
    }

    /// Send queued signals in order through `send`, removing
    /// each only after it succeeds. On the first failure the
    /// failed signal and everything behind it stay queued for
    /// a later retry; returns how many were sent.
    pub fn flush_signals_with(
        &mut self,
        mut send: impl FnMut(&OutgoingSignal) -> Result<(), String>,
    ) -> Result<usize, String> {
        let mut sent = 0;
        while let Some(signal) = self.pending_signals.front() {
            send(signal)?;
            self.pending_signals.pop_front();
            sent += 1;
        }
        Ok(sent)
    }

    /// Center mutations made through this server so far.
    /// Callers persisting on change (including after a
    /// `serve_once` error, where a mutation may already have
    /// landed) compare this instead of log/queue lengths.
    pub fn mutation_sequence(&self) -> u64 {
        self.mutation_seq
    }

    fn mark_mutated(&mut self) {
        self.mutation_seq = self.mutation_seq.wrapping_add(1);
    }

    /// Cached credentials for a sender connection, if the
    /// transport already resolved them. Outer `None` = not
    /// resolved yet; inner `None` = resolution failed.
    pub fn cached_sender_credentials(&self, sender: &str) -> Option<Option<SenderCredentials>> {
        self.credentials.get(sender).cloned()
    }

    /// Record resolved (or failed) credentials for a sender
    /// connection, bounded by [`MAX_CACHED_CREDENTIALS`].
    pub fn store_sender_credentials(
        &mut self,
        sender: &str,
        credentials: Option<SenderCredentials>,
    ) {
        if !is_unique_sender_name(sender) {
            return;
        }
        // Never cache an unbounded/hostile credential blob:
        // pid 0 is no process, and an exe path past PATH_MAX
        // (or carrying NUL) is unknown identity, stored as
        // such instead of cloned on every cache read.
        let credentials = credentials.and_then(|c| {
            if c.pid == 0 {
                None
            } else {
                Some(SenderCredentials {
                    pid: c.pid,
                    exe_path: c
                        .exe_path
                        .filter(|path| path.len() <= 4096 && !path.contains('\0')),
                })
            }
        });
        if self.credentials.len() >= MAX_CACHED_CREDENTIALS
            && !self.credentials.contains_key(sender)
        {
            self.credentials.clear();
        }
        self.credentials.insert(sender.to_string(), credentials);
    }

    fn push_signal(&mut self, signal: OutgoingSignal) {
        while self.pending_signals.len() >= MAX_PENDING_SIGNALS {
            self.pending_signals.pop_front();
            self.dropped_signals = self.dropped_signals.wrapping_add(1);
        }
        self.pending_signals.push_back(signal);
    }

    /// Signals dropped before sending because the bounded
    /// queue was full, or because their notification id does
    /// not fit the uint32 wire type. Monotonic; a rising
    /// count means clients missed `NotificationClosed` /
    /// `ActionInvoked` and the queue cap is the cause.
    pub fn dropped_signal_count(&self) -> u64 {
        self.dropped_signals
    }

    /// Bounded, redacted event log: callers pass ids/app slugs
    /// only, never summaries or bodies.
    fn push_log(&mut self, line: String) {
        if self.event_log.len() >= MAX_EVENT_LOG {
            self.event_log
                .drain(..self.event_log.len() - (MAX_EVENT_LOG - 1));
        }
        self.event_log.push(sanitize_text(&line, 240, false));
    }

    fn queue_closed(&mut self, id: u64, reason: &CloseReason) {
        self.resident_ids.remove(&id);
        self.owners.remove(&id);
        // An id past uint32 (hand-built/merged center) cannot
        // be named on the wire; emitting id 0 would close a
        // different notification in clients' view. Count the
        // dropped signal instead of fabricating a target.
        match u32::try_from(id) {
            Ok(id) => self.push_signal(OutgoingSignal {
                member: "NotificationClosed",
                args: vec![Value::UInt32(id), Value::UInt32(reason.dbus_code())],
            }),
            Err(_) => {
                self.dropped_signals = self.dropped_signals.wrapping_add(1);
            }
        }
    }

    /// Drop owner/resident bookkeeping for ids no longer live
    /// (external store merge, clear-all, cap eviction), so the
    /// maps stay bounded by the live inbox.
    pub fn retain_live(&mut self) {
        let live: HashSet<u64> = self.center.items().iter().map(|n| n.id).collect();
        self.resident_ids.retain(|id, _| live.contains(id));
        self.owners.retain(|id, _| live.contains(id));
    }

    fn sender_owns(&self, id: u64, sender: &str) -> bool {
        match (self.owners.get(&id), self.center.get(id)) {
            (Some(owner), Some(item)) => owner.sender == sender && owner.matches(item),
            _ => false,
        }
    }

    fn is_resident(&self, id: u64) -> bool {
        match (self.resident_ids.get(&id), self.center.get(id)) {
            (Some(record), Some(item)) => record.matches(item),
            _ => false,
        }
    }

    /// User clicked an action in the UI. Emits `ActionInvoked`
    /// first, then `NotificationClosed` unless the notification
    /// is resident and the action is not `default`.
    pub fn invoke_action(&mut self, id: u64, action_id: &str, now_unix: i64) -> Result<(), String> {
        let exists = self
            .center
            .get(id)
            .ok_or_else(|| format!("no live notification with id {id}"))?
            .actions
            .iter()
            .any(|a| a.id == action_id);
        if !exists {
            return Err(format!(
                "notification {id} has no action {:?}",
                sanitize_text(action_id, 64, false)
            ));
        }
        // Refuse before closing: an id past uint32 cannot be
        // named in ActionInvoked, and closing without the
        // signal (or with id 0) misleads the owning client.
        let wire_id = u32::try_from(id)
            .map_err(|_| format!("notification id {id} does not fit the D-Bus uint32 id"))?;
        if self.is_resident(id) && action_id != "default" {
            self.push_signal(OutgoingSignal {
                member: "ActionInvoked",
                args: vec![Value::UInt32(wire_id), Value::String(action_id.to_string())],
            });
            self.push_log(format!(
                "action {:?} invoked on notification {id}",
                sanitize_text(action_id, 64, false)
            ));
            return Ok(()); // resident: stays live, signal only
        }
        // Close first: a signal must never claim an action that
        // the center then refused.
        self.center.invoke_action(id, action_id, now_unix)?;
        self.mark_mutated();
        self.push_signal(OutgoingSignal {
            member: "ActionInvoked",
            args: vec![Value::UInt32(wire_id), Value::String(action_id.to_string())],
        });
        self.push_log(format!(
            "action {:?} invoked on notification {id}",
            sanitize_text(action_id, 64, false)
        ));
        self.queue_closed(id, &CloseReason::ActionInvoked(action_id.to_string()));
        Ok(())
    }

    /// User dismissed it in the UI: reason 2.
    pub fn dismiss(&mut self, id: u64, now_unix: i64) -> bool {
        let closed = self.center.dismiss(id, now_unix);
        if closed {
            self.mark_mutated();
            self.queue_closed(id, &CloseReason::Dismissed);
            self.push_log(format!("notification {id} dismissed"));
        }
        closed
    }

    /// Expire due notifications: reason 1 each. Returns count.
    pub fn expire_due(&mut self, now_unix: i64) -> usize {
        let ids = self.center.expire_due_ids(now_unix);
        if !ids.is_empty() {
            self.mark_mutated();
        }
        for id in &ids {
            self.queue_closed(*id, &CloseReason::Expired);
            self.push_log(format!("notification {id} expired"));
        }
        ids.len()
    }

    /// Whether a Notify from `sender` would hit the flood
    /// cap right now (per-sender or global), without
    /// recording an attempt. The transport checks this
    /// before resolving sender credentials, so a Notify
    /// flood cannot force a bus round-trip (and up to the
    /// resolve timeout of serve-loop stall) per message
    /// past the cap.
    pub fn notify_rate_limited(&mut self, sender: &str) -> bool {
        let now = std::time::Instant::now();
        let prune = |times: &mut VecDeque<std::time::Instant>| {
            while times
                .front()
                .is_some_and(|t| now.duration_since(*t) >= std::time::Duration::from_secs(60))
            {
                times.pop_front();
            }
        };
        prune(&mut self.global_notify_times);
        if self.global_notify_times.len() >= MAX_NOTIFY_GLOBAL_PER_MINUTE {
            return true;
        }
        match self.notify_times.get_mut(sender) {
            Some(times) => {
                prune(times);
                times.len() >= MAX_NOTIFY_PER_SENDER_PER_MINUTE
            }
            None => false,
        }
    }

    fn notify(
        &mut self,
        sender: &str,
        args: &[Value],
        now_unix: i64,
        credentials: Option<&SenderCredentials>,
    ) -> Reply {
        // Flood caps: valid Notify floods evict the inbox
        // and force persist+fsync per call in the caller.
        // 120/minute per sender (600 across all senders, so
        // rotating connections cannot reset the budget) is
        // far above human/app rates.
        {
            if self.notify_rate_limited(sender) {
                return Reply::Error {
                    name: "org.freedesktop.DBus.Error.LimitsExceeded",
                    message: "Notify rate limit exceeded for this sender".into(),
                };
            }
            let now = std::time::Instant::now();
            if self.notify_times.len() > 256 && !self.notify_times.contains_key(sender) {
                // Evict only the stalest sender: clearing all
                // reset every flood cap at once.
                if let Some(stalest) = self
                    .notify_times
                    .iter()
                    .min_by_key(|(_, times)| times.back().copied())
                    .map(|(k, _)| k.clone())
                {
                    self.notify_times.remove(&stalest);
                }
            }
            self.notify_times
                .entry(sender.to_string())
                .or_default()
                .push_back(now);
            self.global_notify_times.push_back(now);
        }
        if args.len() != 8 {
            return invalid_args(format!("Notify takes 8 arguments, got {}", args.len()));
        }
        let (Some(app_name), Some(replaces_id), Some(app_icon), Some(summary), Some(body)) = (
            as_str(&args[0]),
            match &args[1] {
                Value::UInt32(v) => Some(*v),
                _ => None,
            },
            as_str(&args[2]),
            as_str(&args[3]),
            as_str(&args[4]),
        ) else {
            return invalid_args("Notify signature must be susssasa{sv}i");
        };
        let action_pairs: Vec<String> = match &args[5] {
            Value::Array { element, items } if element == "s" => {
                if items.len() > MAX_NOTIFY_ACTIONS || items.len() % 2 != 0 {
                    return invalid_args("Notify actions exceed cap or are not key/label pairs");
                }
                let mut out = Vec::new();
                for item in items.iter() {
                    match as_str(item) {
                        Some(s) => out.push(crate::platform_bridge::bounded(s, 128)),
                        None => return invalid_args("Notify actions must be strings"),
                    }
                }
                // Duplicate or empty action keys are ambiguous
                // targets (two "default"s, which label wins?)
                // and are refused whole, like duplicate
                // consumed hints. Keys are compared after the
                // 128-char bound, so truncation twins count.
                let mut seen_keys: std::collections::HashSet<&str> =
                    std::collections::HashSet::new();
                for pair in out.chunks_exact(2) {
                    if pair[0].is_empty() || !seen_keys.insert(pair[0].as_str()) {
                        return invalid_args("Notify action keys must be non-empty and unique");
                    }
                }
                out
            }
            _ => return invalid_args("Notify actions must be an array of strings"),
        };
        let hints: &[Value] = match &args[6] {
            Value::Array { element, items } if element == "{sv}" => items,
            _ => return invalid_args("Notify hints must be a{sv}"),
        };
        // Bound hint scanning: consumed hints buried past a
        // generous cap are rejected whole rather than
        // scanned unbounded (amplification) or defaulted.
        if hints.len() > MAX_NOTIFY_HINTS {
            return invalid_args("Notify hints exceed the entry cap");
        }
        let expire_timeout_ms = match &args[7] {
            Value::Int32(v) if *v >= -1 => *v,
            Value::Int32(_) => {
                return invalid_args("Notify expire_timeout must be -1, 0, or positive")
            }
            _ => return invalid_args("Notify expire_timeout must be int32"),
        };
        // The hints argument is a{sv}: non-dict items,
        // non-string keys, and duplicate *consumed* keys are
        // InvalidArgs whole. First-wins duplicate handling
        // would persist a transient notification, downgrade a
        // critical one, or verify the wrong desktop-entry.
        // Unknown hints stay extensible and are ignored, but
        // consumed hints are scanned past the old cap so one
        // buried after many unknown hints is honored, never
        // silently defaulted.
        const CONSUMED_HINTS: [&str; 7] = [
            "urgency",
            "category",
            "desktop-entry",
            "transient",
            "resident",
            "suppress-sound",
            "sound-name",
        ];
        // One pass collects consumed hint values (later
        // lookups are map hits, not rescans of up to 4096
        // entries per hint).
        let mut consumed: HashMap<&str, &Value> = HashMap::new();
        // Duplicate keys of any kind make the dict ambiguous
        // (a{sv} has one value per key by definition), and a
        // key outside the hint-name grammar (empty, overlong,
        // control/format/space-bearing) is not a hint name a
        // sender can mean canonically. Unknown well-formed
        // hints stay extensible and are ignored.
        let mut seen_hint_keys: HashSet<&str> = HashSet::new();
        for item in hints {
            let Value::DictEntry(k, v) = item else {
                return invalid_args("Notify hints must be a{sv}");
            };
            let Some(key) = as_str(k) else {
                return invalid_args("Notify hint keys must be strings");
            };
            if key.is_empty()
                || key.len() > 128
                || !key
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
                || !seen_hint_keys.insert(key)
            {
                return invalid_args("Notify hint keys must be unique hint names");
            }
            if CONSUMED_HINTS.contains(&key) {
                consumed.insert(key, v);
            }
        }
        // a{sv}: consumed values must be Variant-wrapped, and
        // the variant's declared signature must be the inner
        // value's actual signature (a variant claiming "s"
        // around a byte urgency is malformed grammar, however
        // it was constructed).
        if consumed.values().any(|v| match v {
            Value::Variant { signature, value } => {
                value.signature().ok().as_deref() != Some(signature.as_str())
            }
            _ => true,
        }) {
            return invalid_args("Notify hint values must be variants");
        }
        let hint = |key: &str| match consumed.get(key).copied() {
            Some(Value::Variant { value, .. }) => Some(&**value),
            other => other,
        };
        // Wrong-typed consumed hints are InvalidArgs, never
        // silently defaulted (a string "critical" must not
        // quietly become normal, nor a byte urgency be dropped).
        for (key, ok) in [
            (
                "urgency",
                matches!(hint("urgency"), None | Some(Value::Byte(0..=2))),
            ),
            (
                "category",
                matches!(hint("category"), None | Some(Value::String(_))),
            ),
            (
                "desktop-entry",
                matches!(hint("desktop-entry"), None | Some(Value::String(_))),
            ),
            (
                "transient",
                matches!(hint("transient"), None | Some(Value::Bool(_))),
            ),
            (
                "resident",
                matches!(hint("resident"), None | Some(Value::Bool(_))),
            ),
            (
                "suppress-sound",
                matches!(hint("suppress-sound"), None | Some(Value::Bool(_))),
            ),
            (
                "sound-name",
                matches!(hint("sound-name"), None | Some(Value::String(_))),
            ),
        ] {
            if !ok {
                return invalid_args(format!("Notify hint {key} has the wrong type"));
            }
        }
        let bounded = crate::platform_bridge::bounded;
        let params = DBusNotifyParams {
            app_name: bounded(app_name, 256),
            replaces_id,
            // Icon is accepted and ignored; do not retain a
            // sender-sized copy of it.
            app_icon: bounded(app_icon, 256),
            summary: bounded(summary, 512),
            body: bounded(body, 8192),
            action_pairs,
            urgency_hint: match hint("urgency") {
                Some(Value::Byte(b)) => Some(*b),
                _ => None,
            },
            category_hint: hint("category").and_then(as_str).map(|c| bounded(c, 256)),
            expire_timeout_ms,
        };
        let mut new = dbus_notify_to_new(&params);
        // desktop-entry is the stable app identity when present;
        // app_name is display text that may be localized.
        let desktop_entry = hint("desktop-entry")
            .and_then(as_str)
            .map(|entry| crate::platform_bridge::bounded(entry, 256))
            .filter(|entry| !entry.trim().is_empty());
        if let Some(entry) = &desktop_entry {
            // Retained id is the canonical full slug (the
            // `.desktop` suffix is not part of the identity),
            // matching what identity verification binds to.
            new.app_id = match desktop_slugs(entry) {
                Some((full, _)) => full,
                None => crate::platform_bridge::slugify_app_id(entry),
            };
        }
        // Verify the claimed identity against the sender
        // connection's PID/executable before it can touch the
        // claimed app's permission row. Unverified/mismatched
        // posts are rewritten to an unverified identity, not
        // rejected (the freedesktop spec has no authentication
        // and proxies legitimately post for other apps).
        let identity = apply_sender_identity(&mut new, desktop_entry.as_deref(), credentials);
        let transient = matches!(hint("transient"), Some(Value::Bool(true)));
        // Actually honor it: live only, never store/history.
        new.transient = transient;
        let resident = matches!(hint("resident"), Some(Value::Bool(true)));
        // Sound hints feed the recorded sound decision,
        // which the attached sound engine plays below: the
        // sender may ask for silence or name a theme sound,
        // the per-app setting and focus still win.
        new.suppress_sound = matches!(hint("suppress-sound"), Some(Value::Bool(true)));
        new.sound_name = hint("sound-name")
            .and_then(as_str)
            .map(|n| crate::platform_bridge::bounded(n, 256));
        // Only the creating connection may replace its live
        // notification. A replaces_id naming another sender's
        // (or an ownerless store-loaded) notification is
        // ignored and the post lands as a fresh item, so
        // copying an app_name cannot hijack its notification.
        if let Some(rid) = new.replaces_id {
            if !self.sender_owns(rid, sender) {
                new.replaces_id = None;
            }
        }
        let urgency = new.urgency;
        match self.center.post(new, now_unix) {
            Ok(outcome) => {
                // Even a suppressed post (id 0) may have
                // mutated permissions/history.
                self.mark_mutated();
                // Honour the recorded sound decision. Silent
                // decisions (per-app off, focus, suppress-sound)
                // never reach a player; bursts coalesce in the
                // engine. Outcome is logged counts/label only.
                let sound_outcome = self.sound.as_mut().map(|engine| {
                    engine.play_decision(&outcome.sound, urgency, crate::sound::now_ms())
                });
                let id = outcome.id.unwrap_or(0);
                if id != 0 {
                    if let Some(item) = self.center.get(id) {
                        let record = OwnerRecord::of(sender, item);
                        if resident {
                            self.resident_ids.insert(id, record.clone());
                        } else {
                            self.resident_ids.remove(&id);
                        }
                        self.owners.insert(id, record);
                    }
                    // Redacted log: id + app slug + delivery,
                    // never the summary (message content).
                    self.push_log(format!(
                        "notify id={id} app={} delivery={} identity={}{}",
                        sanitize_text(
                            &self
                                .center
                                .get(id)
                                .map(|n| n.app_id.clone())
                                .unwrap_or_default(),
                            128,
                            false
                        ),
                        outcome.delivery.label(),
                        identity.label(),
                        if transient { " transient" } else { "" }
                    ));
                    if let Some(sound_outcome) = &sound_outcome {
                        self.push_log(format!("sound id={id} {}", sound_outcome.label()));
                    }
                } else {
                    self.push_log("notify suppressed".to_string());
                }
                // Owner/resident ids for items closed by other
                // paths (clear-all, cap eviction) must not
                // accumulate.
                self.retain_live();
                Reply::Return(vec![Value::UInt32(u32::try_from(id).unwrap_or(0))])
            }
            // Center errors are static strings today; cap and
            // sanitize anyway so a future error carrying
            // sender text cannot ride back unbounded.
            Err(e) => invalid_args(sanitize_text(&e, 128, false)),
        }
    }

    /// Dispatch one incoming message with no sender
    /// credentials: a `Notify` claim is then unverified and
    /// rewritten accordingly (fail closed). The transport
    /// uses [`NotificationServer::handle_message_with_identity`].
    pub fn handle_message(&mut self, msg: &Message, now_unix: i64) -> Reply {
        self.handle_message_with_identity(msg, now_unix, None)
    }

    /// Dispatch one incoming message. Only method calls to our
    /// object path get replies; everything else is `Reply::None`.
    /// `credentials` are the bus-reported PID/executable for
    /// the sender connection, used to verify a `Notify` app
    /// identity claim.
    pub fn handle_message_with_identity(
        &mut self,
        msg: &Message,
        now_unix: i64,
        credentials: Option<&SenderCredentials>,
    ) -> Reply {
        if msg.message_type != MessageType::MethodCall {
            return Reply::None;
        }
        if msg.fields.path.as_deref() != Some(DBUS_OBJECT_PATH) {
            return Reply::Error {
                name: "org.freedesktop.DBus.Error.UnknownObject",
                message: format!(
                    "no object at {}",
                    sanitize_text(msg.fields.path.as_deref().unwrap_or("<none>"), 128, false)
                ),
            };
        }
        let Some(interface) = msg.fields.interface.as_deref() else {
            return Reply::Error {
                name: "org.freedesktop.DBus.Error.UnknownMethod",
                message: "method call has no interface".into(),
            };
        };
        // A call addressed to a different well-known name is
        // not ours to answer, however it reached us. (A unique
        // `:1.N` destination is checked exactly by the
        // transport, which knows our own unique name.)
        if let Some(dest) = msg.fields.destination.as_deref() {
            if dest != DBUS_INTERFACE && !is_unique_sender_name(dest) {
                return Reply::Error {
                    name: "org.freedesktop.DBus.Error.UnknownObject",
                    message: format!(
                        "no object for destination {}",
                        sanitize_text(dest, 128, false)
                    ),
                };
            }
        }
        let member = msg.fields.member.as_deref().unwrap_or("");
        // Mutating methods require the bus-authenticated unique
        // sender. Identity claimed in the body (app_name,
        // desktop-entry) never substitutes for it.
        let sender = msg.fields.sender.as_deref().unwrap_or("");
        if interface == DBUS_INTERFACE
            && matches!(member, "Notify" | "CloseNotification")
            && !is_unique_sender_name(sender)
        {
            return access_denied(
                "Notify/CloseNotification require a bus-authenticated unique sender",
            );
        }
        let args = match msg.body_values() {
            Ok(values) => values,
            // Decoder errors can echo sender-controlled
            // signature text; cap/sanitize before reflecting.
            Err(e) => {
                return invalid_args(format!(
                    "undecodable body: {}",
                    sanitize_text(&e.to_string(), 128, false)
                ))
            }
        };
        match (interface, member) {
            (DBUS_INTERFACE, "Notify") => self.notify(sender, &args, now_unix, credentials),
            (DBUS_INTERFACE, "CloseNotification") => match args.as_slice() {
                [Value::UInt32(id)] => {
                    let id = u64::from(*id);
                    // Only the creating connection may close
                    // its notification. Anyone else's close is
                    // a silent no-op (same reply as an unknown
                    // id, so existence is not leaked).
                    if self.sender_owns(id, sender) && self.center.close_by_call(id, now_unix) {
                        self.mark_mutated();
                        self.queue_closed(id, &CloseReason::ClosedByCall);
                        self.push_log(format!("notification {id} closed by app"));
                    }
                    Reply::Return(vec![])
                }
                _ => invalid_args("CloseNotification takes one uint32 id"),
            },
            (DBUS_INTERFACE, "GetCapabilities") if args.is_empty() => {
                Reply::Return(vec![Value::array(
                    "s",
                    dbus_capabilities(self.sound_capability())
                        .into_iter()
                        .map(|c| Value::String(c.to_string()))
                        .collect(),
                )])
            }
            (DBUS_INTERFACE, "GetServerInformation") if args.is_empty() => Reply::Return(vec![
                Value::String(SERVER_NAME.into()),
                Value::String(SERVER_VENDOR.into()),
                Value::String(SERVER_VERSION.into()),
                Value::String(SPEC_VERSION.into()),
            ]),
            ("org.freedesktop.DBus.Introspectable", "Introspect") if args.is_empty() => {
                Reply::Return(vec![Value::String(INTROSPECTION_XML.into())])
            }
            ("org.freedesktop.DBus.Properties", "GetAll") if matches!(args.as_slice(), [Value::String(i)] if i == DBUS_INTERFACE) => {
                Reply::Return(vec![Value::dict("s", "v", vec![])])
            }
            ("org.freedesktop.DBus.Properties", "Get") if matches!(args.as_slice(), [Value::String(i), Value::String(_)] if i == DBUS_INTERFACE) => {
                Reply::Error {
                    name: "org.freedesktop.DBus.Error.InvalidArgs",
                    message: "org.freedesktop.Notifications has no properties".into(),
                }
            }
            (DBUS_INTERFACE, "GetCapabilities")
            | (DBUS_INTERFACE, "GetServerInformation")
            | ("org.freedesktop.DBus.Introspectable", "Introspect") => {
                invalid_args("wrong number or type of arguments")
            }
            // Properties on some other interface, and any
            // interface we do not implement at all, is
            // UnknownInterface -- distinct from a known
            // interface with an unknown member, so clients
            // can tell "wrong interface" from "wrong method".
            ("org.freedesktop.DBus.Properties", "GetAll")
            | ("org.freedesktop.DBus.Properties", "Get")
                if matches!(args.first(), Some(Value::String(_)))
                    && ((member == "GetAll" && args.len() == 1)
                        || (member == "Get" && args.len() == 2)) =>
            {
                Reply::Error {
                    name: "org.freedesktop.DBus.Error.UnknownInterface",
                    message: format!(
                        "no interface {}",
                        sanitize_text(as_str(&args[0]).unwrap_or(""), 128, false)
                    ),
                }
            }
            ("org.freedesktop.DBus.Properties", "GetAll")
            | ("org.freedesktop.DBus.Properties", "Get") => {
                invalid_args("wrong number or type of arguments")
            }
            _ if !matches!(
                interface,
                DBUS_INTERFACE
                    | "org.freedesktop.DBus.Introspectable"
                    | "org.freedesktop.DBus.Properties"
            ) =>
            {
                Reply::Error {
                    name: "org.freedesktop.DBus.Error.UnknownInterface",
                    message: format!("no interface {}", sanitize_text(interface, 128, false)),
                }
            }
            _ => Reply::Error {
                name: "org.freedesktop.DBus.Error.UnknownMethod",
                message: format!(
                    "no method {}.{}",
                    sanitize_text(interface, 128, false),
                    sanitize_text(member, 128, false)
                ),
            },
        }
    }
}

// ---------- session-bus transport (Unix) ----------

#[cfg(unix)]
pub mod transport {
    use super::*;
    use platform::dbus_client::{session_bus_addresses, Connection};
    use std::time::Duration;

    /// RequestName flag: fail instead of queueing behind the
    /// current owner. We never pass REPLACE_EXISTING.
    pub const NAME_FLAG_DO_NOT_QUEUE: u32 = 4;

    /// Connect to the session bus and politely own
    /// `org.freedesktop.Notifications`. Errors (naming the likely
    /// incumbent) when another daemon already owns it.
    pub fn connect_and_own() -> Result<Connection, String> {
        let addresses = session_bus_addresses().map_err(|e| e.to_string())?;
        let mut conn =
            Connection::connect_any(&addresses).map_err(|e| format!("no session bus ({e})"))?;
        let code = conn
            .request_name(DBUS_INTERFACE, NAME_FLAG_DO_NOT_QUEUE)
            .map_err(|e| format!("RequestName failed: {e}"))?;
        match code {
            1 | 4 => Ok(conn), // primary owner / already owner
            3 => Err(
                "org.freedesktop.Notifications is already owned by another daemon; \
                 not stealing it (stop that daemon or run in a private session bus)"
                    .into(),
            ),
            other => Err(format!("RequestName returned unexpected code {other}")),
        }
    }

    /// Parse the start-time field (22) of a `/proc/<pid>/stat`
    /// line. The comm field in parentheses may contain spaces
    /// and parentheses, so fields are counted from the last
    /// `)`: the remainder starts at field 3, making start-time
    /// index 19 of the remainder.
    pub fn parse_proc_stat_start_time(stat: &str) -> Option<u64> {
        // Shape: `<pid> (<comm>) <state> ...` with a canonical
        // pid and a non-empty comm; a bare `) ...` tail or a
        // `+123`/`0123` spelling is not a kernel stat line.
        // Bounded scan: a real stat line is a few hundred
        // bytes (comm is at most 15 visible chars).
        if stat.len() > 4096 {
            return None;
        }
        let (pid, rest) = stat.split_once(" (")?;
        if pid.is_empty()
            || !pid.bytes().all(|b| b.is_ascii_digit())
            || (pid.len() > 1 && pid.starts_with('0'))
            // Linux pid_max ceiling is 2^22.
            || !matches!(pid.parse::<u32>(), Ok(1..=4_194_304))
        {
            return None;
        }
        let (comm, after_comm) = rest.rsplit_once(')')?;
        if comm.is_empty() || comm.len() > 64 || !after_comm.starts_with(' ') {
            return None;
        }
        // Every field after comm has a canonical shape: a
        // single-letter state, then decimal integers (some
        // signed: tpgid/priority/nice/rss). A line whose
        // other fields are garbage is not a kernel stat line
        // that happens to carry a plausible start-time.
        let mut fields = after_comm.split_whitespace();
        let state = fields.next()?;
        if state.len() != 1
            || !matches!(
                state,
                "R" | "S" | "D" | "Z" | "T" | "t" | "W" | "X" | "x" | "K" | "P" | "I"
            )
        {
            return None;
        }
        let canonical_int = |tok: &str| {
            let digits = tok.strip_prefix('-').unwrap_or(tok);
            !digits.is_empty()
                && digits.bytes().all(|b| b.is_ascii_digit())
                && (digits.len() == 1 || !digits.starts_with('0'))
                && tok != "-0"
        };
        let mut start = None;
        for (idx, tok) in fields.enumerate() {
            if !canonical_int(tok) {
                return None;
            }
            // Remainder index 19 is field 22 (start-time);
            // state was index 0, so this is enumerate idx 18.
            if idx == 18 {
                start = Some(tok);
            }
        }
        let start = start?;
        if start.starts_with('-') {
            return None;
        }
        start.parse().ok().filter(|v| *v != 0)
    }

    /// Executable path of `pid` from `/proc/<pid>/exe` (Linux).
    /// The process start time is read before and after the
    /// link, so a PID recycled mid-read is detected and
    /// reported as unknown instead of attributing the new
    /// process's executable to the bus sender.
    #[cfg(target_os = "linux")]
    fn proc_exe_path(pid: u32) -> Option<String> {
        // Bounded: /proc stat is kernel-sized, but never slurp
        // unbounded; over-cap takes the unknown-sender fallback.
        let read_stat = || {
            foundation::fs::read_bytes_bounded(
                std::path::Path::new(&format!("/proc/{pid}/stat")),
                64 * 1024,
                true,
            )
            .ok()
            .flatten()
            .and_then(|bytes| String::from_utf8(bytes).ok())
        };
        let start_before = read_stat()?;
        let start_before = parse_proc_stat_start_time(&start_before)?;
        let exe = std::fs::read_link(format!("/proc/{pid}/exe")).ok()?;
        let start_after = read_stat()?;
        if parse_proc_stat_start_time(&start_after)? != start_before {
            return None;
        }
        // Start time does not change across execve: read the
        // exe again so a process that exec'd a different
        // binary mid-resolution is not attributed the old one.
        let exe_again = std::fs::read_link(format!("/proc/{pid}/exe")).ok()?;
        if exe_again != exe {
            return None;
        }
        // And the start time once more after the second link
        // read: a PID recycled between the two exe reads
        // (same exe path, different process) is not the bus
        // sender either.
        let start_final = read_stat()?;
        if parse_proc_stat_start_time(&start_final)? != start_before {
            return None;
        }
        // Non-UTF-8 executable paths are unknown identity,
        // never lossy-decoded: `firefox\xff` must not become
        // `firefox\u{fffd}` and slug-fold into a verified
        // `firefox`.
        let exe = exe.to_str()?;
        if exe.is_empty() || exe.len() > 4096 {
            None
        } else {
            Some(exe.to_string())
        }
    }

    #[cfg(not(target_os = "linux"))]
    fn proc_exe_path(_pid: u32) -> Option<String> {
        // No /proc on macOS/other Unix: identity stays
        // unverified rather than guessed from the PID alone.
        None
    }

    /// Resolve a sender connection's credentials from the bus
    /// daemon: `GetConnectionUnixProcessID` (the daemon's own
    /// record from the socket credentials, not sender-claimed)
    /// plus the process executable where readable. Any failure
    /// (daemon without the method, sender already gone, exe
    /// unreadable) yields `None`/exe-less credentials and the
    /// notification is marked unverified — never assumed.
    pub fn resolve_sender_credentials(
        conn: &mut Connection,
        sender: &str,
    ) -> Option<SenderCredentials> {
        if !is_unique_sender_name(sender) {
            return None;
        }
        let values = conn
            .call_timeout(
                Some("org.freedesktop.DBus"),
                "/org/freedesktop/DBus",
                Some("org.freedesktop.DBus"),
                "GetConnectionUnixProcessID",
                &[Value::String(sender.to_string())],
                Duration::from_secs(2),
            )
            .ok()?;
        // Exactly one uint32: extra return values are a
        // malformed daemon reply, not a pid to guess from.
        let pid = match values.as_slice() {
            [Value::UInt32(pid)] if *pid != 0 => *pid,
            _ => return None,
        };
        Some(SenderCredentials {
            pid,
            exe_path: proc_exe_path(pid),
        })
    }

    /// One serve iteration: wait up to `timeout` for a call,
    /// reply, emit queued signals, expire due notifications.
    /// Returns true only if center state mutated (a Notify/
    /// Close that changed something, or expiries), so callers
    /// persist on change, not on read-only call flooding.
    pub fn serve_once(
        server: &mut NotificationServer,
        conn: &mut Connection,
        timeout: Duration,
        now_unix: i64,
    ) -> Result<bool, String> {
        let msg = conn
            .recv_message(timeout)
            .map_err(|e| format!("session bus read failed: {e}"))?;
        // Mutation detection is sequence-based, not
        // `event_log.len()`-based: the bounded log stops
        // growing at its cap, so a length diff reports a
        // mutating Notify as read-only exactly when the
        // server is busiest, and the caller skips persisting.
        let seq_before = server.mutation_sequence();
        let mut reply_error: Option<String> = None;
        if let Some(msg) = msg {
            // Exact destination check: a call addressed to a
            // different unique connection is not ours, even
            // though dispatch accepts unique-name destinations
            // in principle.
            let for_us = match msg.fields.destination.as_deref() {
                None => true,
                Some(dest) => dest == DBUS_INTERFACE || dest == conn.unique_name(),
            };
            if for_us {
                // Verify a Notify sender's app-identity claim
                // against its bus-reported PID/executable,
                // resolved fresh per Notify: a connection can
                // be inherited across fork+exec, so a cached
                // executable identity would launder the new
                // binary under the old one's verification.
                // Resolution failure is fail-closed unverified,
                // not a serve error.
                // Validate path/body shape before the credential
                // round-trip: invalid Notify floods must not
                // stall the serve loop on bus calls.
                let notify_plausible = msg.fields.path.as_deref() == Some(DBUS_OBJECT_PATH)
                    && msg.body_values().is_ok_and(|args| {
                        args.len() == 8
                            && as_str(&args[0]).is_some()
                            && matches!(args[1], Value::UInt32(_))
                            && as_str(&args[2]).is_some()
                            && as_str(&args[3]).is_some()
                            && as_str(&args[4]).is_some()
                            && matches!(&args[5], Value::Array { items, .. } if items.len() <= MAX_NOTIFY_ACTIONS && items.iter().all(|i| as_str(i).is_some_and(|s| s.len() <= 128)))
                            && matches!(&args[6], Value::Array { items, .. } if items.len() <= MAX_NOTIFY_HINTS)
                            && matches!(args[7], Value::Int32(v) if v >= -1)
                    });
                let credentials = if notify_plausible
                    && msg.fields.interface.as_deref() == Some(DBUS_INTERFACE)
                    && msg.fields.member.as_deref() == Some("Notify")
                {
                    match msg.fields.sender.as_deref() {
                        // Past the flood cap, Notify is refused
                        // in dispatch; do not first spend a bus
                        // round-trip resolving its credentials.
                        Some(sender)
                            if is_unique_sender_name(sender)
                                && !server.notify_rate_limited(sender) =>
                        {
                            resolve_sender_credentials(conn, sender)
                        }
                        _ => None,
                    }
                } else {
                    None
                };
                let reply =
                    server.handle_message_with_identity(&msg, now_unix, credentials.as_ref());
                // FLAG_NO_REPLY_EXPECTED = 1.
                if msg.flags & 1 == 0 {
                    let outgoing = match reply {
                        Reply::Return(values) => Message::method_return(
                            conn.next_serial(),
                            msg.serial,
                            msg.fields.sender.as_deref(),
                            &values,
                        )
                        .map(Some)
                        .map_err(|e| e.to_string()),
                        Reply::Error { name, message } => Message::error(
                            conn.next_serial(),
                            msg.serial,
                            msg.fields.sender.as_deref(),
                            name,
                            &message,
                        )
                        .map(Some)
                        .map_err(|e| e.to_string()),
                        Reply::None => Ok(None),
                    };
                    // A reply failure does not skip expiry or
                    // signal flushing below, and drops no
                    // queued signal; it is reported after.
                    match outgoing {
                        Ok(Some(outgoing)) => {
                            if let Err(e) = conn.send(&outgoing) {
                                reply_error = Some(format!("reply send failed: {e}"));
                            }
                        }
                        Ok(None) => {}
                        Err(e) => reply_error = Some(e),
                    }
                }
            }
        }
        server.expire_due(now_unix);
        let mutated = server.mutation_sequence() != seq_before;
        // Signals leave the queue only after a successful
        // send: on failure the failed signal and its
        // successors stay queued for the next iteration
        // instead of being drained into the void. The error
        // still propagates; callers that persist on mutation
        // should check `mutation_sequence` even on `Err`,
        // since the mutation above may already have landed.
        server.flush_signals_with(|signal| {
            conn.send_signal(
                DBUS_OBJECT_PATH,
                DBUS_INTERFACE,
                signal.member,
                &signal.args,
            )
            .map_err(|e| format!("signal send failed: {e}"))
        })?;
        match reply_error {
            Some(e) => Err(e),
            None => Ok(mutated),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    pub(super) fn call(member: &str, args: Vec<Value>) -> Message {
        call_from(":1.42", member, args)
    }

    pub(super) fn call_from(sender: &str, member: &str, args: Vec<Value>) -> Message {
        let mut msg = Message::method_call(
            7,
            Some(DBUS_INTERFACE),
            DBUS_OBJECT_PATH,
            Some(DBUS_INTERFACE),
            member,
            &args,
        )
        .unwrap();
        // As the bus daemon would stamp it.
        msg.fields.sender = Some(sender.to_string());
        msg
    }

    pub(super) fn notify_args(actions: Vec<&str>, hints: Vec<(Value, Value)>) -> Vec<Value> {
        vec![
            Value::String("Firefox".into()),
            Value::UInt32(0),
            Value::String(String::new()),
            Value::String("Download complete".into()),
            Value::String("<b>file.zip</b> done".into()),
            Value::array(
                "s",
                actions
                    .into_iter()
                    .map(|a| Value::String(a.into()))
                    .collect(),
            ),
            Value::dict("s", "v", hints),
            Value::Int32(-1),
        ]
    }

    pub(super) fn hint_pair(key: &str, value: Value) -> (Value, Value) {
        (Value::String(key.into()), Value::variant(value).unwrap())
    }

    #[test]
    fn notify_round_trip_with_actions_and_hints() {
        let mut server = NotificationServer::default();
        // Verified sender: bus PID whose executable matches
        // the claimed desktop-entry, so identity is kept.
        let firefox = SenderCredentials {
            pid: 4242,
            exe_path: Some("/usr/lib/firefox/firefox".into()),
        };
        let reply = server.handle_message_with_identity(
            &call(
                "Notify",
                notify_args(
                    vec!["default", "Open", "show", "Show in folder"],
                    vec![
                        hint_pair("urgency", Value::Byte(2)),
                        hint_pair("category", Value::String("transfer.complete".into())),
                        hint_pair("desktop-entry", Value::String("firefox".into())),
                    ],
                ),
            ),
            1000,
            Some(&firefox),
        );
        assert_eq!(reply, Reply::Return(vec![Value::UInt32(1)]));
        let n = server.center.get(1).unwrap();
        assert_eq!(n.app_id, "firefox");
        assert_eq!(n.body, "file.zip done");
        assert_eq!(n.actions.len(), 2);
        assert_eq!(n.urgency, crate::model::Urgency::Critical);

        // ActionInvoked precedes NotificationClosed(reason 3).
        server.invoke_action(1, "show", 1010).unwrap();
        let signals = server.drain_signals();
        assert_eq!(signals.len(), 2);
        assert_eq!(signals[0].member, "ActionInvoked");
        assert_eq!(
            signals[0].args,
            vec![Value::UInt32(1), Value::String("show".into())]
        );
        assert_eq!(signals[1].member, "NotificationClosed");
        assert_eq!(signals[1].args, vec![Value::UInt32(1), Value::UInt32(3)]);
        assert!(server.center.get(1).is_none());
        assert!(server.invoke_action(1, "show", 1011).is_err());
    }

    #[test]
    fn hostile_notify_is_bounded_and_log_redacted() {
        let mut server = NotificationServer::default();
        // Hostile but encodable: the transport message cap
        // rejects larger payloads before the server sees them.
        let big = "s".repeat(20_000);
        let mut args = notify_args(
            (0..1000).map(|_| "k").collect(),
            (0..100)
                .map(|i| hint_pair(&format!("hint{i}"), Value::String(big.clone())))
                .collect(),
        );
        args[0] = Value::String(big.clone());
        args[3] = Value::String(format!("Secret summary {big}"));
        args[4] = Value::String(big);
        // Oversized action array is InvalidArgs whole, not
        // silently truncated into a different notification.
        let reply = server.handle_message(&call("Notify", args), 1000);
        assert!(matches!(reply, Reply::Error { .. }), "{reply:?}");
        assert!(server.center.items().is_empty());
        assert!(
            server
                .event_log
                .iter()
                .all(|l| !l.contains("Secret summary")),
            "event log must not carry summaries: {:?}",
            server.event_log
        );
        // Flood: log and signal queues stay capped.
        for i in 0..600 {
            let mut a = notify_args(vec![], vec![]);
            a[3] = Value::String(format!("Flood {i}"));
            server.handle_message(&call("Notify", a), 1000 + i);
            if let Some(id) = server.center.items().first().map(|n| n.id) {
                server.dismiss(id, 1000 + i);
            }
        }
        assert!(server.event_log.len() <= MAX_EVENT_LOG);
        assert!(server.drain_signals().len() <= MAX_PENDING_SIGNALS);
        // CloseNotification with extra args is invalid.
        let reply = server.handle_message(
            &call(
                "CloseNotification",
                vec![Value::UInt32(1), Value::UInt32(2)],
            ),
            2000,
        );
        assert!(matches!(reply, Reply::Error { .. }), "{reply:?}");
    }

    #[test]
    fn replace_close_expire_and_dismiss_signals() {
        let mut server = NotificationServer::default();
        let mut args = notify_args(vec![], vec![]);
        server.handle_message(&call("Notify", args.clone()), 1000);
        args[1] = Value::UInt32(1); // replaces_id
        args[3] = Value::String("Updated".into());
        let reply = server.handle_message(&call("Notify", args), 1005);
        assert_eq!(
            reply,
            Reply::Return(vec![Value::UInt32(1)]),
            "replace keeps id"
        );
        assert_eq!(server.center.items().len(), 1);
        assert_eq!(server.center.get(1).unwrap().title, "Updated");

        // CloseNotification: reason 3, history records closed-by-call.
        let reply = server.handle_message(&call("CloseNotification", vec![Value::UInt32(1)]), 1010);
        assert_eq!(reply, Reply::Return(vec![]));
        assert_eq!(
            server.drain_signals()[0].args,
            vec![Value::UInt32(1), Value::UInt32(3)]
        );
        assert_eq!(server.center.history()[0].reason, CloseReason::ClosedByCall);
        // Closing again is a no-op with no second signal.
        server.handle_message(&call("CloseNotification", vec![Value::UInt32(1)]), 1011);
        assert!(server.drain_signals().is_empty());

        // Expiry: reason 1. Dismiss: reason 2.
        let mut args = notify_args(vec![], vec![]);
        args[7] = Value::Int32(1000); // 1s
        server.handle_message(&call("Notify", args), 2000);
        assert_eq!(server.expire_due(2002), 1);
        assert_eq!(server.drain_signals()[0].args[1], Value::UInt32(1));
        server.handle_message(&call("Notify", notify_args(vec![], vec![])), 3000);
        let id = server.center.items()[0].id;
        assert!(server.dismiss(id, 3001));
        assert_eq!(server.drain_signals()[0].args[1], Value::UInt32(2));
    }

    #[test]
    fn resident_action_stays_live_except_default() {
        let mut server = NotificationServer::default();
        server.handle_message(
            &call(
                "Notify",
                notify_args(
                    vec!["default", "Open", "snooze", "Snooze"],
                    vec![hint_pair("resident", Value::Bool(true))],
                ),
            ),
            1000,
        );
        server.invoke_action(1, "snooze", 1001).unwrap();
        assert!(server.center.get(1).is_some(), "resident stays live");
        assert_eq!(server.drain_signals().len(), 1, "ActionInvoked only");
        server.invoke_action(1, "default", 1002).unwrap();
        assert!(
            server.center.get(1).is_none(),
            "default closes even resident"
        );
    }

    #[test]
    fn depth_strict_args_and_wrong_typed_hints() {
        let mut server = NotificationServer::default();
        // Extra args on no-arg methods are InvalidArgs, not success.
        assert!(matches!(
            server.handle_message(&call("GetCapabilities", vec![Value::String("x".into())]), 0),
            Reply::Error {
                name: "org.freedesktop.DBus.Error.InvalidArgs",
                ..
            }
        ));
        assert!(matches!(
            server.handle_message(&call("GetServerInformation", vec![Value::UInt32(1)]), 0),
            Reply::Error {
                name: "org.freedesktop.DBus.Error.InvalidArgs",
                ..
            }
        ));
        // Wrong-typed urgency hint is refused, not silently defaulted.
        let reply = server.handle_message(
            &call(
                "Notify",
                notify_args(
                    vec![],
                    vec![hint_pair("urgency", Value::String("critical".into()))],
                ),
            ),
            1000,
        );
        assert!(
            matches!(
                reply,
                Reply::Error {
                    name: "org.freedesktop.DBus.Error.InvalidArgs",
                    ..
                }
            ),
            "{reply:?}"
        );
        assert!(server.center.items().is_empty());
        // Huge action id in error is bounded/sanitized.
        let err = server
            .invoke_action(1, &format!("x\u{1b}{}", "y".repeat(100_000)), 1000)
            .unwrap_err();
        assert!(
            err.chars().count() <= 160 && !err.chars().any(|c| c.is_control()),
            "{}",
            err.len()
        );
    }

    #[test]
    fn sound_hints_consumed_and_wrong_typed_refused() {
        use crate::model::SoundDecision;
        let mut server = NotificationServer::default();
        let reply = server.handle_message(
            &call(
                "Notify",
                notify_args(
                    vec![],
                    vec![
                        hint_pair("suppress-sound", Value::Bool(true)),
                        hint_pair("sound-name", Value::String("bell".into())),
                    ],
                ),
            ),
            1000,
        );
        assert!(matches!(reply, Reply::Return(_)), "{reply:?}");
        let item = &server.center.items()[0];
        assert_eq!(item.sound_name.as_deref(), Some("bell"));
        assert!(matches!(item.sound, SoundDecision::Silent(_)));
        // Wrong-typed and duplicate consumed sound hints are
        // InvalidArgs whole, never silently defaulted.
        for hints in [
            vec![hint_pair("suppress-sound", Value::String("yes".into()))],
            vec![hint_pair("sound-name", Value::Bool(true))],
            vec![
                hint_pair("sound-name", Value::String("a".into())),
                hint_pair("sound-name", Value::String("b".into())),
            ],
        ] {
            let reply = server.handle_message(&call("Notify", notify_args(vec![], hints)), 1000);
            assert!(
                matches!(
                    reply,
                    Reply::Error {
                        name: "org.freedesktop.DBus.Error.InvalidArgs",
                        ..
                    }
                ),
                "{reply:?}"
            );
        }
        assert_eq!(server.center.items().len(), 1);
    }

    #[test]
    fn sound_engine_plays_notify_and_gates_capability() {
        use crate::sound::{PlayPlan, SoundEngine, SoundOs, SoundRunner};
        use std::sync::{Arc, Mutex};

        #[derive(Clone, Default)]
        struct CountingRunner(Arc<Mutex<Vec<PlayPlan>>>);
        impl SoundRunner for CountingRunner {
            fn start(&mut self, plan: PlayPlan) -> Result<String, String> {
                let via = plan.via.clone();
                self.0.lock().unwrap().push(plan);
                Ok(via)
            }
        }

        let caps_of = |server: &mut NotificationServer| -> Vec<String> {
            match server.handle_message(&call("GetCapabilities", vec![]), 0) {
                Reply::Return(values) => match &values[0] {
                    Value::Array { items, .. } => items
                        .iter()
                        .filter_map(as_str)
                        .map(|c| c.to_string())
                        .collect(),
                    other => panic!("capabilities not an array: {other:?}"),
                },
                other => panic!("unexpected reply {other:?}"),
            }
        };

        // No engine attached: no sound capability claim.
        let mut server = NotificationServer::default();
        assert!(!caps_of(&mut server).contains(&"sound".to_string()));

        let runner = CountingRunner::default();
        let plans = runner.0.clone();
        let engine = SoundEngine::with_parts(
            true,
            SoundOs::Linux,
            Vec::new(),
            Box::new(|p| p == "paplay"),
            Box::new(runner),
        );
        let mut server = NotificationServer::default().with_sound(engine);
        assert!(caps_of(&mut server).contains(&"sound".to_string()));

        // A normal Notify plays the chime through paplay.
        let reply = server.handle_message(&call("Notify", notify_args(vec![], vec![])), 1000);
        assert!(matches!(reply, Reply::Return(_)), "{reply:?}");
        assert_eq!(plans.lock().unwrap().len(), 1);
        assert_eq!(plans.lock().unwrap()[0].program, "paplay");
        assert!(server
            .event_log
            .iter()
            .any(|l| l.contains("sound started (chime via paplay)")));

        // suppress-sound never reaches the player.
        let reply = server.handle_message(
            &call(
                "Notify",
                notify_args(vec![], vec![hint_pair("suppress-sound", Value::Bool(true))]),
            ),
            1001,
        );
        assert!(matches!(reply, Reply::Return(_)), "{reply:?}");
        assert_eq!(plans.lock().unwrap().len(), 1);
    }

    #[test]
    fn capabilities_server_info_introspection_and_errors() {
        let mut server = NotificationServer::default();
        match server.handle_message(&call("GetCapabilities", vec![]), 0) {
            Reply::Return(values) => match &values[0] {
                Value::Array { items, .. } => {
                    let caps: Vec<&str> = items.iter().filter_map(as_str).collect();
                    assert!(caps.contains(&"actions") && caps.contains(&"body"));
                    assert!(!caps.contains(&"body-markup"), "do not over-advertise");
                }
                other => panic!("capabilities not an array: {other:?}"),
            },
            other => panic!("unexpected reply {other:?}"),
        }
        match server.handle_message(&call("GetServerInformation", vec![]), 0) {
            Reply::Return(values) => {
                assert_eq!(values.len(), 4);
                assert_eq!(as_str(&values[3]), Some(SPEC_VERSION));
            }
            other => panic!("unexpected reply {other:?}"),
        }
        let mut introspect = Message::method_call(
            1,
            Some(DBUS_INTERFACE),
            DBUS_OBJECT_PATH,
            Some("org.freedesktop.DBus.Introspectable"),
            "Introspect",
            &[],
        )
        .unwrap();
        introspect.fields.sender = Some(":1.42".into());
        match server.handle_message(&introspect, 0) {
            Reply::Return(values) => {
                let xml = as_str(&values[0]).unwrap();
                assert!(xml.contains("ActionInvoked") && xml.contains("Notify"));
            }
            other => panic!("unexpected reply {other:?}"),
        }
        // Unknown method / bad args / wrong path are D-Bus errors,
        // never panics or silent drops.
        assert!(matches!(
            server.handle_message(&call("Explode", vec![]), 0),
            Reply::Error {
                name: "org.freedesktop.DBus.Error.UnknownMethod",
                ..
            }
        ));
        assert!(matches!(
            server.handle_message(&call("Notify", vec![Value::String("x".into())]), 0),
            Reply::Error {
                name: "org.freedesktop.DBus.Error.InvalidArgs",
                ..
            }
        ));
        let wrong_path = Message::method_call(
            1,
            Some(DBUS_INTERFACE),
            "/org/example/Nope",
            Some(DBUS_INTERFACE),
            "Notify",
            &[],
        )
        .unwrap();
        assert!(matches!(
            server.handle_message(&wrong_path, 0),
            Reply::Error {
                name: "org.freedesktop.DBus.Error.UnknownObject",
                ..
            }
        ));
    }
    #[test]
    fn depth_sender_must_be_bus_authenticated_and_owns_its_notification() {
        let mut server = NotificationServer::default();
        // No sender header (never went through a bus): refused,
        // however convincing the claimed app_name is.
        let mut forged = call("Notify", notify_args(vec![], vec![]));
        forged.fields.sender = None;
        assert!(matches!(
            server.handle_message(&forged, 1000),
            Reply::Error {
                name: "org.freedesktop.DBus.Error.AccessDenied",
                ..
            }
        ));
        // A well-known name in the sender header is a forgery:
        // the daemon only ever stamps unique `:1.N` names.
        assert!(matches!(
            server.handle_message(
                &call_from("org.mozilla.firefox", "Notify", notify_args(vec![], vec![])),
                1000
            ),
            Reply::Error {
                name: "org.freedesktop.DBus.Error.AccessDenied",
                ..
            }
        ));
        assert!(server.center.items().is_empty());
        assert!(is_unique_sender_name(":1.42"));
        assert!(!is_unique_sender_name(":1"));
        assert!(!is_unique_sender_name(":1.42.7"));
        assert!(!is_unique_sender_name("org.example.App"));
        assert!(!is_unique_sender_name(":a.b"));

        // Owner posts; a different connection copying the same
        // app_name can neither replace nor close it.
        let reply = server.handle_message(&call("Notify", notify_args(vec![], vec![])), 1000);
        assert_eq!(reply, Reply::Return(vec![Value::UInt32(1)]));
        let mut hijack = notify_args(vec![], vec![]);
        hijack[1] = Value::UInt32(1); // replaces_id
        hijack[3] = Value::String("Hijacked".into());
        let reply = server.handle_message(&call_from(":1.99", "Notify", hijack), 1001);
        assert_eq!(
            reply,
            Reply::Return(vec![Value::UInt32(2)]),
            "foreign replaces_id lands as a fresh item"
        );
        assert_eq!(server.center.get(1).unwrap().title, "Download complete");
        let reply = server.handle_message(
            &call_from(":1.99", "CloseNotification", vec![Value::UInt32(1)]),
            1002,
        );
        assert_eq!(reply, Reply::Return(vec![]), "silent no-op");
        assert!(server.center.get(1).is_some(), "foreign close refused");
        assert!(server.drain_signals().is_empty());
        // The owner can still replace and close its own.
        let mut update = notify_args(vec![], vec![]);
        update[1] = Value::UInt32(1);
        update[3] = Value::String("Updated by owner".into());
        assert_eq!(
            server.handle_message(&call("Notify", update), 1003),
            Reply::Return(vec![Value::UInt32(1)])
        );
        assert_eq!(server.center.get(1).unwrap().title, "Updated by owner");
        server.handle_message(&call("CloseNotification", vec![Value::UInt32(1)]), 1004);
        assert!(server.center.get(1).is_none());
        assert_eq!(server.drain_signals().len(), 1);

        // After a store merge reassigns a colliding local id,
        // the old id names the disk notification: the original
        // sender must not own that different item.
        let mut server2 = NotificationServer::default();
        server2.handle_message(&call("Notify", notify_args(vec![], vec![])), 2000);
        let mut disk = Center::default();
        disk.post(
            crate::model::NewNotification::new("cal", "Cal", "Disk item", "b"),
            2000,
        )
        .unwrap();
        server2.center = crate::persist::merge_centers(&Center::default(), &server2.center, &disk);
        server2.retain_live();
        assert_eq!(server2.center.get(1).unwrap().title, "Disk item");
        server2.handle_message(&call("CloseNotification", vec![Value::UInt32(1)]), 2001);
        assert!(
            server2.center.get(1).is_some(),
            "ownership does not transfer across an id-collision merge"
        );

        // A call addressed to another well-known name is not
        // answered as if it were ours.
        let mut misaddressed = call("Notify", notify_args(vec![], vec![]));
        misaddressed.fields.destination = Some("org.example.Other".into());
        assert!(matches!(
            server.handle_message(&misaddressed, 1005),
            Reply::Error {
                name: "org.freedesktop.DBus.Error.UnknownObject",
                ..
            }
        ));
    }

    fn creds(exe: &str) -> SenderCredentials {
        SenderCredentials {
            pid: 4242,
            exe_path: Some(exe.into()),
        }
    }

    #[test]
    fn depth_identity_classification_table() {
        // Exact matches verify: app_name slug, desktop-entry
        // slug, and desktop-entry last component.
        assert_eq!(
            classify_sender_identity("firefox", "Firefox", None, Some(&creds("/usr/bin/firefox"))),
            IdentityVerdict::Verified
        );
        assert_eq!(
            classify_sender_identity(
                "org-mozilla-firefox",
                "Mozilla Firefox",
                Some("org.mozilla.firefox"),
                Some(&creds("/usr/lib/firefox/firefox"))
            ),
            IdentityVerdict::Verified
        );
        assert_eq!(
            classify_sender_identity(
                "org-mozilla-firefox",
                "Firefox",
                Some("org.mozilla.firefox.desktop"),
                Some(&creds("/opt/firefox (deleted)"))
            ),
            IdentityVerdict::Verified
        );
        // Lookalikes do not verify.
        for exe in ["/tmp/evil-firefox", "/usr/bin/firefox-esr", "/tmp/firefox2"] {
            assert_eq!(
                classify_sender_identity("firefox", "Firefox", None, Some(&creds(exe))),
                IdentityVerdict::Mismatch,
                "{exe}"
            );
        }
        // Proxies/interpreters are unverified, not mismatched:
        // the real client behind them is unknowable.
        for exe in [
            "/usr/bin/notify-send",
            "/usr/bin/python3.12",
            "/usr/bin/python",
            "/usr/lib/xdg-desktop-portal",
            "/bin/bash",
        ] {
            assert_eq!(
                classify_sender_identity("firefox", "Firefox", None, Some(&creds(exe))),
                IdentityVerdict::Unverified,
                "{exe}"
            );
        }
        // A proxy claiming itself verifies.
        assert_eq!(
            classify_sender_identity(
                "notify-send",
                "notify-send",
                None,
                Some(&creds("/usr/bin/notify-send"))
            ),
            IdentityVerdict::Verified
        );
        // Missing/unusable credentials fail closed.
        assert_eq!(
            classify_sender_identity("firefox", "Firefox", None, None),
            IdentityVerdict::Unverified
        );
        assert_eq!(
            classify_sender_identity(
                "firefox",
                "Firefox",
                None,
                Some(&SenderCredentials {
                    pid: 0,
                    exe_path: Some("/usr/bin/firefox".into())
                })
            ),
            IdentityVerdict::Unverified
        );
        assert_eq!(
            classify_sender_identity(
                "firefox",
                "Firefox",
                None,
                Some(&SenderCredentials {
                    pid: 7,
                    exe_path: None
                })
            ),
            IdentityVerdict::Unverified
        );
        assert_eq!(exe_slug("/usr/bin/Firefox.exe"), Some("firefox".into()));
        assert_eq!(exe_slug("/"), None);
        // /proc stat start-time parsing with a hostile comm.
        let stat = "123 (weird ) name) S 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 999 20";
        #[cfg(unix)]
        assert_eq!(transport::parse_proc_stat_start_time(stat), Some(999));
        #[cfg(unix)]
        assert_eq!(transport::parse_proc_stat_start_time("garbage"), None);
    }

    #[test]
    fn depth_unverified_identity_cannot_inherit_claimed_app_privileges() {
        let mut server = NotificationServer::default();
        // Firefox is focus-allow-listed; Focus mode is on.
        server.center.focus = crate::model::FocusMode::Focus;
        server
            .center
            .permission_mut("firefox", "Firefox")
            .allow_in_focus = true;
        // An impostor executable claiming Firefox (with
        // desktop-entry) is delivered, but as unverified-evil:
        // no firefox permission row is touched and the focus
        // privilege is not inherited (silent, not banner).
        let evil = creds("/tmp/evil");
        let reply = server.handle_message_with_identity(
            &call(
                "Notify",
                notify_args(
                    vec![],
                    vec![hint_pair("desktop-entry", Value::String("firefox".into()))],
                ),
            ),
            1000,
            Some(&evil),
        );
        assert_eq!(reply, Reply::Return(vec![Value::UInt32(1)]));
        let n = server.center.get(1).unwrap();
        assert_eq!(n.app_id, "unverified-evil");
        assert_eq!(n.app_name, "Firefox (unverified)");
        assert!(server.center.permission("unverified-evil").is_some());
        assert!(
            server
                .event_log
                .iter()
                .any(|l| l.contains("identity=mismatch")),
            "{:?}",
            server.event_log
        );
        // The real Firefox (verified exe) keeps its identity
        // and its focus privilege: banner delivery.
        let firefox = creds("/usr/lib/firefox/firefox");
        let reply = server.handle_message_with_identity(
            &call(
                "Notify",
                notify_args(
                    vec![],
                    vec![hint_pair("desktop-entry", Value::String("firefox".into()))],
                ),
            ),
            1001,
            Some(&firefox),
        );
        assert_eq!(reply, Reply::Return(vec![Value::UInt32(2)]));
        assert_eq!(server.center.get(2).unwrap().app_id, "firefox");
        assert_eq!(server.center.get(2).unwrap().app_name, "Firefox");
        // No credentials at all (direct caller): unverified-unknown.
        let reply = server.handle_message(&call("Notify", notify_args(vec![], vec![])), 1002);
        assert_eq!(reply, Reply::Return(vec![Value::UInt32(3)]));
        assert_eq!(server.center.get(3).unwrap().app_id, "unverified-unknown");
        // Blocking the unverified identity blocks the impostor
        // without blocking real Firefox.
        server
            .center
            .permission_mut("unverified-evil", "Firefox (unverified)")
            .allowed = false;
        let reply = server.handle_message_with_identity(
            &call(
                "Notify",
                notify_args(
                    vec![],
                    vec![hint_pair("desktop-entry", Value::String("firefox".into()))],
                ),
            ),
            1003,
            Some(&evil),
        );
        assert_eq!(reply, Reply::Return(vec![Value::UInt32(0)]), "suppressed");
        // Credentials cache is bounded and rejects non-unique names.
        for i in 0..(MAX_CACHED_CREDENTIALS + 10) {
            server.store_sender_credentials(&format!(":1.{i}"), None);
        }
        assert!(server.credentials.len() <= MAX_CACHED_CREDENTIALS);
        server.store_sender_credentials("org.example.App", None);
        assert!(server
            .cached_sender_credentials("org.example.App")
            .is_none());
    }

    #[test]
    fn proof26_transient_not_persisted_or_history_and_merge_owner_body() {
        // transient hint: live banner only, never the shared
        // store and never history after close.
        let mut server = NotificationServer::default();
        let reply = server.handle_message(
            &call(
                "Notify",
                notify_args(vec![], vec![hint_pair("transient", Value::Bool(true))]),
            ),
            1000,
        );
        assert_eq!(reply, Reply::Return(vec![Value::UInt32(1)]));
        assert!(server.center.get(1).is_some(), "transient still shows live");
        let stored = crate::persist::serialize(&server.center);
        assert!(
            !stored.contains("Download complete"),
            "transient title persisted: {stored}"
        );
        assert!(
            !stored.contains("file.zip"),
            "transient body persisted: {stored}"
        );
        server.handle_message(&call("CloseNotification", vec![Value::UInt32(1)]), 1001);
        assert!(
            server.center.history().is_empty(),
            "transient entered history"
        );

        // Merge-owner: a disk item colliding on id/app/title/
        // created but with a different body is a different
        // notification; the original sender must not own it.
        let mut server2 = NotificationServer::default();
        server2.handle_message(&call("Notify", notify_args(vec![], vec![])), 2000);
        let owned = server2.center.get(1).unwrap().clone();
        let mut disk = Center::default();
        disk.post(
            crate::model::NewNotification::new(
                owned.app_id.clone(),
                owned.app_name.clone(),
                owned.title.clone(),
                "a different body entirely",
            ),
            2000,
        )
        .unwrap();
        server2.center = crate::persist::merge_centers(&Center::default(), &server2.center, &disk);
        server2.retain_live();
        assert_eq!(
            server2.center.get(1).unwrap().body,
            "a different body entirely"
        );
        server2.handle_message(&call("CloseNotification", vec![Value::UInt32(1)]), 2001);
        assert!(
            server2.center.get(1).is_some(),
            "ownership transferred across merge on title alone"
        );
    }

    #[test]
    fn proof53_proc_stat_canonical() {
        #[cfg(unix)]
        {
            let tail = "S 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 999 20";
            assert_eq!(
                transport::parse_proc_stat_start_time(&format!("123 (init) {tail}")),
                Some(999)
            );
            for bad in [
                format!(") {tail}"),
                format!("0123 (init) {tail}"),
                format!("+123 (init) {tail}"),
                format!("123 init) {tail}"),
                format!("123 () {tail}"),
                "123 (init) S 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 +999 20".into(),
                "123 (init) S 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 0999 20".into(),
                "123 (init) S 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 0 20".into(),
            ] {
                assert_eq!(transport::parse_proc_stat_start_time(&bad), None, "{bad}");
            }
        }
    }
}

#[cfg(test)]
mod proof163_tests {
    use super::tests::{call, hint_pair, notify_args};
    use super::*;

    fn invalid(reply: &Reply) -> bool {
        matches!(
            reply,
            Reply::Error {
                name: "org.freedesktop.DBus.Error.InvalidArgs",
                ..
            }
        )
    }

    #[test]
    fn proof163_duplicate_or_malformed_hints_refused_whole() {
        // Duplicate consumed hints are ambiguous: first-wins
        // would persist a transient notification, downgrade a
        // critical one, or verify the wrong desktop-entry.
        for hints in [
            vec![
                hint_pair("transient", Value::Bool(false)),
                hint_pair("transient", Value::Bool(true)),
            ],
            vec![
                hint_pair("urgency", Value::Byte(0)),
                hint_pair("urgency", Value::Byte(2)),
            ],
            vec![
                hint_pair("desktop-entry", Value::String("org.mozilla.firefox".into())),
                hint_pair("desktop-entry", Value::String("org.evil.app".into())),
            ],
        ] {
            let mut server = NotificationServer::default();
            let reply = server.handle_message(&call("Notify", notify_args(vec![], hints)), 1000);
            assert!(invalid(&reply), "{reply:?}");
            assert!(server.center.items().is_empty());
        }
        // A consumed hint buried past many unknown hints is
        // honored, never silently defaulted.
        let mut hints: Vec<(Value, Value)> = (0..64)
            .map(|i| hint_pair(&format!("x-{i}"), Value::Bool(true)))
            .collect();
        hints.push(hint_pair("transient", Value::Bool(true)));
        let mut server = NotificationServer::default();
        let reply = server.handle_message(&call("Notify", notify_args(vec![], hints)), 1000);
        assert!(matches!(reply, Reply::Return(_)), "{reply:?}");
        assert!(server.center.items()[0].transient);
    }

    #[test]
    fn proof163_sender_name_and_desktop_entry_canonical() {
        assert!(is_unique_sender_name(":1.42"));
        for bad in [":0.42", ":01.42", ":1.042", ":1.0 ", " :1.42"] {
            assert!(!is_unique_sender_name(bad), "{bad:?}");
        }
        let creds = SenderCredentials {
            pid: 4242,
            exe_path: Some("/usr/lib/firefox/firefox".into()),
        };
        assert_eq!(
            classify_sender_identity(
                "firefox",
                "Firefox",
                Some("org.mozilla.firefox"),
                Some(&creds)
            ),
            IdentityVerdict::Verified
        );
        // Padded / empty-component / path-like desktop-entry
        // spellings are not repaired into a verified identity.
        for entry in [
            " org.mozilla.firefox",
            "org.mozilla.firefox ",
            "org..firefox",
            ".firefox",
            "org.mozilla.firefox.desktop.desktop",
            "../firefox",
            "org.mozilla.firefox\u{a0}",
        ] {
            assert_ne!(
                classify_sender_identity("other", "Other", Some(entry), Some(&creds)),
                IdentityVerdict::Verified,
                "{entry:?}"
            );
        }
    }

    #[test]
    fn identity_binds_to_retained_app_not_any_claim() {
        let creds = |exe: &str| SenderCredentials {
            pid: 42,
            exe_path: Some(exe.into()),
        };
        // Firefox exe + bank desktop-entry: not verified as bank.
        assert_ne!(
            classify_sender_identity(
                "com-bank-app",
                "Firefox",
                Some("com.bank.app"),
                Some(&creds("/usr/bin/firefox"))
            ),
            IdentityVerdict::Verified
        );
        // Last-component match retains exe slug, display marked.
        let mut new = NewNotification::new("com-bank-app", "Bank", "t", "b");
        let v = apply_sender_identity(&mut new, Some("com.bank.app"), Some(&creds("/usr/bin/app")));
        assert_eq!(v, IdentityVerdict::Verified);
        assert_eq!(new.app_id, "app");
        assert!(new.app_name.contains("(unverified)"), "{}", new.app_name);
        // Proxy exe cannot display as the bank.
        let mut new = NewNotification::new("python3", "Bank", "t", "b");
        apply_sender_identity(&mut new, Some("python3"), Some(&creds("/usr/bin/python3")));
        assert!(new.app_name.contains("(unverified)"), "{}", new.app_name);
    }
}

#[cfg(test)]
mod mutation_signal_owner_exe_hardening_tests {
    use super::tests::{call, notify_args};
    use super::*;
    use crate::model::SoundDecision;

    fn creds(exe: &str) -> SenderCredentials {
        SenderCredentials {
            pid: 4242,
            exe_path: Some(exe.into()),
        }
    }

    #[test]
    fn mutation_sequence_not_log_length() {
        let mut server = NotificationServer::default();
        // Read-only call: no mutation.
        let seq = server.mutation_sequence();
        server.handle_message(&call("GetCapabilities", vec![]), 1000);
        assert_eq!(server.mutation_sequence(), seq);
        // Fill the bounded log to its cap: length stops
        // changing, the sequence must not.
        for i in 0..(MAX_EVENT_LOG + 10) {
            server.push_log(format!("filler {i}"));
        }
        assert_eq!(server.event_log.len(), MAX_EVENT_LOG);
        let seq = server.mutation_sequence();
        let log_len = server.event_log.len();
        server.handle_message(&call("Notify", notify_args(vec![], vec![])), 1000);
        assert_eq!(server.event_log.len(), log_len, "log is capped");
        assert_ne!(server.mutation_sequence(), seq, "mutation still counted");
        // Close by owner and dismiss also count; a no-op close
        // of an unknown id does not.
        let seq = server.mutation_sequence();
        server.handle_message(&call("CloseNotification", vec![Value::UInt32(999)]), 1001);
        assert_eq!(server.mutation_sequence(), seq);
        server.handle_message(&call("CloseNotification", vec![Value::UInt32(1)]), 1001);
        assert_ne!(server.mutation_sequence(), seq);
    }

    #[test]
    fn flush_signals_retains_failed_and_successors() {
        let mut server = NotificationServer::default();
        server.handle_message(&call("Notify", notify_args(vec![], vec![])), 1000);
        server.handle_message(&call("Notify", notify_args(vec![], vec![])), 1001);
        assert!(server.dismiss(1, 1002));
        assert!(server.dismiss(2, 1003));
        // First send succeeds, second fails: the failed signal
        // stays queued, in order, for a retry.
        let mut attempts = 0;
        let result = server.flush_signals_with(|_| {
            attempts += 1;
            if attempts == 1 {
                Ok(())
            } else {
                Err("bus gone".into())
            }
        });
        assert!(result.is_err());
        let pending = server.pending_signal().expect("failed signal retained");
        assert_eq!(pending.member, "NotificationClosed");
        assert_eq!(pending.args[0], Value::UInt32(2));
        // Retry now succeeds and drains exactly the remainder.
        let sent = server.flush_signals_with(|_| Ok(())).unwrap();
        assert_eq!(sent, 1);
        assert!(server.pending_signal().is_none());
        assert!(server.drain_signals().is_empty());
    }

    #[test]
    fn owner_record_binds_name_sound_read_snooze() {
        let mut server = NotificationServer::default();
        server.handle_message(&call("Notify", notify_args(vec![], vec![])), 1000);
        let item = server.center.get(1).unwrap().clone();
        let record = OwnerRecord::of(":1.42", &item);
        assert!(record.matches(&item));
        let mut changed = item.clone();
        changed.app_name = "Bank".into();
        assert!(!record.matches(&changed), "app_name swap");
        let mut changed = item.clone();
        changed.sound_name = Some("bell".into());
        assert!(!record.matches(&changed), "sound_name swap");
        let mut changed = item.clone();
        changed.sound = SoundDecision::Silent("sender asked for no sound".into());
        assert!(!record.matches(&changed), "sound decision swap");
        let mut changed = item.clone();
        changed.read = true;
        assert!(!record.matches(&changed), "read swap");
        let mut changed = item.clone();
        changed.snoozed_until_unix = Some(9999);
        assert!(!record.matches(&changed), "snooze swap");

        // End to end: once the user has read it, the creating
        // connection's CloseNotification is a fail-closed no-op.
        assert!(server.center.mark_read(1));
        server.handle_message(&call("CloseNotification", vec![Value::UInt32(1)]), 1001);
        assert!(server.center.get(1).is_some(), "read item closed by sender");
    }

    #[test]
    fn exe_identity_requires_exact_basename() {
        // Exact (case/.exe/(deleted) aside) still verifies.
        for exe in [
            "/usr/bin/firefox",
            "/usr/bin/Firefox.exe",
            "/opt/firefox (deleted)",
        ] {
            assert_eq!(
                classify_sender_identity("firefox", "Firefox", None, Some(&creds(exe))),
                IdentityVerdict::Verified,
                "{exe}"
            );
        }
        // Slug-folded lookalikes do not verify.
        for exe in [
            "/tmp/firefox ",
            "/tmp/ firefox",
            "/tmp/.firefox",
            "/tmp/firefox.",
            "/tmp/firefox!",
            "/tmp/firefox\u{fffd}",
            "/tmp/firefox\u{200b}",
            "firefox",
            "//usr/bin/firefox",
            "/usr/./bin/firefox",
            "/usr/../usr/bin/firefox",
            "/usr/bin/firefox/",
        ] {
            assert_ne!(
                classify_sender_identity("firefox", "Firefox", None, Some(&creds(exe))),
                IdentityVerdict::Verified,
                "{exe:?}"
            );
        }
        // Underscore/double-dash folding must not cross identities.
        assert_ne!(
            classify_sender_identity("fire-fox", "Fire Fox", None, Some(&creds("/tmp/fire_fox"))),
            IdentityVerdict::Verified
        );
        assert_ne!(
            classify_sender_identity("fire-fox", "Fire Fox", None, Some(&creds("/tmp/fire--fox"))),
            IdentityVerdict::Verified
        );
        // Over-long basename cannot truncate into the claim.
        let long = format!("/tmp/{}x", "a".repeat(200));
        assert_ne!(
            classify_sender_identity(
                &"a".repeat(128),
                &"a".repeat(128),
                None,
                Some(&creds(&long))
            ),
            IdentityVerdict::Verified
        );
        // Proxy labelling still works for dotted interpreters,
        // and the verdict stays unverified, not verified.
        assert_eq!(exe_slug("/usr/bin/python3.12"), Some("python3-12".into()));
        assert_eq!(
            classify_sender_identity(
                "firefox",
                "Firefox",
                None,
                Some(&creds("/usr/bin/python3.12"))
            ),
            IdentityVerdict::Unverified
        );
        // Replacement-char basename does not even label.
        assert_eq!(exe_slug("/tmp/firefox\u{fffd}"), None);
    }
}

#[cfg(test)]
mod depth2_dbus_hardening_tests {
    use super::tests::{call, call_from, hint_pair, notify_args};
    use super::*;

    fn creds(exe: &str) -> SenderCredentials {
        SenderCredentials {
            pid: 4242,
            exe_path: Some(exe.into()),
        }
    }

    #[test]
    fn debug_output_redacts_sender_content() {
        let signal = OutgoingSignal {
            member: "ActionInvoked",
            args: vec![Value::UInt32(1), Value::String("secret-action".into())],
        };
        assert!(!format!("{signal:?}").contains("secret-action"));
        let reply = Reply::Error {
            name: "org.freedesktop.DBus.Error.UnknownObject",
            message: "no object at /secret/path".into(),
        };
        let dbg = format!("{reply:?}");
        assert!(!dbg.contains("/secret/path"), "{dbg}");
        let dbg = format!("{:?}", creds("/home/alice/bin/firefox"));
        assert!(!dbg.contains("alice"), "{dbg}");
    }

    #[test]
    fn sender_name_components_fit_u32() {
        assert!(is_unique_sender_name(":1.4294967295"));
        assert!(!is_unique_sender_name(":1.4294967296"));
        assert!(!is_unique_sender_name(":4294967296.1"));
    }

    #[test]
    fn exe_caps_case_and_multibyte_boundary() {
        assert_eq!(exe_slug(&format!("/tmp/{}", "a".repeat(5000))), None);
        assert_eq!(exe_slug(&format!("/{}", "a".repeat(2000))), None);
        assert_eq!(exe_slug("/usr/bin/Firefox.EXE"), Some("firefox".into()));
        // len-4 lands inside a multi-byte char: no panic.
        assert!(exe_slug("/tmp/aééa").is_some());
        assert_eq!(
            classify_sender_identity(
                "firefox",
                "Firefox",
                None,
                Some(&creds("/usr/bin/Firefox.EXE"))
            ),
            IdentityVerdict::Verified
        );
        // Runtimes/launchers are unverified, not mismatched.
        for exe in ["/usr/bin/java", "/usr/bin/electron", "/usr/bin/deno"] {
            assert_eq!(
                classify_sender_identity("firefox", "Firefox", None, Some(&creds(exe))),
                IdentityVerdict::Unverified,
                "{exe}"
            );
        }
    }

    #[test]
    fn malformed_desktop_entry_never_falls_back_to_app_name() {
        // Exe and app_name agree, but a malformed desktop-entry
        // was claimed: verification must bind to it or fail.
        for entry in ["com.bank.app ", "firefox.desktop.desktop", "", "My App"] {
            assert_ne!(
                classify_sender_identity(
                    "firefox",
                    "Firefox",
                    Some(entry),
                    Some(&creds("/usr/bin/firefox"))
                ),
                IdentityVerdict::Verified,
                "{entry:?}"
            );
        }
        // Claimed app id must be the retained identity.
        assert_ne!(
            classify_sender_identity(
                "com-bank-app",
                "Bank",
                Some("org.mozilla.firefox"),
                Some(&creds("/usr/bin/firefox"))
            ),
            IdentityVerdict::Verified
        );
        // End to end: `.desktop` suffix entry still verifies
        // and retains the exe identity, unmarked.
        let mut server = NotificationServer::default();
        let reply = server.handle_message_with_identity(
            &call(
                "Notify",
                notify_args(
                    vec![],
                    vec![hint_pair(
                        "desktop-entry",
                        Value::String("org.mozilla.firefox.desktop".into()),
                    )],
                ),
            ),
            1000,
            Some(&creds("/usr/lib/firefox/firefox")),
        );
        assert_eq!(reply, Reply::Return(vec![Value::UInt32(1)]));
        assert_eq!(server.center.get(1).unwrap().app_id, "firefox");
        assert_eq!(server.center.get(1).unwrap().app_name, "Firefox");
    }

    #[test]
    fn unverified_long_exe_ids_do_not_truncate_collide() {
        let mk = |tail: &str| {
            let exe = format!("/tmp/{}{tail}", "a".repeat(120));
            let mut new = NewNotification::new("bank", "Bank", "t", "b");
            apply_sender_identity(&mut new, None, Some(&creds(&exe)));
            new.app_id
        };
        let a = mk("xxxxxxxx");
        let b = mk("yyyyyyyy");
        assert_ne!(a, b);
        assert!(a.len() <= 128 && b.len() <= 128, "{a} {b}");
        assert!(a.starts_with("unverified-"));
    }

    #[test]
    fn credentials_cache_normalizes_hostile_blobs() {
        let mut server = NotificationServer::default();
        server.store_sender_credentials(
            ":1.7",
            Some(SenderCredentials {
                pid: 0,
                exe_path: Some("/usr/bin/firefox".into()),
            }),
        );
        assert_eq!(server.cached_sender_credentials(":1.7"), Some(None));
        server.store_sender_credentials(
            ":1.8",
            Some(SenderCredentials {
                pid: 9,
                exe_path: Some("x".repeat(100_000)),
            }),
        );
        let cached = server.cached_sender_credentials(":1.8").unwrap().unwrap();
        assert_eq!(cached.exe_path, None);
    }

    #[test]
    fn notify_grammar_duplicates_and_signatures() {
        // Duplicate/empty action keys refused whole.
        for actions in [
            vec!["default", "Open", "default", "Again"],
            vec!["", "Open"],
        ] {
            let mut server = NotificationServer::default();
            let reply = server.handle_message(&call("Notify", notify_args(actions, vec![])), 1000);
            assert!(
                matches!(
                    reply,
                    Reply::Error {
                        name: "org.freedesktop.DBus.Error.InvalidArgs",
                        ..
                    }
                ),
                "{reply:?}"
            );
            assert!(server.center.items().is_empty());
        }
        // Duplicate unknown hints and malformed hint keys too.
        for hints in [
            vec![
                hint_pair("x-vendor", Value::Bool(true)),
                hint_pair("x-vendor", Value::Bool(false)),
            ],
            vec![hint_pair("bad key", Value::Bool(true))],
            vec![hint_pair("", Value::Bool(true))],
            vec![hint_pair(&"k".repeat(129), Value::Bool(true))],
        ] {
            let mut server = NotificationServer::default();
            let reply = server.handle_message(&call("Notify", notify_args(vec![], hints)), 1000);
            assert!(
                matches!(
                    reply,
                    Reply::Error {
                        name: "org.freedesktop.DBus.Error.InvalidArgs",
                        ..
                    }
                ),
                "{reply:?}"
            );
            assert!(server.center.items().is_empty());
        }
        // Hand-built args: wrong element signatures and a
        // variant whose declared signature lies about its
        // inner value are refused (direct notify path).
        let mut server = NotificationServer::default();
        let mut args = notify_args(vec![], vec![]);
        args[5] = Value::array("i", vec![]);
        assert!(matches!(
            server.notify(":1.42", &args, 1000, None),
            Reply::Error {
                name: "org.freedesktop.DBus.Error.InvalidArgs",
                ..
            }
        ));
        let mut args = notify_args(vec![], vec![]);
        args[6] = Value::array("s", vec![]);
        assert!(matches!(
            server.notify(":1.42", &args, 1000, None),
            Reply::Error {
                name: "org.freedesktop.DBus.Error.InvalidArgs",
                ..
            }
        ));
        let args = notify_args(
            vec![],
            vec![(
                Value::String("urgency".into()),
                Value::Variant {
                    signature: "s".into(),
                    value: Box::new(Value::Byte(2)),
                },
            )],
        );
        assert!(matches!(
            server.notify(":1.42", &args, 1000, None),
            Reply::Error {
                name: "org.freedesktop.DBus.Error.InvalidArgs",
                ..
            }
        ));
        assert!(server.center.items().is_empty());
    }

    #[test]
    fn global_flood_cap_survives_sender_rotation() {
        let mut server = NotificationServer::default();
        // Five senders exhaust the global budget at their
        // per-sender caps; a sixth, fresh connection is
        // still limited.
        for sender in 1..=5 {
            for _ in 0..MAX_NOTIFY_PER_SENDER_PER_MINUTE {
                let reply = server.handle_message(
                    &call_from(
                        &format!(":1.{sender}"),
                        "Notify",
                        notify_args(vec![], vec![]),
                    ),
                    1000,
                );
                assert!(matches!(reply, Reply::Return(_)), "{reply:?}");
            }
        }
        assert!(server.notify_rate_limited(":1.99"));
        let reply = server.handle_message(
            &call_from(":1.99", "Notify", notify_args(vec![], vec![])),
            1000,
        );
        assert!(
            matches!(
                reply,
                Reply::Error {
                    name: "org.freedesktop.DBus.Error.LimitsExceeded",
                    ..
                }
            ),
            "{reply:?}"
        );
    }

    #[test]
    fn dropped_signals_are_counted_not_fabricated() {
        let mut server = NotificationServer::default();
        for _ in 0..(MAX_PENDING_SIGNALS + 5) {
            server.push_signal(OutgoingSignal {
                member: "NotificationClosed",
                args: vec![Value::UInt32(1), Value::UInt32(2)],
            });
        }
        assert_eq!(server.dropped_signal_count(), 5);
        assert_eq!(server.drain_signals().len(), MAX_PENDING_SIGNALS);
        // Unrepresentable id: no signal naming id 0.
        server.queue_closed(u64::MAX, &CloseReason::Dismissed);
        assert_eq!(server.dropped_signal_count(), 6);
        assert!(server.drain_signals().is_empty());
    }

    #[test]
    fn unknown_interface_distinct_from_unknown_method() {
        let mut server = NotificationServer::default();
        let mut msg = Message::method_call(
            1,
            Some(DBUS_INTERFACE),
            DBUS_OBJECT_PATH,
            Some("org.example.Nope"),
            "Whatever",
            &[],
        )
        .unwrap();
        msg.fields.sender = Some(":1.42".into());
        assert!(matches!(
            server.handle_message(&msg, 0),
            Reply::Error {
                name: "org.freedesktop.DBus.Error.UnknownInterface",
                ..
            }
        ));
        let mut msg = Message::method_call(
            1,
            Some(DBUS_INTERFACE),
            DBUS_OBJECT_PATH,
            Some("org.freedesktop.DBus.Properties"),
            "GetAll",
            &[Value::String("org.example.Nope".into())],
        )
        .unwrap();
        msg.fields.sender = Some(":1.42".into());
        assert!(matches!(
            server.handle_message(&msg, 0),
            Reply::Error {
                name: "org.freedesktop.DBus.Error.UnknownInterface",
                ..
            }
        ));
        // Known interface, unknown member stays UnknownMethod.
        assert!(matches!(
            server.handle_message(&call("Explode", vec![]), 0),
            Reply::Error {
                name: "org.freedesktop.DBus.Error.UnknownMethod",
                ..
            }
        ));
    }

    #[test]
    fn proc_stat_grammar_is_strict() {
        #[cfg(unix)]
        {
            let tail = "S 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 999 20";
            assert_eq!(
                transport::parse_proc_stat_start_time(&format!("123 (init) {tail}")),
                Some(999)
            );
            for bad in [
                // Garbage state / non-numeric fields / pid past ceiling.
                "123 (init) Q 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 999 20".into(),
                "123 (init) S x 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 999 20".into(),
                "123 (init) S 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 999 junk".into(),
                "123 (init) S 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 -999 20".into(),
                format!("99999999 (init) {tail}"),
                format!("123 ({}) {tail}", "x".repeat(100)),
                "x".repeat(5000),
            ] {
                assert_eq!(
                    transport::parse_proc_stat_start_time(&bad),
                    None,
                    "{bad:.60}"
                );
            }
            // Signed fields (tpgid/nice) remain valid.
            assert_eq!(
                transport::parse_proc_stat_start_time(
                    "123 (init) S 1 2 3 4 -1 6 7 8 9 10 11 12 13 14 15 16 17 18 999 20"
                ),
                Some(999)
            );
        }
    }
}
