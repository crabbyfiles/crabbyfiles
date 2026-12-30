//! Android JNI bridge for the nearby-sharing PAKE (protocol v3).
//!
//! Why this exists: the desktop PAKE is a SPAKE2-style protocol over
//! ristretto255 (`crabby_core::nearby::PakeInitiator` /
//! `PakeResponder`, group arithmetic by curve25519-dalek behind
//! foundation). The Kotlin companion must not hand-roll that group
//! arithmetic, and JCA has no ristretto255. So the Android app ships
//! this crate as `libcrabby_nearby_jni.so` and calls the *same* Rust
//! state machines the desktop runs; Kotlin owns sockets, Noise, and
//! UI, Rust owns the PAKE. See `docs/ANDROID.md`.
//!
//! Surface (Kotlin: `NativePake.kt`, all `ByteArray` in/out, `null`
//! on any failure — wrong PIN, malformed share, bad handle — so no
//! error detail leaks to a network peer through the UI):
//!
//! - `nativeInitiatorStart(secret) -> handle(8 BE) || kind||pA (33)`
//! - `nativeInitiatorFinish(handle, pB||cB) -> psk || cA (64)`
//! - `nativeResponderStart(secret, kind||pA) -> handle(8 BE) || pB||cB (64)`
//! - `nativeResponderVerify(handle, cA) -> psk (32)`
//! - `nativeClose(handle)` — abandon a state (secrets wiped on drop)
//! - `nativeRotate()` — explicit PIN/token rotation: every live
//!   state is invalidated and the PIN budget resets. Additive:
//!   older Kotlin that never calls it keeps the presentation-
//!   detected rotation below, whose token-first case cannot be
//!   detected here (a changed token with no PIN presentation
//!   leaves old responders live until expiry), so Kotlin should
//!   call this (or close every state) when the pair rotates.
//!
//! Handles are opaque, unguessable registry ids, never pointers,
//! so a stale or forged handle from Kotlin cannot dereference
//! freed memory or address another handshake's state by counting
//! up from a known handle. Finish/verify consume the handle
//! exactly once. Every failure returns `null`: pending JNI
//! exceptions from the array calls are cleared here rather than
//! propagating into Kotlin as a throw the contract never promised.
//!
//! Registry discipline: slots are reserved *before* the PAKE
//! crypto runs (a full registry rejects without burning group
//! arithmetic), each role is capped so responder starts cannot
//! starve locally initiated handshakes, and PIN responder
//! attempts carry the same budget as core's `PinGuard` (five
//! failed/in-flight guesses, then exhaustion; token responders
//! are unaffected and cannot take the slots guaranteed to PIN
//! responders). The guess is tested by the responder *reply*
//! (`cB`), not by verify, so every terminal path of a live PIN
//! responder — verify failure, `close`, expiry — spends budget
//! exactly once; only a reply that was never delivered (output
//! write failure) is free. Exhaustion does not clear when the
//! lockout interval elapses: it clears when Kotlin presents a
//! *different* PIN (rotation, detected by fingerprint), which
//! also invalidates every live responder (PIN and token: the
//! pair rotates together; old-secret initiators are displaced
//! too, while a new-secret initiator started before the
//! rotation commits survives it; explicit `nativeRotate`
//! invalidates everything, and taken token verifies /
//! initiator finishes are epoch-gated at delivery, rechecked
//! after the Java output write). Kotlin contract:
//! `nativeRotate` and secret presentation must be
//! user-confirmed local actions, never peer-triggerable, and
//! rotate/close must be serialized against in-flight calls
//! and use of returned arrays — native code cannot retract a
//! `ByteArray` already handed back. Taken states count
//! against the registry caps until delivery, delivery
//! refuses past the state-age deadline, and responder and
//! initiator starts are rate-capped per minute as well as
//! concurrency-capped (cheap refusals spend no rate budget). A rotation candidate whose share is
//! malformed, or that is refused for capacity, does *not*
//! commit the rotation — the old budget and responders stand,
//! including under concurrent presentation races: the
//! committing reserve is epoch-conditional, and concurrent
//! rotation-candidate share validation is capped. Rotating
//! back to a recently exhausted PIN does not recycle its
//! budget (only explicit `nativeRotate` clears that memory),
//! and a stale verify from an older generation (A→B→A
//! included) neither delivers a PSK nor spends/clears the
//! current budget. The PIN fingerprint is keyed per process
//! and cleared once the budget is idle (no failures,
//! exhaustion, in-flight, pending attempts, or live token
//! responders), so it is not retained indefinitely;
//! re-adopting a fingerprint after an idle clear displaces
//! nothing. Expiry
//! is lazy — pruned on every export, not by a timer — so Kotlin
//! must still `close` states it abandons and wipe its own
//! secret/PSK `ByteArray`s; Rust can only wipe the copies it
//! owns.
//!
//! JNI plumbing: no `jni` crate (dependency policy: pure-Rust
//! audited crates only, and this needs seven functions). The
//! `JNINativeInterface` vtable layout is a stable ABI; the indices
//! used are ExceptionOccurred 15, ExceptionClear 17,
//! DeleteLocalRef 23, GetArrayLength 171, NewByteArray 176,
//! GetByteArrayRegion 200, SetByteArrayRegion 208 (JNI spec,
//! chapter 4). The tests below drive these exports through a fake
//! vtable at exactly those indices. Note the workspace release
//! profile is `panic=abort`: the `catch_unwind` guards below only
//! convert panics to `null` in unwind builds, so the shipped
//! paths avoid known panic sources (Unix handle generation is
//! fallible; the non-Unix desktop-rlib token path can still
//! panic inside core on RNG failure) rather than relying on
//! unwinding. Unwind-build recovery is nevertheless guarded:
//! a panic between take and record charges the PIN attempt,
//! and a panic after a start fills its slot abandons the
//! undelivered state instead of orphaning it.

#[cfg(not(unix))]
use crabby_core::nearby::generate_pairing_token;
use crabby_core::nearby::{PakeInitiator, PakeResponder, SECRET_KIND_PIN, SECRET_KIND_TOKEN};
use std::ffi::c_void;
use std::sync::Mutex;

enum PakeState {
    Initiator(PakeInitiator),
    Responder(PakeResponder),
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Role {
    Initiator,
    Responder,
}

struct Entry {
    handle: i64,
    role: Role,
    /// PIN-kind responder: counts against the PIN attempt
    /// budget while reserved/live. Token responders and
    /// initiators never do.
    pin_responder: bool,
    /// Fingerprint of the local PIN this responder was started
    /// under (`Some` iff `pin_responder`): a verify/close from
    /// an older PIN generation must not spend or clear the
    /// current generation's budget.
    pin_fingerprint: Option<u64>,
    /// PIN budget generation at reserve time. Rotation bumps
    /// the registry generation, so a verify taken under an old
    /// generation neither blocks nor decrements the new
    /// generation's pending count (A→B→A included).
    pin_generation: u64,
    /// Explicit-rotation epoch at reserve time. Presentation
    /// rotation displaces responders only and must not kill
    /// a new-secret initiator started before it commits, so
    /// initiator finish is gated on this epoch (bumped only
    /// by `nativeRotate`), not the PIN generation.
    rotate_epoch: u64,
    /// Initiators only: `(kind, keyed secret fingerprint)` so
    /// presentation rotation can displace old-secret
    /// initiators while a new-secret initiator started before
    /// the rotation commits survives it.
    secret_tag: Option<(u8, u64)>,
    /// `None` while the slot is reserved and the PAKE crypto
    /// is still running outside the lock. Boxed so registry
    /// moves copy a pointer, not inline secret scalars.
    state: Option<Box<PakeState>>,
    created: std::time::Instant,
}

/// Fixed-slot registry: no HashMap rehash/growth copies of
/// entries, and the bound is structural. Also carries the PIN
/// responder attempt budget (mirrors core `PinGuard`:
/// `PIN_MAX_ATTEMPTS` / `PIN_LOCKOUT_SECS`).
struct Registry {
    slots: [Option<Entry>; MAX_STATES],
    pin_failures: u32,
    pin_locked_until: Option<std::time::Instant>,
    /// PIN responders taken for verify whose outcome has not
    /// been recorded yet. Counted against the budget so the
    /// take→verify→record window cannot admit a replacement
    /// guess (core completes attempts atomically).
    /// Pending attempts of the *current* generation only;
    /// rotation zeroes it and old-generation records do not
    /// decrement it.
    pin_pending: u32,
    pin_generation: u64,
    /// Budget spent: PIN starts refuse until rotation (a
    /// different PIN fingerprint), not merely until the
    /// lockout interval elapses — mirroring core `PinGuard`'s
    /// `exhausted`, which only `rotate` clears.
    pin_exhausted: bool,
    /// Fingerprint of the PIN generation the budget belongs
    /// to. Only ever compared for equality; the PIN itself is
    /// not stored.
    pin_fingerprint: Option<u64>,
    /// Rotation candidates currently validating their share
    /// before reserving (crypto outside the lock). Capped so
    /// a concurrent rotation-candidate flood cannot burn
    /// unbounded PAKE arithmetic bypassing the slot caps.
    rotation_precompute: u32,
    rotate_epoch: u64,
    /// Recently exhausted PIN fingerprints (ring): rotating
    /// away and back must not recycle a fresh guessing
    /// budget for the same PIN. Cleared only by explicit
    /// `nativeRotate`, which asserts a genuine pair rotation.
    exhausted_fingerprints: [Option<u64>; 64],
    exhausted_next: usize,
    /// Recently rotated-away PINs with nonzero failures:
    /// rotating away and back restores the failure count
    /// instead of recycling a fresh budget. Cleared only by
    /// explicit `nativeRotate` (or a success on that PIN).
    recent_failures: [(Option<u64>, u32); 32],
    recent_next: usize,
    /// Taken responder/initiator states not yet delivered:
    /// they still hold secret material, so they count
    /// against the caps and block fingerprint idle-clear
    /// (a taken token verify must stay visible to rotation).
    pending_responders: u32,
    pending_initiators: u32,
    /// Responder-start rate window (sequential crypto churn
    /// bound; concurrency caps alone do not bound cycles).
    responder_start_window: Option<std::time::Instant>,
    responder_starts_in_window: u32,
    /// Initiator-start rate window, mirroring the responder
    /// cap: sequential start/close cycles must not burn
    /// unbounded PAKE arithmetic on either role.
    initiator_start_window: Option<std::time::Instant>,
    initiator_starts_in_window: u32,
    /// Handles of taken states not yet delivered. A taken
    /// handle must never be reissued while its verify/finish
    /// is in flight, or a close/finish addressed to the old
    /// handshake could hit the new entry (and vice versa).
    taken_handles: [Option<i64>; MAX_STATES],
}

impl Registry {
    const fn new() -> Registry {
        Registry {
            slots: [const { None }; MAX_STATES],
            pin_failures: 0,
            pin_locked_until: None,
            pin_pending: 0,
            pin_generation: 0,
            pin_exhausted: false,
            pin_fingerprint: None,
            rotation_precompute: 0,
            rotate_epoch: 0,
            exhausted_fingerprints: [None; 64],
            exhausted_next: 0,
            recent_failures: [(None, 0); 32],
            recent_next: 0,
            pending_responders: 0,
            pending_initiators: 0,
            responder_start_window: None,
            responder_starts_in_window: 0,
            initiator_start_window: None,
            initiator_starts_in_window: 0,
            taken_handles: [None; MAX_STATES],
        }
    }
    fn occupied(&self) -> usize {
        self.slots.iter().filter(|s| s.is_some()).count()
    }
    fn role_occupied(&self, role: Role) -> usize {
        self.slots
            .iter()
            .flatten()
            .filter(|e| e.role == role)
            .count()
    }
    fn responder_occupied(&self) -> usize {
        self.role_occupied(Role::Responder)
    }
    /// Drop the retained PIN fingerprint once the budget is
    /// idle: it is a deterministic hash of a ~20-bit secret
    /// and need not outlive the accounting it tags. Caller
    /// holds the lock. Re-adoption after a clear is not
    /// rotation (see `reserve`).
    fn maybe_clear_pin_fingerprint_locked(&mut self) {
        // Not while a token responder is live: clearing would
        // make a later real PIN change mere adoption, and the
        // old-token responder would survive it undisplaced.
        // Retaining the (keyed) fingerprint lets that change
        // be detected as rotation; re-presenting the same PIN
        // is not rotation and the token still survives.
        if self.pin_failures == 0
            && !self.pin_exhausted
            && self.pin_pending == 0
            && self.pending_responders == 0
            && self.rotation_precompute == 0
            && self.pin_in_flight() == 0
            && !self
                .slots
                .iter()
                .flatten()
                .any(|e| e.role == Role::Responder && !e.pin_responder)
        {
            self.pin_fingerprint = None;
        }
    }
    fn pin_in_flight(&self) -> u32 {
        self.slots
            .iter()
            .flatten()
            .filter(|e| e.pin_responder)
            .count() as u32
    }
    /// Spend one unit of PIN budget. Caller holds the lock, so
    /// close/expiry/verify-failure accounting is atomic with
    /// the slot removal that frees the in-flight count.
    fn record_pin_failure_locked(&mut self, now: std::time::Instant) {
        self.pin_failures = self.pin_failures.saturating_add(1);
        if self.pin_failures >= MAX_PIN_ATTEMPTS && !self.pin_exhausted {
            self.pin_exhausted = true;
            self.pin_locked_until = now.checked_add(PIN_LOCKOUT);
            if let Some(fingerprint) = self.pin_fingerprint {
                if !self.exhausted_fingerprints.contains(&Some(fingerprint)) {
                    self.exhausted_fingerprints[self.exhausted_next] = Some(fingerprint);
                    self.exhausted_next =
                        (self.exhausted_next + 1) % self.exhausted_fingerprints.len();
                }
            }
        }
    }
    /// Remember the outgoing generation's nonzero failures
    /// at rotation, and restore (consuming) any remembered
    /// count for the incoming PIN. Returns restored count.
    fn rotate_failure_memory_locked(&mut self, incoming: Option<u64>) -> u32 {
        if self.pin_failures > 0 && self.pin_fingerprint.is_some() {
            let outgoing = self.pin_fingerprint;
            if let Some(slot) = self
                .recent_failures
                .iter_mut()
                .find(|(fp, _)| *fp == outgoing)
            {
                slot.1 = slot.1.max(self.pin_failures);
            } else {
                self.recent_failures[self.recent_next] = (outgoing, self.pin_failures);
                self.recent_next = (self.recent_next + 1) % self.recent_failures.len();
            }
        }
        let mut restored = 0;
        for slot in self.recent_failures.iter_mut() {
            if slot.0.is_some() && slot.0 == incoming {
                restored = slot.1;
                *slot = (None, 0);
            }
        }
        restored
    }
    fn forget_recent_failures_locked(&mut self, fingerprint: Option<u64>) {
        for slot in self.recent_failures.iter_mut() {
            if slot.0.is_some() && slot.0 == fingerprint {
                *slot = (None, 0);
            }
        }
    }
}

static STATES: Mutex<Registry> = Mutex::new(Registry::new());

/// Live PAKE states are bounded: a caller that starts states
/// without finishing/closing them fails closed instead of
/// growing the registry (each state holds secret material)
/// without limit.
const MAX_STATES: usize = 64;

/// Per-role cap below the total, so a flood of network-triggered
/// responder starts can never occupy every slot and lock out
/// locally initiated handshakes (and vice versa). Within the
/// responder role, token responders are additionally capped
/// `MAX_PIN_ATTEMPTS` below the role cap, and non-PIN starts
/// stop `MAX_PIN_ATTEMPTS` short of the total, so a token flood
/// cannot starve PIN pairing of slots either.
const MAX_ROLE_STATES: usize = 48;

/// Abandoned states expire: a PAKE handshake completes in
/// seconds, so a state older than this is dead weight holding
/// secret material — and without expiry, abandoned starts
/// would block every future handshake until process restart.
/// Pruning is lazy (on every export/registry operation); there
/// is no timer thread, so an idle process can hold an expired
/// state until the next call — Kotlin closing abandoned states
/// remains the primary cleanup.
const MAX_STATE_AGE: std::time::Duration = std::time::Duration::from_secs(300);

/// PIN guessing budget for responder verifies, mirroring core's
/// `PinGuard`: failed plus in-flight PIN attempts are capped,
/// then PIN responder starts lock out. Without this the JNI
/// surface would be an unbounded online guessing oracle for a
/// 6-digit PIN if Kotlin auto-responds to network starts.
const MAX_PIN_ATTEMPTS: u32 = 5;
const PIN_LOCKOUT: std::time::Duration = std::time::Duration::from_secs(300);

fn wipe(bytes: &mut [u8]) {
    // Volatile writes + fence: a plain fill of a buffer that is
    // about to be freed is exactly what an optimizer may elide.
    for byte in bytes.iter_mut() {
        // SAFETY: `byte` is a live, aligned `u8` from the slice.
        unsafe { std::ptr::write_volatile(byte, 0) };
    }
    std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
    std::hint::black_box(&*bytes);
}

/// Wipe a Vec's whole allocation, spare capacity included: a
/// buffer that once grew can hold secret residue beyond `len`.
fn wipe_vec_capacity(bytes: &mut Vec<u8>) {
    let capacity = bytes.capacity();
    if capacity > 0 {
        // Volatile per-byte, like `wipe`: a plain write_bytes
        // over a buffer about to be freed is a dead store an
        // optimizer may elide, fence notwithstanding.
        // SAFETY: the allocation is owned by `bytes` and holds
        // `capacity` bytes; writing zeros over all of it (the
        // spare part is uninitialized) is sound, and the Vec is
        // only dropped afterwards, never read.
        for offset in 0..capacity {
            unsafe { std::ptr::write_volatile(bytes.as_mut_ptr().add(offset), 0) };
        }
        std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
        std::hint::black_box(&*bytes);
    }
}

/// Remove expired entries, returning them so the caller drops
/// (wipes) them *after* releasing the registry lock. An
/// expired *live* PIN responder spends budget: its reply
/// already let the peer test a guess locally, so letting it
/// age out for free would recycle guesses forever. A
/// still-reserved slot (crypto never finished, no reply was
/// delivered) is free.
fn prune_locked(registry: &mut Registry, now: std::time::Instant) -> [Option<Entry>; MAX_STATES] {
    let mut expired: [Option<Entry>; MAX_STATES] = [const { None }; MAX_STATES];
    let mut next = 0;
    let mut budget_spent = 0u32;
    let current_fingerprint = registry.pin_fingerprint;
    let current_generation = registry.pin_generation;
    for slot in registry.slots.iter_mut() {
        let stale = matches!(
            slot,
            Some(entry)
                if now.saturating_duration_since(entry.created) >= MAX_STATE_AGE
        );
        if stale {
            let entry = slot.take();
            let spends_budget = matches!(
                &entry,
                Some(entry)
                    if entry.pin_responder && entry.state.is_some()
            ) && entry.as_ref().map(|e| e.pin_fingerprint)
                == Some(current_fingerprint)
                && entry.as_ref().map(|e| e.pin_generation) == Some(current_generation);
            if spends_budget {
                budget_spent = budget_spent.saturating_add(1);
            }
            expired[next] = entry;
            next += 1;
            wipe_slot(slot);
        }
    }
    for _ in 0..budget_spent {
        registry.record_pin_failure_locked(now);
    }
    registry.maybe_clear_pin_fingerprint_locked();
    expired
}

/// Zero a vacated slot's bytes (handle/pointer residue) and
/// restore a valid `None`.
fn wipe_slot(slot: &mut Option<Entry>) {
    // SAFETY: `slot` is `None` here (just taken); zeroing its
    // representation and immediately writing a fresh `None`
    // leaves a valid value, and nothing reads it in between.
    // Volatile, so the zeroing cannot be elided as a dead
    // store overwritten by the `None` discriminant.
    unsafe {
        let base = slot as *mut Option<Entry> as *mut u8;
        for offset in 0..std::mem::size_of::<Option<Entry>>() {
            std::ptr::write_volatile(base.add(offset), 0);
        }
        std::ptr::write(slot, None);
    }
}

/// Drop removed entries, then volatile-wipe the stack array
/// that held their moved copies (handle/fingerprint/pointer
/// residue), like `wipe_slot` does for registry slots.
fn drop_entries_wiped(mut entries: [Option<Entry>; MAX_STATES]) {
    for slot in entries.iter_mut() {
        drop(slot.take());
    }
    // `wipe_slot` zeroes each vacated slot's bytes and
    // restores a valid `None`, layout-safely.
    for slot in entries.iter_mut() {
        wipe_slot(slot);
    }
}

fn prune_expired_states() {
    let expired = {
        let mut registry = lock_states();
        prune_locked(&mut registry, std::time::Instant::now())
    };
    drop_entries_wiped(expired);
}

/// Wipe-on-drop wrapper: secret copies are cleared on every
/// exit path, including an early `?` from a later array read
/// and unwinding, not only on the happy path.
struct SecretVec(Vec<u8>);

impl SecretVec {
    #[cfg(test)]
    fn capacity(&self) -> usize {
        self.0.capacity()
    }
}

impl std::ops::Deref for SecretVec {
    type Target = [u8];
    fn deref(&self) -> &[u8] {
        &self.0
    }
}

/// Redacted: secret bytes must never reach a log via `{:?}`.
impl std::fmt::Debug for SecretVec {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "SecretVec(<redacted>)")
    }
}

impl PartialEq<[u8]> for SecretVec {
    fn eq(&self, other: &[u8]) -> bool {
        // Constant-time in the contents (length is not
        // secret here): no early exit on a mismatching byte.
        let mut diff = (self.0.len() ^ other.len()) as u64;
        for (a, b) in self.0.iter().zip(other.iter()) {
            diff |= u64::from(a ^ b);
        }
        std::hint::black_box(diff) == 0
    }
}

impl Drop for SecretVec {
    fn drop(&mut self) {
        wipe_vec_capacity(&mut self.0);
    }
}

#[cfg_attr(unix, allow(dead_code))] // non-Unix handle path only
struct SecretString(String);

impl std::fmt::Debug for SecretString {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "SecretString(<redacted>)")
    }
}

impl std::ops::Deref for SecretString {
    type Target = str;
    fn deref(&self) -> &str {
        &self.0
    }
}

impl Drop for SecretString {
    fn drop(&mut self) {
        // Zeroing keeps the length; the buffer is only freed
        // afterwards, never read as UTF-8 again. Capacity too:
        // growth residue must not outlive the wipe.
        wipe_vec_capacity(unsafe { self.0.as_mut_vec() });
    }
}

fn lock_states() -> std::sync::MutexGuard<'static, Registry> {
    loop {
        match STATES.lock() {
            Ok(guard) => return guard,
            Err(poisoned) => {
                // A panic interrupted a registry operation; fail
                // closed by clearing every state (secrets wiped
                // on drop) rather than trusting a half-updated
                // map, then clear the poison so later calls work.
                // The PIN budget is *preserved* — and live PIN
                // responders cleared here spend it, like any
                // other terminal path — so poisoning cannot hand
                // back a fresh set of guesses. Cleared states are
                // dropped after unlocking, like expired ones.
                let mut guard = poisoned.into_inner();
                let now = std::time::Instant::now();
                let mut cleared: [Option<Entry>; MAX_STATES] = [const { None }; MAX_STATES];
                let mut budget_spent = 0u32;
                let current_fingerprint = guard.pin_fingerprint;
                let current_generation = guard.pin_generation;
                for (dst, slot) in cleared.iter_mut().zip(guard.slots.iter_mut()) {
                    *dst = slot.take();
                    if matches!(
                        dst,
                        Some(entry) if entry.pin_responder && entry.state.is_some()
                    ) && dst.as_ref().map(|e| e.pin_fingerprint) == Some(current_fingerprint)
                        && dst.as_ref().map(|e| e.pin_generation) == Some(current_generation)
                    {
                        budget_spent = budget_spent.saturating_add(1);
                    }
                    wipe_slot(slot);
                }
                for _ in 0..budget_spent {
                    guard.record_pin_failure_locked(now);
                }
                // Invalidate taken states too: their delivery
                // gates read the epochs, so bump both (old PIN
                // records then read as stale generation and do
                // not decrement the new pending count). The
                // fingerprint is retained, not idle-cleared.
                guard.pin_generation = guard.pin_generation.wrapping_add(1);
                guard.rotate_epoch = guard.rotate_epoch.wrapping_add(1);
                guard.pin_pending = 0;
                STATES.clear_poison();
                drop(guard);
                drop_entries_wiped(cleared);
                // Re-lock for the caller; states registered by
                // other threads in the gap are new and valid.
            }
        }
    }
}

/// Parse a handle from the first 16 hex digits of a core
/// pairing token, masked to a positive `i64`. Only used on
/// non-Unix targets, where there is no `/dev/urandom`.
#[cfg(any(not(unix), test))]
fn handle_from_token(token: &str) -> Option<i64> {
    let hex = token.strip_prefix("ct1_")?.get(..16)?;
    let value = u64::from_str_radix(hex, 16).ok()? & (i64::MAX as u64);
    (value > 0).then_some(value as i64)
}

/// Unguessable capability, not a sequence: a caller that
/// learns one handle must not be able to finish, verify, or
/// close another handshake by counting. Fallible — RNG
/// failure returns `None` (Java `null`), never a panic, which
/// matters because the shipped release profile aborts on
/// panic. Drawn outside the registry lock.
fn random_handle() -> Option<i64> {
    for _ in 0..128 {
        let mut bytes = [0u8; 8];
        if !os_random(&mut bytes) {
            // Partial fill may hold random bytes; wipe anyway.
            wipe(&mut bytes);
            return None;
        }
        let value = u64::from_be_bytes(bytes) & (i64::MAX as u64);
        wipe(&mut bytes);
        if value > 0 {
            return Some(value as i64);
        }
    }
    None
}

#[cfg(unix)]
fn os_random(bytes: &mut [u8]) -> bool {
    use std::io::Read;
    use std::os::unix::fs::{FileTypeExt, OpenOptionsExt};
    // Android/Linux/macOS: /dev/urandom never blocks after
    // boot and is readable from the app sandbox. No weak
    // fallback: any failure fails the start closed. Opened
    // O_NOFOLLOW and verified a character device, so a
    // planted regular file/symlink at that path cannot feed
    // predictable handle/fingerprint-key bytes.
    #[cfg(any(target_os = "linux", target_os = "android"))]
    const O_NOFOLLOW: i32 = 0o400000 | 0o2000000; // | O_CLOEXEC
    #[cfg(any(target_os = "macos", target_os = "ios"))]
    const O_NOFOLLOW: i32 = 0x0100 | 0x1000000; // | O_CLOEXEC
    #[cfg(not(any(
        target_os = "linux",
        target_os = "android",
        target_os = "macos",
        target_os = "ios"
    )))]
    const O_NOFOLLOW: i32 = 0;
    let Ok(mut file) = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(O_NOFOLLOW)
        .open("/dev/urandom")
    else {
        return false;
    };
    match file.metadata() {
        Ok(meta) if meta.file_type().is_char_device() => {}
        _ => return false,
    }
    file.read_exact(bytes).is_ok()
}

#[cfg(not(unix))]
fn os_random(bytes: &mut [u8]) -> bool {
    // No /dev/urandom (Windows desktop rlib; the shipped
    // artifact is Android): derive from core's OS-RNG token.
    // The token copy is wiped; only the handle survives.
    let token = SecretString(generate_pairing_token());
    match handle_from_token(&token) {
        Some(handle) => {
            bytes.copy_from_slice(&handle.to_be_bytes());
            true
        }
        None => false,
    }
}

/// Reserve a registry slot *before* running PAKE crypto, so a
/// full registry (or PIN lockout) rejects without burning
/// group arithmetic, and concurrent starts cannot both pass a
/// capacity check and then race to register.
/// Would `reserve` refuse right now (ignoring handle
/// collision)? Pure check, no mutation: used as a fast path so
/// a refused-start flood does not burn an RNG draw (an
/// `/dev/urandom` open) per call. The authoritative check runs
/// again under the lock after the draw.
fn reserve_refused(
    registry: &Registry,
    role: Role,
    pin_responder: bool,
    pin_fingerprint: Option<u64>,
    now: std::time::Instant,
) -> bool {
    // Rotation only when a *different* fingerprint replaces a
    // known one. Adopting a fingerprint after an idle clear
    // (registry `None`) is not rotation: no displacement, and
    // the budget checks below still apply conservatively.
    let rotation = pin_responder
        && registry.pin_fingerprint.is_some()
        && pin_fingerprint != registry.pin_fingerprint;
    // Exhausted/recent-failure memory applies to *every*
    // PIN presentation, adoption after an idle clear
    // included: otherwise exhaust A, rotate to B, succeed B
    // (fingerprint idle-clears), re-present A would recycle
    // a fresh budget the ring was meant to deny.
    let remembered_failures = pin_fingerprint
        .and_then(|fp| {
            registry
                .recent_failures
                .iter()
                .find(|(known, _)| *known == Some(fp))
                .map(|(_, count)| *count)
        })
        .unwrap_or(0);
    if pin_responder
        && pin_fingerprint.is_some()
        && (registry.exhausted_fingerprints.contains(&pin_fingerprint)
            || remembered_failures >= MAX_PIN_ATTEMPTS)
    {
        return true;
    }
    if pin_responder && !rotation {
        if registry.pin_exhausted {
            return true;
        }
        if registry.pin_locked_until.is_some_and(|until| now < until) {
            return true;
        }
        // Adoption restores remembered failures at reserve;
        // count them now so the cap is not overshot.
        let effective_failures = if registry.pin_fingerprint.is_none() {
            remembered_failures
        } else {
            registry.pin_failures
        };
        if effective_failures
            .saturating_add(registry.pin_in_flight())
            .saturating_add(registry.pin_pending)
            >= MAX_PIN_ATTEMPTS
        {
            return true;
        }
    }
    if pin_responder {
        // Rotation displaces every live responder before the
        // slot is taken, so they do not count against the
        // candidate: otherwise a token flood plus old-PIN
        // responders at the role/total cap would fast-path
        // refuse the very rotation that clears them.
        // Old-secret initiators are displaced with the
        // responders; a new-secret initiator (tag matches
        // the incoming PIN) started before the rotation
        // commits survives it. Taken (pending) states are
        // never displaced and keep counting.
        let displaced = if rotation {
            registry
                .slots
                .iter()
                .flatten()
                .filter(|entry| {
                    entry.role == Role::Responder
                        || entry.secret_tag != pin_fingerprint.map(|fp| (SECRET_KIND_PIN, fp))
                })
                .count()
        } else {
            0
        };
        let displaced_role = if role == Role::Responder && rotation {
            registry.responder_occupied()
        } else {
            0
        };
        let pending = (registry.pending_responders + registry.pending_initiators) as usize;
        let pending_role = match role {
            Role::Responder => registry.pending_responders as usize,
            Role::Initiator => registry.pending_initiators as usize,
        };
        registry.occupied() + pending - displaced >= MAX_STATES
            || registry.role_occupied(role) + pending_role - displaced_role >= MAX_ROLE_STATES
    } else {
        // Preserve PIN slots: non-PIN starts stop short of the
        // total, and token responders stop short of the role
        // cap, so neither flood can starve PIN pairing.
        let role_cap = if role == Role::Responder {
            MAX_ROLE_STATES - MAX_PIN_ATTEMPTS as usize
        } else {
            MAX_ROLE_STATES
        };
        let pending = (registry.pending_responders + registry.pending_initiators) as usize;
        let pending_role = match role {
            Role::Responder => registry.pending_responders as usize,
            Role::Initiator => registry.pending_initiators as usize,
        };
        registry.occupied() + pending >= MAX_STATES - MAX_PIN_ATTEMPTS as usize
            || registry.role_occupied(role) + pending_role >= role_cap
    }
}

fn reserve(role: Role, pin_responder: bool, pin_fingerprint: Option<u64>) -> Option<i64> {
    reserve_epoch(role, pin_responder, pin_fingerprint, None, false, None)
}

/// Reserve, optionally conditional on the PIN epoch
/// `(generation, fingerprint)` still being current: a
/// rotation candidate validated its share outside the lock,
/// and if a rotation (explicit or presentation-detected)
/// committed meanwhile, the stale candidate must not
/// resurrect the rotated-away PIN or rotate the new
/// generation back. The caller may retry as a fresh start.
fn reserve_epoch(
    role: Role,
    pin_responder: bool,
    pin_fingerprint: Option<u64>,
    expected_epoch: Option<(u64, Option<u64>, u64)>,
    strict_epoch: bool,
    secret_tag: Option<(u8, u64)>,
) -> Option<i64> {
    // Epoch refusal: strict for prevalidated rotation
    // candidates (any epoch change refuses). Non-strict for
    // ordinary PIN starts, whose share is validated only
    // after reserve: refuse only if the epoch changed *and*
    // this reserve would now commit a rotation, so a
    // malformed share can never commit rotation through a
    // check-then-reserve race, while concurrent same-PIN
    // starts and adoption races still proceed.
    let epoch_refused = |registry: &Registry| {
        expected_epoch.is_some_and(|epoch| {
            (epoch.0, epoch.1) != (registry.pin_generation, registry.pin_fingerprint)
                && (strict_epoch
                    || (registry.pin_fingerprint.is_some()
                        && pin_fingerprint != registry.pin_fingerprint))
        })
    };
    // Fast refusal without drawing a handle.
    {
        let (refused, expired) = {
            let mut registry = lock_states();
            let now = std::time::Instant::now();
            let expired = prune_locked(&mut registry, now);
            (
                epoch_refused(&registry)
                    || reserve_refused(&registry, role, pin_responder, pin_fingerprint, now),
                expired,
            )
        };
        drop_entries_wiped(expired);
        if refused {
            return None;
        }
    }
    // Bounded collision retry: 63-bit handles in a 64-slot
    // registry collide with negligible probability; fail
    // closed rather than spin if the RNG ever repeats itself.
    // Handles are drawn outside the lock, and expired/displaced
    // entries are dropped after unlocking on every path.
    #[derive(PartialEq)]
    enum Outcome {
        Reserved,
        Collision,
        Refused,
    }
    for _ in 0..128 {
        let handle = random_handle()?;
        let (outcome, expired, displaced) = {
            let mut registry = lock_states();
            let now = std::time::Instant::now();
            let expired = prune_locked(&mut registry, now);
            if registry.pin_locked_until.is_some_and(|until| now >= until) {
                // Lockout interval elapsed; exhaustion and the
                // failure count persist until rotation.
                registry.pin_locked_until = None;
            }
            let rotation = pin_responder
                && registry.pin_fingerprint.is_some()
                && pin_fingerprint != registry.pin_fingerprint;
            // Refusal and collision are decided *before* any
            // rotation side effect: a refused or colliding
            // candidate must not reset the budget or displace
            // live responders it never replaces.
            let refused = epoch_refused(&registry)
                || reserve_refused(&registry, role, pin_responder, pin_fingerprint, now);
            let collision = registry
                .slots
                .iter()
                .flatten()
                .any(|entry| entry.handle == handle)
                || registry.taken_handles.contains(&Some(handle));
            let slot_available = registry.slots.iter().any(|s| s.is_none())
                || (rotation
                    && registry.slots.iter().flatten().any(|entry| {
                        entry.role == Role::Responder
                            || entry.secret_tag != pin_fingerprint.map(|fp| (SECRET_KIND_PIN, fp))
                    }));
            let mut displaced: [Option<Entry>; MAX_STATES] = [const { None }; MAX_STATES];
            let outcome = if refused || !slot_available {
                Outcome::Refused
            } else if collision {
                Outcome::Collision
            } else {
                if rotation {
                    // The pair rotates together: displace every
                    // live responder, PIN and token alike, and
                    // every old-secret initiator, so neither
                    // can deliver a PSK after rotation. A
                    // new-secret initiator survives. This is
                    // the only presentation path that clears
                    // exhaustion — and remembered failures for
                    // the incoming PIN are restored, not reset.
                    let mut next = 0;
                    for slot in registry.slots.iter_mut() {
                        let displace = matches!(
                            slot,
                            Some(entry)
                                if entry.role == Role::Responder
                                    || entry.secret_tag
                                        != pin_fingerprint.map(|fp| (SECRET_KIND_PIN, fp))
                        );
                        if displace {
                            displaced[next] = slot.take();
                            next += 1;
                            wipe_slot(slot);
                        }
                    }
                    registry.pin_failures = registry.rotate_failure_memory_locked(pin_fingerprint);
                    registry.pin_exhausted = false;
                    registry.pin_locked_until = None;
                    registry.pin_pending = 0;
                    registry.pin_generation = registry.pin_generation.wrapping_add(1);
                } else if pin_responder && registry.pin_fingerprint.is_none() {
                    // Adoption after idle-clear restores any
                    // remembered failures for this PIN.
                    registry.pin_failures = registry.rotate_failure_memory_locked(pin_fingerprint);
                }
                if pin_responder {
                    registry.pin_fingerprint = pin_fingerprint;
                }
                let generation = registry.pin_generation;
                let rotate_epoch = registry.rotate_epoch;
                match registry.slots.iter_mut().find(|s| s.is_none()) {
                    Some(slot) => {
                        *slot = Some(Entry {
                            handle,
                            role,
                            pin_responder,
                            pin_fingerprint,
                            pin_generation: generation,
                            rotate_epoch,
                            secret_tag,
                            state: None,
                            created: now,
                        });
                        Outcome::Reserved
                    }
                    // Unreachable given `slot_available`, but
                    // fail closed rather than panic.
                    None => Outcome::Refused,
                }
            };
            (outcome, expired, displaced)
        };
        drop_entries_wiped(expired);
        drop_entries_wiped(displaced);
        match outcome {
            Outcome::Reserved => return Some(handle),
            Outcome::Collision => continue,
            Outcome::Refused => return None,
        }
    }
    None
}

/// Current PIN epoch `(generation, fingerprint)`, captured
/// before rotation-candidate precompute so the reserve that
/// commits the rotation can be made conditional on it.
fn current_pin_epoch() -> (u64, Option<u64>, u64) {
    let registry = lock_states();
    (
        registry.pin_generation,
        registry.pin_fingerprint,
        registry.rotate_epoch,
    )
}

/// Reserve a prevalidated rotation candidate, retrying once
/// non-strictly when a concurrent candidate presenting the
/// *same* new PIN (or an idle-clear) committed first: the
/// precomputed state is still valid for the now-current
/// generation. An explicit `nativeRotate` in between
/// (rotate_epoch changed) still refuses resurrection.
fn reserve_rotation_candidate(
    pin_fingerprint: Option<u64>,
    epoch: (u64, Option<u64>, u64),
) -> Option<i64> {
    if let Some(handle) = reserve_epoch(
        Role::Responder,
        true,
        pin_fingerprint,
        Some(epoch),
        true,
        None,
    ) {
        return Some(handle);
    }
    let current = current_pin_epoch();
    if current.2 == epoch.2 && (current.1 == pin_fingerprint || current.1.is_none()) {
        return reserve_epoch(
            Role::Responder,
            true,
            pin_fingerprint,
            Some(current),
            false,
            None,
        );
    }
    None
}

/// Pure refusal pre-check (prunes expiry, commits nothing):
/// rotation candidates run it before share precompute so a
/// refused candidate (exhausted ring, capacity) burns no
/// PAKE arithmetic. The authoritative check re-runs at
/// reserve.
fn responder_start_refused(pin_responder: bool, pin_fingerprint: Option<u64>) -> bool {
    let (refused, expired) = {
        let mut registry = lock_states();
        let now = std::time::Instant::now();
        let expired = prune_locked(&mut registry, now);
        (
            reserve_refused(
                &registry,
                Role::Responder,
                pin_responder,
                pin_fingerprint,
                now,
            ),
            expired,
        )
    };
    drop_entries_wiped(expired);
    refused
}

/// Sequential responder-start rate cap: concurrency caps do
/// not bound start/close cycles, and a network peer that can
/// trigger auto-response must not burn unbounded PAKE
/// arithmetic. Generous for human pairing retries.
const MAX_RESPONDER_STARTS_PER_MINUTE: u32 = 128;
const MAX_INITIATOR_STARTS_PER_MINUTE: u32 = 128;

/// Start-rate window check. `consume` false only peeks, so a
/// start refused for capacity/budget (cheap, no crypto) does
/// not spend the budget a legitimate pairing needs; the
/// caller consumes once crypto is actually about to run.
fn start_rate_ok(role: Role, consume: bool) -> bool {
    let mut registry = lock_states();
    let now = std::time::Instant::now();
    let (window, count, cap) = match role {
        Role::Responder => (
            registry.responder_start_window,
            registry.responder_starts_in_window,
            MAX_RESPONDER_STARTS_PER_MINUTE,
        ),
        Role::Initiator => (
            registry.initiator_start_window,
            registry.initiator_starts_in_window,
            MAX_INITIATOR_STARTS_PER_MINUTE,
        ),
    };
    let in_window = window.is_some_and(|start| {
        now.saturating_duration_since(start) < std::time::Duration::from_secs(60)
    });
    if in_window && count >= cap {
        return false;
    }
    if consume {
        let (window, count) = if in_window {
            (window, count + 1)
        } else {
            (Some(now), 1)
        };
        match role {
            Role::Responder => {
                registry.responder_start_window = window;
                registry.responder_starts_in_window = count;
            }
            Role::Initiator => {
                registry.initiator_start_window = window;
                registry.initiator_starts_in_window = count;
            }
        }
    }
    true
}

/// Whether `generation` is still the registry generation:
/// delivery gate for taken states (token verify, initiator
/// finish) whose outcome is not recorded through
/// `record_pin_result`.
fn generation_current(generation: u64) -> bool {
    lock_states().pin_generation == generation
}

fn rotate_epoch_current(epoch: u64) -> bool {
    lock_states().rotate_epoch == epoch
}

/// Whether a just-filled start entry is still registered:
/// a concurrent rotation may have displaced it between fill
/// and delivery, in which case its handle/reply must not be
/// handed out (the reply would test a guess against a
/// budget that has already reset).
fn entry_registered(handle: i64) -> bool {
    // Age-checked without pruning: an expired-but-undelivered
    // start must be abandoned budget-free by the caller's
    // guard, not charged by a prune here.
    let now = std::time::Instant::now();
    lock_states().slots.iter().flatten().any(|entry| {
        entry.handle == handle
            && entry.state.is_some()
            && now.saturating_duration_since(entry.created) < MAX_STATE_AGE
    })
}

/// Cap on concurrent rotation-candidate share validation.
/// Released on drop, including unwind.
struct RotationPrecomputeGuard;

impl RotationPrecomputeGuard {
    fn acquire() -> Option<RotationPrecomputeGuard> {
        let mut registry = lock_states();
        if registry.rotation_precompute >= MAX_PIN_ATTEMPTS {
            return None;
        }
        registry.rotation_precompute = registry.rotation_precompute.saturating_add(1);
        Some(RotationPrecomputeGuard)
    }
}

impl Drop for RotationPrecomputeGuard {
    fn drop(&mut self) {
        let mut registry = lock_states();
        registry.rotation_precompute = registry.rotation_precompute.saturating_sub(1);
    }
}

/// Explicit rotation (`nativeRotate`): invalidate every live
/// state, both roles, and reset the PIN budget. Pending
/// verifies from the old generation neither spend nor clear
/// the new budget and their successes are withheld, exactly
/// as with presentation-detected rotation.
fn rotate_all() {
    let cleared = {
        let mut registry = lock_states();
        let mut cleared: [Option<Entry>; MAX_STATES] = [const { None }; MAX_STATES];
        for (dst, slot) in cleared.iter_mut().zip(registry.slots.iter_mut()) {
            *dst = slot.take();
            wipe_slot(slot);
        }
        registry.pin_failures = 0;
        registry.pin_locked_until = None;
        registry.pin_pending = 0;
        registry.pin_generation = registry.pin_generation.wrapping_add(1);
        registry.pin_exhausted = false;
        registry.pin_fingerprint = None;
        registry.rotate_epoch = registry.rotate_epoch.wrapping_add(1);
        registry.exhausted_fingerprints = [None; 64];
        registry.exhausted_next = 0;
        registry.recent_failures = [(None, 0); 32];
        registry.recent_next = 0;
        cleared
    };
    drop_entries_wiped(cleared);
}

/// Fill a reserved slot with its live state. Fails if the
/// reservation was closed or expired while crypto ran; the
/// state is then dropped (wiped) outside the lock.
/// Box a state, volatile-wiping the moved-from source copy:
/// a plain `Box::new(state)` can leave secret scalars in the
/// caller's stack slot. (Core's by-value start/finish still
/// make one unwipable copy inside core; this closes the copy
/// this crate owns.)
fn box_state_wiping_source(source: &mut std::mem::ManuallyDrop<PakeState>) -> Box<PakeState> {
    let mut boxed = Box::<PakeState>::new_uninit();
    // SAFETY: `source` holds a live `PakeState`; `read` moves
    // ownership into the box allocation, after which the
    // source bytes are wiped and never read as a value again
    // (`ManuallyDrop` prevents a second drop).
    unsafe {
        std::ptr::write(boxed.as_mut_ptr(), std::ptr::read(&**source));
        let base = &mut **source as *mut PakeState as *mut u8;
        for offset in 0..std::mem::size_of::<PakeState>() {
            std::ptr::write_volatile(base.add(offset), 0);
        }
        std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
        boxed.assume_init()
    }
}

fn fill_reserved(handle: i64, state: PakeState) -> bool {
    let mut source = std::mem::ManuallyDrop::new(state);
    let boxed = box_state_wiping_source(&mut source);
    let (filled, expired, rejected) = {
        let mut registry = lock_states();
        let expired = prune_locked(&mut registry, std::time::Instant::now());
        // Role must match the state variant: a mismatched fill
        // would otherwise be consumed by the wrong-role take
        // path and leak the PIN pending count. Mismatch (an
        // internal invariant violation) cancels the
        // reservation instead of leaving it to expire.
        let index = registry.slots.iter().position(
            |slot| matches!(slot, Some(entry) if entry.handle == handle && entry.state.is_none()),
        );
        match index {
            Some(index) => {
                let role = registry.slots[index].as_ref().map(|entry| entry.role);
                let variant_matches = matches!(
                    (&*boxed, role),
                    (PakeState::Initiator(_), Some(Role::Initiator))
                        | (PakeState::Responder(_), Some(Role::Responder))
                );
                if variant_matches {
                    if let Some(entry) = registry.slots[index].as_mut() {
                        entry.state = Some(boxed);
                        (true, expired, None)
                    } else {
                        (false, expired, Some(boxed))
                    }
                } else {
                    let removed = registry.slots[index].take();
                    wipe_slot(&mut registry.slots[index]);
                    drop(removed);
                    registry.maybe_clear_pin_fingerprint_locked();
                    (false, expired, Some(boxed))
                }
            }
            None => (false, expired, Some(boxed)),
        }
    };
    drop_entries_wiped(expired);
    drop(rejected);
    filled
}

/// Remove an entry (any role, reserved or live), returning it
/// for dropping outside the lock. With `count_pin_failure`, a
/// live PIN responder of the current generation spends budget
/// under the same lock acquisition that frees its slot: the
/// reply was delivered, so the peer already tested its guess.
/// Without it, the reply was never delivered (output write
/// failure) and no guess was tested.
fn remove_entry(handle: i64, count_pin_failure: bool) -> Option<Entry> {
    let (removed, expired) = {
        let mut registry = lock_states();
        let now = std::time::Instant::now();
        let expired = prune_locked(&mut registry, now);
        let mut removed = None;
        for slot in registry.slots.iter_mut() {
            if matches!(slot, Some(entry) if entry.handle == handle) {
                removed = slot.take();
                wipe_slot(slot);
                break;
            }
        }
        if count_pin_failure
            && matches!(
                &removed,
                Some(entry) if entry.pin_responder && entry.state.is_some()
            )
            && removed.as_ref().map(|e| e.pin_fingerprint) == Some(registry.pin_fingerprint)
            && removed.as_ref().map(|e| e.pin_generation) == Some(registry.pin_generation)
        {
            registry.record_pin_failure_locked(now);
        }
        registry.maybe_clear_pin_fingerprint_locked();
        (removed, expired)
    };
    drop_entries_wiped(expired);
    removed
}

fn cancel_reservation(handle: i64) {
    // Only a still-reserved slot: never destroy a live state
    // that somehow took this handle. No reply was delivered,
    // so no PIN budget is spent.
    let (removed, expired) = {
        let mut registry = lock_states();
        let expired = prune_locked(&mut registry, std::time::Instant::now());
        let mut removed = None;
        for slot in registry.slots.iter_mut() {
            if matches!(slot, Some(entry) if entry.handle == handle && entry.state.is_none()) {
                removed = slot.take();
                wipe_slot(slot);
                break;
            }
        }
        registry.maybe_clear_pin_fingerprint_locked();
        (removed, expired)
    };
    drop_entries_wiped(expired);
    drop(removed);
}

/// Close a state at Kotlin's request (`nativeClose`): a live
/// PIN responder spends budget, exactly like a disconnect in
/// core's guarded handshake. Returns whether a state existed.
fn close_state(handle: i64) -> bool {
    remove_entry(handle, true).is_some()
}

/// Abandon a just-started state whose output could not be
/// delivered to Kotlin: the peer never saw the reply, so no
/// PIN budget is spent.
fn abandon_undelivered(handle: i64) {
    // Take the target *before* pruning: an undelivered reply
    // that aged past expiry in the fill→delivery window must
    // not spend PIN budget via the prune path — the peer
    // never saw it. Other expired entries still prune (and
    // charge) normally.
    let (removed, expired) = {
        let mut registry = lock_states();
        let mut removed = None;
        for slot in registry.slots.iter_mut() {
            if matches!(slot, Some(entry) if entry.handle == handle) {
                removed = slot.take();
                wipe_slot(slot);
                break;
            }
        }
        let expired = prune_locked(&mut registry, std::time::Instant::now());
        registry.maybe_clear_pin_fingerprint_locked();
        (removed, expired)
    };
    drop_entries_wiped(expired);
    drop(removed);
}

/// Take a live state only if it has the expected role: a
/// wrong-role finish/verify must not destroy the other side's
/// live state, and a reserved (still-starting) slot is not
/// finishable. Taking a PIN responder increments `pin_pending`
/// under the same lock, so its budget slot stays occupied
/// until `record_pin_result` completes the attempt.
#[derive(Clone, Copy)]
struct TakenMeta {
    handle: i64,
    pin_responder: bool,
    fingerprint: Option<u64>,
    generation: u64,
    rotate_epoch: u64,
    secret_tag: Option<(u8, u64)>,
    created: std::time::Instant,
}

fn take_role(handle: i64, role: Role) -> Option<(Box<PakeState>, TakenMeta)> {
    let (taken, expired) = {
        let mut registry = lock_states();
        let expired = prune_locked(&mut registry, std::time::Instant::now());
        let mut taken = None;
        let taken_slot_free = registry.taken_handles.iter().any(|h| h.is_none());
        for slot in registry.slots.iter_mut() {
            // Variant checked before taking/incrementing
            // pending, so a mismatched entry can neither be
            // consumed by the wrong role nor leak the count.
            let matches_role = match slot {
                Some(entry) if entry.handle == handle && entry.role == role => {
                    match (&entry.state, role) {
                        (Some(state), Role::Initiator) => {
                            matches!(&**state, PakeState::Initiator(_))
                        }
                        (Some(state), Role::Responder) => {
                            matches!(&**state, PakeState::Responder(_))
                        }
                        (None, _) => false,
                    }
                }
                _ => false,
            };
            if matches_role && taken_slot_free {
                if let Some(entry) = slot.take() {
                    wipe_slot(slot);
                    if entry.pin_responder && entry.pin_generation == registry.pin_generation {
                        registry.pin_pending = registry.pin_pending.saturating_add(1);
                    }
                    match role {
                        Role::Responder => {
                            registry.pending_responders =
                                registry.pending_responders.saturating_add(1)
                        }
                        Role::Initiator => {
                            registry.pending_initiators =
                                registry.pending_initiators.saturating_add(1)
                        }
                    }
                    taken = entry.state.map(|state| {
                        (
                            state,
                            TakenMeta {
                                handle: entry.handle,
                                pin_responder: entry.pin_responder,
                                fingerprint: entry.pin_fingerprint,
                                generation: entry.pin_generation,
                                rotate_epoch: entry.rotate_epoch,
                                secret_tag: entry.secret_tag,
                                created: entry.created,
                            },
                        )
                    });
                }
                break;
            }
        }
        if let Some((_, meta)) = &taken {
            if let Some(free) = registry.taken_handles.iter_mut().find(|h| h.is_none()) {
                *free = Some(meta.handle);
            }
        }
        (taken, expired)
    };
    drop_entries_wiped(expired);
    taken
}

/// Move a state out of its Box, wiping the heap allocation it
/// came from: a plain `match *boxed` frees the box with the
/// original secret scalars still in it, defeating the boxed
/// registry design at the moment of use.
fn take_boxed_wiped<T>(boxed: Box<T>) -> T {
    let ptr = Box::into_raw(boxed);
    // SAFETY: `ptr` is a live, aligned `T` from the Box.
    // `read` moves ownership out; the allocation is then
    // volatile-zeroed and freed with the Box's layout. `T` is
    // not dropped twice: the moved value is returned, and the
    // zeroed allocation is never read as a `T` again.
    unsafe {
        let value = std::ptr::read(ptr);
        let layout = std::alloc::Layout::new::<T>();
        if layout.size() > 0 {
            for offset in 0..layout.size() {
                std::ptr::write_volatile((ptr as *mut u8).add(offset), 0);
            }
            std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
            std::alloc::dealloc(ptr as *mut u8, layout);
        }
        value
    }
}

fn take_initiator(handle: i64) -> Option<(PakeInitiator, TakenMeta)> {
    match take_role(handle, Role::Initiator) {
        Some((state, meta)) => match take_boxed_wiped(state) {
            PakeState::Initiator(state) => Some((state, meta)),
            PakeState::Responder(_) => {
                // Unreachable after variant check; release the
                // pending count rather than leak it.
                drop(PendingGuard::new(Role::Initiator, meta, false));
                None
            }
        },
        None => None,
    }
}

/// The responder stays boxed through `verify(&self)`: no
/// move-out copy of its PSK/expected tag is made at all.
fn take_responder(handle: i64) -> Option<(Box<PakeState>, TakenMeta)> {
    match take_role(handle, Role::Responder) {
        Some((state, meta)) => {
            if matches!(&*state, PakeState::Responder(_)) {
                Some((state, meta))
            } else {
                // Unreachable after `take_role`'s variant
                // check; charge the attempt rather than leak
                // the pending count if it ever happens.
                drop(PendingGuard::new(Role::Responder, meta, meta.pin_responder));
                None
            }
        }
        None => None,
    }
}

/// Complete a PIN responder verify attempt: releases the
/// `pin_pending` slot taken by `take_role` and records the
/// outcome, atomically w.r.t. `reserve`. An outcome from an
/// older PIN generation (rotation happened mid-verify) neither
/// spends nor clears the current budget. Success clears
/// failures, never exhaustion. Returns whether the success
/// may be delivered: a success against an exhausted or
/// rotated-away generation is refused (core drops the channel
/// in the same cases), and the caller wipes the PSK.
fn record_pin_result(succeeded: bool, fingerprint: Option<u64>, generation: u64) -> bool {
    let mut registry = lock_states();
    let now = std::time::Instant::now();
    // Only the current generation's pending count is
    // decremented; rotation already zeroed it for old
    // generations, whose records must not eat a new
    // generation's pending slot.
    if generation == registry.pin_generation {
        registry.pin_pending = registry.pin_pending.saturating_sub(1);
    } else {
        // Stale generation: fingerprint equality alone must
        // not resurrect it. After A→B→A the fingerprint
        // matches again, but this verify was taken under the
        // first A generation — its success must not deliver
        // a PSK and its failure must not charge (or its
        // success clear) the new A generation's budget.
        registry.maybe_clear_pin_fingerprint_locked();
        return false;
    }
    if fingerprint != registry.pin_fingerprint {
        registry.maybe_clear_pin_fingerprint_locked();
        return false;
    }
    if succeeded {
        if registry.pin_exhausted {
            return false;
        }
        registry.pin_failures = 0;
        registry.pin_locked_until = None;
        registry.forget_recent_failures_locked(fingerprint);
        registry.maybe_clear_pin_fingerprint_locked();
        return true;
    }
    registry.record_pin_failure_locked(now);
    false
}

/// Guard for a taken state: releases its pending count on
/// every exit (so taken states count against the caps and
/// block fingerprint idle-clear until delivery), and — for a
/// PIN responder whose outcome was not recorded — charges
/// the attempt as a failure, including on unwind. In
/// `panic=abort` release builds the unwind path never runs.
struct PendingGuard {
    role: Role,
    handle: i64,
    fingerprint: Option<u64>,
    generation: u64,
    record_failure: bool,
}

impl PendingGuard {
    fn new(role: Role, meta: TakenMeta, record_failure: bool) -> PendingGuard {
        PendingGuard {
            role,
            handle: meta.handle,
            fingerprint: meta.fingerprint,
            generation: meta.generation,
            record_failure,
        }
    }
}

impl Drop for PendingGuard {
    fn drop(&mut self) {
        if self.record_failure {
            record_pin_result(false, self.fingerprint, self.generation);
        }
        let mut registry = lock_states();
        if let Some(taken) = registry
            .taken_handles
            .iter_mut()
            .find(|h| **h == Some(self.handle))
        {
            *taken = None;
        }
        match self.role {
            Role::Responder => {
                registry.pending_responders = registry.pending_responders.saturating_sub(1)
            }
            Role::Initiator => {
                registry.pending_initiators = registry.pending_initiators.saturating_sub(1)
            }
        }
        registry.maybe_clear_pin_fingerprint_locked();
    }
}

/// Delivery gate rechecked after the Java output write: a
/// rotation/close/expiry committing between the in-call gate
/// and the write must not see the PSK/reply handed back.
#[derive(Clone, Copy)]
enum DeliveryGate {
    Registered(i64),
    Initiator(TakenMeta),
    Responder(TakenMeta),
}

fn delivery_gate_current(gate: DeliveryGate) -> bool {
    match gate {
        DeliveryGate::Registered(handle) => entry_registered(handle),
        DeliveryGate::Responder(meta) => {
            meta.created.elapsed() < MAX_STATE_AGE && generation_current(meta.generation)
        }
        DeliveryGate::Initiator(meta) => {
            if meta.created.elapsed() >= MAX_STATE_AGE || !rotate_epoch_current(meta.rotate_epoch) {
                return false;
            }
            let (generation, fingerprint, _) = current_pin_epoch();
            if generation == meta.generation {
                // Adoption changed the PIN under a taken
                // old-PIN initiator: refuse. Token initiators
                // are unaffected by PIN adoption.
                match meta.secret_tag {
                    Some((kind, fp)) if kind == SECRET_KIND_PIN => {
                        fingerprint.is_none() || fingerprint == Some(fp)
                    }
                    _ => true,
                }
            } else if generation == meta.generation.wrapping_add(1) {
                // New-secret initiator pre-started before the
                // rotation committed: tag must match the
                // incoming PIN. A→B→A (generation +2) and
                // token initiators across rotation refuse.
                matches!(meta.secret_tag, Some((kind, fp)) if kind == SECRET_KIND_PIN && fingerprint == Some(fp))
            } else {
                false
            }
        }
    }
}

/// Unwind guard for a just-filled start state: a panic
/// between fill and delivery abandons the undelivered state
/// (no PIN budget spent, reply never seen) instead of
/// orphaning it until expiry, where a PIN responder would
/// then spend budget for a reply nobody received. Disarmed
/// when the start returns its output; output-write failure
/// after that is `jni_result`'s abandon path.
struct AbandonGuard {
    handle: i64,
    armed: bool,
}

impl Drop for AbandonGuard {
    fn drop(&mut self) {
        if self.armed {
            abandon_undelivered(self.handle);
        }
    }
}

/// Exactly a 6-digit PIN or a canonical `ct1_` + 32 lowercase
/// hex token — anything else (short/long PIN, control bytes,
/// uppercase token, a sparse token a default/uninitialized
/// Kotlin value would produce) is refused here rather than
/// deriving a PAKE scalar the peer cannot match. Borrows the
/// caller's wiped-on-drop buffer: no extra secret copy.
fn secret_string(bytes: &[u8]) -> Option<(&str, u8)> {
    let text = std::str::from_utf8(bytes).ok()?;
    let pin = text.len() == 6 && text.bytes().all(|b| b.is_ascii_digit());
    let token = text.strip_prefix("ct1_").is_some_and(|hex| {
        hex.len() == 32
            && hex
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
            // Sparse/patterned tokens refused: a generated
            // 128-bit token has ~30 nonzero nibbles and ~14
            // distinct nibble values, so these floors reject
            // a legitimate token with negligible probability,
            // while uninitialized/sequential/repeating Kotlin
            // values (ct1_000...001, ct1_111..., ct1_1212...)
            // land here — and token responders have no
            // attempt budget, so a guessable token is fatal.
            && hex.bytes().filter(|b| *b != b'0').count() >= 16
            // Short-period repetitions refused (period 8 is
            // ~32 bits; the sequential test vector is period
            // 16): a patterned-generator Kotlin bug must not
            // mint a guessable token. A generated token is
            // periodic with negligible probability.
            && !(1usize..=16).any(|period| {
                hex.as_bytes()
                    .iter()
                    .enumerate()
                    .all(|(i, b)| *b == hex.as_bytes()[i % period])
            })
            && {
                let mut seen = [false; 16];
                for b in hex.bytes() {
                    seen[match b {
                        b'0'..=b'9' => b - b'0',
                        _ => b - b'a' + 10,
                    } as usize] = true;
                }
                seen.iter().filter(|v| **v).count() >= 8
            }
    });
    if pin {
        Some((text, SECRET_KIND_PIN))
    } else if token {
        Some((text, SECRET_KIND_TOKEN))
    } else {
        None
    }
}

/// Equality-only fingerprint of the local PIN, identifying
/// the budget generation across calls without storing the PIN.
/// (A 6-digit PIN has ~20 bits of entropy; this is a
/// generation tag inside the process, not a credential hash,
/// and is never exposed outside the registry.)
fn try_secret_fingerprint(secret: &str) -> Option<u64> {
    use std::hash::{Hash, Hasher};
    // Per-process key: a retained fingerprint (failures /
    // exhaustion keep it) must not be an offline brute-force
    // oracle for the 6-digit PIN if it ever leaks. Equality
    // within the process is all the registry needs. The key
    // is cached only on success — an RNG failure fails the
    // start closed and is retried next call, never latched
    // as an unkeyed tag for the process lifetime.
    static KEY: Mutex<Option<u64>> = Mutex::new(None);
    let key = {
        let mut slot = KEY.lock().unwrap_or_else(|e| e.into_inner());
        match *slot {
            Some(key) => key,
            None => {
                let mut bytes = [0u8; 8];
                if !os_random(&mut bytes) {
                    wipe(&mut bytes);
                    return None;
                }
                let key = u64::from_be_bytes(bytes);
                wipe(&mut bytes);
                *slot = Some(key);
                key
            }
        }
    };
    let mut hasher = std::collections::hash_map::DefaultHasher::new();
    key.hash(&mut hasher);
    secret.hash(&mut hasher);
    Some(hasher.finish())
}

#[cfg(test)]
fn pin_fingerprint(secret: &str) -> u64 {
    try_secret_fingerprint(secret).unwrap_or(0)
}

fn initiator_start(secret: &[u8]) -> Option<SecretVec> {
    initiator_start_gated(secret).map(|(out, _gate)| out)
}

fn initiator_start_gated(secret: &[u8]) -> Option<(SecretVec, DeliveryGate)> {
    prune_expired_states();
    let (secret, kind) = secret_string(secret)?;
    let tag = (kind, try_secret_fingerprint(secret)?);
    if !start_rate_ok(Role::Initiator, false) {
        return None;
    }
    // Reserve before crypto: a full registry rejects without
    // burning group arithmetic.
    let handle = reserve_epoch(Role::Initiator, false, None, None, false, Some(tag))?;
    if !start_rate_ok(Role::Initiator, true) {
        cancel_reservation(handle);
        return None;
    }
    let (state, payload) = match PakeInitiator::start(secret) {
        Ok((state, payload)) => {
            // Wrapped before the length/kind check so a
            // mismatched reply is wiped, not dropped plain.
            let payload = SecretVec(payload);
            if payload.len() != 33 || payload[0] != kind {
                cancel_reservation(handle);
                return None;
            }
            (state, payload)
        }
        Err(_) => {
            cancel_reservation(handle);
            return None;
        }
    };
    if !fill_reserved(handle, PakeState::Initiator(state)) {
        return None;
    }
    let mut abandon = AbandonGuard {
        handle,
        armed: true,
    };
    // Exact capacity: growing this Vec would free an unwiped
    // copy of the handle capability.
    let mut out = Vec::with_capacity(8 + payload.len());
    out.extend_from_slice(&handle.to_be_bytes());
    out.extend_from_slice(&payload);
    if !entry_registered(handle) {
        // Displaced by a concurrent rotation between fill
        // and delivery: do not hand out the handle/share.
        return None;
    }
    abandon.armed = false;
    Some((SecretVec(out), DeliveryGate::Registered(handle)))
}

fn initiator_finish(handle: i64, payload: &[u8]) -> Option<SecretVec> {
    initiator_finish_gated(handle, payload).map(|(out, _gate)| out)
}

fn initiator_finish_gated(handle: i64, payload: &[u8]) -> Option<(SecretVec, DeliveryGate)> {
    prune_expired_states();
    // Length first: a malformed payload must not consume the
    // live state (the peer may retry with the real reply).
    if payload.len() != 64 {
        return None;
    }
    let (state, meta) = take_initiator(handle)?;
    let _pending = PendingGuard::new(Role::Initiator, meta, false);
    let (mut psk, mut c_a) = state.finish(payload).ok()?;
    if !delivery_gate_current(DeliveryGate::Initiator(meta)) {
        // Rotation committed while finish ran, or the state
        // aged past its deadline: the old secret's PSK must
        // not be delivered.
        wipe(&mut psk);
        wipe(&mut c_a);
        return None;
    }
    // Exact capacity: `psk.to_vec()` + extend would reallocate
    // and free an unwiped PSK copy.
    let mut out = Vec::with_capacity(64);
    out.extend_from_slice(&psk);
    out.extend_from_slice(&c_a);
    wipe(&mut psk);
    wipe(&mut c_a);
    Some((SecretVec(out), DeliveryGate::Initiator(meta)))
}

fn responder_start(secret: &[u8], payload: &[u8]) -> Option<SecretVec> {
    responder_start_gated(secret, payload).map(|(out, _gate)| out)
}

fn responder_start_gated(secret: &[u8], payload: &[u8]) -> Option<(SecretVec, DeliveryGate)> {
    prune_expired_states();
    if payload.len() != 33 {
        return None;
    }
    let (secret, kind) = secret_string(secret)?;
    // Kind mismatch is refused before reserving an attempt
    // slot or burning crypto (core would refuse it anyway).
    if payload[0] != kind {
        return None;
    }
    let pin_responder = kind == SECRET_KIND_PIN;
    let fingerprint = if pin_responder {
        Some(try_secret_fingerprint(secret)?)
    } else {
        None
    };
    // Rotation candidate: validate the share *before*
    // reserving, because reserving commits the rotation
    // (budget reset + displacement). A malformed share must
    // not re-arm an exhausted budget or kill live responders
    // it never replaces. Malformed shares fail in core
    // before the PIN stretch, so the crypto-before-reserve
    // exposure is bounded, and it only applies while the
    // presented PIN differs from the budget generation —
    // a constant local PIN takes the reserve-first path.
    // Same-generation and token starts reserve first, so a
    // full registry or exhausted budget burns no crypto.
    let epoch = current_pin_epoch();
    let rotation_candidate =
        pin_responder && epoch.1.is_some_and(|current| Some(current) != fingerprint);
    // Cap concurrent precompute and tie the committing
    // reserve to the epoch observed before crypto: if a
    // rotation commits meanwhile, this stale candidate
    // refuses instead of resurrecting the old PIN or
    // rotating the new generation back (A→B→A included).
    // Refused candidates (exhausted ring, capacity) burn no
    // precompute crypto; the authoritative check re-runs at
    // reserve.
    if rotation_candidate && responder_start_refused(pin_responder, fingerprint) {
        return None;
    }
    if !start_rate_ok(Role::Responder, false) {
        return None;
    }
    // Rotation candidates burn crypto before reserving, so
    // they consume rate budget now; ordinary starts consume
    // after reserve succeeds, so cheap refusals (exhausted
    // budget, full registry) cannot starve legitimate
    // pairing of rate budget.
    if rotation_candidate && !start_rate_ok(Role::Responder, true) {
        return None;
    }
    let _precompute_guard = if rotation_candidate {
        Some(RotationPrecomputeGuard::acquire()?)
    } else {
        None
    };
    let precompute_started = std::time::Instant::now();
    let pre_started = if rotation_candidate {
        match PakeResponder::start(secret, payload) {
            Ok((state, reply)) => {
                let reply = SecretVec(reply);
                if reply.len() != 64 || precompute_started.elapsed() >= MAX_STATE_AGE {
                    return None;
                }
                Some((state, reply))
            }
            Err(_) => return None,
        }
    } else {
        None
    };
    let handle = if rotation_candidate {
        reserve_rotation_candidate(fingerprint, epoch)?
    } else {
        reserve_epoch(
            Role::Responder,
            pin_responder,
            fingerprint,
            pin_responder.then_some(epoch),
            false,
            None,
        )?
    };
    if !rotation_candidate && !start_rate_ok(Role::Responder, true) {
        cancel_reservation(handle);
        return None;
    }
    let (state, reply) = match pre_started {
        Some(pair) => pair,
        None => match PakeResponder::start(secret, payload) {
            Ok((state, reply)) => {
                let reply = SecretVec(reply);
                if reply.len() != 64 {
                    cancel_reservation(handle);
                    return None;
                }
                (state, reply)
            }
            Err(_) => {
                cancel_reservation(handle);
                return None;
            }
        },
    };
    if !fill_reserved(handle, PakeState::Responder(state)) {
        return None;
    }
    let mut abandon = AbandonGuard {
        handle,
        armed: true,
    };
    let mut out = Vec::with_capacity(8 + reply.len());
    out.extend_from_slice(&handle.to_be_bytes());
    out.extend_from_slice(&reply);
    if !entry_registered(handle) {
        return None;
    }
    abandon.armed = false;
    Some((SecretVec(out), DeliveryGate::Registered(handle)))
}

fn responder_verify(handle: i64, c_a: &[u8]) -> Option<SecretVec> {
    responder_verify_gated(handle, c_a).map(|(out, _gate)| out)
}

fn responder_verify_gated(handle: i64, c_a: &[u8]) -> Option<(SecretVec, DeliveryGate)> {
    prune_expired_states();
    let mut c_a: [u8; 32] = c_a.try_into().ok()?;
    let (state, meta) = take_responder(handle)?;
    let pin_responder = meta.pin_responder;
    let fingerprint = meta.fingerprint;
    let generation = meta.generation;
    let mut pending_guard = PendingGuard::new(Role::Responder, meta, pin_responder);
    // Correct-length verify consumes the state exactly once,
    // success or failure: one guess per state, and PIN
    // outcomes complete the budget attempt atomically. The
    // responder stays boxed through verify.
    let verified = match &*state {
        PakeState::Responder(state) => state.verify(&c_a),
        PakeState::Initiator(_) => Err(crabby_core::nearby::NearbyError::Handshake(
            "wrong state role",
        )),
    };
    wipe(&mut c_a);
    match verified {
        Ok(mut psk) => {
            // Exact capacity, built and wiped before recording,
            // so a panic in recording cannot strand the PSK.
            let mut out = Vec::with_capacity(32);
            out.extend_from_slice(&psk);
            wipe(&mut psk);
            let out = SecretVec(out);
            // Token verifies record no budget, but rotation
            // still invalidates them: a token verify taken
            // before nativeRotate must not deliver after it.
            let recorded = if pin_responder {
                record_pin_result(true, fingerprint, generation)
            } else {
                generation_current(generation)
            };
            pending_guard.record_failure = false;
            if !recorded || meta.created.elapsed() >= MAX_STATE_AGE {
                // Exhausted, rotated-away, or past the state
                // deadline: refuse delivery (out wiped on
                // drop). An expired PIN success still records
                // as success above — the guess was correct —
                // but no PSK is handed out for a stale state.
                return None;
            }
            Some((out, DeliveryGate::Responder(meta)))
        }
        Err(_) => {
            if pin_responder {
                record_pin_result(false, fingerprint, generation);
            }
            pending_guard.record_failure = false;
            None
        }
    }
}

// ------------------------------------------------------------ JNI plumbing

type JNIEnv = *mut *const *const c_void;
type JObject = *mut c_void;
type JByteArray = *mut c_void;
type JLong = i64;
type JSize = i32;

const IDX_EXCEPTION_OCCURRED: usize = 15;
const IDX_EXCEPTION_CLEAR: usize = 17;
const IDX_DELETE_LOCAL_REF: usize = 23;
const IDX_GET_ARRAY_LENGTH: usize = 171;
const IDX_NEW_BYTE_ARRAY: usize = 176;
const IDX_GET_BYTE_ARRAY_REGION: usize = 200;
const IDX_SET_BYTE_ARRAY_REGION: usize = 208;

/// # Safety
/// `env` must be a valid JNI interface pointer from the VM.
unsafe fn vtable_slot(env: JNIEnv, index: usize) -> Option<*const c_void> {
    if env.is_null() {
        return None;
    }
    let table = *env;
    if table.is_null() {
        return None;
    }
    let slot = *table.add(index);
    if slot.is_null() {
        return None;
    }
    Some(slot)
}

/// # Safety
/// `env` must be a valid JNI interface pointer from the VM.
unsafe fn vtable_fn<T>(env: JNIEnv, index: usize) -> Option<T> {
    // Only function-pointer-sized types may be read from a
    // slot; a larger `T` would read out of bounds.
    const { assert!(std::mem::size_of::<T>() == std::mem::size_of::<*const c_void>()) }
    let slot = vtable_slot(env, index)?;
    Some(std::mem::transmute_copy(&slot))
}

/// Every slot this bridge calls must be present before any
/// live state is consumed or registered (lazy expiry still
/// runs first): with a missing output or
/// exception slot, a finish could otherwise consume its state
/// and then be unable to deliver (or clean up after) the PSK.
///
/// # Safety
/// `env` must be a valid JNI interface pointer from the VM.
unsafe fn jni_slots_ready(env: JNIEnv) -> bool {
    [
        IDX_EXCEPTION_OCCURRED,
        IDX_EXCEPTION_CLEAR,
        IDX_DELETE_LOCAL_REF,
        IDX_GET_ARRAY_LENGTH,
        IDX_NEW_BYTE_ARRAY,
        IDX_GET_BYTE_ARRAY_REGION,
        IDX_SET_BYTE_ARRAY_REGION,
    ]
    .iter()
    .all(|&index| vtable_slot(env, index).is_some())
}

/// Clear any pending JNI exception, returning whether one was
/// pending (or cannot be ruled out). The contract is `null`
/// on any failure: an array call that throws (OOM in
/// NewByteArray, a region error) must not propagate into
/// Kotlin as an undocumented throw, and no further JNI call
/// may be made while an exception is pending. Fails closed:
/// a missing ExceptionOccurred slot is treated as "pending"
/// so callers make no further JNI calls.
///
/// # Safety
/// `env` must be a valid JNI interface pointer from the VM.
unsafe fn clear_pending_exception(env: JNIEnv) -> bool {
    let Some(occurred) =
        vtable_fn::<unsafe extern "system" fn(JNIEnv) -> JObject>(env, IDX_EXCEPTION_OCCURRED)
    else {
        return true;
    };
    let throwable = occurred(env);
    if throwable.is_null() {
        return false;
    }
    let Some(clear) = vtable_fn::<unsafe extern "system" fn(JNIEnv)>(env, IDX_EXCEPTION_CLEAR)
    else {
        // Cannot clear: report pending so nothing else is
        // called, but still delete the throwable ref —
        // DeleteLocalRef is explicitly allowed with a pending
        // exception. (Preflight normally refuses this env.)
        if let Some(delete) =
            vtable_fn::<unsafe extern "system" fn(JNIEnv, JObject)>(env, IDX_DELETE_LOCAL_REF)
        {
            delete(env, throwable);
        }
        return true;
    };
    clear(env);
    if let Some(delete) =
        vtable_fn::<unsafe extern "system" fn(JNIEnv, JObject)>(env, IDX_DELETE_LOCAL_REF)
    {
        delete(env, throwable);
    }
    true
}

/// # Safety
/// `env` must be a valid JNI interface pointer from the VM;
/// `object` a local reference (may be null).
unsafe fn delete_local_ref(env: JNIEnv, object: JObject) {
    if object.is_null() {
        return;
    }
    if let Some(delete) =
        vtable_fn::<unsafe extern "system" fn(JNIEnv, JObject)>(env, IDX_DELETE_LOCAL_REF)
    {
        delete(env, object);
    }
}

/// # Safety
/// `env`/`array` must come from the VM (array may be null).
/// Enforces the no-pending-exception precondition itself:
/// GetArrayLength is not legal with an exception pending, so
/// a pending exception is cleared and the read refused.
unsafe fn read_byte_array(env: JNIEnv, array: JByteArray, max_len: JSize) -> Option<SecretVec> {
    // Exception check first: the helper clears a pending
    // exception even when the array is null, as documented.
    if clear_pending_exception(env) || array.is_null() {
        return None;
    }
    let get_len: unsafe extern "system" fn(JNIEnv, JByteArray) -> JSize =
        vtable_fn(env, IDX_GET_ARRAY_LENGTH)?;
    let len = get_len(env, array);
    if clear_pending_exception(env) {
        return None;
    }
    // Per-call cap checked before allocating/copying: every
    // legitimate input here is at most 64 bytes.
    if len < 0 || len > max_len {
        return None;
    }
    // Wrapped before the copy, so a panic inside the region
    // call still wipes the partial secret on unwind.
    let mut out = SecretVec(vec![0u8; len as usize]);
    if len > 0 {
        let get_region: unsafe extern "system" fn(JNIEnv, JByteArray, JSize, JSize, *mut u8) =
            vtable_fn(env, IDX_GET_BYTE_ARRAY_REGION)?;
        get_region(env, array, 0, len, out.0.as_mut_ptr());
        if clear_pending_exception(env) {
            // Partial copy may hold secret bytes; wiped on drop.
            return None;
        }
    }
    Some(out)
}

/// Best-effort zero-fill of a Java byte array that may hold a
/// partially written secret, before its local ref is deleted.
/// Deleting the ref alone leaves the bytes in the unreachable
/// heap array until GC.
///
/// True when no exception is pending after clearing any that
/// was: `clear_pending_exception` alone cannot distinguish
/// "was pending, now cleared" from "still pending", so a
/// second check decides. Fails closed when the exception
/// cannot be cleared or ruled out.
///
/// # Safety
/// `env` must be a valid JNI interface pointer from the VM.
unsafe fn ensure_no_pending_exception(env: JNIEnv) -> bool {
    !clear_pending_exception(env) || !clear_pending_exception(env)
}

/// # Safety
/// `env`/`array` must come from the VM. Enforces the
/// no-pending-exception precondition itself, like the
/// read/write helpers: SetByteArrayRegion is not legal with
/// an exception pending.
unsafe fn zero_byte_array(env: JNIEnv, array: JByteArray, len: JSize) {
    static ZEROS: [u8; 72] = [0u8; 72];
    if !ensure_no_pending_exception(env) {
        return;
    }
    let Some(set_region) = vtable_fn::<
        unsafe extern "system" fn(JNIEnv, JByteArray, JSize, JSize, *const u8),
    >(env, IDX_SET_BYTE_ARRAY_REGION) else {
        return;
    };
    let mut offset = 0;
    while offset < len {
        let chunk = (len - offset).min(ZEROS.len() as JSize);
        // One bounded retry per chunk: a throw that was
        // cleared must not leave the rest of the secret
        // residue unzeroed, and a persistently throwing VM
        // must not spin here.
        let mut attempts = 0;
        loop {
            set_region(env, array, offset, chunk, ZEROS.as_ptr());
            if !clear_pending_exception(env) {
                break;
            }
            attempts += 1;
            if attempts >= 2 || !ensure_no_pending_exception(env) {
                return;
            }
        }
        offset += chunk;
    }
}

/// # Safety
/// `env` must be a valid JNI interface pointer from the VM.
/// Enforces the no-pending-exception precondition itself:
/// NewByteArray is not legal with an exception pending.
unsafe fn write_byte_array(env: JNIEnv, bytes: &[u8]) -> JByteArray {
    if clear_pending_exception(env) || bytes.len() > JSize::MAX as usize {
        return std::ptr::null_mut();
    }
    let Some(new_array) = vtable_fn::<unsafe extern "system" fn(JNIEnv, JSize) -> JByteArray>(
        env,
        IDX_NEW_BYTE_ARRAY,
    ) else {
        return std::ptr::null_mut();
    };
    let array = new_array(env, bytes.len() as JSize);
    if clear_pending_exception(env) || array.is_null() {
        // OOM: fail as null (contract), not a throw. Nothing
        // was written yet (NewByteArray zero-initializes), so
        // no secret reaches the heap array.
        delete_local_ref(env, array);
        return std::ptr::null_mut();
    }
    if bytes.is_empty() {
        return array;
    }
    // Guard owns zero+delete until disarmed on success, so a
    // panic inside the region call (unwind builds) cannot
    // leak the local ref or leave secret residue either.
    struct OutputGuard {
        env: JNIEnv,
        array: JByteArray,
        len: JSize,
        armed: bool,
    }
    impl Drop for OutputGuard {
        fn drop(&mut self) {
            if self.armed {
                // SAFETY: env/array came from the VM and no
                // exception is pending on the paths that drop
                // this armed (checked below / cleared by the
                // zero-fill's own checks).
                unsafe {
                    zero_byte_array(self.env, self.array, self.len);
                    delete_local_ref(self.env, self.array);
                }
            }
        }
    }
    let mut guard = OutputGuard {
        env,
        array,
        len: bytes.len() as JSize,
        armed: true,
    };
    let Some(set_region) = vtable_fn::<
        unsafe extern "system" fn(JNIEnv, JByteArray, JSize, JSize, *const u8),
    >(env, IDX_SET_BYTE_ARRAY_REGION) else {
        return std::ptr::null_mut();
    };
    set_region(env, array, 0, bytes.len() as JSize, bytes.as_ptr());
    if clear_pending_exception(env) {
        // Never hand back a partially written array: it may
        // hold a truncated PSK the caller would misread. The
        // guard zeroes it before deleting the ref so the
        // bytes do not linger in the heap until GC.
        return std::ptr::null_mut();
    }
    guard.armed = false;
    array
}

/// Run `f`, converting failure to a Java `null`. `f` also
/// returns an abandon-handle for start calls: if the output
/// array cannot be written, the just-registered state is
/// closed instead of orphaned in the registry (holding
/// secret material, unknown to Kotlin) until expiry.
///
/// # Safety
/// `env` must be a valid JNI interface pointer from the VM.
unsafe fn jni_result(
    env: JNIEnv,
    f: impl FnOnce() -> Option<(SecretVec, Option<i64>, Option<DeliveryGate>)>,
) -> JByteArray {
    // Everything, prologue included, is inside the unwind
    // guard (effective in unwind builds; release is abort, see
    // the module docs): a panic must not cross the extern
    // boundary. Lazy expiry runs even for malformed/refused
    // calls — including broken-vtable and null-env calls, so
    // an expired PIN responder spends its budget there too
    // rather than recycling the guess. A broken vtable is
    // refused before consuming or registering any *live*
    // state. A pending exception on entry
    // forbids almost every JNI call — via normal VM dispatch
    // that means the caller already broke the contract; it is
    // cleared and the call fails as null rather than
    // propagating. Output bytes can carry the PSK, so our copy
    // is wiped on drop once the Java array holds it.
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        prune_expired_states();
        if !jni_slots_ready(env) {
            return None;
        }
        if clear_pending_exception(env) {
            return None;
        }
        let (bytes, abandon, gate) = f()?;
        // Abandon cleanup must run even if the write panics
        // (unwind builds), not only when it returns null.
        let written = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            write_byte_array(env, &bytes)
        }));
        match written {
            Ok(array) if !array.is_null() => {
                // Recheck the delivery gate after the write:
                // a rotation/close/expiry that committed
                // during it must not see the PSK/reply handed
                // back. Zero + delete the array instead.
                if gate.is_some_and(|gate| !delivery_gate_current(gate)) {
                    zero_byte_array(env, array, bytes.len() as JSize);
                    delete_local_ref(env, array);
                    if let Some(handle) = abandon {
                        abandon_undelivered(handle);
                    }
                    return None;
                }
                Some(array)
            }
            _ => {
                if let Some(handle) = abandon {
                    abandon_undelivered(handle);
                }
                None
            }
        }
    }));
    match result {
        Ok(Some(array)) => array,
        _ => {
            let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                clear_pending_exception(env)
            }));
            std::ptr::null_mut()
        }
    }
}

/// Pair a gated start output with its embedded handle for
/// abandon cleanup if the output write or gate recheck
/// fails.
fn with_abandon(
    gated: (SecretVec, DeliveryGate),
) -> (SecretVec, Option<i64>, Option<DeliveryGate>) {
    let (out, gate) = gated;
    let handle = out
        .get(..8)
        .and_then(|b| b.try_into().ok())
        .map(i64::from_be_bytes);
    (out, handle, Some(gate))
}

/// `NativePake.nativeInitiatorStart(secret: ByteArray): ByteArray?`
///
/// # Safety
/// Called by the JVM with a valid `env` and byte-array argument.
#[no_mangle]
pub unsafe extern "system" fn Java_com_crabbyfiles_app_NativePake_nativeInitiatorStart(
    env: JNIEnv,
    _this: JObject,
    secret: JByteArray,
) -> JByteArray {
    jni_result(env, || {
        let secret = read_byte_array(env, secret, 36)?;
        initiator_start_gated(&secret).map(with_abandon)
    })
}

/// `NativePake.nativeInitiatorFinish(handle: Long, payload: ByteArray): ByteArray?`
///
/// # Safety
/// Called by the JVM with a valid `env` and byte-array argument.
#[no_mangle]
pub unsafe extern "system" fn Java_com_crabbyfiles_app_NativePake_nativeInitiatorFinish(
    env: JNIEnv,
    _this: JObject,
    handle: JLong,
    payload: JByteArray,
) -> JByteArray {
    jni_result(env, || {
        let payload = read_byte_array(env, payload, 64)?;
        initiator_finish_gated(handle, &payload).map(|(out, gate)| (out, None, Some(gate)))
    })
}

/// `NativePake.nativeResponderStart(secret: ByteArray, payload: ByteArray): ByteArray?`
///
/// # Safety
/// Called by the JVM with a valid `env` and byte-array arguments.
#[no_mangle]
pub unsafe extern "system" fn Java_com_crabbyfiles_app_NativePake_nativeResponderStart(
    env: JNIEnv,
    _this: JObject,
    secret: JByteArray,
    payload: JByteArray,
) -> JByteArray {
    jni_result(env, || {
        // Guards wipe on every path: if the payload read fails,
        // the secret copy must not linger in freed heap.
        let secret = read_byte_array(env, secret, 36)?;
        let payload = read_byte_array(env, payload, 33)?;
        responder_start_gated(&secret, &payload).map(with_abandon)
    })
}

/// `NativePake.nativeResponderVerify(handle: Long, cA: ByteArray): ByteArray?`
///
/// # Safety
/// Called by the JVM with a valid `env` and byte-array argument.
#[no_mangle]
pub unsafe extern "system" fn Java_com_crabbyfiles_app_NativePake_nativeResponderVerify(
    env: JNIEnv,
    _this: JObject,
    handle: JLong,
    c_a: JByteArray,
) -> JByteArray {
    jni_result(env, || {
        let c_a = read_byte_array(env, c_a, 32)?;
        responder_verify_gated(handle, &c_a).map(|(out, gate)| (out, None, Some(gate)))
    })
}

/// `NativePake.nativeClose(handle: Long)`
///
/// # Safety
/// Called by the JVM; `handle` is an opaque registry id.
#[no_mangle]
pub unsafe extern "system" fn Java_com_crabbyfiles_app_NativePake_nativeClose(
    env: JNIEnv,
    _this: JObject,
    handle: JLong,
) {
    // Close does not throw into Kotlin with a working VM
    // (a missing ExceptionClear slot can still leave a
    // pending exception), and the state is
    // dropped (secrets wiped) even if exception plumbing is
    // unavailable: wiping takes priority over the contract, so
    // the state is closed first, in its own guard — a panic in
    // exception plumbing must not strand it. Closing a live
    // PIN responder spends PIN budget (see module docs).
    let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        close_state(handle);
    }));
    let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        clear_pending_exception(env);
    }));
}

/// `NativePake.nativeRotate()` — explicit PIN/token rotation:
/// every live state is invalidated and the PIN budget resets.
/// Additive export; Kotlin that never calls it keeps
/// presentation-detected rotation (see module docs for the
/// token-first residual).
///
/// # Safety
/// Called by the JVM with a valid `env` (null tolerated: the
/// rotation still runs, exception plumbing is skipped).
#[no_mangle]
pub unsafe extern "system" fn Java_com_crabbyfiles_app_NativePake_nativeRotate(
    env: JNIEnv,
    _this: JObject,
) {
    // Same discipline as close: rotate first, in its own
    // guard, so exception plumbing cannot strand old states.
    let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(rotate_all));
    let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        clear_pending_exception(env);
    }));
}

#[cfg(test)]
mod tests {
    use super::*;

    // Fake JNINativeInterface: byte arrays are boxed Vec<u8> pointers,
    // functions installed at the real JNI vtable indices, so the test
    // exercises the same slots the Android runtime will call.
    unsafe extern "system" fn fake_get_array_length(_env: JNIEnv, array: JByteArray) -> JSize {
        assert!(
            !FAKE_PENDING.load(SeqCst),
            "JNI call with pending exception"
        );
        assert!(!array.is_null(), "GetArrayLength on null");
        if FAKE_THROW_LEN.load(SeqCst) {
            FAKE_PENDING.store(true, SeqCst);
            return -1;
        }
        (*(array as *const Vec<u8>)).len() as JSize
    }
    unsafe extern "system" fn fake_new_byte_array(_env: JNIEnv, len: JSize) -> JByteArray {
        assert!(
            !FAKE_PENDING.load(SeqCst),
            "JNI call with pending exception"
        );
        assert!(len >= 0, "NewByteArray with negative length");
        if FAKE_THROW_NEW.load(SeqCst) {
            FAKE_PENDING.store(true, SeqCst);
            return std::ptr::null_mut();
        }
        Box::into_raw(Box::new(vec![0u8; len as usize])) as JByteArray
    }
    static FAKE_PENDING: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
    static FAKE_THROW_GET: std::sync::atomic::AtomicBool =
        std::sync::atomic::AtomicBool::new(false);
    static FAKE_THROW_SET: std::sync::atomic::AtomicBool =
        std::sync::atomic::AtomicBool::new(false);
    static FAKE_THROW_NEW: std::sync::atomic::AtomicBool =
        std::sync::atomic::AtomicBool::new(false);
    static FAKE_PARTIAL_SET: std::sync::atomic::AtomicBool =
        std::sync::atomic::AtomicBool::new(false);
    static FAKE_THROW_LEN: std::sync::atomic::AtomicBool =
        std::sync::atomic::AtomicBool::new(false);
    /// Throw on the second SetByteArrayRegion call (the
    /// zero-fill after a partial write).
    static FAKE_THROW_SECOND_SET: std::sync::atomic::AtomicBool =
        std::sync::atomic::AtomicBool::new(false);
    static FAKE_SET_CALLS: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
    /// Rotate once during the next SetByteArrayRegion (the
    /// delivery-gate recheck must then withhold the output).
    static FAKE_ROTATE_ON_SET: std::sync::atomic::AtomicBool =
        std::sync::atomic::AtomicBool::new(false);
    /// Contents of the last boxed array passed to
    /// DeleteLocalRef, so tests can assert it was zeroed.
    static FAKE_DELETED: Mutex<Option<Vec<u8>>> = Mutex::new(None);

    /// Resets every fake-failure flag on drop, so a panicking
    /// test cannot poison the next one.
    struct FakeFlags;
    impl Drop for FakeFlags {
        fn drop(&mut self) {
            FAKE_PENDING.store(false, SeqCst);
            FAKE_THROW_GET.store(false, SeqCst);
            FAKE_THROW_SET.store(false, SeqCst);
            FAKE_THROW_NEW.store(false, SeqCst);
            FAKE_PARTIAL_SET.store(false, SeqCst);
            FAKE_THROW_LEN.store(false, SeqCst);
            FAKE_THROW_SECOND_SET.store(false, SeqCst);
            FAKE_SET_CALLS.store(0, SeqCst);
            FAKE_ROTATE_ON_SET.store(false, SeqCst);
        }
    }

    fn serial() -> std::sync::MutexGuard<'static, ()> {
        let guard = PROOF46_SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        // PIN budget is process-global; reset it per test so
        // terminal-path accounting in one test cannot exhaust
        // the budget for the next.
        reset_pin_guard();
        guard
    }

    fn registry_len() -> usize {
        lock_states().occupied()
    }

    fn reset_pin_guard() {
        let mut registry = lock_states();
        registry.pin_failures = 0;
        registry.pin_locked_until = None;
        registry.pin_pending = 0;
        registry.pin_exhausted = false;
        registry.pin_fingerprint = None;
        registry.rotation_precompute = 0;
        registry.exhausted_fingerprints = [None; 64];
        registry.exhausted_next = 0;
        registry.recent_failures = [(None, 0); 32];
        registry.recent_next = 0;
        registry.pending_responders = 0;
        registry.pending_initiators = 0;
        registry.responder_start_window = None;
        registry.responder_starts_in_window = 0;
        registry.initiator_start_window = None;
        registry.initiator_starts_in_window = 0;
        registry.taken_handles = [None; MAX_STATES];
    }

    /// Backdate an entry past the TTL; false if the monotonic
    /// clock cannot go back that far (fresh boot).
    fn age_entry(handle: i64) -> bool {
        let Some(aged) = std::time::Instant::now()
            .checked_sub(MAX_STATE_AGE + std::time::Duration::from_secs(1))
        else {
            return false;
        };
        let mut registry = lock_states();
        match registry
            .slots
            .iter_mut()
            .flatten()
            .find(|e| e.handle == handle)
        {
            Some(entry) => {
                entry.created = aged;
                true
            }
            None => false,
        }
    }
    use std::sync::atomic::Ordering::SeqCst;

    unsafe extern "system" fn fake_exception_occurred(_env: JNIEnv) -> JObject {
        if FAKE_PENDING.load(SeqCst) {
            1usize as JObject // sentinel throwable, not a box
        } else {
            std::ptr::null_mut()
        }
    }
    unsafe extern "system" fn fake_exception_clear(_env: JNIEnv) {
        FAKE_PENDING.store(false, SeqCst);
    }
    unsafe extern "system" fn fake_delete_local_ref(_env: JNIEnv, object: JObject) {
        // Free boxed byte arrays; ignore the throwable sentinel.
        if (object as usize) > 0x1000 {
            let bytes = Box::from_raw(object as *mut Vec<u8>);
            *FAKE_DELETED.lock().unwrap_or_else(|e| e.into_inner()) = Some((*bytes).clone());
            drop(bytes);
        }
    }
    unsafe extern "system" fn fake_get_region(
        _env: JNIEnv,
        array: JByteArray,
        start: JSize,
        len: JSize,
        buf: *mut u8,
    ) {
        assert!(
            !FAKE_PENDING.load(SeqCst),
            "JNI call with pending exception"
        );
        if FAKE_THROW_GET.load(SeqCst) {
            FAKE_PENDING.store(true, SeqCst);
            return;
        }
        let src = &*(array as *const Vec<u8>);
        assert!(
            start >= 0 && len >= 0 && (start + len) as usize <= src.len(),
            "GetByteArrayRegion out of bounds"
        );
        std::ptr::copy_nonoverlapping(src.as_ptr().add(start as usize), buf, len as usize);
    }
    unsafe extern "system" fn fake_set_region(
        _env: JNIEnv,
        array: JByteArray,
        start: JSize,
        len: JSize,
        buf: *const u8,
    ) {
        assert!(
            !FAKE_PENDING.load(SeqCst),
            "JNI call with pending exception"
        );
        let dst = &mut *(array as *mut Vec<u8>);
        assert!(
            start >= 0 && len >= 0 && (start + len) as usize <= dst.len(),
            "SetByteArrayRegion out of bounds"
        );
        let call = FAKE_SET_CALLS.fetch_add(1, SeqCst);
        if FAKE_THROW_SECOND_SET.load(SeqCst) && call >= 1 {
            FAKE_PENDING.store(true, SeqCst);
            return;
        }
        if FAKE_THROW_SET.load(SeqCst) {
            FAKE_PENDING.store(true, SeqCst);
            return;
        }
        if FAKE_PARTIAL_SET.load(SeqCst) {
            // Copy half, then throw: the partially written
            // array must be zeroed before its ref is deleted.
            // One-shot, so the zero-fill itself can proceed.
            FAKE_PARTIAL_SET.store(false, SeqCst);
            let half = (len / 2).max(1);
            std::ptr::copy_nonoverlapping(buf, dst.as_mut_ptr().add(start as usize), half as usize);
            FAKE_PENDING.store(true, SeqCst);
            return;
        }
        if FAKE_ROTATE_ON_SET.swap(false, SeqCst) {
            rotate_all();
        }
        std::ptr::copy_nonoverlapping(buf, dst.as_mut_ptr().add(start as usize), len as usize);
    }

    struct FakeEnv {
        table: Vec<*const c_void>,
        // JNIEnv is a pointer to the table pointer.
        env_ptr: Box<*const *const c_void>,
    }

    impl FakeEnv {
        fn new() -> FakeEnv {
            let mut table = vec![std::ptr::null(); 240];
            table[IDX_EXCEPTION_OCCURRED] = fake_exception_occurred as *const c_void;
            table[IDX_EXCEPTION_CLEAR] = fake_exception_clear as *const c_void;
            table[IDX_DELETE_LOCAL_REF] = fake_delete_local_ref as *const c_void;
            table[IDX_GET_ARRAY_LENGTH] = fake_get_array_length as *const c_void;
            table[IDX_NEW_BYTE_ARRAY] = fake_new_byte_array as *const c_void;
            table[IDX_GET_BYTE_ARRAY_REGION] = fake_get_region as *const c_void;
            table[IDX_SET_BYTE_ARRAY_REGION] = fake_set_region as *const c_void;
            let env_ptr = Box::new(table.as_ptr());
            FakeEnv { table, env_ptr }
        }
        fn set_slot(&mut self, index: usize, slot: Option<*const c_void>) {
            self.table[index] = slot.unwrap_or(std::ptr::null());
        }
        fn slot(&self, index: usize) -> *const c_void {
            self.table[index]
        }
        fn env(&mut self) -> JNIEnv {
            // Refresh in case the table moved.
            *self.env_ptr = self.table.as_ptr();
            &mut *self.env_ptr as JNIEnv
        }
        fn array(&self, bytes: &[u8]) -> JByteArray {
            Box::into_raw(Box::new(bytes.to_vec())) as JByteArray
        }
        fn take(&self, array: JByteArray) -> Option<Vec<u8>> {
            if array.is_null() {
                None
            } else {
                Some(*unsafe { Box::from_raw(array as *mut Vec<u8>) })
            }
        }
    }

    fn handle_of(bytes: &[u8]) -> i64 {
        i64::from_be_bytes(bytes[..8].try_into().unwrap())
    }

    #[test]
    fn jni_pake_roundtrip_and_wrong_pin() {
        let _serial = serial();
        let _flags = FakeFlags;
        let mut fake = FakeEnv::new();
        let env = fake.env();
        let class = std::ptr::null_mut();

        // Initiator (phone) <-> responder (desktop), same PIN.
        let start = fake
            .take(unsafe {
                Java_com_crabbyfiles_app_NativePake_nativeInitiatorStart(
                    env,
                    class,
                    fake.array(b"123456"),
                )
            })
            .expect("initiator start");
        assert_eq!(start.len(), 8 + 33);
        assert_eq!(start[8], 0); // SECRET_KIND_PIN
        let reply = fake
            .take(unsafe {
                Java_com_crabbyfiles_app_NativePake_nativeResponderStart(
                    env,
                    class,
                    fake.array(b"123456"),
                    fake.array(&start[8..]),
                )
            })
            .expect("responder start");
        assert_eq!(reply.len(), 8 + 64);
        let finished = fake
            .take(unsafe {
                Java_com_crabbyfiles_app_NativePake_nativeInitiatorFinish(
                    env,
                    class,
                    handle_of(&start),
                    fake.array(&reply[8..]),
                )
            })
            .expect("initiator finish");
        assert_eq!(finished.len(), 64); // psk || cA
        let psk = fake
            .take(unsafe {
                Java_com_crabbyfiles_app_NativePake_nativeResponderVerify(
                    env,
                    class,
                    handle_of(&reply),
                    fake.array(&finished[32..]),
                )
            })
            .expect("responder verify");
        assert_eq!(psk, finished[..32], "both sides derive the same PSK");

        // Handles are single-use.
        assert!(fake
            .take(unsafe {
                Java_com_crabbyfiles_app_NativePake_nativeInitiatorFinish(
                    env,
                    class,
                    handle_of(&start),
                    fake.array(&reply[8..]),
                )
            })
            .is_none());

        // Wrong PIN: initiator confirmation fails -> null, and the
        // responder never gets a valid cA.
        let start = fake
            .take(unsafe {
                Java_com_crabbyfiles_app_NativePake_nativeInitiatorStart(
                    env,
                    class,
                    fake.array(b"000000"),
                )
            })
            .unwrap();
        let reply = fake
            .take(unsafe {
                Java_com_crabbyfiles_app_NativePake_nativeResponderStart(
                    env,
                    class,
                    fake.array(b"123456"),
                    fake.array(&start[8..]),
                )
            })
            .unwrap();
        assert!(fake
            .take(unsafe {
                Java_com_crabbyfiles_app_NativePake_nativeInitiatorFinish(
                    env,
                    class,
                    handle_of(&start),
                    fake.array(&reply[8..]),
                )
            })
            .is_none());
        unsafe {
            Java_com_crabbyfiles_app_NativePake_nativeClose(env, class, handle_of(&reply));
        }

        // Token secret declares kind 1; malformed inputs are null.
        let start = fake
            .take(unsafe {
                Java_com_crabbyfiles_app_NativePake_nativeInitiatorStart(
                    env,
                    class,
                    fake.array(b"ct1_9f3ac41d07e5b2861d4f90a3c7e5126b"),
                )
            })
            .unwrap();
        assert_eq!(start[8], 1); // SECRET_KIND_TOKEN
        unsafe {
            Java_com_crabbyfiles_app_NativePake_nativeClose(env, class, handle_of(&start));
        }
        assert!(fake
            .take(unsafe {
                Java_com_crabbyfiles_app_NativePake_nativeInitiatorStart(
                    env,
                    class,
                    fake.array(b""),
                )
            })
            .is_none());
        assert!(fake
            .take(unsafe {
                Java_com_crabbyfiles_app_NativePake_nativeResponderStart(
                    env,
                    class,
                    fake.array(b"123456"),
                    fake.array(&[0, 1, 2]),
                )
            })
            .is_none());
    }
    static PROOF46_SERIAL: Mutex<()> = Mutex::new(());

    #[test]
    fn proof46_jni_wrong_role_secret_and_registry_cap() {
        let _serial = serial();
        let _flags = FakeFlags;
        // Wrong-role finish must not consume the responder state.
        let init = initiator_start(b"123456").unwrap();
        let init_handle = handle_of(&init);
        let resp = responder_start(b"123456", &init[8..]).unwrap();
        let resp_handle = handle_of(&resp);
        assert!(initiator_finish(resp_handle, &resp[8..]).is_none());
        let finished = initiator_finish(init_handle, &resp[8..])
            .expect("initiator still usable after wrong-role call on responder");
        assert!(responder_verify(init_handle, &finished[32..]).is_none());
        let psk = responder_verify(resp_handle, &finished[32..])
            .expect("responder state survived wrong-role finish");
        assert_eq!(psk, finished[..32]);
        // Secrets are exactly a 6-digit PIN or a canonical token.
        for bad in [
            &b"1"[..],
            b"1234567",
            b"12345a",
            b"12345\n",
            b"ct1_0123456789ABCDEF0123456789ABCDEF",
        ] {
            assert!(initiator_start(bad).is_none(), "{bad:?}");
        }
        // Registry is bounded: starting states without closing fails
        // closed instead of growing without limit.
        let mut handles = Vec::new();
        for _ in 0..128 {
            match initiator_start(b"ct1_9f3ac41d07e5b2861d4f90a3c7e5126b") {
                Some(out) => handles.push(handle_of(&out)),
                None => break,
            }
        }
        assert!(
            handles.len() <= MAX_ROLE_STATES,
            "registry accepted {} initiator states",
            handles.len()
        );
        for h in handles {
            abandon_undelivered(h);
        }
    }

    #[test]
    fn expired_states_are_pruned_and_handles_are_unguessable() {
        let _serial = serial();
        let _flags = FakeFlags;
        // Backdate a live state past the TTL: take must refuse
        // (and drop) it instead of finishing a stale handshake.
        let init = initiator_start(b"123456").unwrap();
        let handle = handle_of(&init);
        if age_entry(handle) {
            assert!(take_initiator(handle).is_none());
        } else {
            // Fresh-boot clock cannot backdate past the TTL.
            abandon_undelivered(handle);
        }
        // Handles are unguessable 60-bit capabilities, not a
        // sequence another caller can count through.
        assert_eq!(
            handle_from_token("ct1_9f3ac41d07e5b2861d4f90a3c7e5126b"),
            Some(0x1f3a_c41d_07e5_b286)
        );
        assert_eq!(
            handle_from_token("ct1_00000000000000000000000000000000"),
            None
        );
        assert_eq!(handle_from_token("123456"), None);
        let a = initiator_start(b"123456").unwrap();
        let b = initiator_start(b"123456").unwrap();
        assert!(handle_of(&a) > 0 && handle_of(&b) > 0);
        assert_ne!(handle_of(&a), handle_of(&b));
        assert_ne!(handle_of(&a).abs_diff(handle_of(&b)), 1);
        abandon_undelivered(handle_of(&a));
        abandon_undelivered(handle_of(&b));
        // Wipe actually clears.
        let mut buf = [7u8; 8];
        wipe(&mut buf);
        assert_eq!(buf, [0u8; 8]);
    }

    #[test]
    fn jni_exceptions_become_null_and_orphans_are_closed() {
        let _serial = serial();
        let _flags = FakeFlags;
        let mut fake = FakeEnv::new();
        let env = fake.env();
        let class = std::ptr::null_mut();
        // Throwing input read: null, exception cleared, and a
        // following normal call still works.
        FAKE_THROW_GET.store(true, SeqCst);
        assert!(fake
            .take(unsafe {
                Java_com_crabbyfiles_app_NativePake_nativeInitiatorStart(
                    env,
                    class,
                    fake.array(b"123456"),
                )
            })
            .is_none());
        assert!(!FAKE_PENDING.load(SeqCst), "exception must be cleared");
        FAKE_THROW_GET.store(false, SeqCst);
        // Throwing output write after registration: null, and
        // the orphaned state is closed, not left holding
        // secrets until expiry (registry count unchanged).
        let before = registry_len();
        FAKE_THROW_SET.store(true, SeqCst);
        assert!(fake
            .take(unsafe {
                Java_com_crabbyfiles_app_NativePake_nativeInitiatorStart(
                    env,
                    class,
                    fake.array(b"123456"),
                )
            })
            .is_none());
        FAKE_THROW_SET.store(false, SeqCst);
        assert!(!FAKE_PENDING.load(SeqCst));
        let after = registry_len();
        assert_eq!(before, after, "failed start must not orphan a state");
        let start = fake
            .take(unsafe {
                Java_com_crabbyfiles_app_NativePake_nativeInitiatorStart(
                    env,
                    class,
                    fake.array(b"123456"),
                )
            })
            .expect("normal start after exception paths");
        unsafe {
            Java_com_crabbyfiles_app_NativePake_nativeClose(env, class, handle_of(&start));
        }
    }

    #[test]
    fn proof67_bad_length_does_not_consume_state() {
        let _serial = serial();
        let _flags = FakeFlags;
        let init = initiator_start(b"123456").unwrap();
        let init_handle = handle_of(&init);
        let resp = responder_start(b"123456", &init[8..]).unwrap();
        let resp_handle = handle_of(&resp);
        // Malformed lengths are refused without destroying live state.
        assert!(initiator_finish(init_handle, &resp[8..40]).is_none());
        assert!(responder_verify(resp_handle, &[0u8; 31]).is_none());
        assert!(responder_verify(resp_handle, &[0u8; 33]).is_none());
        let finished = initiator_finish(init_handle, &resp[8..])
            .expect("initiator survived bad-length finish");
        let psk = responder_verify(resp_handle, &finished[32..])
            .expect("responder survived bad-length verify");
        assert_eq!(psk, finished[..32]);
    }

    #[test]
    fn pin_attempt_budget_lockout_and_role_reservation() {
        let _serial = serial();
        let _flags = FakeFlags;
        reset_pin_guard();
        // Per-role reservation: token responders can never take
        // the slots guaranteed to initiators or to PIN pairing
        // (direct reservations, no crypto, so this stays fast).
        let mut reserved = Vec::new();
        for _ in 0..MAX_ROLE_STATES - MAX_PIN_ATTEMPTS as usize {
            reserved.push(reserve(Role::Responder, false, None).expect("token responder slot"));
        }
        assert!(
            reserve(Role::Responder, false, None).is_none(),
            "token responders stop short of the role cap"
        );
        let pin_slot = reserve(Role::Responder, true, Some(pin_fingerprint("123456")))
            .expect("PIN slot guaranteed despite token flood");
        reserved.push(pin_slot);
        let initiator_slot =
            reserve(Role::Initiator, false, None).expect("initiator reserved slot");
        reserved.push(initiator_slot);
        for handle in reserved {
            cancel_reservation(handle);
        }
        // PIN budget: five in-flight PIN responders exhaust it;
        // a sixth PIN start is refused before crypto, while a
        // token responder still starts.
        let init = initiator_start(b"123456").unwrap();
        let mut responders = Vec::new();
        for _ in 0..MAX_PIN_ATTEMPTS {
            responders.push(responder_start(b"123456", &init[8..]).unwrap());
        }
        assert!(
            responder_start(b"123456", &init[8..]).is_none(),
            "in-flight PIN attempts exhaust the budget"
        );
        let token_init = initiator_start(b"ct1_9f3ac41d07e5b2861d4f90a3c7e5126b").unwrap();
        let token_resp = responder_start(b"ct1_9f3ac41d07e5b2861d4f90a3c7e5126b", &token_init[8..])
            .expect("token responder unaffected by PIN budget");
        abandon_undelivered(handle_of(&token_resp));
        abandon_undelivered(handle_of(&token_init));
        // Five wrong verifies lock PIN starts out entirely.
        for resp in &responders {
            assert!(responder_verify(handle_of(resp), &[0u8; 32]).is_none());
        }
        assert!(
            responder_start(b"123456", &init[8..]).is_none(),
            "PIN lockout after five failures"
        );
        abandon_undelivered(handle_of(&init));
        // Lockout expiry alone does NOT re-arm the same PIN:
        // exhaustion clears only on rotation, like core's
        // PinGuard. A different PIN reopens starts, and a
        // success clears the failure count.
        {
            let mut registry = lock_states();
            registry.pin_locked_until =
                std::time::Instant::now().checked_sub(std::time::Duration::from_secs(1));
        }
        let init = initiator_start(b"123456").unwrap();
        assert!(
            responder_start(b"123456", &init[8..]).is_none(),
            "same PIN stays exhausted after lockout expiry"
        );
        abandon_undelivered(handle_of(&init));
        let init = initiator_start(b"654321").unwrap();
        let resp = responder_start(b"654321", &init[8..]).expect("rotated PIN reopens");
        let finished = initiator_finish(handle_of(&init), &resp[8..]).unwrap();
        assert!(responder_verify(handle_of(&resp), &finished[32..]).is_some());
        assert_eq!(lock_states().pin_failures, 0);
        reset_pin_guard();
    }

    #[test]
    fn jni_broken_vtable_oom_partial_write_and_entry_exception() {
        let _serial = serial();
        let _flags = FakeFlags;
        reset_pin_guard();
        let mut fake = FakeEnv::new();
        let class = std::ptr::null_mut();
        // Missing SetByteArrayRegion slot: finish refuses
        // *before* consuming the live state.
        let init = initiator_start(b"123456").unwrap();
        let resp = responder_start(b"123456", &init[8..]).unwrap();
        let saved = fake.slot(IDX_SET_BYTE_ARRAY_REGION);
        fake.set_slot(IDX_SET_BYTE_ARRAY_REGION, None);
        let env = fake.env();
        assert!(fake
            .take(unsafe {
                Java_com_crabbyfiles_app_NativePake_nativeInitiatorFinish(
                    env,
                    class,
                    handle_of(&init),
                    fake.array(&resp[8..]),
                )
            })
            .is_none());
        fake.set_slot(IDX_SET_BYTE_ARRAY_REGION, Some(saved));
        let env = fake.env();
        let _finished = fake
            .take(unsafe {
                Java_com_crabbyfiles_app_NativePake_nativeInitiatorFinish(
                    env,
                    class,
                    handle_of(&init),
                    fake.array(&resp[8..]),
                )
            })
            .expect("state survived broken-vtable finish");
        abandon_undelivered(handle_of(&resp));
        // NewByteArray OOM: null, exception cleared, no orphan.
        let before = registry_len();
        FAKE_THROW_NEW.store(true, SeqCst);
        let env = fake.env();
        assert!(fake
            .take(unsafe {
                Java_com_crabbyfiles_app_NativePake_nativeInitiatorStart(
                    env,
                    class,
                    fake.array(b"123456"),
                )
            })
            .is_none());
        FAKE_THROW_NEW.store(false, SeqCst);
        assert!(!FAKE_PENDING.load(SeqCst));
        assert_eq!(before, registry_len(), "OOM start must not orphan");
        // Partial SetByteArrayRegion write: null, and the
        // deleted array was zeroed first (no PSK residue).
        let init = initiator_start(b"123456").unwrap();
        let resp = responder_start(b"123456", &init[8..]).unwrap();
        *FAKE_DELETED.lock().unwrap() = None;
        FAKE_PARTIAL_SET.store(true, SeqCst);
        let env = fake.env();
        assert!(fake
            .take(unsafe {
                Java_com_crabbyfiles_app_NativePake_nativeInitiatorFinish(
                    env,
                    class,
                    handle_of(&init),
                    fake.array(&resp[8..]),
                )
            })
            .is_none());
        assert!(!FAKE_PENDING.load(SeqCst));
        let deleted = FAKE_DELETED
            .lock()
            .unwrap()
            .clone()
            .expect("partial array deleted");
        assert_eq!(deleted.len(), 64);
        assert!(deleted.iter().all(|b| *b == 0), "partial PSK zeroed");
        abandon_undelivered(handle_of(&resp));
        // Pending exception on entry: null, cleared, no state.
        let before = registry_len();
        FAKE_PENDING.store(true, SeqCst);
        let env = fake.env();
        assert!(fake
            .take(unsafe {
                Java_com_crabbyfiles_app_NativePake_nativeInitiatorStart(
                    env,
                    class,
                    fake.array(b"123456"),
                )
            })
            .is_none());
        assert!(!FAKE_PENDING.load(SeqCst));
        assert_eq!(before, registry_len());
        // Null env / null array / oversize input: null, and an
        // oversize finish does not consume the live state.
        assert!(unsafe {
            Java_com_crabbyfiles_app_NativePake_nativeInitiatorStart(
                std::ptr::null_mut(),
                class,
                fake.array(b"123456"),
            )
        }
        .is_null());
        let env = fake.env();
        assert!(unsafe {
            Java_com_crabbyfiles_app_NativePake_nativeInitiatorStart(
                env,
                class,
                std::ptr::null_mut(),
            )
        }
        .is_null());
        let init = initiator_start(b"123456").unwrap();
        let resp = responder_start(b"123456", &init[8..]).unwrap();
        let env = fake.env();
        assert!(fake
            .take(unsafe {
                Java_com_crabbyfiles_app_NativePake_nativeInitiatorFinish(
                    env,
                    class,
                    handle_of(&init),
                    fake.array(&[0u8; 65]),
                )
            })
            .is_none());
        let finished =
            initiator_finish(handle_of(&init), &resp[8..]).expect("state survived oversize finish");
        assert_eq!(finished.len(), 64);
        abandon_undelivered(handle_of(&resp));
        let _ = finished;
    }

    #[test]
    fn concurrent_finish_vs_close_exactly_one_wins() {
        let _serial = serial();
        let _flags = FakeFlags;
        reset_pin_guard();
        for _ in 0..8 {
            let init = initiator_start(b"123456").unwrap();
            let resp = responder_start(b"123456", &init[8..]).unwrap();
            let handle = handle_of(&init);
            let reply = resp[8..].to_vec();
            let barrier = std::sync::Arc::new(std::sync::Barrier::new(2));
            let b2 = barrier.clone();
            let finisher = std::thread::spawn(move || {
                b2.wait();
                initiator_finish(handle, &reply).is_some()
            });
            barrier.wait();
            let closed = close_state(handle);
            let finished = finisher.join().unwrap();
            assert!(finished ^ closed, "exactly one winner");
            abandon_undelivered(handle_of(&resp));
        }
    }

    #[test]
    fn malformed_call_prunes_expired_and_outputs_are_exact_capacity() {
        let _serial = serial();
        let _flags = FakeFlags;
        reset_pin_guard();
        // A bad-length finish still prunes the expired state
        // it names (lazy expiry on every call, not only takes).
        let init = initiator_start(b"123456").unwrap();
        let handle = handle_of(&init);
        if age_entry(handle) {
            assert!(initiator_finish(handle, &[0u8; 10]).is_none());
            assert!(
                lock_states()
                    .slots
                    .iter()
                    .flatten()
                    .all(|e| e.handle != handle),
                "expired entry pruned by malformed call"
            );
        } else {
            abandon_undelivered(handle);
        }
        // Output assembly never reallocates (which would free
        // an unwiped secret/handle copy).
        let init = initiator_start(b"123456").unwrap();
        assert_eq!(init.capacity(), init.len());
        let resp = responder_start(b"123456", &init[8..]).unwrap();
        assert_eq!(resp.capacity(), resp.len());
        let finished = initiator_finish(handle_of(&init), &resp[8..]).unwrap();
        assert_eq!(finished.capacity(), 64);
        abandon_undelivered(handle_of(&resp));
        // Capacity wipe covers spare bytes beyond len.
        let mut buf = Vec::with_capacity(16);
        buf.extend_from_slice(&[9u8; 16]);
        buf.truncate(4);
        wipe_vec_capacity(&mut buf);
        // SAFETY: test-only read of the spare capacity we own.
        let spare = unsafe { std::slice::from_raw_parts(buf.as_ptr(), 16) };
        assert!(spare.iter().all(|b| *b == 0));
        // Handles: positive, 63-bit, distinct.
        let a = random_handle().unwrap();
        let b = random_handle().unwrap();
        assert!(a > 0 && b > 0);
        assert_ne!(a, b);
    }

    #[test]
    fn pin_close_expiry_and_abandon_budget_accounting() {
        let _serial = serial();
        let _flags = FakeFlags;
        // The reply tests the guess, so closing a live PIN
        // responder without verify spends budget: five
        // start+close cycles exhaust it (previously unlimited).
        let init = initiator_start(b"123456").unwrap();
        for _ in 0..MAX_PIN_ATTEMPTS {
            let resp = responder_start(b"123456", &init[8..]).unwrap();
            assert!(close_state(handle_of(&resp)));
        }
        assert!(lock_states().pin_exhausted);
        assert!(
            responder_start(b"123456", &init[8..]).is_none(),
            "close-without-verify guesses exhaust the budget"
        );
        abandon_undelivered(handle_of(&init));
        // Rotation (different PIN) reopens and invalidates a
        // live responder from the old generation: its verify
        // returns null and its close does not spend the new
        // budget.
        reset_pin_guard();
        let init = initiator_start(b"123456").unwrap();
        let old_resp = responder_start(b"123456", &init[8..]).unwrap();
        let init2 = initiator_start(b"654321").unwrap();
        let new_resp = responder_start(b"654321", &init2[8..]).unwrap();
        assert!(
            responder_verify(handle_of(&old_resp), &[0u8; 32]).is_none(),
            "old-generation responder invalidated by rotation"
        );
        assert!(!close_state(handle_of(&old_resp)), "already displaced");
        assert_eq!(lock_states().pin_failures, 0);
        let finished = initiator_finish(handle_of(&init2), &new_resp[8..]).unwrap();
        let psk = responder_verify(handle_of(&new_resp), &finished[32..]).unwrap();
        assert_eq!(psk.capacity(), 32, "verify output exact capacity");
        abandon_undelivered(handle_of(&init));
        // Expiry of a live PIN responder spends budget; expiry
        // of a still-reserved slot and undelivered abandon do
        // not.
        reset_pin_guard();
        let init = initiator_start(b"123456").unwrap();
        let resp = responder_start(b"123456", &init[8..]).unwrap();
        if age_entry(handle_of(&resp)) {
            prune_expired_states();
            assert_eq!(lock_states().pin_failures, 1, "expired live PIN responder");
        } else {
            abandon_undelivered(handle_of(&resp));
        }
        let reserved = reserve(Role::Responder, true, Some(pin_fingerprint("123456"))).unwrap();
        if age_entry(reserved) {
            prune_expired_states();
            assert_eq!(lock_states().pin_failures, 1, "reserved expiry is free");
        } else {
            cancel_reservation(reserved);
        }
        let resp = responder_start(b"123456", &init[8..]).unwrap();
        abandon_undelivered(handle_of(&resp));
        assert_eq!(lock_states().pin_failures, 1, "undelivered abandon is free");
        abandon_undelivered(handle_of(&init));
        // All-zero token refused for both roles.
        assert!(initiator_start(b"ct1_00000000000000000000000000000000").is_none());
        let init = initiator_start(b"ct1_9f3ac41d07e5b2861d4f90a3c7e5126b").unwrap();
        assert!(responder_start(b"ct1_00000000000000000000000000000000", &init[8..]).is_none());
        abandon_undelivered(handle_of(&init));
    }

    #[test]
    fn pin_pending_window_and_poison_preserve_budget() {
        let _serial = serial();
        let _flags = FakeFlags;
        // Take->verify->record window: the taken attempt still
        // occupies budget, so no replacement guess is admitted.
        let init = initiator_start(b"123456").unwrap();
        let resp = responder_start(b"123456", &init[8..]).unwrap();
        lock_states().pin_failures = MAX_PIN_ATTEMPTS - 1;
        let (_state, meta) = take_responder(handle_of(&resp)).expect("take responder");
        let (pin_responder, fingerprint, generation) =
            (meta.pin_responder, meta.fingerprint, meta.generation);
        assert!(pin_responder);
        assert_eq!(lock_states().pin_pending, 1);
        assert!(
            responder_start(b"123456", &init[8..]).is_none(),
            "pending attempt still counts against the budget"
        );
        assert!(!record_pin_result(false, fingerprint, generation));
        assert_eq!(lock_states().pin_pending, 0);
        assert!(lock_states().pin_exhausted);
        abandon_undelivered(handle_of(&init));
        // Poison recovery preserves the budget and charges
        // live PIN responders it clears.
        reset_pin_guard();
        let init = initiator_start(b"123456").unwrap();
        let _resp = responder_start(b"123456", &init[8..]).unwrap();
        lock_states().pin_failures = MAX_PIN_ATTEMPTS - 1;
        let _ = std::panic::catch_unwind(|| {
            let _guard = lock_states();
            panic!("simulated registry panic");
        });
        assert_eq!(registry_len(), 0);
        assert!(
            lock_states().pin_exhausted,
            "poison does not refund guesses"
        );
        assert!(
            responder_start(b"123456", &init[8..]).is_none(),
            "same PIN still refused after poison"
        );
    }

    #[test]
    fn close_with_null_env_and_pending_exception_still_wipes() {
        let _serial = serial();
        let _flags = FakeFlags;
        let mut fake = FakeEnv::new();
        let class = std::ptr::null_mut();
        let init = initiator_start(b"123456").unwrap();
        let handle = handle_of(&init);
        unsafe {
            Java_com_crabbyfiles_app_NativePake_nativeClose(std::ptr::null_mut(), class, handle);
        }
        assert!(!close_state(handle), "null-env close removed the state");
        let init = initiator_start(b"123456").unwrap();
        let handle = handle_of(&init);
        FAKE_PENDING.store(true, SeqCst);
        let env = fake.env();
        unsafe {
            Java_com_crabbyfiles_app_NativePake_nativeClose(env, class, handle);
        }
        assert!(!FAKE_PENDING.load(SeqCst), "pending exception cleared");
        assert!(
            !close_state(handle),
            "entry-pending close removed the state"
        );
    }

    #[test]
    fn poisoned_registry_fails_closed_and_recovers() {
        let _serial = serial();
        let _flags = FakeFlags;
        reset_pin_guard();
        let init = initiator_start(b"123456").unwrap();
        let handle = handle_of(&init);
        // Poison the lock with a panic while holding it.
        let _ = std::panic::catch_unwind(|| {
            let _guard = lock_states();
            panic!("simulated registry panic");
        });
        // Next lock clears every state (fail closed) instead of
        // trusting a half-updated registry, then recovers.
        assert_eq!(registry_len(), 0);
        assert!(!close_state(handle));
        let init = initiator_start(b"123456").expect("registry recovered");
        abandon_undelivered(handle_of(&init));
    }
    #[test]
    fn nearby5_rotation_at_capacity_displaces_token_and_failed_start_keeps_budget() {
        let _serial = serial();
        let _flags = FakeFlags;
        reset_pin_guard();
        // Role cap full of token + old-PIN responders: rotation
        // must still be admitted (it displaces them all),
        // not fast-path refused.
        let mut reserved = Vec::new();
        for _ in 0..MAX_ROLE_STATES - MAX_PIN_ATTEMPTS as usize {
            reserved.push(reserve(Role::Responder, false, None).expect("token slot"));
        }
        for _ in 0..MAX_PIN_ATTEMPTS {
            reserved.push(
                reserve(Role::Responder, true, Some(pin_fingerprint("123456")))
                    .expect("old PIN slot"),
            );
        }
        assert!(reserve(Role::Responder, false, None).is_none());
        let rotated = reserve(Role::Responder, true, Some(pin_fingerprint("654321")))
            .expect("rotation admitted at capacity");
        for handle in reserved {
            assert!(!close_state(handle), "displaced responder gone");
        }
        cancel_reservation(rotated);
        // Live token responder displaced by PIN rotation.
        reset_pin_guard();
        let token_init = initiator_start(b"ct1_9f3ac41d07e5b2861d4f90a3c7e5126b").unwrap();
        let token_resp =
            responder_start(b"ct1_9f3ac41d07e5b2861d4f90a3c7e5126b", &token_init[8..]).unwrap();
        let init = initiator_start(b"123456").unwrap();
        let _pin_resp = responder_start(b"123456", &init[8..]).unwrap();
        let init2 = initiator_start(b"654321").unwrap();
        let _new_resp = responder_start(b"654321", &init2[8..]).unwrap();
        assert!(
            !close_state(handle_of(&token_resp)),
            "old-token responder displaced by PIN rotation"
        );
        abandon_undelivered(handle_of(&token_init));
        abandon_undelivered(handle_of(&init));
        abandon_undelivered(handle_of(&init2));
        // Failed rotation start (malformed share) commits
        // nothing: exhausted budget and live old responder stand.
        reset_pin_guard();
        let init = initiator_start(b"123456").unwrap();
        let live = responder_start(b"123456", &init[8..]).unwrap();
        lock_states().pin_failures = MAX_PIN_ATTEMPTS;
        lock_states().pin_exhausted = true;
        assert!(
            responder_start(b"654321", &[0u8; 33]).is_none(),
            "malformed rotation share refused"
        );
        assert!(lock_states().pin_exhausted, "budget not re-armed");
        assert_eq!(
            lock_states().pin_fingerprint,
            Some(pin_fingerprint("123456"))
        );
        assert!(close_state(handle_of(&live)), "old responder undisplaced");
        // A valid rotation share then rotates normally.
        let init2 = initiator_start(b"654321").unwrap();
        let resp2 = responder_start(b"654321", &init2[8..]).expect("valid rotation");
        assert!(!lock_states().pin_exhausted);
        abandon_undelivered(handle_of(&resp2));
        abandon_undelivered(handle_of(&init));
        abandon_undelivered(handle_of(&init2));
    }

    #[test]
    fn nearby5_old_pending_does_not_block_rotation() {
        let _serial = serial();
        let _flags = FakeFlags;
        reset_pin_guard();
        let init = initiator_start(b"123456").unwrap();
        let mut taken = Vec::new();
        for _ in 0..MAX_PIN_ATTEMPTS {
            let resp = responder_start(b"123456", &init[8..]).unwrap();
            taken.push(take_responder(handle_of(&resp)).expect("take"));
        }
        assert_eq!(lock_states().pin_pending, MAX_PIN_ATTEMPTS);
        // Rotated PIN starts despite five old-generation
        // verifies still in the take->record window.
        let init2 = initiator_start(b"654321").unwrap();
        let resp2 =
            responder_start(b"654321", &init2[8..]).expect("new PIN not blocked by old pending");
        assert_eq!(lock_states().pin_pending, 0);
        // Old records neither spend nor decrement the new budget.
        for (_state, meta) in taken {
            assert!(meta.pin_responder);
            assert!(!record_pin_result(false, meta.fingerprint, meta.generation));
        }
        assert_eq!(lock_states().pin_failures, 0);
        assert_eq!(lock_states().pin_pending, 0);
        // New generation still caps at five in-flight.
        let mut responders = vec![resp2];
        for _ in 1..MAX_PIN_ATTEMPTS {
            responders.push(responder_start(b"654321", &init2[8..]).unwrap());
        }
        assert!(responder_start(b"654321", &init2[8..]).is_none());
        for resp in &responders {
            abandon_undelivered(handle_of(resp));
        }
        abandon_undelivered(handle_of(&init));
        abandon_undelivered(handle_of(&init2));
    }

    #[test]
    fn nearby6_aba_old_generation_record_refused() {
        let _serial = serial();
        let _flags = FakeFlags;
        reset_pin_guard();
        // Verify taken under PIN A, then rotation A→B→A while
        // it is in the take→record window. The fingerprint
        // matches again, but the generation does not: the
        // stale success must not deliver (record returns
        // false, so responder_verify withholds the PSK) or
        // clear the new budget, and the stale failure must
        // not charge it.
        let init = initiator_start(b"123456").unwrap();
        let resp = responder_start(b"123456", &init[8..]).unwrap();
        let (_state, meta) = take_responder(handle_of(&resp)).expect("take old A");
        let (pin, fingerprint, generation) =
            (meta.pin_responder, meta.fingerprint, meta.generation);
        assert!(pin);
        let init_b = initiator_start(b"654321").unwrap();
        let resp_b = responder_start(b"654321", &init_b[8..]).expect("rotate to B");
        let init_a2 = initiator_start(b"123456").unwrap();
        let resp_a2 = responder_start(b"123456", &init_a2[8..]).expect("rotate back to A");
        assert_eq!(
            lock_states().pin_fingerprint,
            Some(pin_fingerprint("123456")),
            "fingerprint matches again after A-B-A"
        );
        lock_states().pin_failures = 2;
        assert!(
            !record_pin_result(true, fingerprint, generation),
            "stale A success refused after A-B-A"
        );
        assert_eq!(
            lock_states().pin_failures,
            2,
            "stale success clears nothing"
        );
        assert!(
            !record_pin_result(false, fingerprint, generation),
            "stale A failure refused after A-B-A"
        );
        assert_eq!(
            lock_states().pin_failures,
            2,
            "stale failure charges nothing"
        );
        assert_eq!(lock_states().pin_pending, 0, "new pending untouched");
        abandon_undelivered(handle_of(&resp_b));
        abandon_undelivered(handle_of(&resp_a2));
        abandon_undelivered(handle_of(&init));
        abandon_undelivered(handle_of(&init_b));
        abandon_undelivered(handle_of(&init_a2));
        // Same via explicit rotate + re-adoption of the same PIN.
        reset_pin_guard();
        let init = initiator_start(b"123456").unwrap();
        let resp = responder_start(b"123456", &init[8..]).unwrap();
        let (_state, meta) = take_responder(handle_of(&resp)).expect("take before rotate");
        let (fingerprint, generation) = (meta.fingerprint, meta.generation);
        rotate_all();
        let init2 = initiator_start(b"123456").unwrap();
        let resp2 = responder_start(b"123456", &init2[8..]).expect("re-adopt A");
        assert!(!record_pin_result(true, fingerprint, generation));
        assert!(!record_pin_result(false, fingerprint, generation));
        assert_eq!(lock_states().pin_failures, 0);
        abandon_undelivered(handle_of(&resp2));
        abandon_undelivered(handle_of(&init));
        abandon_undelivered(handle_of(&init2));
    }

    #[test]
    fn nearby6_epoch_reserve_precompute_cap_and_displacement() {
        let _serial = serial();
        let _flags = FakeFlags;
        reset_pin_guard();
        // Stale rotation candidate: epoch captured under A,
        // rotation to B commits first, conditional reserve
        // for A refuses and B's budget/fingerprint stand.
        let init = initiator_start(b"123456").unwrap();
        let resp = responder_start(b"123456", &init[8..]).unwrap();
        let stale_epoch = current_pin_epoch();
        let init_b = initiator_start(b"654321").unwrap();
        let resp_b = responder_start(b"654321", &init_b[8..]).expect("rotate to B");
        assert!(
            reserve_epoch(
                Role::Responder,
                true,
                Some(pin_fingerprint("123456")),
                Some(stale_epoch),
                true,
                None,
            )
            .is_none(),
            "stale epoch candidate refused"
        );
        assert_eq!(
            lock_states().pin_fingerprint,
            Some(pin_fingerprint("654321"))
        );
        // Presentation rotation displaces responders only;
        // initiators survive it (a new-secret initiator may
        // start before the rotation commits).
        assert!(
            !close_state(handle_of(&init)),
            "old-secret initiator displaced by rotation"
        );
        assert!(!close_state(handle_of(&resp)), "old responder displaced");
        abandon_undelivered(handle_of(&resp_b));
        abandon_undelivered(handle_of(&init_b));
        // Precompute cap: MAX_PIN_ATTEMPTS concurrent, then
        // refusal; a released slot can be re-acquired.
        let mut guards = Vec::new();
        for _ in 0..MAX_PIN_ATTEMPTS {
            guards.push(RotationPrecomputeGuard::acquire().expect("precompute slot"));
        }
        assert!(RotationPrecomputeGuard::acquire().is_none());
        guards.pop();
        assert!(RotationPrecomputeGuard::acquire().is_some());
        drop(guards);
        assert_eq!(lock_states().rotation_precompute, 0);
        // Patterned tokens refused both roles.
        for token in [
            &b"ct1_10000000000000000000000000000000"[..],
            b"ct1_11111111111111111111111111111111",
            b"ct1_12121212121212121212121212121212",
            b"ct1_00000000000000010000000000000000",
        ] {
            assert!(initiator_start(token).is_none(), "patterned token refused");
        }
    }

    #[test]
    fn nearby6_exhausted_pin_not_recycled_and_token_retains_fingerprint() {
        let _serial = serial();
        let _flags = FakeFlags;
        reset_pin_guard();
        // Exhaust A, rotate to B, rotating back to A refuses
        // instead of recycling a fresh guessing budget.
        let init = initiator_start(b"123456").unwrap();
        let resp = responder_start(b"123456", &init[8..]).unwrap();
        lock_states().pin_failures = MAX_PIN_ATTEMPTS - 1;
        assert!(responder_verify(handle_of(&resp), &[0u8; 32]).is_none());
        assert!(lock_states().pin_exhausted);
        let init_b = initiator_start(b"654321").unwrap();
        let resp_b = responder_start(b"654321", &init_b[8..]).expect("rotate to B");
        let init_a = initiator_start(b"123456").unwrap();
        assert!(
            responder_start(b"123456", &init_a[8..]).is_none(),
            "exhausted PIN not recycled by A-B-A"
        );
        assert_eq!(
            lock_states().pin_fingerprint,
            Some(pin_fingerprint("654321")),
            "refused recycle leaves B standing"
        );
        abandon_undelivered(handle_of(&init_a));
        // Explicit rotate clears the exhausted memory.
        rotate_all();
        let init_a = initiator_start(b"123456").unwrap();
        let resp_a = responder_start(b"123456", &init_a[8..]).expect("explicit rotate re-arms");
        abandon_undelivered(handle_of(&resp_a));
        abandon_undelivered(handle_of(&resp_b));
        abandon_undelivered(handle_of(&init));
        abandon_undelivered(handle_of(&init_b));
        abandon_undelivered(handle_of(&init_a));
        // Token responder live during a successful PIN verify
        // retains the fingerprint, so a later PIN change is
        // rotation and displaces the old token.
        reset_pin_guard();
        let token_init = initiator_start(b"ct1_9f3ac41d07e5b2861d4f90a3c7e5126b").unwrap();
        let token_resp =
            responder_start(b"ct1_9f3ac41d07e5b2861d4f90a3c7e5126b", &token_init[8..]).unwrap();
        let init = initiator_start(b"123456").unwrap();
        let resp = responder_start(b"123456", &init[8..]).unwrap();
        let finished = initiator_finish(handle_of(&init), &resp[8..]).unwrap();
        assert!(responder_verify(handle_of(&resp), &finished[32..]).is_some());
        assert_eq!(
            lock_states().pin_fingerprint,
            Some(pin_fingerprint("123456")),
            "fingerprint retained while token live"
        );
        let init_b = initiator_start(b"654321").unwrap();
        let resp_b = responder_start(b"654321", &init_b[8..]).expect("PIN change rotates");
        assert!(
            !close_state(handle_of(&token_resp)),
            "old token displaced by detected rotation"
        );
        abandon_undelivered(handle_of(&token_init));
        abandon_undelivered(handle_of(&resp_b));
        abandon_undelivered(handle_of(&init_b));
    }

    #[test]
    fn nearby5_fingerprint_idle_clear_adopt_and_explicit_rotate() {
        let _serial = serial();
        let _flags = FakeFlags;
        reset_pin_guard();
        // Successful verify with nothing else in flight clears
        // the retained fingerprint.
        let init = initiator_start(b"123456").unwrap();
        let resp = responder_start(b"123456", &init[8..]).unwrap();
        let finished = initiator_finish(handle_of(&init), &resp[8..]).unwrap();
        assert!(responder_verify(handle_of(&resp), &finished[32..]).is_some());
        assert_eq!(
            lock_states().pin_fingerprint,
            None,
            "idle fingerprint cleared"
        );
        // Re-adoption displaces nothing: a live token responder
        // survives the next PIN start.
        let token_init = initiator_start(b"ct1_9f3ac41d07e5b2861d4f90a3c7e5126b").unwrap();
        let token_resp =
            responder_start(b"ct1_9f3ac41d07e5b2861d4f90a3c7e5126b", &token_init[8..]).unwrap();
        let init = initiator_start(b"123456").unwrap();
        let resp = responder_start(b"123456", &init[8..]).unwrap();
        assert!(
            close_state(handle_of(&token_resp)),
            "token survives adoption"
        );
        abandon_undelivered(handle_of(&token_init));
        abandon_undelivered(handle_of(&init));
        // A failure retains the fingerprint (budget accumulates).
        assert!(responder_verify(handle_of(&resp), &[0u8; 32]).is_none());
        assert_eq!(
            lock_states().pin_fingerprint,
            Some(pin_fingerprint("123456"))
        );
        // Explicit rotate clears every state and the budget.
        lock_states().pin_exhausted = true;
        let init = initiator_start(b"123456").unwrap();
        let resp = responder_start(b"ct1_9f3ac41d07e5b2861d4f90a3c7e5126b", &{
            let t = initiator_start(b"ct1_9f3ac41d07e5b2861d4f90a3c7e5126b").unwrap();
            let payload: Vec<u8> = t[8..].to_vec();
            abandon_undelivered(handle_of(&t));
            payload
        })
        .unwrap();
        let mut fake = FakeEnv::new();
        let env = fake.env();
        unsafe {
            Java_com_crabbyfiles_app_NativePake_nativeRotate(env, std::ptr::null_mut());
        }
        assert_eq!(registry_len(), 0);
        assert!(!lock_states().pin_exhausted);
        assert_eq!(lock_states().pin_fingerprint, None);
        assert!(!close_state(handle_of(&init)));
        assert!(!close_state(handle_of(&resp)));
        // Null-env rotate still rotates.
        let init = initiator_start(b"123456").unwrap();
        unsafe {
            Java_com_crabbyfiles_app_NativePake_nativeRotate(
                std::ptr::null_mut(),
                std::ptr::null_mut(),
            );
        }
        assert!(!close_state(handle_of(&init)));
    }

    #[test]
    fn nearby5_guards_mismatch_and_sparse_token() {
        let _serial = serial();
        let _flags = FakeFlags;
        reset_pin_guard();
        // Sparse/default-ish tokens refused both roles.
        assert!(initiator_start(b"ct1_00000000000000000000000000000001").is_none());
        assert!(initiator_start(b"ct1_0000000000000000ffffffffffffffff").is_none());
        // Fill variant mismatch cancels the reservation.
        let handle = reserve(Role::Initiator, false, None).unwrap();
        let (state, _payload) = PakeResponder::start("123456", &{
            let init = initiator_start(b"123456").unwrap();
            let payload: Vec<u8> = init[8..].to_vec();
            abandon_undelivered(handle_of(&init));
            payload
        })
        .unwrap();
        assert!(!fill_reserved(handle, PakeState::Responder(state)));
        assert_eq!(registry_len(), 0, "mismatched reservation cancelled");
        // Box helper wipes the source copy.
        let (state, _payload) = PakeInitiator::start("123456").unwrap();
        let mut source = std::mem::ManuallyDrop::new(PakeState::Initiator(state));
        let boxed = box_state_wiping_source(&mut source);
        // SAFETY: test-only read of the wiped moved-from source.
        let bytes = unsafe {
            std::slice::from_raw_parts(
                &*source as *const PakeState as *const u8,
                std::mem::size_of::<PakeState>(),
            )
        };
        assert!(bytes.iter().all(|b| *b == 0), "source copy wiped");
        drop(boxed);
        // Pending guard charges on drop (unwind path).
        let init = initiator_start(b"123456").unwrap();
        let resp = responder_start(b"123456", &init[8..]).unwrap();
        let (_state, meta) = take_responder(handle_of(&resp)).unwrap();
        assert!(meta.pin_responder);
        assert_eq!(lock_states().pin_pending, 1);
        assert_eq!(lock_states().pending_responders, 1);
        drop(PendingGuard::new(Role::Responder, meta, true));
        assert_eq!(lock_states().pin_pending, 0);
        assert_eq!(lock_states().pin_failures, 1);
        abandon_undelivered(handle_of(&init));
        // Abandon guard removes an undelivered state for free.
        reset_pin_guard();
        let init = initiator_start(b"123456").unwrap();
        let resp = responder_start(b"123456", &init[8..]).unwrap();
        drop(AbandonGuard {
            handle: handle_of(&resp),
            armed: true,
        });
        assert!(!close_state(handle_of(&resp)));
        assert_eq!(lock_states().pin_failures, 0, "undelivered abandon free");
        abandon_undelivered(handle_of(&init));
    }

    #[test]
    fn nearby7_exhausted_adoption_and_partial_failure_memory() {
        let _serial = serial();
        let _flags = FakeFlags;
        reset_pin_guard();
        // Exhaust A, rotate to B, succeed B (fingerprint
        // idle-clears): re-presenting A is adoption, but the
        // exhausted ring still refuses it.
        let init = initiator_start(b"123456").unwrap();
        let resp = responder_start(b"123456", &init[8..]).unwrap();
        lock_states().pin_failures = MAX_PIN_ATTEMPTS - 1;
        assert!(responder_verify(handle_of(&resp), &[0u8; 32]).is_none());
        assert!(lock_states().pin_exhausted);
        let init_b = initiator_start(b"654321").unwrap();
        let resp_b = responder_start(b"654321", &init_b[8..]).expect("rotate to B");
        let finished = initiator_finish(handle_of(&init_b), &resp_b[8..]).unwrap();
        assert!(responder_verify(handle_of(&resp_b), &finished[32..]).is_some());
        assert_eq!(lock_states().pin_fingerprint, None, "idle-cleared");
        let init_a = initiator_start(b"123456").unwrap();
        assert!(
            responder_start(b"123456", &init_a[8..]).is_none(),
            "exhausted PIN refused on adoption, not only rotation"
        );
        abandon_undelivered(handle_of(&init_a));
        abandon_undelivered(handle_of(&init));
        // Partial failures recycle neither: 4 failures on A,
        // rotate to B, back to A restores the count.
        reset_pin_guard();
        let init = initiator_start(b"123456").unwrap();
        for _ in 0..MAX_PIN_ATTEMPTS - 1 {
            let resp = responder_start(b"123456", &init[8..]).unwrap();
            assert!(close_state(handle_of(&resp)));
        }
        assert_eq!(lock_states().pin_failures, MAX_PIN_ATTEMPTS - 1);
        let init_b = initiator_start(b"654321").unwrap();
        let resp_b = responder_start(b"654321", &init_b[8..]).expect("rotate to B");
        abandon_undelivered(handle_of(&resp_b));
        let init_a = initiator_start(b"123456").unwrap();
        let resp_a = responder_start(b"123456", &init_a[8..]).expect("rotate back to A");
        assert_eq!(
            lock_states().pin_failures,
            MAX_PIN_ATTEMPTS - 1,
            "remembered failures restored"
        );
        assert!(close_state(handle_of(&resp_a)));
        assert!(lock_states().pin_exhausted, "one more failure exhausts");
        abandon_undelivered(handle_of(&init));
        abandon_undelivered(handle_of(&init_b));
        abandon_undelivered(handle_of(&init_a));
    }

    #[test]
    fn nearby7_taken_token_old_initiator_and_candidate_retry() {
        let _serial = serial();
        let _flags = FakeFlags;
        reset_pin_guard();
        // Taken token verify stays visible: fingerprint does
        // not idle-clear under it, PIN change is rotation,
        // and its delivery gate refuses.
        let token = b"ct1_9f3ac41d07e5b2861d4f90a3c7e5126b";
        let token_init = initiator_start(token).unwrap();
        let token_resp = responder_start(token, &token_init[8..]).unwrap();
        let init = initiator_start(b"123456").unwrap();
        let resp = responder_start(b"123456", &init[8..]).unwrap();
        let finished = initiator_finish(handle_of(&init), &resp[8..]).unwrap();
        assert!(responder_verify(handle_of(&resp), &finished[32..]).is_some());
        let (_state, meta) = take_responder(handle_of(&token_resp)).expect("take token");
        prune_expired_states();
        assert_eq!(
            lock_states().pin_fingerprint,
            Some(pin_fingerprint("123456")),
            "taken token blocks idle-clear"
        );
        let init_b = initiator_start(b"654321").unwrap();
        let resp_b = responder_start(b"654321", &init_b[8..]).expect("PIN change rotates");
        assert!(
            !delivery_gate_current(DeliveryGate::Responder(meta)),
            "taken old-token verify withheld after rotation"
        );
        drop(PendingGuard::new(Role::Responder, meta, false));
        abandon_undelivered(handle_of(&resp_b));
        abandon_undelivered(handle_of(&token_init));
        abandon_undelivered(handle_of(&init_b));
        // Old-secret initiator displaced; new-secret initiator
        // pre-started before rotation still finishes.
        reset_pin_guard();
        let init_a = initiator_start(b"123456").unwrap();
        let resp_a = responder_start(b"123456", &init_a[8..]).unwrap();
        let init_b = initiator_start(b"654321").unwrap();
        let resp_b = responder_start(b"654321", &init_b[8..]).expect("rotate to B");
        assert!(
            initiator_finish(handle_of(&init_a), &resp_a[8..]).is_none(),
            "old-PIN initiator displaced"
        );
        assert!(
            initiator_finish(handle_of(&init_b), &resp_b[8..]).is_some(),
            "new-PIN pre-started initiator finishes"
        );
        abandon_undelivered(handle_of(&resp_b));
        // Duplicate rotation candidate retry: epoch captured
        // under A, B commits first, same-B candidate admitted;
        // spanning explicit rotate still refuses.
        reset_pin_guard();
        let init = initiator_start(b"123456").unwrap();
        let _resp = responder_start(b"123456", &init[8..]).unwrap();
        let stale_epoch = current_pin_epoch();
        let init_b = initiator_start(b"654321").unwrap();
        let resp_b = responder_start(b"654321", &init_b[8..]).expect("rotate to B");
        let retry = reserve_rotation_candidate(Some(pin_fingerprint("654321")), stale_epoch)
            .expect("duplicate same-PIN candidate admitted");
        cancel_reservation(retry);
        rotate_all();
        assert!(
            reserve_rotation_candidate(Some(pin_fingerprint("654321")), stale_epoch).is_none(),
            "candidate spanning nativeRotate refused"
        );
        abandon_undelivered(handle_of(&resp_b));
        abandon_undelivered(handle_of(&init));
        abandon_undelivered(handle_of(&init_b));
    }

    #[test]
    fn nearby7_periodic_token_rate_pending_and_gate_recheck() {
        let _serial = serial();
        let _flags = FakeFlags;
        reset_pin_guard();
        for token in [
            &b"ct1_12345678123456781234567812345678"[..],
            b"ct1_0123456789abcdef0123456789abcdef",
            b"ct1_9f3ac41d9f3ac41d9f3ac41d9f3ac41d",
        ] {
            assert!(initiator_start(token).is_none(), "periodic token refused");
        }
        assert_eq!(
            format!("{:?}", SecretVec(vec![1, 2, 3])),
            "SecretVec(<redacted>)"
        );
        // Sequential responder-start rate cap.
        let init = initiator_start(b"123456").unwrap();
        {
            let mut registry = lock_states();
            registry.responder_start_window = Some(std::time::Instant::now());
            registry.responder_starts_in_window = MAX_RESPONDER_STARTS_PER_MINUTE;
        }
        assert!(
            responder_start(b"123456", &init[8..]).is_none(),
            "responder start rate capped"
        );
        reset_pin_guard();
        // Taken states count against the caps.
        lock_states().pending_responders = MAX_STATES as u32;
        assert!(reserve(Role::Responder, false, None).is_none());
        reset_pin_guard();
        abandon_undelivered(handle_of(&init));
        // Expired just-filled entry is not registered, and
        // abandoning it spends no budget.
        let init = initiator_start(b"123456").unwrap();
        let resp = responder_start(b"123456", &init[8..]).unwrap();
        if age_entry(handle_of(&resp)) {
            assert!(!entry_registered(handle_of(&resp)));
            abandon_undelivered(handle_of(&resp));
            assert_eq!(lock_states().pin_failures, 0);
        } else {
            abandon_undelivered(handle_of(&resp));
        }
        abandon_undelivered(handle_of(&init));
        // Rotation during the Java output write: finish
        // returns null and the written array is zeroed.
        reset_pin_guard();
        let mut fake = FakeEnv::new();
        let class = std::ptr::null_mut();
        let init = initiator_start(b"123456").unwrap();
        let resp = responder_start(b"123456", &init[8..]).unwrap();
        *FAKE_DELETED.lock().unwrap() = None;
        FAKE_ROTATE_ON_SET.store(true, SeqCst);
        let env = fake.env();
        assert!(fake
            .take(unsafe {
                Java_com_crabbyfiles_app_NativePake_nativeInitiatorFinish(
                    env,
                    class,
                    handle_of(&init),
                    fake.array(&resp[8..]),
                )
            })
            .is_none());
        let deleted = FAKE_DELETED
            .lock()
            .unwrap()
            .clone()
            .expect("gate-failed array deleted");
        assert_eq!(deleted.len(), 64);
        assert!(deleted.iter().all(|b| *b == 0), "PSK array zeroed");
        // Poison recovery invalidates a taken token verify.
        reset_pin_guard();
        let token = b"ct1_9f3ac41d07e5b2861d4f90a3c7e5126b";
        let token_init = initiator_start(token).unwrap();
        let token_resp = responder_start(token, &token_init[8..]).unwrap();
        let (_state, meta) = take_responder(handle_of(&token_resp)).unwrap();
        let _ = std::panic::catch_unwind(|| {
            let _guard = lock_states();
            panic!("simulated registry panic");
        });
        assert!(
            !delivery_gate_current(DeliveryGate::Responder(meta)),
            "poison invalidates taken verify"
        );
        drop(PendingGuard::new(Role::Responder, meta, false));
        abandon_undelivered(handle_of(&token_init));
    }

    #[test]
    fn nearby5_jni_helper_exception_and_fake_gaps() {
        let _serial = serial();
        let _flags = FakeFlags;
        reset_pin_guard();
        let mut fake = FakeEnv::new();
        let class = std::ptr::null_mut();
        // Helpers clear a pending exception even on null array.
        FAKE_PENDING.store(true, SeqCst);
        let env = fake.env();
        assert!(unsafe { read_byte_array(env, std::ptr::null_mut(), 36) }.is_none());
        assert!(!FAKE_PENDING.load(SeqCst), "helper cleared pending");
        // Table-null env: null, no state registered.
        let before = registry_len();
        let mut table_ptr: *const *const c_void = std::ptr::null();
        let env = &mut table_ptr as JNIEnv;
        assert!(unsafe {
            Java_com_crabbyfiles_app_NativePake_nativeInitiatorStart(
                env,
                class,
                fake.array(b"123456"),
            )
        }
        .is_null());
        assert_eq!(before, registry_len());
        // Throwing GetArrayLength: null, exception cleared.
        FAKE_THROW_LEN.store(true, SeqCst);
        let env = fake.env();
        assert!(fake
            .take(unsafe {
                Java_com_crabbyfiles_app_NativePake_nativeInitiatorStart(
                    env,
                    class,
                    fake.array(b"123456"),
                )
            })
            .is_none());
        FAKE_THROW_LEN.store(false, SeqCst);
        assert!(!FAKE_PENDING.load(SeqCst));
        assert_eq!(before, registry_len());
        // Throw during zero-fill after a partial write: null,
        // exception cleared, ref deleted (residue is the
        // documented best-effort limit).
        let init = initiator_start(b"123456").unwrap();
        let resp = responder_start(b"123456", &init[8..]).unwrap();
        *FAKE_DELETED.lock().unwrap() = None;
        FAKE_PARTIAL_SET.store(true, SeqCst);
        FAKE_THROW_SECOND_SET.store(true, SeqCst);
        FAKE_SET_CALLS.store(0, SeqCst);
        let env = fake.env();
        assert!(fake
            .take(unsafe {
                Java_com_crabbyfiles_app_NativePake_nativeInitiatorFinish(
                    env,
                    class,
                    handle_of(&init),
                    fake.array(&resp[8..]),
                )
            })
            .is_none());
        assert!(!FAKE_PENDING.load(SeqCst));
        assert!(FAKE_DELETED.lock().unwrap().is_some(), "array ref deleted");
        abandon_undelivered(handle_of(&resp));
        // Close with missing ExceptionClear/DeleteLocalRef
        // slots and a pending exception still closes the state.
        let init = initiator_start(b"123456").unwrap();
        let handle = handle_of(&init);
        let saved_clear = fake.slot(IDX_EXCEPTION_CLEAR);
        let saved_delete = fake.slot(IDX_DELETE_LOCAL_REF);
        fake.set_slot(IDX_EXCEPTION_CLEAR, None);
        fake.set_slot(IDX_DELETE_LOCAL_REF, None);
        FAKE_PENDING.store(true, SeqCst);
        let env = fake.env();
        unsafe {
            Java_com_crabbyfiles_app_NativePake_nativeClose(env, class, handle);
        }
        assert!(!close_state(handle), "state closed despite broken plumbing");
        fake.set_slot(IDX_EXCEPTION_CLEAR, Some(saved_clear));
        fake.set_slot(IDX_DELETE_LOCAL_REF, Some(saved_delete));
        FAKE_PENDING.store(false, SeqCst);
    }

    #[test]
    fn nearby8_rate_taken_handle_period_and_epoch_wrap() {
        let _serial = serial();
        // Peek never consumes; consume caps both roles.
        for _ in 0..(MAX_INITIATOR_STARTS_PER_MINUTE + 5) {
            assert!(start_rate_ok(Role::Initiator, false));
        }
        for _ in 0..MAX_INITIATOR_STARTS_PER_MINUTE {
            assert!(start_rate_ok(Role::Initiator, true));
        }
        assert!(!start_rate_ok(Role::Initiator, false));
        assert!(initiator_start(b"123456").is_none(), "initiator rate cap");
        // Cheap refused responder starts (bad kind) do not
        // spend responder rate budget.
        reset_pin_guard();
        for _ in 0..(MAX_RESPONDER_STARTS_PER_MINUTE + 5) {
            let mut payload = [0u8; 33];
            payload[0] = SECRET_KIND_TOKEN;
            assert!(responder_start(b"123456", &payload).is_none());
        }
        assert!(start_rate_ok(Role::Responder, false));
        // Short-period tokens at non-power-of-two periods.
        for hex in [
            "abcabcabcabcabcabcabcabcabcabcab",
            "abcdeabcdeabcdeabcdeabcdeabcdeab",
            "abcdefabcdefabcdefabcdefabcdefab",
        ] {
            assert!(
                secret_string(format!("ct1_{hex}").as_bytes()).is_none(),
                "{hex}"
            );
        }
        // Taken handle is registered until the guard drops.
        reset_pin_guard();
        let init = initiator_start(b"123456").unwrap();
        let handle = handle_of(&init);
        let (_state, meta) = take_initiator(handle).unwrap();
        assert!(lock_states().taken_handles.contains(&Some(handle)));
        drop(PendingGuard::new(Role::Initiator, meta, false));
        assert!(!lock_states().taken_handles.contains(&Some(handle)));
        // Epochs wrap instead of saturating: rotation at
        // u64::MAX still invalidates the old generation.
        {
            let mut registry = lock_states();
            registry.pin_generation = u64::MAX;
            registry.rotate_epoch = u64::MAX;
        }
        rotate_all();
        assert_eq!(lock_states().pin_generation, 0);
        assert_eq!(lock_states().rotate_epoch, 0);
        assert!(!generation_current(u64::MAX));
    }
}
