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
//! failed/in-flight guesses, then a five-minute lockout; token
//! responders are unaffected). Expiry is lazy — pruned on every
//! export, not by a timer — so Kotlin must still `close` states
//! it abandons and wipe its own secret/PSK `ByteArray`s; Rust
//! can only wipe the copies it owns.
//!
//! JNI plumbing: no `jni` crate (dependency policy: pure-Rust
//! audited crates only, and this needs four functions). The
//! `JNINativeInterface` vtable layout is a stable ABI; the indices
//! used are ExceptionOccurred 15, ExceptionClear 17,
//! DeleteLocalRef 23, GetArrayLength 171, NewByteArray 176,
//! GetByteArrayRegion 200, SetByteArrayRegion 208 (JNI spec,
//! chapter 4). The tests below drive these exports through a fake
//! vtable at exactly those indices. Note the workspace release
//! profile is `panic=abort`: the `catch_unwind` guards below only
//! convert panics to `null` in unwind builds, so the shipped
//! paths avoid known panic sources (handle generation is
//! fallible) rather than relying on unwinding.

#[cfg(not(unix))]
use crabby_core::nearby::generate_pairing_token;
use crabby_core::nearby::{PakeInitiator, PakeResponder};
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
}

impl Registry {
    const fn new() -> Registry {
        Registry {
            slots: [const { None }; MAX_STATES],
            pin_failures: 0,
            pin_locked_until: None,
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
    fn pin_in_flight(&self) -> u32 {
        self.slots
            .iter()
            .flatten()
            .filter(|e| e.pin_responder)
            .count() as u32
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
/// locally initiated handshakes (and vice versa): each role is
/// always guaranteed `MAX_STATES - MAX_ROLE_STATES` slots.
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
        // SAFETY: the allocation is owned by `bytes` and holds
        // `capacity` bytes; writing zeros over all of it (the
        // spare part is uninitialized) is sound, and the Vec is
        // only dropped afterwards, never read.
        unsafe { std::ptr::write_bytes(bytes.as_mut_ptr(), 0, capacity) };
        std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
        std::hint::black_box(&*bytes);
    }
}

/// Remove expired entries, returning them so the caller drops
/// (wipes) them *after* releasing the registry lock.
fn prune_locked(registry: &mut Registry, now: std::time::Instant) -> [Option<Entry>; MAX_STATES] {
    let mut expired: [Option<Entry>; MAX_STATES] = [const { None }; MAX_STATES];
    let mut next = 0;
    for slot in registry.slots.iter_mut() {
        let stale = matches!(
            slot,
            Some(entry)
                if now.saturating_duration_since(entry.created) >= MAX_STATE_AGE
        );
        if stale {
            expired[next] = slot.take();
            next += 1;
            wipe_slot(slot);
        }
    }
    expired
}

/// Zero a vacated slot's bytes (handle/pointer residue) and
/// restore a valid `None`.
fn wipe_slot(slot: &mut Option<Entry>) {
    // SAFETY: `slot` is `None` here (just taken); zeroing its
    // representation and immediately writing a fresh `None`
    // leaves a valid value, and nothing reads it in between.
    unsafe {
        std::ptr::write_bytes(
            slot as *mut Option<Entry> as *mut u8,
            0,
            std::mem::size_of::<Option<Entry>>(),
        );
        std::ptr::write(slot, None);
    }
}

fn prune_expired_states() {
    let expired = {
        let mut registry = lock_states();
        prune_locked(&mut registry, std::time::Instant::now())
    };
    drop(expired);
}

/// Wipe-on-drop wrapper: secret copies are cleared on every
/// exit path, including an early `?` from a later array read
/// and unwinding, not only on the happy path.
struct SecretVec(Vec<u8>);

impl std::ops::Deref for SecretVec {
    type Target = [u8];
    fn deref(&self) -> &[u8] {
        &self.0
    }
}

impl Drop for SecretVec {
    fn drop(&mut self) {
        wipe_vec_capacity(&mut self.0);
    }
}

struct SecretString(String);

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
    match STATES.lock() {
        Ok(guard) => guard,
        Err(poisoned) => {
            // A panic interrupted a registry operation; fail
            // closed by clearing every state (secrets wiped on
            // drop) rather than trusting a half-updated map,
            // then clear the poison so later calls work.
            let mut guard = poisoned.into_inner();
            let mut cleared: [Option<Entry>; MAX_STATES] = [const { None }; MAX_STATES];
            for (dst, slot) in cleared.iter_mut().zip(guard.slots.iter_mut()) {
                *dst = slot.take();
                wipe_slot(slot);
            }
            guard.pin_failures = 0;
            guard.pin_locked_until = None;
            drop(cleared);
            STATES.clear_poison();
            guard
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
    // Android/Linux/macOS: /dev/urandom never blocks after
    // boot and is readable from the app sandbox. No weak
    // fallback: any failure fails the start closed.
    let Ok(mut file) = std::fs::File::open("/dev/urandom") else {
        return false;
    };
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
fn reserve(role: Role, pin_responder: bool) -> Option<i64> {
    // Bounded collision retry: 63-bit handles in a 64-slot
    // registry collide with negligible probability; fail
    // closed rather than spin if the RNG ever repeats itself.
    // Handles are drawn outside the lock, and expired entries
    // are dropped after unlocking on every path.
    #[derive(PartialEq)]
    enum Outcome {
        Reserved,
        Collision,
        Refused,
    }
    for _ in 0..128 {
        let handle = random_handle()?;
        let (outcome, expired) = {
            let mut registry = lock_states();
            let now = std::time::Instant::now();
            let expired = prune_locked(&mut registry, now);
            let mut refused = false;
            if pin_responder {
                if let Some(until) = registry.pin_locked_until {
                    if now < until {
                        refused = true;
                    } else {
                        registry.pin_locked_until = None;
                        registry.pin_failures = 0;
                    }
                }
                if registry
                    .pin_failures
                    .saturating_add(registry.pin_in_flight())
                    >= MAX_PIN_ATTEMPTS
                {
                    refused = true;
                }
            }
            if registry.occupied() >= MAX_STATES || registry.role_occupied(role) >= MAX_ROLE_STATES
            {
                refused = true;
            }
            let outcome = if refused {
                Outcome::Refused
            } else if registry
                .slots
                .iter()
                .flatten()
                .any(|entry| entry.handle == handle)
            {
                Outcome::Collision
            } else if let Some(slot) = registry.slots.iter_mut().find(|s| s.is_none()) {
                *slot = Some(Entry {
                    handle,
                    role,
                    pin_responder,
                    state: None,
                    created: now,
                });
                Outcome::Reserved
            } else {
                Outcome::Refused
            };
            (outcome, expired)
        };
        drop(expired);
        match outcome {
            Outcome::Reserved => return Some(handle),
            Outcome::Collision => continue,
            Outcome::Refused => return None,
        }
    }
    None
}

/// Fill a reserved slot with its live state. Fails if the
/// reservation was closed or expired while crypto ran; the
/// state is then dropped (wiped) outside the lock.
fn fill_reserved(handle: i64, state: PakeState) -> bool {
    let boxed = Box::new(state);
    let (filled, expired, rejected) = {
        let mut registry = lock_states();
        let expired = prune_locked(&mut registry, std::time::Instant::now());
        let slot = registry
            .slots
            .iter_mut()
            .flatten()
            .find(|entry| entry.handle == handle && entry.state.is_none());
        match slot {
            Some(entry) => {
                entry.state = Some(boxed);
                (true, expired, None)
            }
            None => (false, expired, Some(boxed)),
        }
    };
    drop(expired);
    drop(rejected);
    filled
}

/// Remove an entry (any role, reserved or live), returning it
/// for dropping outside the lock.
fn remove_entry(handle: i64) -> Option<Entry> {
    let (removed, expired) = {
        let mut registry = lock_states();
        let expired = prune_locked(&mut registry, std::time::Instant::now());
        let mut removed = None;
        for slot in registry.slots.iter_mut() {
            if matches!(slot, Some(entry) if entry.handle == handle) {
                removed = slot.take();
                wipe_slot(slot);
                break;
            }
        }
        (removed, expired)
    };
    drop(expired);
    removed
}

fn cancel_reservation(handle: i64) {
    // Only a still-reserved slot: never destroy a live state
    // that somehow took this handle.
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
        (removed, expired)
    };
    drop(expired);
    drop(removed);
}

fn take(handle: i64) -> Option<Box<PakeState>> {
    remove_entry(handle).and_then(|entry| entry.state)
}

/// Take a live state only if it has the expected role: a
/// wrong-role finish/verify must not destroy the other side's
/// live state, and a reserved (still-starting) slot is not
/// finishable.
fn take_role(handle: i64, role: Role) -> Option<(Box<PakeState>, bool)> {
    let (taken, expired) = {
        let mut registry = lock_states();
        let expired = prune_locked(&mut registry, std::time::Instant::now());
        let mut taken = None;
        for slot in registry.slots.iter_mut() {
            let matches_role = matches!(
                slot,
                Some(entry)
                    if entry.handle == handle
                        && entry.role == role
                        && entry.state.is_some()
            );
            if matches_role {
                if let Some(entry) = slot.take() {
                    wipe_slot(slot);
                    taken = entry.state.map(|state| (state, entry.pin_responder));
                }
                break;
            }
        }
        (taken, expired)
    };
    drop(expired);
    taken
}

fn take_initiator(handle: i64) -> Option<PakeInitiator> {
    match take_role(handle, Role::Initiator) {
        Some((state, _)) => match *state {
            PakeState::Initiator(state) => Some(state),
            PakeState::Responder(_) => None,
        },
        None => None,
    }
}

fn take_responder(handle: i64) -> Option<(PakeResponder, bool)> {
    match take_role(handle, Role::Responder) {
        Some((state, pin_responder)) => match *state {
            PakeState::Responder(state) => Some((state, pin_responder)),
            PakeState::Initiator(_) => None,
        },
        None => None,
    }
}

/// Record a PIN responder verify outcome against the attempt
/// budget. Success clears failures (never an active lockout);
/// the fifth failure locks PIN responder starts out.
fn record_pin_result(succeeded: bool) {
    let mut registry = lock_states();
    let now = std::time::Instant::now();
    if succeeded {
        if registry.pin_locked_until.is_none_or(|until| now >= until) {
            registry.pin_failures = 0;
            registry.pin_locked_until = None;
        }
        return;
    }
    registry.pin_failures = registry.pin_failures.saturating_add(1);
    if registry.pin_failures >= MAX_PIN_ATTEMPTS
        && registry.pin_locked_until.is_none_or(|until| now >= until)
    {
        registry.pin_locked_until = Some(now + PIN_LOCKOUT);
    }
}

/// Exactly a 6-digit PIN (kind 0) or a canonical `ct1_` + 32
/// lowercase hex token (kind 1) — anything else (short/long
/// PIN, control bytes, uppercase token) is refused here rather
/// than deriving a PAKE scalar the peer cannot match.
fn secret_string(bytes: &[u8]) -> Option<(SecretString, u8)> {
    let text = std::str::from_utf8(bytes).ok()?;
    let pin = text.len() == 6 && text.bytes().all(|b| b.is_ascii_digit());
    let token = text.strip_prefix("ct1_").is_some_and(|hex| {
        hex.len() == 32
            && hex
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    });
    if pin {
        Some((SecretString(text.to_string()), 0))
    } else if token {
        Some((SecretString(text.to_string()), 1))
    } else {
        None
    }
}

fn initiator_start(secret: &[u8]) -> Option<Vec<u8>> {
    prune_expired_states();
    let (secret, _kind) = secret_string(secret)?;
    // Reserve before crypto: a full registry rejects without
    // burning group arithmetic. Our copy of the PIN/token is
    // wiped on drop (SecretString).
    let handle = reserve(Role::Initiator, false)?;
    let started = PakeInitiator::start(&secret);
    let (state, payload) = match started {
        Ok(pair) if pair.1.len() == 33 => pair,
        _ => {
            cancel_reservation(handle);
            return None;
        }
    };
    if !fill_reserved(handle, PakeState::Initiator(state)) {
        return None;
    }
    // Exact capacity: growing this Vec would free an unwiped
    // copy of the handle capability.
    let mut out = Vec::with_capacity(8 + payload.len());
    out.extend_from_slice(&handle.to_be_bytes());
    out.extend_from_slice(&payload);
    Some(out)
}

fn initiator_finish(handle: i64, payload: &[u8]) -> Option<Vec<u8>> {
    prune_expired_states();
    // Length first: a malformed payload must not consume the
    // live state (the peer may retry with the real reply).
    if payload.len() != 64 {
        return None;
    }
    let state = take_initiator(handle)?;
    let (mut psk, mut c_a) = state.finish(payload).ok()?;
    // Exact capacity: `psk.to_vec()` + extend would reallocate
    // and free an unwiped PSK copy.
    let mut out = Vec::with_capacity(64);
    out.extend_from_slice(&psk);
    out.extend_from_slice(&c_a);
    wipe(&mut psk);
    wipe(&mut c_a);
    Some(out)
}

fn responder_start(secret: &[u8], payload: &[u8]) -> Option<Vec<u8>> {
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
    let handle = reserve(Role::Responder, kind == 0)?;
    let started = PakeResponder::start(&secret, payload);
    let (state, reply) = match started {
        Ok(pair) if pair.1.len() == 64 => pair,
        _ => {
            cancel_reservation(handle);
            return None;
        }
    };
    if !fill_reserved(handle, PakeState::Responder(state)) {
        return None;
    }
    let mut out = Vec::with_capacity(8 + reply.len());
    out.extend_from_slice(&handle.to_be_bytes());
    out.extend_from_slice(&reply);
    Some(out)
}

fn responder_verify(handle: i64, c_a: &[u8]) -> Option<Vec<u8>> {
    prune_expired_states();
    let c_a: [u8; 32] = c_a.try_into().ok()?;
    let (state, pin_responder) = take_responder(handle)?;
    // Correct-length verify consumes the state exactly once,
    // success or failure: one guess per state, and PIN
    // failures spend the attempt budget.
    match state.verify(&c_a) {
        Ok(mut psk) => {
            if pin_responder {
                record_pin_result(true);
            }
            let out = psk.to_vec();
            wipe(&mut psk);
            Some(out)
        }
        Err(_) => {
            if pin_responder {
                record_pin_result(false);
            }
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
/// state is consumed or registered: with a missing output or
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
        // Cannot clear: leave the throwable ref for the VM's
        // frame cleanup and report pending so nothing else is
        // called. (Preflight normally refuses this env first.)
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
unsafe fn read_byte_array(env: JNIEnv, array: JByteArray, max_len: JSize) -> Option<Vec<u8>> {
    if array.is_null() {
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
    let mut out = vec![0u8; len as usize];
    if len > 0 {
        let get_region: unsafe extern "system" fn(JNIEnv, JByteArray, JSize, JSize, *mut u8) =
            vtable_fn(env, IDX_GET_BYTE_ARRAY_REGION)?;
        get_region(env, array, 0, len, out.as_mut_ptr());
        if clear_pending_exception(env) {
            // Partial copy may hold secret bytes; wipe it.
            wipe_vec_capacity(&mut out);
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
/// # Safety
/// `env`/`array` must come from the VM; no exception pending.
unsafe fn zero_byte_array(env: JNIEnv, array: JByteArray, len: JSize) {
    static ZEROS: [u8; 72] = [0u8; 72];
    let Some(set_region) = vtable_fn::<
        unsafe extern "system" fn(JNIEnv, JByteArray, JSize, JSize, *const u8),
    >(env, IDX_SET_BYTE_ARRAY_REGION) else {
        return;
    };
    let mut offset = 0;
    while offset < len {
        let chunk = (len - offset).min(ZEROS.len() as JSize);
        set_region(env, array, offset, chunk, ZEROS.as_ptr());
        if clear_pending_exception(env) {
            return;
        }
        offset += chunk;
    }
}

/// # Safety
/// `env` must be a valid JNI interface pointer from the VM.
unsafe fn write_byte_array(env: JNIEnv, bytes: &[u8]) -> JByteArray {
    if bytes.len() > JSize::MAX as usize {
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
    let Some(set_region) = vtable_fn::<
        unsafe extern "system" fn(JNIEnv, JByteArray, JSize, JSize, *const u8),
    >(env, IDX_SET_BYTE_ARRAY_REGION) else {
        delete_local_ref(env, array);
        return std::ptr::null_mut();
    };
    set_region(env, array, 0, bytes.len() as JSize, bytes.as_ptr());
    if clear_pending_exception(env) {
        // Never hand back a partially written array: it may
        // hold a truncated PSK the caller would misread. Zero
        // it before deleting the ref so the bytes do not
        // linger in the heap until GC.
        zero_byte_array(env, array, bytes.len() as JSize);
        delete_local_ref(env, array);
        return std::ptr::null_mut();
    }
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
    f: impl FnOnce() -> Option<(Vec<u8>, Option<i64>)>,
) -> JByteArray {
    // Lazy expiry runs even for malformed/refused calls.
    prune_expired_states();
    // Refuse a broken vtable before consuming/registering any
    // state. A pending exception on entry forbids almost
    // every JNI call; clear it and fail as null.
    if !jni_slots_ready(env) {
        return std::ptr::null_mut();
    }
    // The clears and the write are inside the unwind guard
    // too (effective in unwind builds; release is abort, see
    // the module docs). Output bytes can carry the PSK, so
    // our copy is wiped on drop once the Java array holds it.
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        if clear_pending_exception(env) {
            return None;
        }
        let (bytes, abandon) = f()?;
        let bytes = SecretVec(bytes);
        // Abandon cleanup must run even if the write panics
        // (unwind builds), not only when it returns null.
        let written = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            write_byte_array(env, &bytes)
        }));
        match written {
            Ok(array) if !array.is_null() => Some(array),
            _ => {
                if let Some(handle) = abandon {
                    let _ = take(handle);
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

/// Pair a start output with its embedded handle for abandon
/// cleanup if the output write fails.
fn with_abandon(out: Vec<u8>) -> (Vec<u8>, Option<i64>) {
    let handle = out
        .get(..8)
        .and_then(|b| b.try_into().ok())
        .map(i64::from_be_bytes);
    (out, handle)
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
        let secret = SecretVec(read_byte_array(env, secret, 36)?);
        initiator_start(&secret).map(with_abandon)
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
        let payload = SecretVec(read_byte_array(env, payload, 64)?);
        initiator_finish(handle, &payload).map(|out| (out, None))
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
        let secret = SecretVec(read_byte_array(env, secret, 36)?);
        let payload = SecretVec(read_byte_array(env, payload, 33)?);
        responder_start(&secret, &payload).map(with_abandon)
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
        let c_a = SecretVec(read_byte_array(env, c_a, 32)?);
        responder_verify(handle, &c_a).map(|out| (out, None))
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
    // Close never throws into Kotlin either, and the state is
    // dropped (secrets wiped) even if exception plumbing is
    // unavailable: wiping takes priority over the contract.
    let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        clear_pending_exception(env);
        let _ = take(handle);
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
        }
    }

    fn serial() -> std::sync::MutexGuard<'static, ()> {
        PROOF46_SERIAL.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn registry_len() -> usize {
        lock_states().occupied()
    }

    fn reset_pin_guard() {
        let mut registry = lock_states();
        registry.pin_failures = 0;
        registry.pin_locked_until = None;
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
                    fake.array(b"ct1_0123456789abcdef0123456789abcdef"),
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
            match initiator_start(b"ct1_0123456789abcdef0123456789abcdef") {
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
            let _ = take(h);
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
            let _ = take(handle);
        }
        // Handles are unguessable 60-bit capabilities, not a
        // sequence another caller can count through.
        assert_eq!(
            handle_from_token("ct1_0123456789abcdef0123456789abcdef"),
            Some(0x0123_4567_89ab_cdef)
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
        let _ = take(handle_of(&a));
        let _ = take(handle_of(&b));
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
        // Per-role reservation: responders can never take the
        // slots guaranteed to initiators (direct reservations,
        // no crypto, so this stays fast).
        let mut reserved = Vec::new();
        for _ in 0..MAX_ROLE_STATES {
            reserved.push(reserve(Role::Responder, false).expect("responder slot"));
        }
        assert!(reserve(Role::Responder, false).is_none(), "role cap");
        let initiator_slot = reserve(Role::Initiator, false).expect("initiator reserved slot");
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
        let token_init = initiator_start(b"ct1_0123456789abcdef0123456789abcdef").unwrap();
        let token_resp = responder_start(b"ct1_0123456789abcdef0123456789abcdef", &token_init[8..])
            .expect("token responder unaffected by PIN budget");
        let _ = take(handle_of(&token_resp));
        let _ = take(handle_of(&token_init));
        // Five wrong verifies lock PIN starts out entirely.
        for resp in &responders {
            assert!(responder_verify(handle_of(resp), &[0u8; 32]).is_none());
        }
        assert!(
            responder_start(b"123456", &init[8..]).is_none(),
            "PIN lockout after five failures"
        );
        let _ = take(handle_of(&init));
        // Lockout expiry (backdated) reopens starts, and a
        // success clears the failure count.
        {
            let mut registry = lock_states();
            registry.pin_locked_until =
                std::time::Instant::now().checked_sub(std::time::Duration::from_secs(1));
        }
        let init = initiator_start(b"123456").unwrap();
        let resp = responder_start(b"123456", &init[8..]).expect("lockout expired");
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
        let _ = take(handle_of(&resp));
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
        let _ = take(handle_of(&resp));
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
        let _ = take(handle_of(&resp));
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
            let closed = take(handle).is_some();
            let finished = finisher.join().unwrap();
            assert!(finished ^ closed, "exactly one winner");
            let _ = take(handle_of(&resp));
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
            let _ = take(handle);
        }
        // Output assembly never reallocates (which would free
        // an unwiped secret/handle copy).
        let init = initiator_start(b"123456").unwrap();
        assert_eq!(init.capacity(), init.len());
        let resp = responder_start(b"123456", &init[8..]).unwrap();
        assert_eq!(resp.capacity(), resp.len());
        let finished = initiator_finish(handle_of(&init), &resp[8..]).unwrap();
        assert_eq!(finished.capacity(), 64);
        let _ = take(handle_of(&resp));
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
        assert!(take(handle).is_none());
        let init = initiator_start(b"123456").expect("registry recovered");
        let _ = take(handle_of(&init));
    }
}
