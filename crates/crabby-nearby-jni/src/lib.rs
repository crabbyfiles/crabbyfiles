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
//! JNI plumbing: no `jni` crate (dependency policy: pure-Rust
//! audited crates only, and this needs four functions). The
//! `JNINativeInterface` vtable layout is a stable ABI; the indices
//! used are GetArrayLength 171, NewByteArray 176,
//! GetByteArrayRegion 200, SetByteArrayRegion 208 (JNI spec,
//! chapter 4). The tests below drive these exports through a fake
//! vtable at exactly those indices.

use crabby_core::nearby::{generate_pairing_token, PakeInitiator, PakeResponder};
use std::collections::HashMap;
use std::ffi::c_void;
use std::sync::Mutex;

enum PakeState {
    Initiator(PakeInitiator),
    Responder(PakeResponder),
}

struct Entry {
    state: PakeState,
    created: std::time::Instant,
}

static STATES: Mutex<Option<HashMap<i64, Entry>>> = Mutex::new(None);

/// Live PAKE states are bounded: a caller that starts states
/// without finishing/closing them fails closed instead of
/// growing the registry (each state holds secret material)
/// without limit.
const MAX_STATES: usize = 64;

/// Abandoned states expire: a PAKE handshake completes in
/// seconds, so a state older than this is dead weight holding
/// secret material — and without expiry, 64 abandoned starts
/// would block every future handshake until process restart.
const MAX_STATE_AGE: std::time::Duration = std::time::Duration::from_secs(300);

fn wipe(bytes: &mut [u8]) {
    bytes.fill(0);
    std::hint::black_box(&*bytes);
}

fn prune_expired(map: &mut HashMap<i64, Entry>, now: std::time::Instant) {
    // Saturating: the release profile is panic=abort, so no
    // clock arithmetic here may panic across the FFI boundary.
    map.retain(|_, entry| now.saturating_duration_since(entry.created) < MAX_STATE_AGE);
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
        wipe(&mut self.0);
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
        // afterwards, never read as UTF-8 again.
        wipe(unsafe { self.0.as_mut_vec() });
    }
}

fn lock_states() -> std::sync::MutexGuard<'static, Option<HashMap<i64, Entry>>> {
    // A poisoned lock must not panic across the FFI boundary;
    // the map itself is still structurally sound.
    STATES.lock().unwrap_or_else(|e| e.into_inner())
}

/// Parse a handle from the first 15 hex digits (60 bits) of a
/// core pairing token. Positive and nonzero so it survives the
/// Kotlin `Long` round-trip and never collides with a sentinel.
fn handle_from_token(token: &str) -> Option<i64> {
    let hex = token.strip_prefix("ct1_")?.get(..15)?;
    let value = i64::from_str_radix(hex, 16).ok()?;
    (value > 0).then_some(value)
}

fn random_handle() -> Option<i64> {
    // Unguessable capability, not a sequence: a caller that
    // learns one handle must not be able to finish, verify, or
    // close another handshake by counting. Reuses core's OS-RNG
    // token (the PAKE start that precedes registration has just
    // drawn from the same RNG successfully); the token copy is
    // wiped, only 60 bits survive as the handle.
    let token = SecretString(generate_pairing_token());
    handle_from_token(&token)
}

fn register(state: PakeState) -> Option<i64> {
    let mut states = lock_states();
    let map = states.get_or_insert_with(HashMap::new);
    prune_expired(map, std::time::Instant::now());
    if map.len() >= MAX_STATES {
        return None;
    }
    // Bounded collision retry: 60-bit handles in a 64-entry
    // registry collide with negligible probability; fail
    // closed rather than spin holding the lock if the RNG
    // ever repeats itself.
    for _ in 0..128 {
        let handle = random_handle()?;
        if !map.contains_key(&handle) {
            map.insert(
                handle,
                Entry {
                    state,
                    created: std::time::Instant::now(),
                },
            );
            return Some(handle);
        }
    }
    None
}

fn take(handle: i64) -> Option<PakeState> {
    let mut states = lock_states();
    let map = states.as_mut()?;
    prune_expired(map, std::time::Instant::now());
    map.remove(&handle).map(|entry| entry.state)
}

/// Take a state only if it has the expected role: a wrong-role
/// finish/verify must not destroy the other side's live state.
fn take_initiator(handle: i64) -> Option<PakeInitiator> {
    let mut states = lock_states();
    let map = states.as_mut()?;
    prune_expired(map, std::time::Instant::now());
    if !matches!(
        map.get(&handle),
        Some(Entry {
            state: PakeState::Initiator(_),
            ..
        })
    ) {
        return None;
    }
    match map.remove(&handle) {
        Some(Entry {
            state: PakeState::Initiator(state),
            ..
        }) => Some(state),
        _ => None,
    }
}

fn take_responder(handle: i64) -> Option<PakeResponder> {
    let mut states = lock_states();
    let map = states.as_mut()?;
    prune_expired(map, std::time::Instant::now());
    if !matches!(
        map.get(&handle),
        Some(Entry {
            state: PakeState::Responder(_),
            ..
        })
    ) {
        return None;
    }
    match map.remove(&handle) {
        Some(Entry {
            state: PakeState::Responder(state),
            ..
        }) => Some(state),
        _ => None,
    }
}

fn secret_string(bytes: &[u8]) -> Option<SecretString> {
    // Exactly a 6-digit PIN or a canonical `ct1_` + 32 lowercase
    // hex token — anything else (short/long PIN, control bytes,
    // uppercase token) is refused here rather than deriving a
    // PAKE scalar the peer cannot match.
    let text = std::str::from_utf8(bytes).ok()?;
    let pin = text.len() == 6 && text.bytes().all(|b| b.is_ascii_digit());
    let token = text.strip_prefix("ct1_").is_some_and(|hex| {
        hex.len() == 32
            && hex
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    });
    (pin || token).then(|| SecretString(text.to_string()))
}

fn initiator_start(secret: &[u8]) -> Option<Vec<u8>> {
    let secret = secret_string(secret)?;
    // Our copy of the PIN/token is wiped on drop (SecretString).
    let (state, payload) = PakeInitiator::start(&secret).ok()?;
    if payload.len() != 33 {
        return None;
    }
    let handle = register(PakeState::Initiator(state))?;
    let mut out = handle.to_be_bytes().to_vec();
    out.extend_from_slice(&payload);
    Some(out)
}

fn initiator_finish(handle: i64, payload: &[u8]) -> Option<Vec<u8>> {
    // Length first: a malformed payload must not consume the
    // live state (the peer may retry with the real reply).
    if payload.len() != 64 {
        return None;
    }
    let state = take_initiator(handle)?;
    let (mut psk, mut c_a) = state.finish(payload).ok()?;
    let mut out = psk.to_vec();
    out.extend_from_slice(&c_a);
    wipe(&mut psk);
    wipe(&mut c_a);
    Some(out)
}

fn responder_start(secret: &[u8], payload: &[u8]) -> Option<Vec<u8>> {
    if payload.len() != 33 {
        return None;
    }
    let secret = secret_string(secret)?;
    let (state, reply) = PakeResponder::start(&secret, payload).ok()?;
    if reply.len() != 64 {
        return None;
    }
    let handle = register(PakeState::Responder(state))?;
    let mut out = handle.to_be_bytes().to_vec();
    out.extend_from_slice(&reply);
    Some(out)
}

fn responder_verify(handle: i64, c_a: &[u8]) -> Option<Vec<u8>> {
    let c_a: [u8; 32] = c_a.try_into().ok()?;
    let state = take_responder(handle)?;
    let mut psk = state.verify(&c_a).ok()?;
    let out = psk.to_vec();
    wipe(&mut psk);
    Some(out)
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
unsafe fn vtable_fn<T>(env: JNIEnv, index: usize) -> Option<T> {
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
    Some(std::mem::transmute_copy(&slot))
}

/// Clear any pending JNI exception, returning whether one was
/// pending. The contract is `null` on any failure: an array
/// call that throws (OOM in NewByteArray, a region error) must
/// not propagate into Kotlin as an undocumented throw, and no
/// further JNI call may be made while an exception is pending.
///
/// # Safety
/// `env` must be a valid JNI interface pointer from the VM.
unsafe fn clear_pending_exception(env: JNIEnv) -> bool {
    let Some(occurred) =
        vtable_fn::<unsafe extern "system" fn(JNIEnv) -> JObject>(env, IDX_EXCEPTION_OCCURRED)
    else {
        return false;
    };
    let throwable = occurred(env);
    if throwable.is_null() {
        return false;
    }
    if let Some(clear) = vtable_fn::<unsafe extern "system" fn(JNIEnv)>(env, IDX_EXCEPTION_CLEAR) {
        clear(env);
    }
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
            wipe(&mut out);
            return None;
        }
    }
    Some(out)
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
        // was written yet, so no secret reaches the heap array.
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
        // hold a truncated PSK the caller would misread.
        delete_local_ref(env, array);
        return std::ptr::null_mut();
    }
    array
}

/// Run `f`, converting panics and `None` to a Java `null`.
/// `f` also returns an abandon-handle for start calls: if the
/// output array cannot be written, the just-registered state
/// is closed instead of orphaned in the registry (holding
/// secret material, unknown to Kotlin) until expiry.
///
/// # Safety
/// `env` must be a valid JNI interface pointer from the VM.
unsafe fn jni_result(
    env: JNIEnv,
    f: impl FnOnce() -> Option<(Vec<u8>, Option<i64>)>,
) -> JByteArray {
    // A pending exception on entry forbids almost every JNI
    // call; clear it and fail as null.
    if clear_pending_exception(env) {
        return std::ptr::null_mut();
    }
    // The write is inside the unwind guard too: no panic may
    // cross into the JVM. Output bytes can carry the PSK, so
    // our copy is wiped on drop once the Java array holds it.
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let (bytes, abandon) = f()?;
        let bytes = SecretVec(bytes);
        let array = write_byte_array(env, &bytes);
        if array.is_null() {
            if let Some(handle) = abandon {
                let _ = take(handle);
            }
            return None;
        }
        Some(array)
    }));
    match result {
        Ok(Some(array)) => array,
        _ => {
            clear_pending_exception(env);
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
    _class: JObject,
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
    _class: JObject,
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
    _class: JObject,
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
    _class: JObject,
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
    _class: JObject,
    handle: JLong,
) {
    // Close never throws into Kotlin either.
    clear_pending_exception(env);
    let _ = std::panic::catch_unwind(|| {
        // Dropping the state wipes its secrets (core Drop impls).
        let _ = take(handle);
    });
    clear_pending_exception(env);
}

#[cfg(test)]
mod tests {
    use super::*;

    // Fake JNINativeInterface: byte arrays are boxed Vec<u8> pointers,
    // functions installed at the real JNI vtable indices, so the test
    // exercises the same slots the Android runtime will call.
    unsafe extern "system" fn fake_get_array_length(_env: JNIEnv, array: JByteArray) -> JSize {
        (*(array as *const Vec<u8>)).len() as JSize
    }
    unsafe extern "system" fn fake_new_byte_array(_env: JNIEnv, len: JSize) -> JByteArray {
        Box::into_raw(Box::new(vec![0u8; len.max(0) as usize])) as JByteArray
    }
    static FAKE_PENDING: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
    static FAKE_THROW_GET: std::sync::atomic::AtomicBool =
        std::sync::atomic::AtomicBool::new(false);
    static FAKE_THROW_SET: std::sync::atomic::AtomicBool =
        std::sync::atomic::AtomicBool::new(false);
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
            drop(Box::from_raw(object as *mut Vec<u8>));
        }
    }
    unsafe extern "system" fn fake_get_region(
        _env: JNIEnv,
        array: JByteArray,
        start: JSize,
        len: JSize,
        buf: *mut u8,
    ) {
        if FAKE_THROW_GET.load(SeqCst) {
            FAKE_PENDING.store(true, SeqCst);
            return;
        }
        let src = &*(array as *const Vec<u8>);
        std::ptr::copy_nonoverlapping(src.as_ptr().add(start as usize), buf, len as usize);
    }
    unsafe extern "system" fn fake_set_region(
        _env: JNIEnv,
        array: JByteArray,
        start: JSize,
        len: JSize,
        buf: *const u8,
    ) {
        if FAKE_THROW_SET.load(SeqCst) {
            FAKE_PENDING.store(true, SeqCst);
            return;
        }
        let dst = &mut *(array as *mut Vec<u8>);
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
        let _serial = PROOF46_SERIAL.lock().unwrap();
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
        let _serial = PROOF46_SERIAL.lock().unwrap();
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
            handles.len() <= 64,
            "registry accepted {} states",
            handles.len()
        );
        for h in handles {
            let _ = take(h);
        }
    }

    #[test]
    fn expired_states_are_pruned_and_handles_are_unguessable() {
        let _serial = PROOF46_SERIAL.lock().unwrap();
        // Backdate a live state past the TTL: take must refuse
        // (and drop) it instead of finishing a stale handshake.
        let init = initiator_start(b"123456").unwrap();
        let handle = handle_of(&init);
        {
            let mut states = lock_states();
            let entry = states.as_mut().unwrap().get_mut(&handle).unwrap();
            entry.created -= MAX_STATE_AGE + std::time::Duration::from_secs(1);
        }
        assert!(take_initiator(handle).is_none());
        // Handles are unguessable 60-bit capabilities, not a
        // sequence another caller can count through.
        assert_eq!(
            handle_from_token("ct1_0123456789abcdef0123456789abcdef"),
            Some(0x0123_4567_89ab_cde)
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
        let _serial = PROOF46_SERIAL.lock().unwrap();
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
        let before = lock_states().as_ref().map_or(0, |m| m.len());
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
        let after = lock_states().as_ref().map_or(0, |m| m.len());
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
        let _serial = PROOF46_SERIAL.lock().unwrap();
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
}
