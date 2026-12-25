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
//! Handles are opaque registry ids, never pointers, so a stale or
//! forged handle from Kotlin cannot dereference freed memory.
//! Finish/verify consume the handle exactly once.
//!
//! JNI plumbing: no `jni` crate (dependency policy: pure-Rust
//! audited crates only, and this needs four functions). The
//! `JNINativeInterface` vtable layout is a stable ABI; the indices
//! used are GetArrayLength 171, NewByteArray 176,
//! GetByteArrayRegion 200, SetByteArrayRegion 208 (JNI spec,
//! chapter 4). The tests below drive these exports through a fake
//! vtable at exactly those indices.

use crabby_core::nearby::{PakeInitiator, PakeResponder};
use std::collections::HashMap;
use std::ffi::c_void;
use std::sync::atomic::{AtomicI64, Ordering};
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
static NEXT_HANDLE: AtomicI64 = AtomicI64::new(1);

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
    map.retain(|_, entry| now.duration_since(entry.created) < MAX_STATE_AGE);
}

fn lock_states() -> std::sync::MutexGuard<'static, Option<HashMap<i64, Entry>>> {
    // A poisoned lock must not panic across the FFI boundary;
    // the map itself is still structurally sound.
    STATES.lock().unwrap_or_else(|e| e.into_inner())
}

fn next_handle(counter: &AtomicI64) -> Option<i64> {
    // Checked: a wrapping counter would spin through negative
    // values while holding the registry lock. Fail closed at
    // the end of the handle space instead.
    counter
        .try_update(Ordering::Relaxed, Ordering::Relaxed, |h| h.checked_add(1))
        .ok()
        .filter(|h| *h > 0)
}

fn register(state: PakeState) -> Option<i64> {
    let mut states = lock_states();
    let map = states.get_or_insert_with(HashMap::new);
    prune_expired(map, std::time::Instant::now());
    if map.len() >= MAX_STATES {
        return None;
    }
    loop {
        let handle = next_handle(&NEXT_HANDLE)?;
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

fn secret_string(bytes: &[u8]) -> Option<String> {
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
    (pin || token).then(|| text.to_string())
}

fn initiator_start(secret: &[u8]) -> Option<Vec<u8>> {
    let mut secret = secret_string(secret)?;
    let started = PakeInitiator::start(&secret);
    // Our copy of the PIN/token must not linger in freed heap.
    wipe(unsafe { secret.as_mut_vec() });
    let (state, payload) = started.ok()?;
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
    let mut secret = secret_string(secret)?;
    let started = PakeResponder::start(&secret, payload);
    wipe(unsafe { secret.as_mut_vec() });
    let (state, reply) = started.ok()?;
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

/// # Safety
/// `env`/`array` must come from the VM (array may be null).
unsafe fn read_byte_array(env: JNIEnv, array: JByteArray, max_len: JSize) -> Option<Vec<u8>> {
    if array.is_null() {
        return None;
    }
    let get_len: unsafe extern "system" fn(JNIEnv, JByteArray) -> JSize =
        vtable_fn(env, IDX_GET_ARRAY_LENGTH)?;
    let len = get_len(env, array);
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
    if array.is_null() || bytes.is_empty() {
        return array;
    }
    let Some(set_region) = vtable_fn::<
        unsafe extern "system" fn(JNIEnv, JByteArray, JSize, JSize, *const u8),
    >(env, IDX_SET_BYTE_ARRAY_REGION) else {
        return std::ptr::null_mut();
    };
    set_region(env, array, 0, bytes.len() as JSize, bytes.as_ptr());
    array
}

/// Run `f`, converting panics and `None` to a Java `null`.
///
/// # Safety
/// `env` must be a valid JNI interface pointer from the VM.
unsafe fn jni_result(env: JNIEnv, f: impl FnOnce() -> Option<Vec<u8>>) -> JByteArray {
    // The write is inside the unwind guard too: no panic may
    // cross into the JVM. Output bytes can carry the PSK, so
    // our copy is wiped once the Java array holds it.
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let mut bytes = f()?;
        let array = write_byte_array(env, &bytes);
        wipe(&mut bytes);
        Some(array)
    }));
    match result {
        Ok(Some(array)) => array,
        _ => std::ptr::null_mut(),
    }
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
        let mut secret = read_byte_array(env, secret, 36)?;
        let out = initiator_start(&secret);
        wipe(&mut secret);
        out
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
        let mut payload = read_byte_array(env, payload, 64)?;
        let out = initiator_finish(handle, &payload);
        wipe(&mut payload);
        out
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
        let mut secret = read_byte_array(env, secret, 36)?;
        let mut payload = read_byte_array(env, payload, 33)?;
        let out = responder_start(&secret, &payload);
        wipe(&mut secret);
        wipe(&mut payload);
        out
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
        let mut c_a = read_byte_array(env, c_a, 32)?;
        let out = responder_verify(handle, &c_a);
        wipe(&mut c_a);
        out
    })
}

/// `NativePake.nativeClose(handle: Long)`
///
/// # Safety
/// Called by the JVM; `handle` is an opaque registry id.
#[no_mangle]
pub unsafe extern "system" fn Java_com_crabbyfiles_app_NativePake_nativeClose(
    _env: JNIEnv,
    _class: JObject,
    handle: JLong,
) {
    let _ = std::panic::catch_unwind(|| {
        // Dropping the state wipes its secrets (core Drop impls).
        let _ = take(handle);
    });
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
    unsafe extern "system" fn fake_get_region(
        _env: JNIEnv,
        array: JByteArray,
        start: JSize,
        len: JSize,
        buf: *mut u8,
    ) {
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
    fn expired_states_are_pruned_and_handle_space_fails_closed() {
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
        // Handle counter at the end of its space fails closed
        // rather than wrapping into a lock-holding spin.
        let counter = AtomicI64::new(i64::MAX - 1);
        assert_eq!(next_handle(&counter), Some(i64::MAX - 1));
        assert_eq!(next_handle(&counter), None);
        let counter = AtomicI64::new(-5);
        assert_eq!(next_handle(&counter), None);
        // Wipe actually clears.
        let mut buf = [7u8; 8];
        wipe(&mut buf);
        assert_eq!(buf, [0u8; 8]);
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
