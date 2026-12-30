package com.crabbyfiles.app

/**
 * Bridge to the Rust PAKE (`crates/crabby-nearby-jni`, shipped as
 * `libcrabby_nearby_jni.so` in the APK's jniLibs).
 *
 * The SPAKE2-style PAKE over ristretto255 is *not* reimplemented in
 * Kotlin: JCA has no ristretto255 and hand-rolled group arithmetic
 * would be unaudited crypto. Instead the phone runs the exact
 * `crabby_core::nearby::PakeInitiator`/`PakeResponder` state
 * machines the desktop runs, through this narrow JNI surface.
 * Kotlin owns sockets/Noise/UI; Rust owns the PAKE.
 *
 * Every native call returns null on failure (wrong PIN, malformed
 * share, stale handle) with no detail, mirroring the desktop's
 * undifferentiated handshake failure. Handles are opaque registry
 * ids in Rust, consumed exactly once by finish/verify; call
 * [close] to abandon a state early (secrets are wiped on drop).
 */
object NativePake {
    init {
        System.loadLibrary("crabby_nearby_jni")
    }

    private external fun nativeInitiatorStart(secret: ByteArray): ByteArray?
    private external fun nativeInitiatorFinish(handle: Long, payload: ByteArray): ByteArray?
    private external fun nativeResponderStart(secret: ByteArray, payload: ByteArray): ByteArray?
    private external fun nativeResponderVerify(handle: Long, cA: ByteArray): ByteArray?
    private external fun nativeClose(handle: Long)
    private external fun nativeRotate()

    class Initiator internal constructor(
        private val handle: Long,
        /** First PAKE frame payload: kind byte || pA (33 bytes). */
        val payload: ByteArray,
    ) {
        /** Consume `pB || cB`; returns (Noise PSK, confirmation tag cA). */
        fun finish(reply: ByteArray): Pair<ByteArray, ByteArray> {
            val out = nativeInitiatorFinish(handle, reply)
                ?: throw NearbyRejected()
            require(out.size == 64) { "bad PAKE finish output" }
            return out.copyOfRange(0, 32) to out.copyOfRange(32, 64)
        }

        fun close() = nativeClose(handle)
    }

    class Responder internal constructor(
        private val handle: Long,
        /** PAKE reply payload: pB || cB (64 bytes). */
        val reply: ByteArray,
    ) {
        /** Verify the initiator tag cA; returns the Noise PSK. */
        fun verify(cA: ByteArray): ByteArray {
            val psk = nativeResponderVerify(handle, cA)
                ?: throw NearbyRejected()
            require(psk.size == 32) { "bad PAKE verify output" }
            return psk
        }

        fun close() = nativeClose(handle)
    }

    /**
     * Explicit PIN/token rotation: invalidate every live PAKE
     * state and reset the PIN budget (Rust `nativeRotate`).
     * User-confirmed local action only, never peer-triggerable;
     * serialize against in-flight native calls and use of
     * returned arrays (see crates/crabby-nearby-jni contract).
     */
    fun rotate() = nativeRotate()

    fun initiatorStart(secret: String): Initiator {
        val out = nativeInitiatorStart(secret.toByteArray(Charsets.UTF_8))
            ?: throw NearbyRejected()
        require(out.size == 8 + 33) { "bad PAKE start output" }
        return Initiator(handleOf(out), out.copyOfRange(8, out.size))
    }

    fun responderStart(secret: String, payload: ByteArray): Responder {
        val out = nativeResponderStart(secret.toByteArray(Charsets.UTF_8), payload)
            ?: throw NearbyRejected()
        require(out.size == 8 + 64) { "bad PAKE responder output" }
        return Responder(handleOf(out), out.copyOfRange(8, out.size))
    }

    private fun handleOf(out: ByteArray): Long {
        var handle = 0L
        for (i in 0 until 8) handle = (handle shl 8) or (out[i].toLong() and 0xff)
        return handle
    }
}
