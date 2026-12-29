package com.crabbyfiles.browser

/**
 * Bridge to the pure-Rust engine (crates/crabby-browser-jni).
 * Kotlin owns UI/fetch/lifecycle; Rust owns parsing. All calls
 * are ByteArray in/out and return null on any failure.
 */
object NativeEngine {
    // Throwable, not just UnsatisfiedLinkError: a stale or
    // misaligned .so can also surface as other LinkageErrors,
    // and none of them may take the app process down.
    val available: Boolean = try {
        System.loadLibrary("crabby_browser_jni")
        true
    } catch (_: Throwable) {
        false
    }

    private external fun nativeNormalize(input: ByteArray): ByteArray?
    private external fun nativeReader(input: ByteArray): ByteArray?
    private external fun nativeVersion(): ByteArray?

    fun normalize(input: String): String? =
        if (!available) null
        else try {
            nativeNormalize(input.toByteArray(Charsets.UTF_8))?.toString(Charsets.UTF_8)
        } catch (_: Throwable) {
            null
        }

    /** Returns title + "\n" + body + "\n\u0001LINKS\u0001\n" + "text\thref\n"* */
    fun reader(url: String, html: String): String? =
        if (!available) null
        else try {
            nativeReader("$url\n$html".toByteArray(Charsets.UTF_8))?.toString(Charsets.UTF_8)
        } catch (_: Throwable) {
            null
        }

    fun version(): String =
        if (!available) "Rust engine unavailable (native library missing)"
        else try {
            nativeVersion()?.toString(Charsets.UTF_8) ?: "Rust engine unavailable"
        } catch (_: Throwable) {
            "Rust engine unavailable (native library missing)"
        }
}
