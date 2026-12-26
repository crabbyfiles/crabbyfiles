package com.crabbyfiles.browser

/**
 * Bridge to the pure-Rust engine (crates/crabby-browser-jni).
 * Kotlin owns UI/fetch/lifecycle; Rust owns parsing. All calls
 * are ByteArray in/out and return null on any failure.
 */
object NativeEngine {
    val available: Boolean = try {
        System.loadLibrary("crabby_browser_jni")
        true
    } catch (_: UnsatisfiedLinkError) {
        false
    }

    private external fun nativeNormalize(input: ByteArray): ByteArray?
    private external fun nativeReader(input: ByteArray): ByteArray?
    private external fun nativeVersion(): ByteArray?

    fun normalize(input: String): String? =
        if (!available) null
        else nativeNormalize(input.toByteArray(Charsets.UTF_8))?.toString(Charsets.UTF_8)

    /** Returns title + "\n" + body + "\n\u0001LINKS\u0001\n" + "text\thref\n"* */
    fun reader(url: String, html: String): String? =
        if (!available) null
        else nativeReader("$url\n$html".toByteArray(Charsets.UTF_8))?.toString(Charsets.UTF_8)

    fun version(): String =
        if (!available) "Rust engine unavailable (native library missing)"
        else nativeVersion()?.toString(Charsets.UTF_8) ?: "Rust engine unavailable"
}
