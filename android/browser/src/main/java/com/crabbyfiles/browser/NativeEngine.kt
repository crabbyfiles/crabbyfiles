package com.crabbyfiles.browser

import java.io.ByteArrayOutputStream
import java.io.DataOutputStream

/**
 * Bridge to the pure-Rust engine (crates/crabby-browser-jni).
 * Kotlin owns UI/fetch/lifecycle; Rust owns parsing and the
 * bounded mobile JavaScript slice. All calls are ByteArray
 * in/out and return null on any failure.
 *
 * Page-load pipeline: [scriptPlan] asks Rust which external
 * classic scripts CSP allows, the shell fetches them under
 * its own redirect/LAN/cleartext policy, then
 * [readerWithScripts] runs inline + supplied external scripts
 * in document order (tight count/size/step/time caps, no
 * JS-initiated network/storage/cookies/navigation) and
 * extracts the reader view from the mutated DOM.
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
    private external fun nativeScriptPlan(input: ByteArray): ByteArray?
    private external fun nativeReaderWithScripts(input: ByteArray): ByteArray?
    private external fun nativeDisplayList(input: ByteArray): ByteArray?
    private external fun nativeVersion(): ByteArray?

    // Page-session slice (see SessionProtocol for the wire
    // format). These symbols may be absent in an older
    // .so: declaring them is harmless, calling one throws
    // UnsatisfiedLinkError, and every wrapper below catches
    // Throwable and returns null, so the shell falls back to
    // one-shot rendering instead of crashing.
    private external fun nativeSessionLoad(input: ByteArray): ByteArray?
    private external fun nativeSessionRender(input: ByteArray): ByteArray?
    private external fun nativeSessionClick(input: ByteArray): ByteArray?
    private external fun nativeSessionDispatch(input: ByteArray): ByteArray?
    private external fun nativeSessionSetInput(input: ByteArray): ByteArray?
    private external fun nativeSessionTick(input: ByteArray): ByteArray?
    private external fun nativeSessionClose(input: ByteArray): ByteArray?

    data class ScriptPlanEntry(val index: Int, val url: String)

    data class ExternalScript(
        val index: Int,
        val finalUrl: String,
        val bytes: ByteArray,
        val error: String?,
        val headers: List<Pair<String, String>>
    )

    fun normalize(input: String): String? =
        if (!available) null
        else try {
            nativeNormalize(input.toByteArray(Charsets.UTF_8))?.toString(Charsets.UTF_8)
        } catch (_: Throwable) {
            null
        }

    /** Legacy reader-only extraction (no scripts). */
    fun reader(url: String, html: String): String? =
        if (!available) null
        else try {
            nativeReader("$url\n$html".toByteArray(Charsets.UTF_8))?.toString(Charsets.UTF_8)
        } catch (_: Throwable) {
            null
        }

    /**
     * External classic scripts Rust/CSP allows for this page,
     * in document order. Null means the engine is unavailable
     * or refused the envelope; an empty list means no external
     * scripts qualify (inline scripts still run).
     */
    fun scriptPlan(
        url: String,
        headers: List<Pair<String, String>>,
        html: String
    ): List<ScriptPlanEntry>? =
        if (!available) null
        else try {
            val out = nativeScriptPlan(envelope(url, headers, html, null))
                ?.toString(Charsets.UTF_8) ?: return null
            out.lines().filter { it.contains('\t') }.mapNotNull { line ->
                val index = line.substringBefore('\t').toIntOrNull() ?: return@mapNotNull null
                val scriptUrl = line.substringAfter('\t')
                if (scriptUrl.isEmpty()) null else ScriptPlanEntry(index, scriptUrl)
            }
        } catch (_: Throwable) {
            null
        }

    /**
     * Reader extraction after the bounded mobile JS slice.
     * Returns title + "\n" + body + "\n\u0001LINKS\u0001\n" +
     * "text\thref\n"* + "\n\u0001SCRIPTS\u0001\n" +
     * "ran\tfailed\tskipped\n" + ("console\tline\n" |
     * "error\tline\n")*.
     */
    fun readerWithScripts(
        url: String,
        headers: List<Pair<String, String>>,
        html: String,
        external: List<ExternalScript>
    ): String? =
        if (!available) null
        else try {
            nativeReaderWithScripts(envelope(url, headers, html, external))
                ?.toString(Charsets.UTF_8)
        } catch (_: Throwable) {
            null
        }

    /**
     * Rendered mode: same CBJS1 envelope as [readerWithScripts]
     * (scripts run first, DOM mutations included), then
     * f32 viewportCssWidth, f32 devicePixelRatio, u8 dark(0/1)
     * appended. Returns a parsed CBDL1 display list (see
     * DISPLAY_LIST.md), or null when the engine has no layout
     * yet / refuses / the symbol is absent in an older .so —
     * the shell then shows reader mode. Never throws.
     */
    fun displayList(
        url: String,
        headers: List<Pair<String, String>>,
        html: String,
        external: List<ExternalScript>,
        viewportCssWidth: Float,
        devicePixelRatio: Float,
        dark: Boolean
    ): DisplayList? =
        if (!available) null
        else try {
            val base = envelope(url, headers, html, external)
            val bytes = ByteArrayOutputStream()
            val out = DataOutputStream(bytes)
            out.write(base)
            out.writeFloat(viewportCssWidth)
            out.writeFloat(devicePixelRatio)
            out.writeByte(if (dark) 1 else 0)
            out.flush()
            nativeDisplayList(bytes.toByteArray())
                ?.let { DisplayList.parse(it) }
        } catch (_: Throwable) {
            null
        }

    /**
     * Open a live page session: same envelope + viewport tail
     * as [displayList], but the engine keeps the DOM and JS
     * state alive for click / set-input / timer dispatch.
     * Null when the session symbols are absent, the engine
     * refuses, or the first response carries no display list —
     * the caller then uses one-shot [displayList] / reader.
     * Never throws.
     */
    fun openSession(
        url: String,
        headers: List<Pair<String, String>>,
        html: String,
        external: List<ExternalScript>,
        viewportCssWidth: Float,
        devicePixelRatio: Float,
        dark: Boolean
    ): PageSession? {
        if (!available) return null
        return try {
            val base = envelope(url, headers, html, external)
            val bytes = ByteArrayOutputStream()
            val out = DataOutputStream(bytes)
            out.write(base)
            out.writeFloat(viewportCssWidth)
            out.writeFloat(devicePixelRatio)
            out.writeByte(if (dark) 1 else 0)
            out.flush()
            val update = nativeSessionLoad(bytes.toByteArray())
                ?.let { SessionProtocol.parse(it) } ?: return null
            if (update.displayList == null) {
                // A session with nothing to paint is useless;
                // close it rather than leak engine state.
                try {
                    nativeSessionClose(
                        SessionProtocol.closeRequest(update.sessionId)
                    )
                } catch (_: Throwable) {
                    // Best effort only.
                }
                return null
            }
            PageSession(update)
        } catch (_: Throwable) {
            null
        }
    }

    /**
     * One live page session. All methods are synchronized,
     * never throw, and return null on refusal / absent symbol
     * / after [close]. Call off the UI thread: dispatch may
     * run script.
     */
    class PageSession internal constructor(
        val initial: SessionProtocol.Update
    ) {
        val sessionId: Long = initial.sessionId
        private var closed = false

        /** Tap at document CSS px; engine hit-tests. */
        @Synchronized
        fun click(cssX: Float, cssY: Float):
            SessionProtocol.Update? = call {
            nativeSessionClick(
                SessionProtocol.clickRequest(sessionId, cssX, cssY)
            )
        }

        /** Re-layout at a new viewport (rotation/resize). */
        @Synchronized
        fun render(
            viewportCssWidth: Float, devicePixelRatio: Float, dark: Boolean
        ): SessionProtocol.Update? = call {
            nativeSessionRender(
                SessionProtocol.renderRequest(
                    sessionId, viewportCssWidth, devicePixelRatio, dark
                )
            )
        }

        /**
         * Sync a control value into the DOM. Empty [pathCsv]
         * targets the focused control. [mode] is one of
         * SessionProtocol.INPUT_* / CHANGE_EVENT.
         */
        @Synchronized
        fun setInput(pathCsv: String, value: String, mode: Int):
            SessionProtocol.Update? = call {
            nativeSessionSetInput(
                SessionProtocol.setInputRequest(
                    sessionId, pathCsv, value, mode
                )
            )
        }

        /** Dispatch a named event at a DOM path (empty = focused). */
        @Synchronized
        fun dispatch(
            event: String, pathCsv: String, key: String, value: String?
        ): SessionProtocol.Update? = call {
            nativeSessionDispatch(
                SessionProtocol.dispatchRequest(
                    sessionId, event, pathCsv, key, value
                )
            )
        }

        @Synchronized
        fun tick(): SessionProtocol.Update? = call {
            nativeSessionTick(SessionProtocol.tickRequest(sessionId))
        }

        @Synchronized
        fun close() {
            if (closed) return
            closed = true
            try {
                nativeSessionClose(SessionProtocol.closeRequest(sessionId))
            } catch (_: Throwable) {
                // Absent symbol / already gone: nothing to do.
            }
        }

        // A response for a different session id is a protocol
        // violation: refuse it rather than paint another page.
        private fun call(
            invoke: () -> ByteArray?
        ): SessionProtocol.Update? {
            if (closed || !available) return null
            return try {
                val update = invoke()?.let { SessionProtocol.parse(it) }
                    ?: return null
                if (update.sessionId != sessionId) null else update
            } catch (_: Throwable) {
                null
            }
        }
    }

    fun version(): String =
        if (!available) "Rust engine unavailable (native library missing)"
        else try {
            nativeVersion()?.toString(Charsets.UTF_8) ?: "Rust engine unavailable"
        } catch (_: Throwable) {
            "Rust engine unavailable (native library missing)"
        }

    // Length-prefixed binary envelope (CBJS1 magic, u32
    // big-endian lengths) shared with the Rust JNI crate:
    // page URL, response security headers, HTML, and for the
    // reader call each external script (index, final URL,
    // error, response headers, raw bytes for SRI checking).
    private fun envelope(
        url: String,
        headers: List<Pair<String, String>>,
        html: String,
        external: List<ExternalScript>?
    ): ByteArray {
        val bytes = ByteArrayOutputStream()
        val out = DataOutputStream(bytes)
        fun field(data: ByteArray) {
            out.writeInt(data.size)
            out.write(data)
        }
        fun text(value: String) = field(value.toByteArray(Charsets.UTF_8))
        fun cappedText(value: String, maxBytes: Int) {
            val encoded = value.toByteArray(Charsets.UTF_8)
            if (encoded.size <= maxBytes) field(encoded)
            else field(String(encoded, 0, maxBytes, Charsets.UTF_8)
                .toByteArray(Charsets.UTF_8))
        }
        fun headerList(list: List<Pair<String, String>>) {
            val capped = list.take(32)
            out.writeInt(capped.size)
            capped.forEach { (name, value) ->
                cappedText(name, 128)
                cappedText(value, 64 * 1024)
            }
        }
        out.writeBytes("CBJS1")
        text(url)
        headerList(headers)
        text(html)
        if (external != null) {
            out.writeInt(external.size)
            external.forEach { script ->
                out.writeInt(script.index)
                text(script.finalUrl)
                cappedText(script.error.orEmpty(), 1024)
                headerList(script.headers)
                field(script.bytes)
            }
        }
        out.flush()
        return bytes.toByteArray()
    }
}
