package com.crabbyfiles.browser

import java.io.ByteArrayOutputStream
import java.io.DataOutputStream

/**
 * Shell-side form state + page-session wire protocol.
 * Pure JVM (no Android imports) so hit-testing, input state
 * and protocol parsing are unit-testable off-device, like
 * DisplayList.kt.
 *
 * Ownership split: with a live page session the engine owns
 * the DOM, hit-testing and control paint; the shell sends
 * click-by-coordinates / set-input and reacts to the CBSS1
 * hit/focus header fields (see [SessionProtocol]). The
 * engine emits CBDL1 v1 lists with no tag-8 control
 * regions, so [FormState] nodeId overrides only serve the
 * local fixture (and any future v2 list): focus/echo/toggle
 * state keyed by nodeId, reconciled against repaints,
 * engine paint authoritative. The v2 parser stays tolerant
 * so the fixture keeps working.
 */

/** What a tap on a control should do, decided by [FormState]. */
sealed class TapEffect {
    /** Disabled control: tap swallowed, no state change. */
    object None : TapEffect()
    /** Text-like input: focus it and show the keyboard. */
    data class FocusText(val control: DisplayOp.ControlRegion) : TapEffect()
    /** Button: dispatch click to the session (if any). */
    data class DispatchClick(val control: DisplayOp.ControlRegion) : TapEffect()
    /** Checkbox/radio toggled locally; report the new state. */
    data class Toggled(
        val control: DisplayOp.ControlRegion,
        val checked: Boolean
    ) : TapEffect()
    /** Select: shell shows the option picker. */
    data class OpenSelect(val control: DisplayOp.ControlRegion) : TapEffect()
}

class FormState {
    private val valueOverrides = HashMap<Int, String>()
    private val checkedOverrides = HashMap<Int, Boolean>()

    var focusedNodeId: Int? = null
        private set

    fun effectiveValue(control: DisplayOp.ControlRegion): String =
        valueOverrides[control.nodeId] ?: control.value

    fun effectiveChecked(control: DisplayOp.ControlRegion): Boolean =
        checkedOverrides[control.nodeId] ?: control.checked

    fun hasValueOverride(nodeId: Int): Boolean =
        valueOverrides.containsKey(nodeId)

    fun hasCheckedOverride(nodeId: Int): Boolean =
        checkedOverrides.containsKey(nodeId)

    /** Text the shell paints over the control for echo. */
    fun displayText(control: DisplayOp.ControlRegion): String {
        val value = effectiveValue(control)
        return if (control.kind == ControlKind.PASSWORD) {
            "•".repeat(value.length)
        } else {
            value
        }
    }

    /**
     * Decide a tap and apply the local state change (focus,
     * toggle, radio-group exclusivity). Dispatch/picker/
     * keyboard side effects belong to the shell.
     */
    fun onTap(
        control: DisplayOp.ControlRegion,
        allControls: List<DisplayOp.ControlRegion>
    ): TapEffect {
        if (control.disabled) return TapEffect.None
        return when {
            control.isTextLike -> {
                focusedNodeId = control.nodeId
                TapEffect.FocusText(control)
            }
            control.kind == ControlKind.BUTTON -> {
                focusedNodeId = null
                TapEffect.DispatchClick(control)
            }
            control.kind == ControlKind.CHECKBOX -> {
                val next = !effectiveChecked(control)
                checkedOverrides[control.nodeId] = next
                TapEffect.Toggled(control, next)
            }
            control.kind == ControlKind.RADIO -> {
                // Same-name radios are one group; an unnamed
                // radio is its own group (HTML rule).
                for (other in allControls) {
                    if (other.kind == ControlKind.RADIO &&
                        other.nodeId != control.nodeId &&
                        control.name.isNotEmpty() &&
                        other.name == control.name
                    ) {
                        checkedOverrides[other.nodeId] = false
                    }
                }
                checkedOverrides[control.nodeId] = true
                TapEffect.Toggled(control, true)
            }
            control.kind == ControlKind.SELECT ->
                TapEffect.OpenSelect(control)
            else -> TapEffect.None
        }
    }

    /** Typing echo. Capped; excess input is refused, not kept. */
    fun setText(nodeId: Int, text: String) {
        valueOverrides[nodeId] = text.take(MAX_INPUT_CHARS)
    }

    fun chooseSelect(control: DisplayOp.ControlRegion, option: String) {
        if (option in control.options) {
            valueOverrides[control.nodeId] = option
        }
    }

    fun blur() {
        focusedNodeId = null
    }

    fun reset() {
        valueOverrides.clear()
        checkedOverrides.clear()
        focusedNodeId = null
    }

    /**
     * A repaint arrived: the engine is authoritative. Drop
     * overrides it now matches or whose node is gone; keep
     * the rest (typing the engine has not seen yet, a toggle
     * it did not reflect). Focus survives only on a still-
     * present, enabled, text-like node.
     */
    fun reconcile(list: DisplayList) {
        val byNode = list.controls.associateBy { it.nodeId }
        valueOverrides.entries.removeAll { (nodeId, value) ->
            val control = byNode[nodeId]
            control == null || control.value == value
        }
        checkedOverrides.entries.removeAll { (nodeId, checked) ->
            val control = byNode[nodeId]
            control == null || control.checked == checked
        }
        val focused = focusedNodeId?.let { byNode[it] }
        if (focused == null || focused.disabled || !focused.isTextLike) {
            focusedNodeId = null
        }
    }

    companion object {
        const val MAX_INPUT_CHARS = 10_000
    }
}

/**
 * Page-session protocol between shell and engine. This is
 * the engine's actual wire format (crates/crabby-browser-jni
 * `session` module), documented in DISPLAY_LIST.md.
 *
 * JNI entry points, all `ByteArray -> ByteArray?`, null =
 * refused/absent, never throw across the boundary. All
 * integers big-endian; `lp` = u32 length + UTF-8 bytes;
 * session ids are u64:
 *   nativeSessionLoad     CBJS1 envelope + f32 cssWidth +
 *                         f32 dpr + u8 dark (identical input
 *                         to nativeDisplayList)
 *   nativeSessionRender   u64 id + 9-byte viewport trailer
 *   nativeSessionClick    u64 id + f32 x + f32 y
 *                         (document CSS px)
 *   nativeSessionDispatch u64 id + lp event + lp pathCsv +
 *                         lp key + u8 hasValue [+ lp value]
 *   nativeSessionSetInput u64 id + lp pathCsv (empty =
 *                         focused control) + lp value +
 *                         u8 mode (0 none, 1 input,
 *                         2 input+change, 3 change)
 *   nativeSessionTick     u64 id
 *   nativeSessionClose    u64 id -> "ok"
 *
 * Every non-close response is a CBSS1 frame:
 *   "CBSS1" | u32 header_len | header | CBDL1 tail
 * The header is sanitized `key\tvalue\n` lines: session,
 * repaint (0 = tail empty, keep previous list), title, url,
 * next_timer_ms (-1 = none), pending_timers, listeners,
 * default_prevented, scripts (load frame only), hit_kind,
 * hit_path, hit_href (link click not preventDefault-ed;
 * the shell navigates it through its normal link policy),
 * hit_value, hit_checked, hit_disabled, hit_tag, hit_id,
 * focus_path, focus_kind, focus_value, and repeated
 * console/error lines. The tail is a CBDL1 v1 list (the
 * engine emits no tag-8 control regions; interactivity is
 * driven by click-by-coordinates plus hit/focus fields).
 * Parsing is fail-closed like CBDL.
 */
object SessionProtocol {
    const val MAX_RESPONSE_BYTES = 9 * 1024 * 1024
    const val MAX_HEADER_BYTES = 256 * 1024
    const val MAX_HREF_CHARS = 8_192
    const val NO_TIMER = -1L

    // nativeSessionSetInput modes.
    const val INPUT_NONE = 0
    const val INPUT_EVENT = 1
    const val INPUT_AND_CHANGE = 2
    const val CHANGE_EVENT = 3

    data class Update(
        val sessionId: Long,
        val repaint: Boolean,
        val title: String,
        val url: String,
        val nextTimerDelayMs: Long,
        val pendingTimers: Int,
        val listeners: Int,
        val defaultPrevented: Boolean,
        /** (ran, failed, skipped) on the load frame only. */
        val scripts: Triple<Int, Int, Int>?,
        val hitKind: String,
        val hitPath: String,
        /** Non-null only for a link click that was not
         *  preventDefault-ed: shell navigates via link policy. */
        val hitHref: String?,
        val hitValue: String,
        val hitChecked: Boolean,
        val hitDisabled: Boolean,
        val hitTag: String,
        val hitId: String,
        val focusPath: String,
        val focusKind: String,
        val focusValue: String,
        val console: List<String>,
        val errors: List<String>,
        /** Fresh list when repaint; null = keep previous. */
        val displayList: DisplayList?
    ) {
        val focusIsText: Boolean
            get() = focusKind == "text" || focusKind == "textarea"
    }

    fun parse(bytes: ByteArray): Update? {
        if (bytes.size > MAX_RESPONSE_BYTES || bytes.size < 5 + 4) {
            return null
        }
        if (String(bytes, 0, 5, Charsets.US_ASCII) != "CBSS1") return null
        var headerLen = 0
        for (i in 5 until 9) {
            headerLen = (headerLen shl 8) or (bytes[i].toInt() and 0xff)
        }
        if (headerLen < 0 || headerLen > MAX_HEADER_BYTES ||
            9 + headerLen > bytes.size
        ) {
            return null
        }
        val header = String(bytes, 9, headerLen, Charsets.UTF_8)
        val tail = bytes.copyOfRange(9 + headerLen, bytes.size)
        val fields = HashMap<String, String>()
        val console = mutableListOf<String>()
        val errors = mutableListOf<String>()
        for (line in header.split('\n')) {
            if (line.isEmpty()) continue
            val tab = line.indexOf('\t')
            if (tab <= 0) return null
            val key = line.substring(0, tab)
            val value = line.substring(tab + 1)
            when (key) {
                "console" -> console.add(value)
                "error" -> errors.add(value)
                else -> fields[key] = value
            }
        }
        val sessionId = fields["session"]?.toLongOrNull() ?: return null
        if (sessionId <= 0L) return null
        val repaint = when (fields["repaint"]) {
            "1" -> true
            "0" -> false
            else -> return null
        }
        val nextTimer = fields["next_timer_ms"]?.toLongOrNull()
            ?: return null
        if (nextTimer < NO_TIMER) return null
        val list = if (repaint) {
            if (tail.isEmpty()) return null
            DisplayList.parse(tail) ?: return null
        } else {
            if (tail.isNotEmpty()) return null
            null
        }
        val href = fields["hit_href"].orEmpty()
        if (href.length > MAX_HREF_CHARS) return null
        val scripts = fields["scripts"].orEmpty()
            .split(',').mapNotNull { it.toIntOrNull() }
            .takeIf { it.size == 3 }
            ?.let { Triple(it[0], it[1], it[2]) }
        return Update(
            sessionId = sessionId,
            repaint = repaint,
            title = fields["title"].orEmpty(),
            url = fields["url"].orEmpty(),
            nextTimerDelayMs = nextTimer,
            pendingTimers = fields["pending_timers"]?.toIntOrNull() ?: 0,
            listeners = fields["listeners"]?.toIntOrNull() ?: 0,
            defaultPrevented = fields["default_prevented"] == "1",
            scripts = scripts,
            hitKind = fields["hit_kind"].orEmpty().ifEmpty { "none" },
            hitPath = fields["hit_path"].orEmpty(),
            hitHref = href.ifEmpty { null },
            hitValue = fields["hit_value"].orEmpty(),
            hitChecked = fields["hit_checked"] == "1",
            hitDisabled = fields["hit_disabled"] == "1",
            hitTag = fields["hit_tag"].orEmpty(),
            hitId = fields["hit_id"].orEmpty(),
            focusPath = fields["focus_path"].orEmpty(),
            focusKind = fields["focus_kind"].orEmpty().ifEmpty { "none" },
            focusValue = fields["focus_value"].orEmpty(),
            console = console,
            errors = errors,
            displayList = list
        )
    }

    /** Writer for tests; the engine writes the same bytes. */
    fun encode(
        header: List<Pair<String, String>>,
        displayListBytes: ByteArray?
    ): ByteArray {
        val headerBytes = header.joinToString("") { (k, v) -> "$k\t$v\n" }
            .toByteArray(Charsets.UTF_8)
        val bytes = ByteArrayOutputStream()
        val out = DataOutputStream(bytes)
        out.writeBytes("CBSS1")
        out.writeInt(headerBytes.size)
        out.write(headerBytes)
        if (displayListBytes != null) out.write(displayListBytes)
        out.flush()
        return bytes.toByteArray()
    }

    fun clickRequest(sessionId: Long, cssX: Float, cssY: Float): ByteArray =
        request {
            writeLong(sessionId); writeFloat(cssX); writeFloat(cssY)
        }

    fun renderRequest(
        sessionId: Long, viewportCssWidth: Float,
        devicePixelRatio: Float, dark: Boolean
    ): ByteArray = request {
        writeLong(sessionId)
        writeFloat(viewportCssWidth); writeFloat(devicePixelRatio)
        writeByte(if (dark) 1 else 0)
    }

    fun dispatchRequest(
        sessionId: Long, event: String, pathCsv: String,
        key: String, value: String?
    ): ByteArray = request {
        writeLong(sessionId)
        lp(event); lp(pathCsv); lp(key)
        if (value == null) {
            writeByte(0)
        } else {
            writeByte(1); lp(value)
        }
    }

    fun setInputRequest(
        sessionId: Long, pathCsv: String, value: String, mode: Int
    ): ByteArray = request {
        writeLong(sessionId)
        lp(pathCsv)
        lp(value.take(FormState.MAX_INPUT_CHARS))
        writeByte(mode)
    }

    fun tickRequest(sessionId: Long): ByteArray =
        request { writeLong(sessionId) }

    fun closeRequest(sessionId: Long): ByteArray =
        request { writeLong(sessionId) }

    private fun DataOutputStream.lp(value: String) {
        val encoded = value.toByteArray(Charsets.UTF_8)
        writeInt(encoded.size); write(encoded)
    }

    private fun request(build: DataOutputStream.() -> Unit): ByteArray {
        val bytes = ByteArrayOutputStream()
        val out = DataOutputStream(bytes)
        out.build()
        out.flush()
        return bytes.toByteArray()
    }
}
