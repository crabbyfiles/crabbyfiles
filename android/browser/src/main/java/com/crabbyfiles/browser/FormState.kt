package com.crabbyfiles.browser

import java.io.ByteArrayOutputStream
import java.io.DataOutputStream

/**
 * Shell-side form state + page-session wire protocol.
 * Pure JVM (no Android imports) so hit-testing, input state
 * and protocol parsing are unit-testable off-device, like
 * DisplayList.kt.
 *
 * Ownership split: the engine owns the DOM and paints control
 * values into the display list. The shell owns *pending*
 * interaction state between repaints — the focused node, the
 * text being typed (echo), a toggled checkbox — as overrides
 * keyed by nodeId. On every repaint [FormState.reconcile]
 * drops overrides the engine has caught up with (same value)
 * or whose node vanished; the engine's painted value is
 * authoritative from then on. Without a native session the
 * overrides are also the whole behavior (fixture / one-shot
 * pages stay locally interactive, nothing is dispatched).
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
 * Page-session protocol between shell and engine (assumed
 * interface; the Rust session slice reconciles against this).
 *
 * JNI entry points, all `ByteArray -> ByteArray?`, null =
 * refused/absent/nothing-due, never throw across the boundary:
 *   nativeSessionOpen   CBJS1 envelope + f32 viewportCssWidth
 *                       + f32 devicePixelRatio + u8 dark
 *                       (identical input to nativeDisplayList)
 *   nativeSessionClick  u64 sessionId, u32 nodeId,
 *                       f32 cssX, f32 cssY
 *   nativeSessionSetValue
 *                       u64 sessionId, u32 nodeId,
 *                       lp-text value, u8 checked
 *                       (0/1, 255 = not applicable)
 *   nativeSessionTick   u64 sessionId, i64 elapsedMsSinceOpen;
 *                       null = no timer due, no repaint
 *   nativeSessionResize u64 sessionId, f32 viewportCssWidth,
 *                       f32 devicePixelRatio, u8 dark
 *   nativeSessionClose  u64 sessionId; return ignored
 *
 * Every non-null response is CBSS1:
 *   "CBSS1" | u32 version(=1) | u64 sessionId |
 *   i64 nextTimerDelayMs (-1 = no timers pending) |
 *   lp-bytes displayList (CBDL v1/v2; empty = no repaint) |
 *   lp-text navigateUrl (empty = stay; otherwise the shell
 *   navigates through its normal link policy, confirmations
 *   included — the engine cannot widen it)
 * All integers big-endian. Parsing is fail-closed like CBDL.
 */
object SessionProtocol {
    const val MAX_RESPONSE_BYTES = 9 * 1024 * 1024
    const val MAX_NAVIGATE_CHARS = 8_192
    const val MAX_TIMER_DELAY_MS = 3_600_000L
    const val NO_TIMER = -1L

    data class Update(
        val sessionId: Long,
        val nextTimerDelayMs: Long,
        val displayList: DisplayList?,
        val navigateUrl: String?
    )

    fun parse(bytes: ByteArray): Update? {
        if (bytes.size > MAX_RESPONSE_BYTES || bytes.size < 5 + 4 + 8 + 8) {
            return null
        }
        var pos = 0
        fun need(n: Int): Boolean = n >= 0 && pos + n <= bytes.size
        fun u32(): Int? {
            if (!need(4)) return null
            var v = 0
            repeat(4) { v = (v shl 8) or (bytes[pos++].toInt() and 0xff) }
            return v
        }
        fun u64(): Long? {
            if (!need(8)) return null
            var v = 0L
            repeat(8) { v = (v shl 8) or (bytes[pos++].toLong() and 0xff) }
            return v
        }
        fun lpBytes(max: Int): ByteArray? {
            val n = u32() ?: return null
            if (n < 0 || n > max || !need(n)) return null
            val out = bytes.copyOfRange(pos, pos + n)
            pos += n
            return out
        }

        if (String(bytes, 0, 5, Charsets.US_ASCII) != "CBSS1") return null
        pos = 5
        if (u32() != 1) return null
        val sessionId = u64() ?: return null
        if (sessionId == 0L) return null
        val delay = u64() ?: return null
        if (delay != NO_TIMER && delay !in 0..MAX_TIMER_DELAY_MS) return null
        val listBytes = lpBytes(DisplayList.MAX_BYTES) ?: return null
        val navigateBytes = lpBytes(MAX_NAVIGATE_CHARS * 4) ?: return null
        if (pos != bytes.size) return null
        val navigate = navigateBytes.toString(Charsets.UTF_8)
        if (navigate.length > MAX_NAVIGATE_CHARS) return null
        val list = if (listBytes.isEmpty()) {
            null
        } else {
            DisplayList.parse(listBytes) ?: return null
        }
        return Update(
            sessionId, delay, list,
            navigate.ifEmpty { null }
        )
    }

    /** Writer for tests; the engine writes the same bytes. */
    fun encode(
        sessionId: Long,
        nextTimerDelayMs: Long,
        displayListBytes: ByteArray?,
        navigateUrl: String?
    ): ByteArray {
        val bytes = ByteArrayOutputStream()
        val out = DataOutputStream(bytes)
        out.writeBytes("CBSS1")
        out.writeInt(1)
        out.writeLong(sessionId)
        out.writeLong(nextTimerDelayMs)
        val list = displayListBytes ?: ByteArray(0)
        out.writeInt(list.size); out.write(list)
        val nav = (navigateUrl ?: "").toByteArray(Charsets.UTF_8)
        out.writeInt(nav.size); out.write(nav)
        out.flush()
        return bytes.toByteArray()
    }

    fun clickRequest(
        sessionId: Long, nodeId: Int, cssX: Float, cssY: Float
    ): ByteArray = request {
        writeLong(sessionId); writeInt(nodeId)
        writeFloat(cssX); writeFloat(cssY)
    }

    fun setValueRequest(
        sessionId: Long, nodeId: Int, value: String, checked: Boolean?
    ): ByteArray = request {
        writeLong(sessionId); writeInt(nodeId)
        val encoded = value.take(FormState.MAX_INPUT_CHARS)
            .toByteArray(Charsets.UTF_8)
        writeInt(encoded.size); write(encoded)
        writeByte(when (checked) { true -> 1; false -> 0; null -> 255 })
    }

    fun tickRequest(sessionId: Long, elapsedMsSinceOpen: Long): ByteArray =
        request {
            writeLong(sessionId)
            writeLong(elapsedMsSinceOpen.coerceAtLeast(0L))
        }

    fun resizeRequest(
        sessionId: Long, viewportCssWidth: Float,
        devicePixelRatio: Float, dark: Boolean
    ): ByteArray = request {
        writeLong(sessionId)
        writeFloat(viewportCssWidth); writeFloat(devicePixelRatio)
        writeByte(if (dark) 1 else 0)
    }

    fun closeRequest(sessionId: Long): ByteArray =
        request { writeLong(sessionId) }

    private fun request(build: DataOutputStream.() -> Unit): ByteArray {
        val bytes = ByteArrayOutputStream()
        val out = DataOutputStream(bytes)
        out.build()
        out.flush()
        return bytes.toByteArray()
    }
}
