package com.crabbyfiles.browser

import android.content.Context
import android.graphics.Bitmap
import android.graphics.Canvas
import android.graphics.Paint
import android.graphics.RectF
import android.graphics.Typeface
import android.os.SystemClock
import android.util.LruCache
import android.view.MotionEvent
import android.view.VelocityTracker
import android.view.View
import android.view.ViewConfiguration
import android.widget.OverScroller
import kotlin.math.abs

/**
 * Custom View that paints a [DisplayList] on Canvas and owns
 * touch scrolling (drag + fling via OverScroller), link
 * hit-testing and the pressed-link flash. This is the Android
 * rendering surface: the Rust engine produces the display
 * list, this view paints rects / real-font text runs / decoded
 * images in paint order. No WebView, no AndroidX.
 *
 * Coordinates: ops are CSS px. The view scales by
 * density (= DPR; CSS px * density = device px) and reports
 * viewportCssWidth = widthPx / density to the engine so layout
 * matches what will be painted. Vertical scroll only in v1;
 * horizontal overflow is clipped (engine lays out to the
 * viewport width). Pinch zoom is a known gap.
 */
class PageView(context: Context) : View(context) {

    /** Called on a clean tap (not a scroll) on a link region. */
    var onLinkTap: ((String) -> Unit)? = null
    /** Long-press on a link: shell shows the destination. */
    var onLinkLongPress: ((String) -> Unit)? = null
    /**
     * Clean tap on a form control, with the tap point in CSS
     * px (for click dispatch). The shell decides the effect
     * via FormState; this view only hit-tests and paints
     * pressed/focus/echo state.
     */
    var onControlTap: ((
        control: DisplayOp.ControlRegion, cssX: Float, cssY: Float
    ) -> Unit)? = null
    /** Clean tap on neither link nor control (blur hook). */
    var onBackgroundTap: (() -> Unit)? = null
    /**
     * Clean tap anywhere, document CSS px, offered before
     * local link/control handling. Return true to consume
     * (live page session: engine hit-tests by coordinates,
     * including links/buttons/fields); false falls through
     * to local link/control/background handling (fixture /
     * one-shot pages).
     */
    var onAnyTap: ((cssX: Float, cssY: Float) -> Boolean)? = null
    /**
     * Pending interaction state (focus, typed echo, toggles)
     * painted as overlays over the engine's control paint.
     * Owned by the shell; set once.
     */
    var formState: FormState? = null
    /**
     * Shell supplies bitmaps for ImageUrl ops. Return a cached
     * bitmap synchronously if present; otherwise start an async
     * fetch and call [invalidateImage] when it lands. Null =
     * paint placeholder. Called during onDraw: must not block.
     */
    var imageProvider: ((url: String, cssW: Float, cssH: Float) -> Bitmap?)? = null
    /** Fired when the CSS viewport width changes (rotation,
     *  resize) so the shell can ask the engine to re-layout. */
    var onViewportWidthChanged: ((Float) -> Unit)? = null

    private var list: DisplayList? = null
    private val density: Float get() = resources.displayMetrics.density
    val viewportCssWidth: Float
        get() = if (width > 0) width / density else 0f
    val devicePixelRatio: Float get() = density

    private var scrollCssY = 0f
    private val scroller = OverScroller(context)
    private var velocityTracker: VelocityTracker? = null
    private val touchSlop = ViewConfiguration.get(context).scaledTouchSlop
    private val minFling = ViewConfiguration.get(context).scaledMinimumFlingVelocity
    private val maxFling = ViewConfiguration.get(context).scaledMaximumFlingVelocity

    private var downX = 0f
    private var downY = 0f
    private var lastY = 0f
    private var dragging = false
    private var downAtMs = 0L
    private var pressedLink: DisplayOp.LinkRegion? = null
    private var pressedControl: DisplayOp.ControlRegion? = null
    private var longPressFired = false
    private val longPressRunnable = Runnable {
        val link = pressedLink
        if (link != null && !dragging) {
            longPressFired = true
            performHapticFeedback(android.view.HapticFeedbackConstants.LONG_PRESS)
            onLinkLongPress?.invoke(link.href)
        }
    }

    // Caret blink while a text control is focused. Runs only
    // while focused + attached; focusChanged() (shell) and
    // onDetachedFromWindow stop it.
    private var caretOn = true
    private val caretRunnable = object : Runnable {
        override fun run() {
            if (formState?.focusedNodeId == null) return
            caretOn = !caretOn
            invalidate()
            postDelayed(this, CARET_BLINK_MS)
        }
    }

    init {
        isFocusable = true
        isFocusableInTouchMode = true
    }

    /** Shell changed focus: restart/stop caret blink, repaint. */
    fun focusChanged() {
        removeCallbacks(caretRunnable)
        caretOn = true
        if (formState?.focusedNodeId != null) {
            postDelayed(caretRunnable, CARET_BLINK_MS)
        }
        invalidate()
    }

    /** Scroll so [control] sits in the upper third (keyboard room). */
    fun scrollToControl(control: DisplayOp.ControlRegion) {
        if (height == 0) return
        val viewH = height / density
        scrollCssY = (control.y - viewH * 0.35f)
            .coerceIn(0f, maxScrollCss())
        invalidate()
    }

    // Decoded inline images, keyed by op identity index.
    private val inlineBitmaps = LruCache<Int, Bitmap>(32)

    private val fillPaint = Paint(Paint.ANTI_ALIAS_FLAG)
    private val textPaint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
        isSubpixelText = true
    }
    private val imagePaint = Paint(Paint.ANTI_ALIAS_FLAG or Paint.FILTER_BITMAP_FLAG)
    private val placeholderPaint = Paint(Paint.ANTI_ALIAS_FLAG)
    private val rectF = RectF()

    fun setDisplayList(newList: DisplayList?, keepScroll: Boolean = false) {
        list = newList
        inlineBitmaps.evictAll()
        pressedLink = null
        pressedControl = null
        if (!keepScroll) {
            scrollCssY = 0f
            scroller.forceFinished(true)
        } else {
            scrollCssY = scrollCssY.coerceIn(0f, maxScrollCss())
        }
        contentDescription = newList?.let {
            "${it.title}. Rendered page, ${it.links.size} links, " +
                "${it.controls.size} form controls."
        }
        invalidate()
    }

    fun currentList(): DisplayList? = list

    /** Async image landed: repaint (cheap; v1 repaints whole view). */
    fun invalidateImage() = invalidate()

    private fun maxScrollCss(): Float {
        val docH = list?.docHeightCss ?: 0f
        val viewH = if (height > 0) height / density else 0f
        return maxOf(0f, docH - viewH)
    }

    override fun onSizeChanged(w: Int, h: Int, oldw: Int, oldh: Int) {
        super.onSizeChanged(w, h, oldw, oldh)
        scrollCssY = scrollCssY.coerceIn(0f, maxScrollCss())
        if (w != oldw && w > 0) onViewportWidthChanged?.invoke(w / density)
    }

    // ------------------------------------------------------------ paint

    override fun onDraw(canvas: Canvas) {
        super.onDraw(canvas)
        val dl = list ?: return
        val d = density
        canvas.drawColor(dl.backgroundArgb)
        canvas.save()
        canvas.translate(0f, -scrollCssY * d)
        canvas.scale(d, d)
        // Viewport in CSS px for culling off-screen ops.
        val viewTop = scrollCssY
        val viewBottom = scrollCssY + height / d
        var clipDepth = 0
        for ((index, op) in dl.ops.withIndex()) {
            when (op) {
                is DisplayOp.ClipPush -> {
                    canvas.save(); clipDepth++
                    canvas.clipRect(op.x, op.y, op.x + op.w, op.y + op.h)
                }
                is DisplayOp.ClipPop -> {
                    if (clipDepth > 0) { canvas.restore(); clipDepth-- }
                }
                is DisplayOp.LinkRegion -> {
                    if (op === pressedLink) {
                        fillPaint.color = 0x33EA580C
                        fillPaint.style = Paint.Style.FILL
                        canvas.drawRect(op.x, op.y, op.x + op.w, op.y + op.h, fillPaint)
                    }
                }
                is DisplayOp.Rect -> {
                    if (op.y + op.h < viewTop || op.y > viewBottom) continue
                    rectF.set(op.x, op.y, op.x + op.w, op.y + op.h)
                    if ((op.fillArgb ushr 24) != 0) {
                        fillPaint.color = op.fillArgb
                        fillPaint.style = Paint.Style.FILL
                        canvas.drawRoundRect(rectF, op.radiusCss, op.radiusCss, fillPaint)
                    }
                    if ((op.strokeArgb ushr 24) != 0 && op.strokeWidthCss > 0f) {
                        fillPaint.color = op.strokeArgb
                        fillPaint.style = Paint.Style.STROKE
                        fillPaint.strokeWidth = op.strokeWidthCss
                        canvas.drawRoundRect(rectF, op.radiusCss, op.radiusCss, fillPaint)
                    }
                }
                is DisplayOp.Text -> {
                    if (op.baselineY < viewTop - op.sizeCss ||
                        op.baselineY - op.sizeCss > viewBottom
                    ) continue
                    textPaint.color = op.colorArgb
                    textPaint.textSize = op.sizeCss
                    textPaint.typeface = typefaceFor(op.family, op.weight, op.italic)
                    textPaint.isUnderlineText = op.underline
                    canvas.drawText(op.text, op.x, op.baselineY, textPaint)
                }
                is DisplayOp.ImageUrl ->
                    drawImage(canvas, op.x, op.y, op.w, op.h, op.alt,
                        imageProvider?.invoke(op.url, op.w, op.h), viewTop, viewBottom)
                is DisplayOp.ImageBytes ->
                    drawImage(canvas, op.x, op.y, op.w, op.h, op.alt,
                        inlineBitmap(index, op), viewTop, viewBottom)
                is DisplayOp.ControlRegion -> {
                    // Engine already painted the control; the
                    // region itself only flashes when pressed.
                    if (op === pressedControl && !op.disabled) {
                        fillPaint.color = 0x33EA580C
                        fillPaint.style = Paint.Style.FILL
                        canvas.drawRect(
                            op.x, op.y, op.x + op.w, op.y + op.h, fillPaint
                        )
                    }
                }
            }
        }
        while (clipDepth > 0) { canvas.restore(); clipDepth-- }
        drawControlOverlays(canvas, dl, viewTop, viewBottom)
        canvas.restore()
        drawScrollbar(canvas, dl)
    }

    /**
     * Shell-owned interaction paint over the engine's control
     * paint: typed-text echo + caret for the focused/edited
     * field, chosen option for an edited select, check/dot
     * for a locally toggled checkbox/radio, focus ring.
     * Untouched controls keep the engine's paint exactly.
     */
    private fun drawControlOverlays(
        canvas: Canvas, dl: DisplayList, viewTop: Float, viewBottom: Float
    ) {
        val state = formState ?: return
        val darkPage = luminance(dl.backgroundArgb) < 0.5f
        val ink = if (darkPage) 0xFFFFFFFF.toInt() else 0xFF141414.toInt()
        val muted = if (darkPage) 0xFFAAAAAA.toInt() else 0xFF767676.toInt()
        for (control in dl.controls) {
            if (control.y + control.h < viewTop || control.y > viewBottom) {
                continue
            }
            val focused = state.focusedNodeId == control.nodeId
            when {
                control.isTextLike &&
                    (focused || state.hasValueOverride(control.nodeId)) ->
                    drawTextEcho(canvas, dl, control, state, ink, muted, focused)
                control.kind == ControlKind.SELECT &&
                    state.hasValueOverride(control.nodeId) ->
                    drawTextEcho(canvas, dl, control, state, ink, muted, false)
                (control.kind == ControlKind.CHECKBOX ||
                    control.kind == ControlKind.RADIO) &&
                    state.hasCheckedOverride(control.nodeId) ->
                    drawToggleMark(canvas, dl, control, state, muted)
                else -> Unit
            }
            if (focused) {
                rectF.set(
                    control.x - 1f, control.y - 1f,
                    control.x + control.w + 1f, control.y + control.h + 1f
                )
                fillPaint.color = 0xFFEA580C.toInt()
                fillPaint.style = Paint.Style.STROKE
                fillPaint.strokeWidth = 2f
                canvas.drawRoundRect(rectF, 6f, 6f, fillPaint)
            }
        }
    }

    private fun drawTextEcho(
        canvas: Canvas, dl: DisplayList,
        control: DisplayOp.ControlRegion, state: FormState,
        ink: Int, muted: Int, focused: Boolean
    ) {
        // Cover the engine-painted value/placeholder, keep a
        // border so the field still reads as a field.
        rectF.set(control.x, control.y, control.x + control.w, control.y + control.h)
        fillPaint.color = dl.backgroundArgb
        fillPaint.style = Paint.Style.FILL
        canvas.drawRoundRect(rectF, 6f, 6f, fillPaint)
        fillPaint.color = muted
        fillPaint.style = Paint.Style.STROKE
        fillPaint.strokeWidth = 1f
        canvas.drawRoundRect(rectF, 6f, 6f, fillPaint)

        val text = state.displayText(control)
        val showPlaceholder = text.isEmpty() && control.label.isNotEmpty()
        val shown = if (showPlaceholder) control.label else text
        val size = (control.h * 0.42f).coerceIn(12f, 20f)
        textPaint.textSize = size
        textPaint.typeface = Typeface.SANS_SERIF
        textPaint.isUnderlineText = false
        textPaint.color = if (showPlaceholder) muted else ink
        val padX = 10f
        val baseline = control.y + control.h / 2f + size * 0.35f
        canvas.save()
        canvas.clipRect(rectF)
        // Keep the caret (end of text in v1) visible: shift
        // long values left instead of painting past the field.
        val textWidth = textPaint.measureText(shown)
        val room = control.w - 2 * padX
        val shift = if (!showPlaceholder && textWidth > room) {
            textWidth - room
        } else {
            0f
        }
        canvas.drawText(shown, control.x + padX - shift, baseline, textPaint)
        if (focused && caretOn) {
            val caretX = control.x + padX - shift +
                if (showPlaceholder) 0f else textWidth
            fillPaint.color = ink
            fillPaint.style = Paint.Style.FILL
            canvas.drawRect(
                caretX + 1f, control.y + control.h * 0.22f,
                caretX + 2.5f, control.y + control.h * 0.78f, fillPaint
            )
        }
        canvas.restore()
    }

    private fun drawToggleMark(
        canvas: Canvas, dl: DisplayList,
        control: DisplayOp.ControlRegion, state: FormState, muted: Int
    ) {
        // The hit row may be wider than the painted box; the
        // box is the square at the row's left (engine paint
        // convention in the fixture; repaint replaces this
        // overlay once the engine reflects the toggle).
        val box = minOf(control.h, 24f)
        val boxY = control.y + (control.h - box) / 2f
        val radius = if (control.kind == ControlKind.RADIO) box / 2f else 4f
        rectF.set(control.x, boxY, control.x + box, boxY + box)
        fillPaint.color = dl.backgroundArgb
        fillPaint.style = Paint.Style.FILL
        canvas.drawRoundRect(rectF, radius, radius, fillPaint)
        fillPaint.color = muted
        fillPaint.style = Paint.Style.STROKE
        fillPaint.strokeWidth = 1.5f
        canvas.drawRoundRect(rectF, radius, radius, fillPaint)
        if (state.effectiveChecked(control)) {
            textPaint.color = 0xFFEA580C.toInt()
            textPaint.textSize = box * 0.8f
            textPaint.typeface = Typeface.DEFAULT_BOLD
            textPaint.isUnderlineText = false
            canvas.drawText(
                if (control.kind == ControlKind.RADIO) "●" else "✓",
                control.x + box * 0.16f, boxY + box * 0.82f, textPaint
            )
        }
    }

    private fun luminance(argb: Int): Float {
        val r = (argb shr 16) and 0xff
        val g = (argb shr 8) and 0xff
        val b = argb and 0xff
        return (0.299f * r + 0.587f * g + 0.114f * b) / 255f
    }

    private fun drawImage(
        canvas: Canvas, x: Float, y: Float, w: Float, h: Float,
        alt: String, bitmap: Bitmap?, viewTop: Float, viewBottom: Float
    ) {
        if (y + h < viewTop || y > viewBottom || w <= 0f || h <= 0f) return
        rectF.set(x, y, x + w, y + h)
        if (bitmap != null && !bitmap.isRecycled) {
            canvas.drawBitmap(bitmap, null, rectF, imagePaint)
        } else {
            placeholderPaint.color = 0xFFE8E8E8.toInt()
            placeholderPaint.style = Paint.Style.FILL
            canvas.drawRect(rectF, placeholderPaint)
            placeholderPaint.color = 0xFF9A9A9A.toInt()
            placeholderPaint.style = Paint.Style.STROKE
            placeholderPaint.strokeWidth = 1f
            canvas.drawRect(rectF, placeholderPaint)
            if (alt.isNotEmpty()) {
                textPaint.color = 0xFF666666.toInt()
                textPaint.textSize = 13f
                textPaint.typeface = Typeface.SANS_SERIF
                textPaint.isUnderlineText = false
                canvas.save()
                canvas.clipRect(rectF)
                canvas.drawText(alt, x + 10f, y + 22f, textPaint)
                canvas.restore()
            }
        }
    }

    private fun drawScrollbar(canvas: Canvas, dl: DisplayList) {
        val maxScroll = maxScrollCss()
        if (maxScroll <= 0f || height == 0) return
        val viewH = height.toFloat()
        val docPx = dl.docHeightCss * density
        val thumbH = (viewH * viewH / docPx).coerceAtLeast(24f * density)
        val thumbY = (viewH - thumbH) * (scrollCssY / maxScroll)
        fillPaint.color = 0x55000000
        fillPaint.style = Paint.Style.FILL
        val wPx = 3f * density
        canvas.drawRoundRect(
            width - wPx - 2f * density, thumbY,
            width - 2f * density, thumbY + thumbH,
            wPx / 2, wPx / 2, fillPaint
        )
    }

    private fun typefaceFor(family: Int, weight: Int, italic: Boolean): Typeface {
        val base = when (family) {
            DisplayList.FAMILY_SERIF -> Typeface.SERIF
            DisplayList.FAMILY_MONO -> Typeface.MONOSPACE
            else -> Typeface.SANS_SERIF
        }
        val style = when {
            weight >= 600 && italic -> Typeface.BOLD_ITALIC
            weight >= 600 -> Typeface.BOLD
            italic -> Typeface.ITALIC
            else -> Typeface.NORMAL
        }
        // API 28+ exact weight; minSdk is 26, so guard.
        return if (android.os.Build.VERSION.SDK_INT >= 28) {
            Typeface.create(base, weight, italic)
        } else {
            Typeface.create(base, style)
        }
    }

    private fun inlineBitmap(index: Int, op: DisplayOp.ImageBytes): Bitmap? {
        inlineBitmaps.get(index)?.let { return it }
        val bmp = ImageDecode.decodeBounded(op.bytes, op.w, op.h, density)
            ?: return null
        inlineBitmaps.put(index, bmp)
        return bmp
    }

    // ------------------------------------------------------------ touch

    override fun onTouchEvent(event: MotionEvent): Boolean {
        val dl = list ?: return super.onTouchEvent(event)
        if (velocityTracker == null) velocityTracker = VelocityTracker.obtain()
        velocityTracker?.addMovement(event)
        when (event.actionMasked) {
            MotionEvent.ACTION_DOWN -> {
                scroller.forceFinished(true)
                parent?.requestDisallowInterceptTouchEvent(true)
                downX = event.x; downY = event.y; lastY = event.y
                dragging = false; longPressFired = false
                downAtMs = SystemClock.uptimeMillis()
                pressedLink = null
                pressedControl = null
                when (val hit = dl.hitAt(
                    event.x / density, event.y / density + scrollCssY
                )) {
                    is HitTarget.Link -> {
                        pressedLink = hit.region
                        postDelayed(longPressRunnable,
                            ViewConfiguration.getLongPressTimeout().toLong())
                        invalidate()
                    }
                    is HitTarget.Control -> {
                        pressedControl = hit.region
                        if (!hit.region.disabled) invalidate()
                    }
                    null -> Unit
                }
            }
            MotionEvent.ACTION_MOVE -> {
                val dy = event.y - lastY
                if (!dragging &&
                    (abs(event.y - downY) > touchSlop || abs(event.x - downX) > touchSlop)
                ) {
                    dragging = true
                    removeCallbacks(longPressRunnable)
                    if (pressedLink != null || pressedControl != null) {
                        pressedLink = null
                        pressedControl = null
                        invalidate()
                    }
                }
                if (dragging) {
                    lastY = event.y
                    scrollCssY = (scrollCssY - dy / density)
                        .coerceIn(0f, maxScrollCss())
                    invalidate()
                }
            }
            MotionEvent.ACTION_UP -> {
                removeCallbacks(longPressRunnable)
                val link = pressedLink
                val control = pressedControl
                pressedLink = null
                pressedControl = null
                if (!dragging && !longPressFired &&
                    SystemClock.uptimeMillis() - downAtMs < 1000
                ) {
                    // Re-hit-test at the up point: tap must land
                    // on the same region it pressed.
                    val cssX = event.x / density
                    val cssY = event.y / density + scrollCssY
                    val upHit = dl.hitAt(cssX, cssY)
                    invalidate()
                    when {
                        onAnyTap?.invoke(cssX, cssY) == true -> Unit
                        link != null &&
                            (upHit as? HitTarget.Link)?.region === link ->
                            onLinkTap?.invoke(link.href)
                        control != null &&
                            (upHit as? HitTarget.Control)?.region === control ->
                            onControlTap?.invoke(control, cssX, cssY)
                        link == null && control == null && upHit == null ->
                            onBackgroundTap?.invoke()
                        else -> Unit
                    }
                } else if (dragging) {
                    velocityTracker?.computeCurrentVelocity(1000, maxFling.toFloat())
                    val vy = velocityTracker?.yVelocity ?: 0f
                    if (abs(vy) > minFling) {
                        // Fling in device px, converted back in computeScroll.
                        scroller.fling(
                            0, (scrollCssY * density).toInt(),
                            0, (-vy).toInt(),
                            0, 0, 0, (maxScrollCss() * density).toInt()
                        )
                        postInvalidateOnAnimation()
                    }
                    invalidate()
                } else {
                    invalidate()
                }
                recycleTracker()
            }
            MotionEvent.ACTION_CANCEL -> {
                removeCallbacks(longPressRunnable)
                pressedLink = null
                pressedControl = null
                dragging = false
                recycleTracker()
                invalidate()
            }
        }
        return true
    }

    private fun recycleTracker() {
        velocityTracker?.recycle()
        velocityTracker = null
    }

    override fun computeScroll() {
        if (scroller.computeScrollOffset()) {
            scrollCssY = (scroller.currY / density).coerceIn(0f, maxScrollCss())
            postInvalidateOnAnimation()
        }
    }

    override fun onDetachedFromWindow() {
        removeCallbacks(longPressRunnable)
        removeCallbacks(caretRunnable)
        recycleTracker()
        super.onDetachedFromWindow()
    }

    companion object {
        private const val CARET_BLINK_MS = 530L
    }
}

/** Bounded bitmap decode shared by inline and fetched images:
 *  refuse absurd dimensions, sample down toward the painted
 *  size, never allocate a full-res hostile image. */
object ImageDecode {
    const val MAX_DIMENSION_PX = 8192
    const val MAX_PIXELS = 16 * 1024 * 1024

    fun decodeBounded(
        bytes: ByteArray, cssW: Float, cssH: Float, density: Float
    ): Bitmap? {
        if (bytes.isEmpty()) return null
        val bounds = android.graphics.BitmapFactory.Options().apply {
            inJustDecodeBounds = true
        }
        android.graphics.BitmapFactory.decodeByteArray(bytes, 0, bytes.size, bounds)
        val w = bounds.outWidth; val h = bounds.outHeight
        if (w <= 0 || h <= 0 || w > MAX_DIMENSION_PX || h > MAX_DIMENSION_PX ||
            w.toLong() * h.toLong() > MAX_PIXELS
        ) return null
        val targetW = maxOf(1, (cssW * density).toInt())
        val targetH = maxOf(1, (cssH * density).toInt())
        var sample = 1
        while (w / (sample * 2) >= targetW && h / (sample * 2) >= targetH) {
            sample *= 2
        }
        val opts = android.graphics.BitmapFactory.Options().apply {
            inSampleSize = sample
        }
        return try {
            android.graphics.BitmapFactory.decodeByteArray(bytes, 0, bytes.size, opts)
        } catch (_: OutOfMemoryError) {
            null
        } catch (_: Exception) {
            null
        }
    }
}
