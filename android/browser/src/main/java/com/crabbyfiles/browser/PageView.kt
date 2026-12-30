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
    private var longPressFired = false
    private val longPressRunnable = Runnable {
        val link = pressedLink
        if (link != null && !dragging) {
            longPressFired = true
            performHapticFeedback(android.view.HapticFeedbackConstants.LONG_PRESS)
            onLinkLongPress?.invoke(link.href)
        }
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
        if (!keepScroll) {
            scrollCssY = 0f
            scroller.forceFinished(true)
        }
        contentDescription = newList?.let {
            "${it.title}. Rendered page, ${it.links.size} links."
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
            }
        }
        while (clipDepth > 0) { canvas.restore(); clipDepth-- }
        canvas.restore()
        drawScrollbar(canvas, dl)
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
                pressedLink = dl.linkAt(event.x / density, event.y / density + scrollCssY)
                if (pressedLink != null) {
                    postDelayed(longPressRunnable,
                        ViewConfiguration.getLongPressTimeout().toLong())
                    invalidate()
                }
            }
            MotionEvent.ACTION_MOVE -> {
                val dy = event.y - lastY
                if (!dragging &&
                    (abs(event.y - downY) > touchSlop || abs(event.x - downX) > touchSlop)
                ) {
                    dragging = true
                    removeCallbacks(longPressRunnable)
                    if (pressedLink != null) { pressedLink = null; invalidate() }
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
                pressedLink = null
                if (!dragging && !longPressFired && link != null &&
                    SystemClock.uptimeMillis() - downAtMs < 1000
                ) {
                    // Re-hit-test at the up point: tap must land
                    // on the same link it pressed.
                    val upLink = dl.linkAt(
                        event.x / density, event.y / density + scrollCssY
                    )
                    invalidate()
                    if (upLink === link) onLinkTap?.invoke(link.href)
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
        recycleTracker()
        super.onDetachedFromWindow()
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
