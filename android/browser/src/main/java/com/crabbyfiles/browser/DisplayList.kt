package com.crabbyfiles.browser

import java.io.ByteArrayOutputStream
import java.io.DataOutputStream

/**
 * Display-list protocol v1 ("CBDL1") between the Rust engine
 * and the Android shell. Full spec: android/browser/DISPLAY_LIST.md.
 *
 * The engine lays the page out in CSS pixels for the viewport
 * width the shell reports and returns a flat, paint-ordered
 * list of ops. The shell paints it on a Canvas (PageView),
 * scaled by the device density (DPR). No WebView anywhere.
 *
 * Wire format: all integers big-endian, floats IEEE-754 f32.
 *   header: "CBDL1" | u32 version(=1) | f32 docWidthCss |
 *           f32 docHeightCss | u32 backgroundArgb |
 *           u32 opCount | lp-string title | lp-string finalUrl
 *   op:     u8 tag, then tag fields (see tags below)
 *   lp-string / lp-bytes: u32 length + raw bytes (UTF-8 text)
 *
 * Parsing is fail-closed: any truncation, unknown tag, cap
 * breach, non-finite or out-of-range coordinate rejects the
 * whole list (null) and the shell falls back to reader mode.
 * A hostile page must never make the shell allocate or paint
 * unbounded work.
 */
sealed class DisplayOp {
    /** Filled and/or stroked rounded rect. Colors are ARGB;
     *  alpha 0 means "do not paint that part". */
    data class Rect(
        val x: Float, val y: Float, val w: Float, val h: Float,
        val radiusCss: Float, val fillArgb: Int,
        val strokeArgb: Int, val strokeWidthCss: Float
    ) : DisplayOp()

    /**
     * One shaped-by-engine text run on a single line.
     * [x]/[baselineY] are CSS px; the engine owns line breaking
     * and run positioning, the shell paints with a real platform
     * font (family/weight/italic below) at [sizeCss] * density.
     * [linkIndex] >= 0 ties the run to a [LinkRegion] for the
     * pressed-state highlight; -1 = plain text.
     */
    data class Text(
        val x: Float, val baselineY: Float, val sizeCss: Float,
        val colorArgb: Int, val family: Int, val weight: Int,
        val italic: Boolean, val underline: Boolean,
        val linkIndex: Int, val text: String
    ) : DisplayOp()

    /** Image the shell must fetch (under the shell's redirect /
     *  LAN / cleartext policy) then decode. [alt] paints as a
     *  placeholder label until/unless the bitmap arrives. */
    data class ImageUrl(
        val x: Float, val y: Float, val w: Float, val h: Float,
        val url: String, val alt: String
    ) : DisplayOp()

    /** Image bytes inline in the list (data: URIs the engine
     *  already decoded from the document). Shell decodes with
     *  BitmapFactory under pixel caps. */
    class ImageBytes(
        val x: Float, val y: Float, val w: Float, val h: Float,
        val bytes: ByteArray, val alt: String
    ) : DisplayOp()

    /** Hit region only, never painted (except pressed flash).
     *  Later regions are on top of earlier ones. */
    data class LinkRegion(
        val x: Float, val y: Float, val w: Float, val h: Float,
        val href: String
    ) : DisplayOp()

    data class ClipPush(
        val x: Float, val y: Float, val w: Float, val h: Float
    ) : DisplayOp()

    object ClipPop : DisplayOp()
}

class DisplayList(
    val docWidthCss: Float,
    val docHeightCss: Float,
    val backgroundArgb: Int,
    val title: String,
    val finalUrl: String,
    val ops: List<DisplayOp>
) {
    val links: List<DisplayOp.LinkRegion> =
        ops.filterIsInstance<DisplayOp.LinkRegion>()

    /** Topmost link containing CSS point, or null. */
    fun linkAt(cssX: Float, cssY: Float): DisplayOp.LinkRegion? {
        for (i in ops.indices.reversed()) {
            val op = ops[i]
            if (op is DisplayOp.LinkRegion &&
                cssX >= op.x && cssX < op.x + op.w &&
                cssY >= op.y && cssY < op.y + op.h
            ) return op
        }
        return null
    }

    companion object {
        const val FAMILY_SANS = 0
        const val FAMILY_SERIF = 1
        const val FAMILY_MONO = 2

        // Caps: refuse hostile/buggy lists by name (null), never clamp.
        const val MAX_BYTES = 8 * 1024 * 1024
        const val MAX_OPS = 20_000
        const val MAX_LINKS = 2_000
        const val MAX_TEXT_CHARS = 4_096
        const val MAX_INLINE_IMAGE_BYTES = 2 * 1024 * 1024
        const val MAX_TOTAL_INLINE_IMAGE_BYTES = 8 * 1024 * 1024
        const val MAX_DOC_CSS = 200_000f
        const val MAX_COORD_CSS = 1_000_000f
        const val MAX_CLIP_DEPTH = 32

        fun parse(bytes: ByteArray): DisplayList? {
            if (bytes.size > MAX_BYTES || bytes.size < 5) return null
            val r = Reader(bytes)
            return try {
                if (r.magic() != "CBDL1") return null
                if (r.u32() != 1) return null
                val docW = r.coord()
                val docH = r.coord()
                if (docW <= 0f || docH < 0f ||
                    docW > MAX_DOC_CSS || docH > MAX_DOC_CSS
                ) return null
                val bg = r.u32()
                val opCount = r.u32()
                if (opCount < 0 || opCount > MAX_OPS) return null
                val title = r.text(1024) ?: return null
                val finalUrl = r.text(8192) ?: return null
                val ops = ArrayList<DisplayOp>(opCount)
                var links = 0
                var inlineTotal = 0
                var clipDepth = 0
                repeat(opCount) {
                    when (val tag = r.u8()) {
                        1 -> ops.add(
                            DisplayOp.Rect(
                                r.coord(), r.coord(), r.size(), r.size(),
                                r.size(), r.u32(), r.u32(), r.size()
                            )
                        )
                        2 -> {
                            val x = r.coord(); val y = r.coord()
                            val size = r.size()
                            if (size <= 0f || size > 512f) return null
                            val color = r.u32()
                            val family = r.u8()
                            if (family !in 0..2) return null
                            val weight = r.u16()
                            if (weight !in 100..900) return null
                            val flags = r.u8()
                            val linkIndex = r.u32()
                            val text = r.text(MAX_TEXT_CHARS * 4)
                                ?: return null
                            if (text.length > MAX_TEXT_CHARS) return null
                            ops.add(
                                DisplayOp.Text(
                                    x, y, size, color, family, weight,
                                    flags and 1 != 0, flags and 2 != 0,
                                    linkIndex, text
                                )
                            )
                        }
                        3 -> {
                            val x = r.coord(); val y = r.coord()
                            val w = r.size(); val h = r.size()
                            val url = r.text(8192) ?: return null
                            val alt = r.text(1024) ?: return null
                            if (!(url.startsWith("https://") ||
                                    url.startsWith("http://"))
                            ) return null
                            ops.add(DisplayOp.ImageUrl(x, y, w, h, url, alt))
                        }
                        4 -> {
                            val x = r.coord(); val y = r.coord()
                            val w = r.size(); val h = r.size()
                            val data = r.bytes(MAX_INLINE_IMAGE_BYTES)
                                ?: return null
                            inlineTotal += data.size
                            if (inlineTotal > MAX_TOTAL_INLINE_IMAGE_BYTES) {
                                return null
                            }
                            val alt = r.text(1024) ?: return null
                            ops.add(DisplayOp.ImageBytes(x, y, w, h, data, alt))
                        }
                        5 -> {
                            if (++links > MAX_LINKS) return null
                            val x = r.coord(); val y = r.coord()
                            val w = r.size(); val h = r.size()
                            val href = r.text(8192) ?: return null
                            if (href.isEmpty()) return null
                            ops.add(DisplayOp.LinkRegion(x, y, w, h, href))
                        }
                        6 -> {
                            if (++clipDepth > MAX_CLIP_DEPTH) return null
                            ops.add(
                                DisplayOp.ClipPush(
                                    r.coord(), r.coord(), r.size(), r.size()
                                )
                            )
                        }
                        7 -> {
                            if (--clipDepth < 0) return null
                            ops.add(DisplayOp.ClipPop)
                        }
                        else -> return null // unknown tag: fail closed
                    }
                }
                if (clipDepth != 0 || !r.atEnd()) return null
                DisplayList(docW, docH, bg, title, finalUrl, ops)
            } catch (_: IndexOutOfBoundsException) {
                null
            } catch (_: IllegalArgumentException) {
                null
            }
        }

        private class Reader(private val b: ByteArray) {
            private var pos = 0
            fun atEnd() = pos == b.size
            private fun need(n: Int) {
                if (n < 0 || pos + n > b.size) throw IndexOutOfBoundsException()
            }
            fun magic(): String {
                need(5); val s = String(b, pos, 5, Charsets.US_ASCII)
                pos += 5; return s
            }
            fun u8(): Int { need(1); return b[pos++].toInt() and 0xff }
            fun u16(): Int = (u8() shl 8) or u8()
            fun u32(): Int {
                need(4)
                var v = 0
                repeat(4) { v = (v shl 8) or (b[pos++].toInt() and 0xff) }
                return v
            }
            fun f32(): Float = Float.fromBits(u32())
            fun coord(): Float {
                val v = f32()
                if (!v.isFinite() || v < -MAX_COORD_CSS || v > MAX_COORD_CSS) {
                    throw IllegalArgumentException("coord")
                }
                return v
            }
            fun size(): Float {
                val v = f32()
                if (!v.isFinite() || v < 0f || v > MAX_COORD_CSS) {
                    throw IllegalArgumentException("size")
                }
                return v
            }
            fun bytes(max: Int): ByteArray? {
                val n = u32()
                if (n < 0 || n > max) return null
                need(n)
                val out = b.copyOfRange(pos, pos + n); pos += n
                return out
            }
            fun text(maxBytes: Int): String? =
                bytes(maxBytes)?.toString(Charsets.UTF_8)
        }
    }
}

/**
 * Writer used by the fixture (and by tests). The Rust engine
 * writes the same bytes; this exists so the shell can prove
 * paint/scroll/tap without the engine, and so the wire format
 * has an executable reference on the shell side.
 */
class DisplayListBuilder(
    private val docWidthCss: Float,
    private val docHeightCss: Float,
    private val backgroundArgb: Int,
    private val title: String,
    private val finalUrl: String
) {
    private val ops = ByteArrayOutputStream()
    private val out = DataOutputStream(ops)
    private var opCount = 0

    private fun lp(data: ByteArray) { out.writeInt(data.size); out.write(data) }
    private fun lpText(s: String) = lp(s.toByteArray(Charsets.UTF_8))

    fun rect(
        x: Float, y: Float, w: Float, h: Float, radius: Float,
        fill: Int, stroke: Int = 0, strokeWidth: Float = 0f
    ): DisplayListBuilder {
        out.writeByte(1)
        listOf(x, y, w, h, radius).forEach { out.writeFloat(it) }
        out.writeInt(fill); out.writeInt(stroke); out.writeFloat(strokeWidth)
        opCount++; return this
    }

    fun text(
        x: Float, baselineY: Float, size: Float, color: Int,
        family: Int, weight: Int, italic: Boolean, underline: Boolean,
        linkIndex: Int, text: String
    ): DisplayListBuilder {
        out.writeByte(2)
        out.writeFloat(x); out.writeFloat(baselineY); out.writeFloat(size)
        out.writeInt(color); out.writeByte(family); out.writeShort(weight)
        out.writeByte((if (italic) 1 else 0) or (if (underline) 2 else 0))
        out.writeInt(linkIndex); lpText(text)
        opCount++; return this
    }

    fun imageUrl(
        x: Float, y: Float, w: Float, h: Float, url: String, alt: String
    ): DisplayListBuilder {
        out.writeByte(3)
        listOf(x, y, w, h).forEach { out.writeFloat(it) }
        lpText(url); lpText(alt); opCount++; return this
    }

    fun imageBytes(
        x: Float, y: Float, w: Float, h: Float, bytes: ByteArray, alt: String
    ): DisplayListBuilder {
        out.writeByte(4)
        listOf(x, y, w, h).forEach { out.writeFloat(it) }
        lp(bytes); lpText(alt); opCount++; return this
    }

    fun link(
        x: Float, y: Float, w: Float, h: Float, href: String
    ): DisplayListBuilder {
        out.writeByte(5)
        listOf(x, y, w, h).forEach { out.writeFloat(it) }
        lpText(href); opCount++; return this
    }

    fun clipPush(x: Float, y: Float, w: Float, h: Float): DisplayListBuilder {
        out.writeByte(6)
        listOf(x, y, w, h).forEach { out.writeFloat(it) }
        opCount++; return this
    }

    fun clipPop(): DisplayListBuilder {
        out.writeByte(7); opCount++; return this
    }

    fun build(): ByteArray {
        out.flush()
        val head = ByteArrayOutputStream()
        val h = DataOutputStream(head)
        h.writeBytes("CBDL1"); h.writeInt(1)
        h.writeFloat(docWidthCss); h.writeFloat(docHeightCss)
        h.writeInt(backgroundArgb); h.writeInt(opCount)
        val t = title.toByteArray(Charsets.UTF_8)
        h.writeInt(t.size); h.write(t)
        val u = finalUrl.toByteArray(Charsets.UTF_8)
        h.writeInt(u.size); h.write(u)
        h.flush()
        return head.toByteArray() + ops.toByteArray()
    }
}

/**
 * Fixture display list: proves paint (rects, real-font text
 * runs, inline + URL images, clip), scroll/fling and link
 * hit-testing with no engine involvement. Laid out for the
 * given viewport CSS width, like the engine would. Reached
 * from the menu ("Rendering demo") and labelled as a fixture
 * in-app; it is never presented as a fetched page.
 */
object DisplayListFixture {
    fun build(viewportCssWidth: Float, dark: Boolean): ByteArray {
        val w = viewportCssWidth.coerceIn(240f, 1200f)
        val m = 20f // margin
        val ink = if (dark) 0xFFFFFFFF.toInt() else 0xFF141414.toInt()
        val muted = if (dark) 0xFFAAAAAA.toInt() else 0xFF646464.toInt()
        val accent = 0xFFEA580C.toInt()
        val card = if (dark) 0xFF1C1C1C.toInt() else 0xFFF2F2F2.toInt()
        val bg = if (dark) 0xFF000000.toInt() else 0xFFFFFFFF.toInt()
        val b = DisplayListBuilder(w, 0f, bg, "Rendering demo (fixture)", "about:fixture")
        var y = 24f
        fun line(
            text: String, size: Float, color: Int = ink,
            family: Int = DisplayList.FAMILY_SANS, weight: Int = 400,
            italic: Boolean = false, gap: Float = 10f, x: Float = m
        ) {
            y += size
            b.text(x, y, size, color, family, weight, italic, false, -1, text)
            y += gap
        }
        line("Crabby rendering surface", 28f, weight = 700, gap = 6f)
        line("Display list painted on Canvas — no WebView.", 15f, muted, gap = 18f)
        // Card with clipped accent bar.
        b.clipPush(m, y, w - 2 * m, 92f)
        b.rect(m, y, w - 2 * m, 92f, 14f, card)
        b.rect(m, y, 6f, 92f, 0f, accent)
        b.clipPop()
        y += 30f
        b.text(m + 18f, y, 17f, ink, DisplayList.FAMILY_SERIF, 700, false, false, -1,
            "Serif bold run inside a card")
        y += 26f
        b.text(m + 18f, y, 14f, muted, DisplayList.FAMILY_MONO, 400, false, false, -1,
            "mono 0123456789  rect+clip+text")
        y += 52f
        line("Body text in the platform sans, real font,", 16f, gap = 4f)
        line("engine-positioned runs, shell-painted glyphs.", 16f, gap = 4f)
        line("Italic run for style coverage.", 16f, italic = true, gap = 18f)
        // Inline image: 1x1 PNG scaled up (decode path proof).
        val png1x1 = java.util.Base64.getDecoder().decode(
            "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mP8z8DwHwAFAAH/q842iQAAAABJRU5ErkJggg=="
        )
        b.imageBytes(m, y, w - 2 * m, 90f, png1x1, "inline 1x1 PNG, scaled")
        y += 90f + 8f
        line("Above: inline image bytes. Below: URL image", 13f, muted, gap = 2f)
        line("(fetched under shell policy, placeholder until loaded).", 13f, muted, gap = 14f)
        b.imageUrl(m, y, w - 2 * m, 110f,
            "https://example.com/crabby-fixture.png", "URL image placeholder")
        y += 110f + 22f
        // Links: region + underlined run, index-linked.
        val links = listOf(
            "Example Domain" to "https://example.com/",
            "CrabbyFiles" to "https://crabbyfiles.com/",
            "Wikipedia" to "https://en.wikipedia.org/"
        )
        links.forEachIndexed { i, (label, href) ->
            b.link(m, y - 4f, w - 2 * m, 44f, href)
            b.text(m, y + 24f, 18f, accent, DisplayList.FAMILY_SANS, 600,
                false, true, i, label)
            y += 48f
        }
        y += 10f
        repeat(14) { i ->
            line("Scroll filler paragraph ${i + 1} — fling me.", 16f, gap = 26f)
        }
        line("End of fixture.", 15f, muted)
        // Rebuild with real height: builder took 0 above, so
        // patch docHeight (offset: 5 magic + 4 version + 4 width).
        val bytes = b.build()
        val hBits = java.lang.Float.floatToIntBits(y + 24f)
        bytes[13] = (hBits ushr 24).toByte()
        bytes[14] = (hBits ushr 16).toByte()
        bytes[15] = (hBits ushr 8).toByte()
        bytes[16] = hBits.toByte()
        return bytes
    }
}
