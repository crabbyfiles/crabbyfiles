package com.crabbyfiles.browser

import android.graphics.Bitmap
import android.util.LruCache
import java.util.concurrent.Executors

/**
 * Image fetch/decode/cache for rendered mode.
 *
 * Policy (same shell policy as page/script fetch, enforced by
 * the [fetch] callback MainActivity supplies, which is the
 * existing fetchBytes: http/https allowlist on every hop,
 * public->private redirect blocked, https->http downgrade
 * blocked, byte cap, deadline):
 *  - private/LAN image targets only when the page itself is
 *    private/local (allowPrivate flag decided by the shell);
 *  - cleartext http images on an https page are refused here
 *    (mixed content) before any fetch;
 *  - per-image 2 MiB cap, 64 images per page, decode bounded
 *    by ImageDecode (dimension/pixel caps, sampled);
 *  - memory LruCache keyed by URL, ~1/8 of heap, byte-sized.
 *    No disk cache in v1 (privacy: nothing persists).
 *  - a generation counter drops completions for pages the
 *    user already left.
 */
class PageImages(
    private val fetch: (url: String, allowPrivate: Boolean) -> ByteArray?,
    private val onLoaded: () -> Unit
) {
    private val cache = object : LruCache<String, Bitmap>(cacheBytes()) {
        override fun sizeOf(key: String, value: Bitmap): Int = value.byteCount
    }
    private val inFlight = mutableSetOf<String>()
    private val failed = mutableSetOf<String>()
    @Volatile private var generation = 0
    private var pageIsHttps = true
    private var pageAllowPrivate = false
    private var fetchedThisPage = 0
    private val pool = Executors.newFixedThreadPool(3) { r ->
        Thread(r, "crabby-image").apply { isDaemon = true }
    }

    /** Call on every navigation / mode switch. */
    fun beginPage(finalUrl: String, allowPrivate: Boolean) {
        generation++
        pageIsHttps = finalUrl.startsWith("https://", ignoreCase = true)
        pageAllowPrivate = allowPrivate
        fetchedThisPage = 0
        synchronized(inFlight) { inFlight.clear(); failed.clear() }
    }

    /**
     * Synchronous cache lookup for onDraw; starts an async
     * fetch on a miss. Never blocks, never throws.
     */
    fun bitmapFor(url: String, cssW: Float, cssH: Float, density: Float): Bitmap? {
        cache.get(url)?.let { return it }
        // Mixed content: https page, http image -> placeholder.
        if (pageIsHttps && url.startsWith("http://", ignoreCase = true)) return null
        if (!url.startsWith("https://", ignoreCase = true) &&
            !url.startsWith("http://", ignoreCase = true)
        ) return null
        val gen = generation
        val allowPrivate = pageAllowPrivate
        synchronized(inFlight) {
            if (url in inFlight || url in failed) return null
            if (fetchedThisPage >= MAX_IMAGES_PER_PAGE) return null
            fetchedThisPage++
            inFlight.add(url)
        }
        pool.execute {
            val bmp = try {
                fetch(url, allowPrivate)?.let {
                    ImageDecode.decodeBounded(it, cssW, cssH, density)
                }
            } catch (_: Throwable) {
                null
            }
            synchronized(inFlight) { inFlight.remove(url) }
            if (bmp != null) {
                cache.put(url, bmp)
                if (gen == generation) onLoaded()
            } else {
                synchronized(inFlight) { failed.add(url) }
            }
        }
        return null
    }

    fun shutdown() {
        generation++
        pool.shutdownNow()
    }

    companion object {
        const val MAX_IMAGE_BYTES = 2 * 1024 * 1024
        const val MAX_IMAGES_PER_PAGE = 64
        private fun cacheBytes(): Int {
            val heap = Runtime.getRuntime().maxMemory()
            return (heap / 8).coerceIn(4L * 1024 * 1024, 32L * 1024 * 1024).toInt()
        }
    }
}
