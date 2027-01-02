package com.crabbyfiles.browser

import java.net.URL

/**
 * Engine routing: Crabby's own pure-Rust engine is the default.
 * Servo (MPL-2.0, some C dependencies) is fallback only — used
 * automatically for known JS-heavy sites the own engine cannot
 * render yet, or when the user explicitly toggles it. This is
 * the scoped Browser exception; the rest of the suite stays
 * pure Rust. Never claim Browser pure-Rust while Servo ships.
 */
object EnginePolicy {
    enum class Mode { AUTO, OWN_ONLY, SERVO }
    enum class Engine { OWN, SERVO }

    // Hosts whose pages need custom elements / modules / fetch /
    // MSE beyond the own engine's current JS subset (verified
    // partial on Razr 2027-01-01: YouTube header+error, no videos).
    private val JS_HEAVY_SUFFIXES = listOf(
        "youtube.com", "youtu.be", "google.com", "gmail.com",
        "facebook.com", "instagram.com", "x.com", "twitter.com",
        "reddit.com", "netflix.com", "spotify.com", "twitch.tv",
        "discord.com", "slack.com", "notion.so", "figma.com",
        "github.com", "gitlab.com", "stackoverflow.com",
        "amazon.com", "ebay.com", "linkedin.com", "whatsapp.com",
        "chatgpt.com", "openai.com", "claude.ai", "outlook.com",
        "office.com", "microsoft.com", "apple.com", "paypal.com",
        "booking.com", "airbnb.com", "walmart.com", "target.com"
    )

    fun isJsHeavy(url: String): Boolean {
        val host = try { URL(url).host.lowercase() } catch (_: Exception) { return false }
        return JS_HEAVY_SUFFIXES.any { host == it || host.endsWith(".$it") }
    }

    fun decide(url: String, mode: Mode): Engine = when (mode) {
        Mode.OWN_ONLY -> Engine.OWN
        Mode.SERVO -> Engine.SERVO
        Mode.AUTO -> if (isJsHeavy(url)) Engine.SERVO else Engine.OWN
    }

    /** Direct media file -> OS decoder (MediaCodec), not MSE. */
    fun isDirectMedia(url: String): Boolean {
        val path = try { URL(url).path.lowercase() } catch (_: Exception) { return false }
        return listOf(".mp4", ".webm", ".m4v", ".mov", ".mp3", ".m4a", ".ogg")
            .any { path.endsWith(it) }
    }

    /** YouTube watch/short -> official nocookie embed (MSE in
     * Servo); watch page player refuses non-Chrome MSE/codec. */
    fun youtubeEmbed(url: String): String? {
        val u = try { URL(url) } catch (_: Exception) { return null }
        val host = u.host.lowercase()
        if (!(host == "youtu.be" || host.endsWith("youtube.com"))) return null
        val id = when {
            host == "youtu.be" -> u.path.trim('/').substringBefore('/')
            u.path == "/watch" -> u.query?.split('&')?.firstOrNull { it.startsWith("v=") }?.substring(2)
            u.path.startsWith("/shorts/") -> u.path.removePrefix("/shorts/").substringBefore('/')
            u.path.startsWith("/embed/") -> return url
            else -> null
        } ?: return null
        if (!id.matches(Regex("[A-Za-z0-9_-]{6,20}"))) return null
        return "https://www.youtube-nocookie.com/embed/$id?autoplay=1&playsinline=1"
    }

    fun nextMode(mode: Mode): Mode = when (mode) {
        Mode.AUTO -> Mode.OWN_ONLY
        Mode.OWN_ONLY -> Mode.SERVO
        Mode.SERVO -> Mode.AUTO
    }

    fun label(mode: Mode): String = when (mode) {
        Mode.AUTO -> "Engine: Own (Servo fallback for JS-heavy sites)"
        Mode.OWN_ONLY -> "Engine: Own only (no Servo fallback)"
        Mode.SERVO -> "Engine: Servo fallback for every site"
    }
}
