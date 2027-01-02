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
        "discord.com", "slack.com", "notion.so", "figma.com"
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
