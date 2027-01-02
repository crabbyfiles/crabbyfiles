package com.crabbyfiles.browser

import android.app.Activity
import android.app.AlertDialog
import android.app.DownloadManager
import android.content.Context
import android.os.Environment
import android.content.Intent
import android.content.res.Configuration
import android.graphics.Color
import android.graphics.Typeface
import android.graphics.drawable.GradientDrawable
import android.net.Uri
import android.os.Build
import android.os.Bundle
import android.os.Handler
import android.util.Log
import android.util.LruCache
import android.os.Looper
import android.text.Editable
import android.text.InputType
import android.text.TextWatcher
import android.view.Gravity
import android.view.KeyEvent
import android.view.View
import android.view.inputmethod.EditorInfo
import android.view.inputmethod.InputMethodManager
import android.widget.EditText
import android.widget.FrameLayout
import android.widget.LinearLayout
import android.widget.ProgressBar
import android.widget.ScrollView
import android.widget.TextView
import android.widget.Toast
import java.net.HttpURLConnection
import java.net.InetAddress
import java.net.URL
import java.io.ByteArrayOutputStream
import java.util.concurrent.Callable
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.Executors
import kotlin.concurrent.thread

/**
 * Crabby Browser for Android — first shell.
 *
 * Native Android feel (framework Material theme, Material You
 * dynamic color on Android 12+, regular black dark surfaces),
 * own pure-Rust engine underneath (JNI reader extraction).
 * Rendered mode paints an engine display list on Canvas
 * (PageView, DISPLAY_LIST.md) with reader view as fallback
 * and menu toggle. With a live page session every tap is
 * sent to the engine by document coordinates and it
 * hit-tests/dispatches (click, focus, checkbox/radio
 * toggle, link default unless preventDefault-ed); text
 * focus from the CBSS1 header opens the keyboard, typing
 * syncs via debounced set-input and the repaint paints the
 * value, and a timer loop ticks due timers while the page
 * is visible. Without a session the shell falls back to
 * one-shot rendering, then reader; the local fixture keeps
 * its v2 control-region interactivity. See SessionProtocol.
 * A bounded slice of Crabby's own JavaScript runs before
 * extraction (inline + shell-fetched external classic scripts;
 * no script network/storage/cookies/navigation, no modules).
 * No WebView, no telemetry, no account.
 */
class MainActivity : Activity() {

    private data class Tab(var url: String, var title: String = "New tab")

    private val tabs = mutableListOf(Tab(HOME))
    private var current = 0

    // Incremented on every navigation/tab switch/home; a fetch
    // completion whose generation is stale is dropped, so a slow
    // page can never overwrite a newer one or pollute history.
    @Volatile private var loadGeneration = 0
    private val backStack = mutableListOf<String>()
    private val forwardStack = mutableListOf<String>()

    private lateinit var omnibox: EditText
    private lateinit var content: LinearLayout
    private lateinit var scroll: ScrollView
    private lateinit var progress: ProgressBar
    private lateinit var tabButton: TextView
    private lateinit var pageView: PageView
    private lateinit var pageImages: PageImages

    // Rendered mode is preferred when the engine returns a
    // display list; reader mode is the fallback and a menu
    // toggle. Until the engine ships layout, real pages fall
    // back to reader and only the labelled fixture renders.
    private var preferRendered: Boolean
        get() = prefs().getBoolean(KEY_RENDERED, true)
        set(v) = prefs().edit().putBoolean(KEY_RENDERED, v).apply()
    // Own engine default; Servo fallback only (JS-heavy AUTO
    // or explicit toggle). Scoped Browser exception.
    private var engineMode: EnginePolicy.Mode
        get() = try {
            EnginePolicy.Mode.valueOf(
                prefs().getString(KEY_ENGINE_MODE, "AUTO") ?: "AUTO")
        } catch (_: Exception) { EnginePolicy.Mode.AUTO }
        set(v) = prefs().edit().putString(KEY_ENGINE_MODE, v.name).apply()
    private var lastViewportCss = 0f
    private var showingFixture = false

    // Rendered-page interactivity. formState holds pending
    // focus/echo/toggles; session is the live engine page
    // session when the native slice is present (null = one-
    // shot rendering, controls stay locally interactive but
    // nothing dispatches). All session calls run on one
    // background thread, in submission order, so a debounced
    // set-input always lands before a following click.
    private val formState = FormState()
    private var session: NativeEngine.PageSession? = null
    // Focused text control in the live session, from CBSS1
    // focus_path/focus_kind. Null = no session text focus;
    // the hidden editor then belongs to the fixture path.
    private var sessionFocusPath: String? = null
    // Last engine-reported timer delay; -1 = no timers, the
    // loop stays stopped across pause/resume until an update
    // reports a delay again.
    private var lastTimerDelayMs = -1L
    private var pageVisible = false
    private var noSessionToastShown = false
    private val sessionExecutor = Executors.newSingleThreadExecutor { r ->
        Thread(r, "crabby-session").apply { isDaemon = true }
    }
    private val mainHandler = Handler(Looper.getMainLooper())

    // In-memory HTTP cache (process lifetime only, nothing
    // persists to disk): repeat navigations, back/forward,
    // shared scripts and images skip the network. Freshness
    // from Cache-Control max-age (capped 1h); stale entries
    // with ETag/Last-Modified revalidate with a conditional
    // request (304 = reuse). no-store/no-cache/private are
    // never stored. Byte-sized LRU, 16 MiB.
    private data class CachedResponse(
        val finalUrl: String, val bytes: ByteArray,
        val headers: List<Pair<String, String>>,
        val contentType: String?, val expiresAtMs: Long,
        val etag: String?, val lastModified: String?
    )
    private val httpCache = object : LruCache<String, CachedResponse>(16 * 1024 * 1024) {
        override fun sizeOf(key: String, value: CachedResponse): Int =
            value.bytes.size + 256
    }
    // DNS private-check cache: resolvesPrivate ran a fresh
    // lookup on every hop and every redirect check (several
    // per fetch). 60s TTL keeps rebinding window bounded.
    private val dnsCache = ConcurrentHashMap<String, Pair<Boolean, Long>>()
    private lateinit var editor: EditText
    private var editorGuard = false
    private var pendingSetValue: Runnable? = null
    private val timerRunnable = Runnable { onTimerTick() }

    private val dark: Boolean
        get() = (resources.configuration.uiMode and Configuration.UI_MODE_NIGHT_MASK) ==
            Configuration.UI_MODE_NIGHT_YES

    // Material You dynamic color (API 31+) with neutral fallbacks.
    // Dark surfaces are regular black, per product direction.
    private fun dynamicColor(resId: Int, fallback: Int): Int =
        if (Build.VERSION.SDK_INT >= 31) getColor(resId) else fallback

    private val bg: Int get() = if (dark) Color.BLACK else Color.WHITE
    private val surface: Int
        get() = if (dark) Color.rgb(18, 18, 18)
        else dynamicColor(android.R.color.system_neutral1_50, Color.rgb(246, 246, 246))
    private val ink: Int get() = if (dark) Color.WHITE else Color.rgb(20, 20, 20)
    private val muted: Int get() = if (dark) Color.rgb(170, 170, 170) else Color.rgb(100, 100, 100)
    private val accent: Int
        get() = dynamicColor(
            if (dark) android.R.color.system_accent1_200 else android.R.color.system_accent1_600,
            Color.rgb(234, 88, 12)
        )

    private fun dp(v: Int): Int = (v * resources.displayMetrics.density).toInt()

    private fun pill(fill: Int): GradientDrawable = GradientDrawable().apply {
        shape = GradientDrawable.RECTANGLE
        cornerRadius = dp(28).toFloat()
        setColor(fill)
    }

    private fun barButton(label: String, desc: String, onClick: () -> Unit): TextView =
        TextView(this).apply {
            text = label
            contentDescription = desc
            textSize = 20f
            setTextColor(ink)
            gravity = Gravity.CENTER
            minWidth = dp(52)
            minHeight = dp(52)
            isClickable = true
            setOnClickListener { onClick() }
        }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)

        val root = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setBackgroundColor(bg)
        }

        // Top bar: omnibox pill.
        val topBar = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
            setPadding(dp(12), dp(10), dp(12), dp(6))
            setBackgroundColor(bg)
        }
        // Pill omnibox with small engine badge inside toolbar:
        // own engine is default; Servo shows its own badge.
        val pillBox = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
            background = pill(surface)
            setPadding(dp(6), dp(4), dp(8), dp(4))
            layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f)
        }
        val engineBadge = TextView(this).apply {
            text = "● Crabby"
            textSize = 11f
            setTextColor(accent)
            gravity = Gravity.CENTER
            setPadding(dp(10), dp(5), dp(10), dp(5))
            background = GradientDrawable().apply {
                shape = GradientDrawable.RECTANGLE
                cornerRadius = dp(20).toFloat()
                setColor(Color.argb(38, 234, 88, 12))
            }
            contentDescription = "Crabby own engine (default)"
        }
        omnibox = EditText(this).apply {
            hint = "Search or type a URL"
            setHintTextColor(muted)
            setTextColor(ink)
            textSize = 15f
            setBackgroundColor(Color.TRANSPARENT)
            setPadding(dp(10), dp(8), dp(4), dp(8))
            inputType = InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_VARIATION_URI
            imeOptions = EditorInfo.IME_ACTION_GO
            isSingleLine = true
            setOnEditorActionListener { _, actionId, event ->
                if (actionId == EditorInfo.IME_ACTION_GO ||
                    (event != null && event.keyCode == KeyEvent.KEYCODE_ENTER)
                ) {
                    navigate(text.toString(), pushHistory = true)
                    true
                } else false
            }
            layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f)
        }
        pillBox.addView(engineBadge)
        pillBox.addView(omnibox)
        topBar.addView(pillBox)
        topBar.addView(barButton("⋮", "Menu") { showMenu() })
        root.addView(topBar)

        progress = ProgressBar(this, null, android.R.attr.progressBarStyleHorizontal).apply {
            isIndeterminate = true
            visibility = View.GONE
        }
        root.addView(progress)

        content = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(20), dp(12), dp(20), dp(24))
        }
        scroll = ScrollView(this).apply {
            addView(content)
        }
        pageImages = PageImages(
            fetch = { url, allowPrivate ->
                val deadline = System.nanoTime() + PER_READ_TIMEOUT_MS * 1_000_000L
                when (val r = fetchBytes(
                    url, allowPrivate, deadline,
                    PageImages.MAX_IMAGE_BYTES, "image/*"
                )) {
                    is BytesResult.Ok -> r.bytes
                    is BytesResult.Err -> null
                }
            },
            onLoaded = { runOnUiThread { pageView.invalidateImage() } }
        )
        pageView = PageView(this).apply {
            visibility = View.GONE
            formState = this@MainActivity.formState
            onControlTap = { control, cssX, cssY ->
                onControlTap(control, cssX, cssY)
            }
            onBackgroundTap = { blurEditor() }
            onAnyTap = { cssX, cssY -> onPageTap(cssX, cssY) }
            onLinkTap = { url -> openPageLink(url) }
            onLinkLongPress = { url ->
                AlertDialog.Builder(this@MainActivity)
                    .setTitle("Link")
                    .setMessage(url)
                    .setPositiveButton("Open") { _, _ -> openPageLink(url) }
                    .setNegativeButton("Cancel") { _, _ -> }
                    .show()
            }
            imageProvider = { url, w, h ->
                pageImages.bitmapFor(url, w, h, devicePixelRatio)
            }
            onViewportWidthChanged = { cssWidth ->
                val changed = kotlin.math.abs(cssWidth - lastViewportCss) > 1f
                lastViewportCss = cssWidth
                if (changed && pageView.visibility == View.VISIBLE) {
                    when {
                        showingFixture -> showFixture(keepGeneration = true)
                        session != null -> dispatchSession { s ->
                            s.render(cssWidth, devicePixelRatio, dark)
                        }
                        // One-shot page: painted at the width it
                        // was laid out for until next navigation.
                        else -> Unit
                    }
                }
            }
        }
        // Hidden 1dp editor: the real IME target for page text
        // inputs. PageView paints the value/caret echo; this
        // view only owns keyboard input (composition,
        // suggestions, hardware keys) so typing behaves like
        // any Android text field. Never visible, never in the
        // accessibility tree (the canvas describes the page).
        editor = EditText(this).apply {
            alpha = 0f
            isSingleLine = true
            importantForAccessibility =
                View.IMPORTANT_FOR_ACCESSIBILITY_NO_HIDE_DESCENDANTS
            imeOptions = EditorInfo.IME_ACTION_DONE
            setOnEditorActionListener { _, actionId, event ->
                if (actionId == EditorInfo.IME_ACTION_DONE ||
                    actionId == EditorInfo.IME_ACTION_GO ||
                    (event != null && event.keyCode == KeyEvent.KEYCODE_ENTER &&
                        event.action == KeyEvent.ACTION_DOWN)
                ) {
                    onEditorEnter()
                    true
                } else false
            }
            addTextChangedListener(object : TextWatcher {
                override fun beforeTextChanged(
                    s: CharSequence?, start: Int, count: Int, after: Int
                ) = Unit

                override fun onTextChanged(
                    s: CharSequence?, start: Int, before: Int, count: Int
                ) = Unit

                override fun afterTextChanged(s: Editable?) {
                    if (editorGuard) return
                    if (sessionFocusPath != null) {
                        // Live session: debounced set-input;
                        // the repaint paints the value (no
                        // control rect is known shell-side for
                        // a local echo overlay).
                        scheduleSessionSetInput()
                        return
                    }
                    val nodeId = formState.focusedNodeId ?: return
                    formState.setText(nodeId, s?.toString().orEmpty())
                    pageView.invalidate()
                    scheduleSetValue(nodeId)
                }
            })
        }
        val contentArea = FrameLayout(this).apply {
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT, 0, 1f
            )
            addView(scroll, FrameLayout.LayoutParams(
                FrameLayout.LayoutParams.MATCH_PARENT,
                FrameLayout.LayoutParams.MATCH_PARENT
            ))
            addView(pageView, FrameLayout.LayoutParams(
                FrameLayout.LayoutParams.MATCH_PARENT,
                FrameLayout.LayoutParams.MATCH_PARENT
            ))
            addView(editor, FrameLayout.LayoutParams(dp(1), dp(1)))
        }
        root.addView(contentArea)

        // Bottom bar: back / forward / home / tabs / bookmark.
        val bottomBar = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER
            setBackgroundColor(surface)
            setPadding(dp(8), dp(4), dp(8), dp(4))
        }
        bottomBar.addView(barButton("←", "Back") { goBack() })
        bottomBar.addView(barButton("→", "Forward") { goForward() })
        bottomBar.addView(barButton("⌂", "Home") { navigate(HOME, pushHistory = true) })
        tabButton = barButton("1", "Tabs") { showTabs() }
        bottomBar.addView(tabButton)
        bottomBar.addView(barButton("☆", "Bookmark") { toggleBookmark() })
        root.addView(bottomBar)

        setContentView(root)

        if (!handleIntent(intent, pushHistory = false)) showHome()
    }

    override fun onResume() {
        super.onResume()
        pageVisible = true
        // Timer loop runs only while the page is visible, and
        // only if the engine has timers pending.
        if (session != null && lastTimerDelayMs >= 0 &&
            pageView.visibility == View.VISIBLE
        ) {
            scheduleTimer(TIMER_POLL_MS)
        }
    }

    override fun onPause() {
        pageVisible = false
        mainHandler.removeCallbacks(timerRunnable)
        super.onPause()
    }

    override fun onDestroy() {
        mainHandler.removeCallbacks(timerRunnable)
        pendingSetValue?.let { mainHandler.removeCallbacks(it) }
        closeSession()
        sessionExecutor.shutdown()
        if (::pageImages.isInitialized) pageImages.shutdown()
        super.onDestroy()
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        handleIntent(intent, pushHistory = true)
    }

    /**
     * Other apps must not drive fetches silently: a VIEW intent to
     * a private/LAN address or cleartext http asks first, and
     * shared non-URL text asks before it becomes a search query
     * (private shared text must not leak to a search engine).
     * Returns true if the intent was consumed.
     */
    private fun handleIntent(intent: Intent?, pushHistory: Boolean): Boolean {
        when (intent?.action) {
            Intent.ACTION_VIEW -> {
                val url = intent.dataString?.trim().orEmpty()
                if (url.isEmpty()) return false
                val parsed = try { URL(url) } catch (_: Exception) { null }
                if (parsed == null || !isHttpScheme(parsed.protocol)) {
                    showMessage("Unsupported link", "Only http and https links can be opened.")
                    return true
                }
                if (parsed.protocol == "http" || isPrivateHost(parsed.host)) {
                    confirmOpen(url, pushHistory)
                } else {
                    // Hostname may resolve private: confirm like a
                    // literal-private link instead of hard-blocking.
                    val generation = loadGeneration
                    thread(name = "crabby-intent-dns") {
                        val priv = resolvesPrivate(parsed.host)
                        runOnUiThread {
                            if (isFinishing || isDestroyed ||
                                generation != loadGeneration
                            ) {
                                return@runOnUiThread
                            }
                            if (priv) confirmOpen(url, pushHistory)
                            else navigate(url, pushHistory, allowPrivate = false)
                        }
                    }
                }
                return true
            }
            Intent.ACTION_SEND -> {
                val text = intent.getStringExtra(Intent.EXTRA_TEXT)?.trim().orEmpty()
                if (text.isEmpty()) return false
                val normalized = NativeEngine.normalize(text)
                val isUrl = normalized != null && normalized != text &&
                    (normalized.startsWith("https://") || normalized.startsWith("http://")) &&
                    !text.contains(' ') && text.contains('.')
                val explicitUrl = text.startsWith("https://", true) ||
                    text.startsWith("http://", true)
                if (explicitUrl || isUrl) {
                    val target = normalized ?: text
                    val parsed = try { URL(target) } catch (_: Exception) { null }
                    if (parsed != null &&
                        (parsed.protocol == "http" || isPrivateHost(parsed.host))
                    ) {
                        confirmOpen(target, pushHistory)
                    } else if (parsed != null) {
                        val generation = loadGeneration
                        thread(name = "crabby-intent-dns") {
                            val priv = resolvesPrivate(parsed.host)
                            runOnUiThread {
                                if (isFinishing || isDestroyed ||
                                    generation != loadGeneration
                                ) {
                                    return@runOnUiThread
                                }
                                if (priv) confirmOpen(target, pushHistory)
                                else navigate(target, pushHistory, allowPrivate = false)
                            }
                        }
                    } else {
                        navigate(target, pushHistory, allowPrivate = false)
                    }
                } else {
                    // Non-URL shared text: confirm before searching.
                    AlertDialog.Builder(this)
                        .setTitle("Search the web?")
                        .setMessage(
                            "Shared text will be sent to DuckDuckGo as a search:\n\n" +
                                text.take(300)
                        )
                        .setPositiveButton("Search") { _, _ ->
                            navigate(text, pushHistory, allowPrivate = false)
                        }
                        .setNegativeButton("Cancel") { _, _ -> }
                        .show()
                }
                return true
            }
            else -> return false
        }
    }

    private fun trustedHost(url: String): Boolean {
        val host = try { URL(url).host.lowercase() } catch (_: Exception) { return false }
        return prefs().getStringSet(KEY_TRUSTED_HOSTS, emptySet())?.contains(host) == true
    }
    private fun trustHost(url: String) {
        val host = try { URL(url).host.lowercase() } catch (_: Exception) { return }
        val set = (prefs().getStringSet(KEY_TRUSTED_HOSTS, emptySet()) ?: emptySet()).toMutableSet()
        set.add(host); prefs().edit().putStringSet(KEY_TRUSTED_HOSTS, set).apply()
    }
    private fun confirmOpen(url: String, pushHistory: Boolean) {
        if (trustedHost(url)) { navigate(url, pushHistory, allowPrivate = true); return }
        val parsed = try { URL(url) } catch (_: Exception) { null }
        val why = when {
            parsed != null && isPrivateHost(parsed.host) ->
                "This link points at a private/local network address."
            else -> "This link uses unencrypted http."
        }
        AlertDialog.Builder(this)
            .setTitle("Open link from another app?")
            .setMessage("$why\n\n$url")
            .setPositiveButton("Open") { _, _ ->
                navigate(url, pushHistory, allowPrivate = true)
            }
            .setNeutralButton("Always allow this site") { _, _ ->
                trustHost(url); navigate(url, pushHistory, allowPrivate = true)
            }
            .setNegativeButton("Cancel") { _, _ -> }
            .show()
    }

    @Deprecated("Deprecated in Java")
    override fun onBackPressed() {
        // First back dismisses the page keyboard/focus.
        if (formState.focusedNodeId != null || sessionFocusPath != null) {
            blurEditor()
        } else if (backStack.isNotEmpty()) {
            goBack()
        } else {
            super.onBackPressed()
        }
    }

    // ------------------------------------------------------------ pages

    private fun heading(text: String, size: Float = 26f): TextView = TextView(this).apply {
        this.text = text
        textSize = size
        setTypeface(typeface, Typeface.BOLD)
        setTextColor(ink)
        setPadding(0, dp(8), 0, dp(8))
    }

    private fun bodyText(text: String): TextView = TextView(this).apply {
        this.text = text
        textSize = 17f
        setLineSpacing(0f, 1.35f)
        setTextColor(ink)
        setPadding(0, dp(6), 0, dp(6))
        setTextIsSelectable(true)
    }

    private fun linkRow(
        text: String,
        url: String,
        confirmRisky: Boolean = false
    ): TextView = TextView(this).apply {
        this.text = text
        textSize = 16f
        setTextColor(accent)
        setPadding(0, dp(10), 0, dp(10))
        isClickable = true
        setOnClickListener {
            if (!confirmRisky) navigate(url, pushHistory = true)
            else openPageLink(url)
        }
    }

    /**
     * Open a link from page content (reader row or rendered
     * hit region) with the risky-target confirmation.
     * Confirm before following one to a private/http target,
     * including a hostname that resolves to a private address
     * (same DNS-thread check as the intent path). A confirmed
     * open may reach the LAN; an unconfirmed public open is
     * navigated with allowPrivate=false so fetch re-checks
     * DNS and fails closed on a rebind.
     */
    private fun openPageLink(url: String) {
            val parsed = try { URL(url) } catch (_: Exception) { null }
            if (parsed == null) {
                navigate(url, pushHistory = true)
            } else if (parsed.protocol == "http" || isPrivateHost(parsed.host)) {
                confirmReaderLink(url, privateTarget = isPrivateHost(parsed.host))
            } else {
                val generation = loadGeneration
                thread(name = "crabby-link-dns") {
                    val priv = resolvesPrivate(parsed.host)
                    runOnUiThread {
                        if (isFinishing || isDestroyed ||
                            generation != loadGeneration
                        ) {
                            return@runOnUiThread
                        }
                        if (priv) confirmReaderLink(url, privateTarget = true)
                        else navigate(url, pushHistory = true, allowPrivate = false)
                    }
                }
            }
    }

    private fun confirmReaderLink(url: String, privateTarget: Boolean) {
        if (trustedHost(url)) { navigate(url, pushHistory = true, allowPrivate = true); return }
        AlertDialog.Builder(this)
            .setTitle("Open this link?")
            .setMessage(
                "This link points at a " +
                    if (privateTarget) {
                        "private/local network address"
                    } else {
                        "unencrypted http address"
                    } + ":\n\n$url"
            )
            .setPositiveButton("Open") { _, _ ->
                navigate(url, pushHistory = true, allowPrivate = true)
            }
            .setNeutralButton("Always allow this site") { _, _ ->
                trustHost(url); navigate(url, pushHistory = true, allowPrivate = true)
            }
            .setNegativeButton("Cancel") { _, _ -> }
            .show()
    }

    // ------------------------------------------------------------ interactivity

    /**
     * Tap on a rendered page. With a live session the engine
     * hit-tests by coordinates (links, buttons, fields,
     * checkboxes all go through nativeSessionClick) and the
     * CBSS1 reply drives repaint/focus/navigation. Without
     * one, return false so PageView's local link/control
     * handling runs (fixture / one-shot pages).
     */
    private fun onPageTap(cssX: Float, cssY: Float): Boolean {
        if (session == null) return false
        if (sessionFocusPath != null) {
            // Commit typed text before the click lands, in
            // session-thread order.
            pendingSetValue?.let { mainHandler.removeCallbacks(it) }
            pendingSetValue = null
            val value = editor.text.toString()
            dispatchSession { s ->
                s.setInput("", value, SessionProtocol.CHANGE_EVENT)
            }
        }
        dispatchSession { s -> s.click(cssX, cssY) }
        return true
    }

    /** Fixture / v2-list control tap (no live session). */
    private fun onControlTap(
        control: DisplayOp.ControlRegion, cssX: Float, cssY: Float
    ) {
        val list = pageView.currentList() ?: return
        when (val effect = formState.onTap(control, list.controls)) {
            is TapEffect.None -> Unit // disabled: tap swallowed
            is TapEffect.FocusText -> focusEditor(effect.control)
            is TapEffect.DispatchClick -> {
                blurEditor(flush = true)
                noteNoSession()
            }
            is TapEffect.Toggled -> pageView.invalidate()
            is TapEffect.OpenSelect -> showSelectPicker(effect.control)
        }
    }

    private fun showSelectPicker(control: DisplayOp.ControlRegion) {
        if (control.options.isEmpty()) {
            Toast.makeText(this, "No options", Toast.LENGTH_SHORT).show()
            return
        }
        AlertDialog.Builder(this)
            .setTitle(control.label.ifEmpty { "Select" })
            .setItems(control.options.toTypedArray()) { _, which ->
                formState.chooseSelect(control, control.options[which])
                pageView.invalidate()
            }
            .show()
    }

    private fun focusEditor(control: DisplayOp.ControlRegion) {
        editorGuard = true
        editor.inputType = when (control.kind) {
            ControlKind.PASSWORD ->
                InputType.TYPE_CLASS_TEXT or
                    InputType.TYPE_TEXT_VARIATION_PASSWORD
            ControlKind.EMAIL ->
                InputType.TYPE_CLASS_TEXT or
                    InputType.TYPE_TEXT_VARIATION_EMAIL_ADDRESS
            ControlKind.TEL -> InputType.TYPE_CLASS_PHONE
            ControlKind.NUMBER ->
                InputType.TYPE_CLASS_NUMBER or
                    InputType.TYPE_NUMBER_FLAG_DECIMAL or
                    InputType.TYPE_NUMBER_FLAG_SIGNED
            ControlKind.URL, ControlKind.SEARCH ->
                InputType.TYPE_CLASS_TEXT or
                    InputType.TYPE_TEXT_VARIATION_URI
            ControlKind.TEXTAREA ->
                InputType.TYPE_CLASS_TEXT or
                    InputType.TYPE_TEXT_FLAG_MULTI_LINE
            else -> InputType.TYPE_CLASS_TEXT
        }
        editor.isSingleLine = control.kind != ControlKind.TEXTAREA
        editor.imeOptions = if (control.kind == ControlKind.TEXTAREA) {
            EditorInfo.IME_ACTION_NONE
        } else {
            EditorInfo.IME_ACTION_DONE
        }
        editor.setText(formState.effectiveValue(control))
        editor.setSelection(editor.text.length)
        editorGuard = false
        editor.requestFocus()
        val imm = getSystemService(INPUT_METHOD_SERVICE)
            as? InputMethodManager
        imm?.showSoftInput(editor, InputMethodManager.SHOW_IMPLICIT)
        pageView.focusChanged()
        pageView.scrollToControl(control)
        // Again once the keyboard has resized the view.
        mainHandler.postDelayed({
            if (formState.focusedNodeId == control.nodeId) {
                pageView.scrollToControl(control)
            }
        }, 300)
    }

    /**
     * Open the keyboard for a session text field. The CBSS1
     * focus_kind does not distinguish password/email/tel/
     * number yet, so those get a plain text keyboard (known
     * gap); textarea gets multiline.
     */
    private fun openSessionEditor(update: SessionProtocol.Update) {
        editorGuard = true
        val textarea = update.focusKind == "textarea"
        editor.inputType = InputType.TYPE_CLASS_TEXT or
            if (textarea) InputType.TYPE_TEXT_FLAG_MULTI_LINE else 0
        editor.isSingleLine = !textarea
        editor.imeOptions = if (textarea) {
            EditorInfo.IME_ACTION_NONE
        } else {
            EditorInfo.IME_ACTION_DONE
        }
        editor.setText(update.focusValue)
        editor.setSelection(editor.text.length)
        editorGuard = false
        editor.requestFocus()
        val imm = getSystemService(INPUT_METHOD_SERVICE)
            as? InputMethodManager
        imm?.showSoftInput(editor, InputMethodManager.SHOW_IMPLICIT)
    }

    private fun hideKeyboard() {
        if (::editor.isInitialized) {
            val imm = getSystemService(INPUT_METHOD_SERVICE)
                as? InputMethodManager
            imm?.hideSoftInputFromWindow(editor.windowToken, 0)
            editor.clearFocus()
        }
    }

    /** Hide keyboard, drop focus; optionally flush typed value. */
    private fun blurEditor(flush: Boolean = true) {
        if (sessionFocusPath != null) {
            pendingSetValue?.let { mainHandler.removeCallbacks(it) }
            pendingSetValue = null
            if (flush && session != null) {
                val value = editor.text.toString()
                dispatchSession { s ->
                    s.setInput("", value, SessionProtocol.CHANGE_EVENT)
                }
            }
            sessionFocusPath = null
        }
        formState.blur()
        hideKeyboard()
        if (::pageView.isInitialized) pageView.focusChanged()
    }

    /**
     * Enter/Done in a page field. Session: keydown Enter at
     * the focused path, then set-input input+change; the
     * engine decides submit semantics. Fixture: local only.
     */
    private fun onEditorEnter() {
        val path = sessionFocusPath
        if (path != null && session != null) {
            pendingSetValue?.let { mainHandler.removeCallbacks(it) }
            pendingSetValue = null
            val value = editor.text.toString()
            dispatchSession { s -> s.dispatch("keydown", path, "Enter", null) }
            dispatchSession { s ->
                s.setInput("", value, SessionProtocol.INPUT_AND_CHANGE)
            }
            return
        }
        if (formState.focusedNodeId != null) noteNoSession()
        blurEditor(flush = false)
    }

    /** Debounced typing sync to the live session (input event). */
    private fun scheduleSessionSetInput() {
        pendingSetValue?.let { mainHandler.removeCallbacks(it) }
        val runnable = Runnable {
            pendingSetValue = null
            if (sessionFocusPath == null || session == null) return@Runnable
            val value = editor.text.toString()
            dispatchSession { s ->
                s.setInput("", value, SessionProtocol.INPUT_EVENT)
            }
        }
        pendingSetValue = runnable
        mainHandler.postDelayed(runnable, SET_VALUE_DEBOUNCE_MS)
    }

    private fun scheduleSetValue(nodeId: Int) {
        pendingSetValue?.let { mainHandler.removeCallbacks(it) }
        val runnable = Runnable { flushSetValue(nodeId) }
        pendingSetValue = runnable
        mainHandler.postDelayed(runnable, SET_VALUE_DEBOUNCE_MS)
    }

    private fun flushSetValue(nodeId: Int) {
        pendingSetValue?.let { mainHandler.removeCallbacks(it) }
        pendingSetValue = null
        // Fixture/one-shot only: value stays in FormState.
        pageView.currentList()?.controlByNode(nodeId) ?: return
    }

    private fun noteNoSession() {
        if (noSessionToastShown) return
        noSessionToastShown = true
        Toast.makeText(
            this,
            if (showingFixture) {
                "Fixture button tapped (no engine session)"
            } else {
                "This build has no live page session yet, " +
                    "so buttons cannot run page script."
            },
            Toast.LENGTH_LONG
        ).show()
    }

    /**
     * Run one session call on the session thread and apply its
     * update on the UI thread. Results for a session that has
     * since been replaced/closed are dropped.
     */
    private fun dispatchSession(
        call: (NativeEngine.PageSession) -> SessionProtocol.Update?
    ) {
        val target = session ?: return
        sessionExecutor.execute {
            val update = try {
                call(target)
            } catch (_: Throwable) {
                null
            }
            if (update != null) {
                runOnUiThread {
                    if (session === target && !isFinishing && !isDestroyed) {
                        applySessionUpdate(update)
                    }
                }
            }
        }
    }

    private fun applySessionUpdate(update: SessionProtocol.Update) {
        val navigate = update.hitHref
        if (navigate != null) {
            // Link click not preventDefault-ed: navigate
            // through the same link policy as any page link
            // (LAN/cleartext confirmation included).
            closeSession()
            openPageLink(navigate)
            return
        }
        val list = update.displayList
        if (list != null) {
            pageView.setDisplayList(list, keepScroll = true)
        }
        if (update.title.isNotBlank()) tabs[current].title = update.title
        if (update.url.startsWith("http") &&
            update.url != tabs[current].url
        ) {
            tabs[current].url = update.url
            omnibox.setText(update.url)
        }
        // Focus follows the engine. Open the keyboard when
        // focus lands on a new text field or a tap hits one;
        // never reset the editor on typing-echo repaints.
        if (update.focusIsText) {
            val newFocus = update.focusPath != sessionFocusPath
            sessionFocusPath = update.focusPath
            if (newFocus || update.hitKind == "text" ||
                update.hitKind == "textarea"
            ) {
                openSessionEditor(update)
            }
        } else if (sessionFocusPath != null) {
            sessionFocusPath = null
            hideKeyboard()
        }
        lastTimerDelayMs = update.nextTimerDelayMs
        scheduleTimer(update.nextTimerDelayMs)
    }

    /**
     * Timer loop: tick due timers only while a session page
     * is visible, at the engine-reported next_timer_ms.
     * -1 = no timers pending, loop stops until a later
     * update reports a delay.
     */
    private fun scheduleTimer(delayMs: Long) {
        mainHandler.removeCallbacks(timerRunnable)
        if (delayMs < 0 || session == null || !pageVisible ||
            pageView.visibility != View.VISIBLE
        ) {
            return
        }
        mainHandler.postDelayed(
            timerRunnable,
            delayMs.coerceIn(TIMER_MIN_MS, TIMER_MAX_MS)
        )
    }

    private fun onTimerTick() {
        if (session == null || !pageVisible ||
            pageView.visibility != View.VISIBLE
        ) {
            return
        }
        dispatchSession { s -> s.tick() }
    }

    private fun closeSession() {
        mainHandler.removeCallbacks(timerRunnable)
        pendingSetValue?.let { mainHandler.removeCallbacks(it) }
        pendingSetValue = null
        val target = session
        session = null
        sessionFocusPath = null
        lastTimerDelayMs = -1L
        if (target != null) {
            sessionExecutor.execute { target.close() }
        }
    }

    private fun showReaderSurface() {
        showingFixture = false
        mainHandler.removeCallbacks(timerRunnable)
        blurEditor(flush = false)
        pageView.visibility = View.GONE
        scroll.visibility = View.VISIBLE
    }

    private fun showRendered(list: DisplayList, resetForm: Boolean = true) {
        showingFixture = false
        scroll.visibility = View.GONE
        pageView.visibility = View.VISIBLE
        if (resetForm) {
            formState.reset()
            noSessionToastShown = false
        }
        pageView.setDisplayList(list, keepScroll = !resetForm)
    }

    /** Labelled fixture proving paint/scroll/tap without the
     *  engine layout slice. Never presented as a fetched page. */
    private fun showFixture(keepGeneration: Boolean = false) {
        if (!keepGeneration) {
            loadGeneration++
            pushBack()
            closeSession()
        }
        progress.visibility = View.GONE
        tabs[current] = Tab("about:fixture", "Rendering demo (fixture)")
        omnibox.setText("about:fixture")
        val cssWidth = pageView.viewportCssWidth.takeIf { it > 0f }
            ?: (resources.displayMetrics.widthPixels /
                resources.displayMetrics.density)
        lastViewportCss = cssWidth
        pageImages.beginPage("https://example.com/", allowPrivate = false)
        val list = DisplayList.parse(DisplayListFixture.build(cssWidth, dark))
        if (list == null) {
            showMessage("Fixture failed", "The fixture display list did not parse.")
        } else {
            showRendered(list, resetForm = !keepGeneration)
            showingFixture = true
        }
    }

    private fun showHome() {
        loadGeneration++
        closeSession()
        formState.reset()
        showReaderSurface()
        progress.visibility = View.GONE
        tabs[current] = Tab(HOME, "Home")
        omnibox.setText("")
        content.removeAllViews()
        content.addView(heading("Crabby Browser", 30f))
        content.addView(bodyText(
            "Your own Rust engine, now on Android. No WebView, no telemetry, no account.\n\n" +
                "Pages render with Crabby's own layout engine on a Canvas " +
                "surface (real CSS, boxes, tables, links, images), with a clean " +
                "reader view as fallback (menu toggles). A bounded slice of " +
                "Crabby's own JavaScript runs first (inline and external classic " +
                "scripts, strict caps, no script network or storage), so " +
                "script-driven titles and text show up. JS-heavy web apps are " +
                "still partial; this app will not pretend otherwise."
        ))
        val bookmarks = (prefs().getStringSet(KEY_BOOKMARKS, emptySet()) ?: emptySet()).sorted()
        if (bookmarks.isNotEmpty()) {
            content.addView(heading("Bookmarks", 20f))
            bookmarks.forEach { url -> content.addView(linkRow(url, url)) }
        }
        val history = (prefs().getString(KEY_HISTORY, "") ?: "").split("\n").filter { it.isNotBlank() }
        if (history.isNotEmpty()) {
            content.addView(heading("Recent", 20f))
            history.take(10).forEach { url -> content.addView(linkRow(url, url)) }
        }
        content.addView(bodyText(NativeEngine.version()))
        scroll.scrollTo(0, 0)
    }

    private fun showMessage(title: String, message: String) {
        showReaderSurface()
        content.removeAllViews()
        content.addView(heading(title, 24f))
        content.addView(bodyText(message))
        scroll.scrollTo(0, 0)
    }

    private fun showReader(
        title: String,
        body: String,
        links: List<Pair<String, String>>,
        insecure: Boolean = false,
        scriptNote: String? = null,
        consoleLines: List<String> = emptyList()
    ) {
        showReaderSurface()
        content.removeAllViews()
        if (insecure) {
            content.addView(bodyText("⚠ Not secure — this page was loaded over http."))
        }
        content.addView(heading(title, 26f))
        if (scriptNote != null) {
            content.addView(bodyText(scriptNote))
        }
        body.split("\n\n").filter { it.isNotBlank() }.forEach { block ->
            when {
                block.startsWith("# ") -> content.addView(heading(block.drop(2), 24f))
                block.startsWith("## ") -> content.addView(heading(block.drop(3), 21f))
                block.startsWith("### ") -> content.addView(heading(block.drop(4), 19f))
                else -> content.addView(bodyText(block))
            }
        }
        if (links.isNotEmpty()) {
            content.addView(heading("Links", 20f))
            links.forEach { (text, url) -> content.addView(linkRow(text, url, confirmRisky = true)) }
        }
        if (consoleLines.isNotEmpty()) {
            content.addView(heading("Script console", 20f))
            consoleLines.take(10).forEach { line ->
                content.addView(bodyText(line.take(300)))
            }
        }
        scroll.scrollTo(0, 0)
    }

    // ------------------------------------------------------------ navigation

    private fun navigate(
        input: String,
        pushHistory: Boolean,
        allowPrivate: Boolean = true
    ) {
        val raw = input.trim()
        if (raw.isEmpty() || raw.equals(HOME, ignoreCase = true)) {
            if (pushHistory) pushBack()
            showHome()
            return
        }
        val url = NativeEngine.normalize(raw)
        if (url.isNullOrEmpty()) {
            // Engine refused (unsupported scheme) or is missing:
            // never fall back to fetching the raw input.
            showMessage(
                "Cannot open",
                if (NativeEngine.available) {
                    "Only http and https addresses can be opened."
                } else {
                    "The Rust engine library did not load, so addresses " +
                        "cannot be checked. This build is incomplete."
                }
            )
            return
        }
        if (url == HOME) {
            if (pushHistory) pushBack()
            showHome()
            return
        }
        val parsed = try { URL(url) } catch (_: Exception) { null }
        if (parsed == null || !isHttpScheme(parsed.protocol)) {
            showMessage("Cannot open", "Only http and https addresses can be opened.")
            return
        }
        if (isDownloadable(url)) { confirmDownload(url); return }
        if (EnginePolicy.isDirectMedia(url)) {
            startActivity(Intent(this, VideoActivity::class.java).putExtra("url", url))
            return
        }
        val embed = EnginePolicy.youtubeEmbed(url)
        if (embed != null && engineMode != EnginePolicy.Mode.OWN_ONLY) {
            startActivity(Intent(this, ServoFallbackActivity::class.java).putExtra("url", embed))
            return
        }
        if (EnginePolicy.decide(url, engineMode) ==
            EnginePolicy.Engine.SERVO
        ) {
            // JS-heavy (AUTO) or user-forced: Servo fallback
            // surface. Own engine remains default elsewhere.
            Toast.makeText(
                this, "Servo fallback for this site " +
                    "(own engine is default)", Toast.LENGTH_SHORT
            ).show()
            startActivity(
                Intent(this, ServoFallbackActivity::class.java)
                    .putExtra("url", url)
            )
            return
        }
        if (pushHistory) pushBack()
        forwardStack.clear()
        load(url, allowPrivate)
    }

    private fun pushBack() {
        val here = tabs[current].url
        if (here != HOME) backStack.add(here)
    }

    private fun goBack() {
        val prev = backStack.removeLastOrNull() ?: return
        forwardStack.add(tabs[current].url)
        load(prev)
    }

    private fun goForward() {
        val next = forwardStack.removeLastOrNull() ?: return
        backStack.add(tabs[current].url)
        load(next)
    }

    private fun load(url: String, allowPrivate: Boolean = true) {
        val generation = ++loadGeneration
        closeSession()
        formState.reset()
        val tabIndex = current
        tabs[current].url = url
        omnibox.setText(url)
        progress.visibility = View.VISIBLE
        showMessage("Loading…", url)
        val viewportCss = pageView.viewportCssWidth.takeIf { it > 0f }
            ?: (resources.displayMetrics.widthPixels /
                resources.displayMetrics.density)
        val dpr = resources.displayMetrics.density
        val darkNow = dark
        val wantRendered = preferRendered
        thread(name = "crabby-fetch") {
            // Fetch, script fetching AND reader extraction run
            // off the UI thread: parsing a real page on the UI
            // thread froze the app (ANR / "keeps stopping" on
            // device). Any failure in any step becomes an error
            // page, never a crash. One total deadline covers
            // the page fetch and every external script fetch.
            val deadlineNanos = System.nanoTime() + TOTAL_DEADLINE_MS * 1_000_000L
            val loadT0 = System.nanoTime()
            val result = try {
                fetch(url, allowPrivate, deadlineNanos)
            } catch (e: Throwable) {
                FetchResult.Err("${e.javaClass.simpleName}: ${e.message}")
            }
            val fetchMs = (System.nanoTime() - loadT0) / 1_000_000
            var displayList: DisplayList? = null
            var openedSession: NativeEngine.PageSession? = null
            val extracted = if (result is FetchResult.Ok) {
                try {
                    val plan = NativeEngine.scriptPlan(
                        result.finalUrl, result.headers, result.html
                    ) ?: emptyList()
                    val external = fetchScripts(plan, result, deadlineNanos, generation)
                    if (wantRendered) {
                        // Prefer a live session (click/set-input/
                        // timers). Absent symbols or refusal ->
                        // one-shot display list -> reader, in
                        // that order; never a crash.
                        openedSession = NativeEngine.openSession(
                            result.finalUrl, result.headers, result.html,
                            external, viewportCss, dpr, darkNow
                        )
                        displayList = openedSession?.initial?.displayList
                            ?: NativeEngine.displayList(
                                result.finalUrl, result.headers, result.html,
                                external, viewportCss, dpr, darkNow
                            )
                    }
                    if (displayList != null && wantRendered) {
                        // Rendered page in hand: skip the second
                        // script run reader extraction would do.
                        // Toggling to reader reloads the page.
                        null
                    } else {
                        NativeEngine.readerWithScripts(
                            result.finalUrl, result.headers, result.html, external
                        ) ?: NativeEngine.reader(result.finalUrl, result.html)
                    }
                } catch (_: Throwable) {
                    null
                }
            } else null
            Log.i("CrabbyPerf", "load url=$url fetchMs=$fetchMs " +
                "engineMs=${(System.nanoTime() - loadT0) / 1_000_000 - fetchMs} " +
                "totalMs=${(System.nanoTime() - loadT0) / 1_000_000}")
            runOnUiThread {
                // Drop stale completions: a newer navigation, tab
                // switch, home, or a finishing activity owns the UI.
                if (generation != loadGeneration || isFinishing || isDestroyed) {
                    // Never leak a session nobody will show.
                    openedSession?.let { orphan ->
                        sessionExecutor.execute { orphan.close() }
                    }
                    return@runOnUiThread
                }
                progress.visibility = View.GONE
                when (result) {
                    is FetchResult.Ok -> {
                        tabs[tabIndex].url = result.finalUrl
                        omnibox.setText(result.finalUrl)
                        recordHistory(result.finalUrl)
                        if (extracted == null && displayList == null) {
                            showMessage(
                                "Engine unavailable",
                                "The Rust engine library did not load, so this page " +
                                    "cannot be parsed. This build is incomplete."
                            )
                        } else {
                            val parts = (extracted ?: "")
                                .split("\n\u0001LINKS\u0001\n", limit = 2)
                            val head = parts[0]
                            val title = head.substringBefore("\n")
                            val body = head.substringAfter("\n", "")
                            val tail = (parts.getOrNull(1) ?: "")
                                .split("\n\u0001SCRIPTS\u0001\n", limit = 2)
                            val links = tail[0]
                                .lines().filter { it.contains('\t') }
                                .map { it.substringBefore('\t') to it.substringAfter('\t') }
                            val reportLines = (tail.getOrNull(1) ?: "").lines()
                            val counts = reportLines.firstOrNull()
                                ?.split('\t')?.mapNotNull { it.toIntOrNull() }
                                ?: emptyList()
                            val scriptNote = if (counts.size == 3 &&
                                counts.sum() > 0
                            ) {
                                "Scripts: ${counts[0]} ran, ${counts[1]} failed, " +
                                    "${counts[2]} skipped — bounded mobile JavaScript " +
                                    "(no script network or storage)."
                            } else null
                            val consoleLines = reportLines.drop(1)
                                .filter { it.startsWith("console\t") }
                                .map { it.substringAfter('\t') }
                            if (title.isNotBlank()) tabs[tabIndex].title = title
                            val dl = displayList
                            if (dl != null &&
                                (preferRendered || extracted == null)
                            ) {
                                val host = try {
                                    URL(result.finalUrl).host
                                } catch (_: Exception) { "" }
                                pageImages.beginPage(
                                    result.finalUrl,
                                    allowPrivate = allowPrivate && isPrivateHost(host)
                                )
                                if (dl.title.isNotBlank()) {
                                    tabs[tabIndex].title = dl.title
                                }
                                // Adopt the live session (if the
                                // native slice provided one) and
                                // start its timer loop.
                                session = openedSession
                                showRendered(dl)
                                openedSession?.let {
                                    lastTimerDelayMs =
                                        it.initial.nextTimerDelayMs
                                    scheduleTimer(it.initial.nextTimerDelayMs)
                                }
                            } else if (body.isBlank()) {
                                openedSession?.let { orphan ->
                                    sessionExecutor.execute { orphan.close() }
                                }
                                // Own engine got nothing readable:
                                // in AUTO, fall back to Servo so
                                // the page still works instead of
                                // a dead-end message.
                                if (engineMode == EnginePolicy.Mode.AUTO) {
                                    Toast.makeText(this@MainActivity,
                                        "Opening in Servo fallback",
                                        Toast.LENGTH_SHORT).show()
                                    startActivity(Intent(this@MainActivity,
                                        ServoFallbackActivity::class.java)
                                        .putExtra("url", result.finalUrl))
                                }
                                showMessage(
                                    title,
                                    "This page gave the reader engine no readable text, " +
                                        "even after the bounded mobile JavaScript slice. " +
                                        "It likely needs fuller JavaScript or page " +
                                        "layout than Android has yet." +
                                        if (scriptNote != null) "\n\n$scriptNote" else ""
                                )
                            } else {
                                openedSession?.let { orphan ->
                                    sessionExecutor.execute { orphan.close() }
                                }
                                showReader(
                                    title, body, links,
                                    insecure = result.finalUrl.startsWith("http://"),
                                    scriptNote = scriptNote,
                                    consoleLines = consoleLines
                                )
                            }
                        }
                    }
                    is FetchResult.Err -> showMessage("Could not load page", result.message)
                }
            }
        }
    }

    private sealed class FetchResult {
        data class Ok(
            val finalUrl: String,
            val html: String,
            val headers: List<Pair<String, String>>
        ) : FetchResult()
        data class Err(val message: String) : FetchResult()
    }

    private sealed class BytesResult {
        data class Ok(
            val finalUrl: String,
            val bytes: ByteArray,
            val headers: List<Pair<String, String>>,
            val contentType: String?
        ) : BytesResult()
        data class Err(val message: String) : BytesResult()
    }

    private fun isHttpScheme(scheme: String?): Boolean =
        scheme.equals("http", true) || scheme.equals("https", true)

    /**
     * Private/local host check: localhost, *.local, and IP literals
     * in loopback/private/link-local/CGNAT/ULA ranges. Hostnames
     * are additionally resolved in [fetch] before connecting when
     * private targets are not allowed (DNS-rebinding TOCTOU is a
     * known residual: the platform resolver runs again at connect).
     */
    private fun isPrivateHost(host: String?): Boolean {
        val h = host?.trim()?.lowercase()?.removeSurrounding("[", "]").orEmpty()
        if (h.isEmpty() || h == "localhost" || h.endsWith(".localhost") ||
            h.endsWith(".local")
        ) return true
        // IPv4 literal?
        val parts = h.split(".")
        if (parts.size == 4 && parts.all { it.isNotEmpty() && it.all(Char::isDigit) }) {
            val o = parts.map { it.toIntOrNull() ?: return true }
            if (o.any { it > 255 }) return true
            return o[0] == 0 || o[0] == 10 || o[0] == 127 ||
                (o[0] == 172 && o[1] in 16..31) ||
                (o[0] == 192 && o[1] == 168) ||
                (o[0] == 169 && o[1] == 254) ||
                (o[0] == 100 && o[1] in 64..127) ||
                (o[0] == 192 && o[1] == 0) ||
                o[0] >= 224
        }
        // IPv6 literal?
        if (h.contains(':')) {
            val addr = h.substringBefore('%')
            return addr == "::1" || addr == "::" ||
                addr.startsWith("fe8") || addr.startsWith("fe9") ||
                addr.startsWith("fea") || addr.startsWith("feb") ||
                addr.startsWith("fc") || addr.startsWith("fd") ||
                addr.startsWith("ff") ||
                isPrivateMappedIpv4(addr)
        }
        return false
    }

    /** IPv4-mapped IPv6 (::ffff:a.b.c.d or ::ffff:7f00:1). */
    private fun isPrivateMappedIpv4(addr: String): Boolean {
        if (!addr.startsWith("::ffff:")) return false
        val rest = addr.removePrefix("::ffff:")
        val octets: List<Int> = if (rest.contains('.')) {
            rest.split(".").map { it.toIntOrNull() ?: return false }
        } else {
            val groups = rest.split(":")
            if (groups.size != 2) return false
            val hi = groups[0].toIntOrNull(16) ?: return false
            val lo = groups[1].toIntOrNull(16) ?: return false
            listOf(hi shr 8, hi and 0xff, lo shr 8, lo and 0xff)
        }
        if (octets.size != 4 || octets.any { it !in 0..255 }) return false
        val o = octets
        return o[0] == 0 || o[0] == 10 || o[0] == 127 ||
            (o[0] == 172 && o[1] in 16..31) ||
            (o[0] == 192 && o[1] == 168) ||
            (o[0] == 169 && o[1] == 254) ||
            (o[0] == 100 && o[1] in 64..127) ||
            (o[0] == 192 && o[1] == 0) ||
            o[0] >= 224
    }

    private fun resolvesPrivate(host: String): Boolean {
        val now = System.currentTimeMillis()
        dnsCache[host]?.let { (v, exp) -> if (now < exp) return v }
        val v = try {
            InetAddress.getAllByName(host).any { addr ->
                addr.isLoopbackAddress || addr.isSiteLocalAddress ||
                    addr.isLinkLocalAddress || addr.isAnyLocalAddress ||
                    addr.isMulticastAddress || isPrivateHost(addr.hostAddress)
            }
        } catch (_: Exception) {
            false
        }
        dnsCache[host] = v to now + 60_000
        return v
    }

    /**
     * Bounded fetch shared by the page and its external
     * scripts: http/https allowlist on the initial URL and
     * every redirect hop, byte cap, shared total deadline
     * (not just per-read), <=6 requests. Redirect policy:
     * public -> private is blocked, https -> http downgrade
     * is blocked. [allowPrivate] is true only for
     * user-typed/confirmed navigation, or for scripts of a
     * page that itself is on a private/local address.
     */
    private fun fetchBytes(
        url: String,
        allowPrivate: Boolean,
        deadlineNanos: Long,
        maxBytes: Int,
        accept: String
    ): BytesResult {
        // Fresh cache hit: no network, no DNS. Stale entry
        // with validators revalidates on the first hop.
        val cached = httpCache.get(url)
        if (cached != null && cached.bytes.size <= maxBytes &&
            System.currentTimeMillis() < cached.expiresAtMs
        ) {
            return BytesResult.Ok(
                cached.finalUrl, cached.bytes, cached.headers, cached.contentType
            )
        }
        var currentUrl = url
        fun remainingMs(): Long =
            ((deadlineNanos - System.nanoTime()) / 1_000_000L).coerceAtLeast(0)
        repeat(6) { hop ->
            val parsed = try {
                URL(currentUrl)
            } catch (e: Exception) {
                return BytesResult.Err("Bad address: ${e.message}")
            }
            if (!isHttpScheme(parsed.protocol)) {
                return BytesResult.Err("Blocked non-http(s) address: ${parsed.protocol}")
            }
            val privateTarget = isPrivateHost(parsed.host) ||
                (!allowPrivate && resolvesPrivate(parsed.host))
            if (privateTarget && !allowPrivate) {
                return BytesResult.Err(
                    "Blocked: ${parsed.host} is a private/local address. " +
                        "Type the address yourself if you meant to open it."
                )
            }
            if (remainingMs() <= 0) return BytesResult.Err("Timed out loading page.")
            val conn = try {
                parsed.openConnection() as HttpURLConnection
            } catch (e: Exception) {
                return BytesResult.Err("Bad address: ${e.message}")
            }
            try {
                val timeout = minOf(PER_READ_TIMEOUT_MS, remainingMs()).toInt()
                    .coerceAtLeast(1)
                conn.connectTimeout = timeout
                conn.readTimeout = timeout
                conn.instanceFollowRedirects = false
                // Modern mobile UA so sites serve their current mobile HTML
                // (old/custom-only UA got YouTube unsupported-browser and
                // JS-only Google shells). Honest CrabbyBrowser token kept.
                conn.setRequestProperty(
                    "User-Agent",
                    "Mozilla/5.0 (Linux; Android ${Build.VERSION.RELEASE}; " +
                        "${Build.MODEL}) AppleWebKit/537.36 (KHTML, like Gecko) " +
                        "Chrome/131.0.0.0 Mobile Safari/537.36 CrabbyBrowser/0.3"
                )
                conn.setRequestProperty("Accept", accept)
                if (hop == 0 && cached != null) {
                    cached.etag?.let { conn.setRequestProperty("If-None-Match", it) }
                    cached.lastModified?.let {
                        conn.setRequestProperty("If-Modified-Since", it)
                    }
                }
                val code = conn.responseCode
                if (code == 304 && cached != null && cached.bytes.size <= maxBytes) {
                    // Revalidated: refresh freshness, reuse body.
                    val cc = conn.getHeaderField("Cache-Control") ?: ""
                    val maxAge = Regex("max-age=(\\d+)").find(cc)
                        ?.groupValues?.get(1)?.toLongOrNull()
                    val ttlMs = ((maxAge ?: 60L).coerceIn(0, 3600)) * 1000
                    httpCache.put(url, cached.copy(
                        expiresAtMs = System.currentTimeMillis() + ttlMs))
                    try { conn.inputStream.close() } catch (_: Exception) {}
                    return BytesResult.Ok(
                        cached.finalUrl, cached.bytes,
                        cached.headers, cached.contentType
                    )
                }
                if (code in intArrayOf(301, 302, 303, 307, 308)) {
                    val loc = conn.getHeaderField("Location")
                        ?: return BytesResult.Err("Redirect without a destination (HTTP $code).")
                    val next = try {
                        URL(parsed, loc)
                    } catch (_: Exception) {
                        return BytesResult.Err("Redirect to a bad address.")
                    }
                    if (!isHttpScheme(next.protocol)) {
                        return BytesResult.Err(
                            "Blocked redirect to non-http(s) address: ${next.protocol}"
                        )
                    }
                    if (parsed.protocol == "https" && next.protocol == "http") {
                        return BytesResult.Err(
                            "Blocked https-to-http downgrade redirect. " +
                                "Type the http address yourself to accept cleartext."
                        )
                    }
                    // Public -> private redirect blocked regardless of
                    // allowPrivate, hostname form included: a typed/
                    // confirmed public page must not 302 into the LAN
                    // via a name resolving private. A private start
                    // (typed/confirmed LAN) may redirect within LAN.
                    val currentPrivate = isPrivateHost(parsed.host) ||
                        resolvesPrivate(parsed.host)
                    if (!currentPrivate &&
                        (isPrivateHost(next.host) || resolvesPrivate(next.host))
                    ) {
                        return BytesResult.Err(
                            "Blocked redirect from a public page to a " +
                                "private/local address (${next.host})."
                        )
                    }
                    try { conn.inputStream.close() } catch (_: Exception) {}
                    currentUrl = next.toString()
                    return@repeat
                }
                if (code !in 200..299) return BytesResult.Err("HTTP $code from $currentUrl")
                val headers = securityHeaders(conn)
                // Stream into a growing buffer: the old code
                // zeroed a maxBytes+1 array (2 MiB for pages)
                // on every fetch.
                val bytes = conn.inputStream.use { input ->
                    val out = ByteArrayOutputStream(minOf(maxBytes, 64 * 1024))
                    val buf = ByteArray(32 * 1024)
                    var total = 0
                    while (true) {
                        if (remainingMs() <= 0) {
                            return BytesResult.Err("Timed out loading page.")
                        }
                        conn.readTimeout = minOf(PER_READ_TIMEOUT_MS, remainingMs())
                            .toInt().coerceAtLeast(1)
                        val n = input.read(buf)
                        if (n < 0) break
                        total += n
                        if (total > maxBytes) {
                            return BytesResult.Err(
                                "Response is larger than ${maxBytes / 1024} KiB; refused."
                            )
                        }
                        out.write(buf, 0, n)
                    }
                    out.toByteArray()
                }
                // Store cacheable responses (memory only).
                val cc = (conn.getHeaderField("Cache-Control") ?: "").lowercase()
                if (!cc.contains("no-store") && !cc.contains("no-cache") &&
                    !cc.contains("private")
                ) {
                    val maxAge = Regex("max-age=(\\d+)").find(cc)
                        ?.groupValues?.get(1)?.toLongOrNull()
                    val defaultTtl = when {
                        accept.startsWith("image/") -> 300L
                        accept.contains("javascript") -> 300L
                        else -> 30L
                    }
                    val ttlMs = ((maxAge ?: defaultTtl).coerceIn(0, 3600)) * 1000
                    if (ttlMs > 0) httpCache.put(url, CachedResponse(
                        currentUrl, bytes, headers, conn.contentType,
                        System.currentTimeMillis() + ttlMs,
                        conn.getHeaderField("ETag"),
                        conn.getHeaderField("Last-Modified")
                    ))
                }
                return BytesResult.Ok(currentUrl, bytes, headers, conn.contentType)
            } catch (e: Exception) {
                // Disconnect only on error; successful reads
                // return the connection to the keep-alive pool
                // so scripts/images on the same host reuse the
                // TLS session instead of a fresh handshake.
                try { conn.disconnect() } catch (_: Exception) {}
                return BytesResult.Err("${e.javaClass.simpleName}: ${e.message}")
            }
        }
        return BytesResult.Err("Too many redirects.")
    }

    /** Response headers Rust needs for CSP/security policy and
     *  script nosniff/embedding gates. Everything else (cookies
     *  included) stays in the shell and is never passed on. */
    private fun securityHeaders(conn: HttpURLConnection): List<Pair<String, String>> {
        val wanted = setOf(
            "content-security-policy",
            "referrer-policy",
            "cross-origin-opener-policy",
            "cross-origin-embedder-policy",
            "cross-origin-resource-policy",
            "permissions-policy",
            "x-frame-options",
            "x-content-type-options",
            "content-type"
        )
        val out = mutableListOf<Pair<String, String>>()
        conn.headerFields.forEach { (name, values) ->
            val lower = name?.lowercase() ?: return@forEach
            if (lower in wanted) {
                values.forEach { value -> out.add(lower to value) }
            }
        }
        return out.take(32)
    }

    private fun fetch(
        url: String,
        allowPrivate: Boolean,
        deadlineNanos: Long
    ): FetchResult =
        when (val result = fetchBytes(
            url, allowPrivate, deadlineNanos, MAX_FETCH_BYTES,
            "text/html,application/xhtml+xml"
        )) {
            is BytesResult.Err -> FetchResult.Err(result.message)
            is BytesResult.Ok -> {
                val type = result.contentType?.substringBefore(';')?.trim()?.lowercase()
                if (type != null && type.isNotEmpty() &&
                    type !in setOf("text/html", "application/xhtml+xml", "text/plain")
                ) {
                    FetchResult.Err("Unsupported content type: $type")
                } else {
                    val charset = result.contentType
                        ?.substringAfter("charset=", "")?.trim()?.ifEmpty { null } ?: "UTF-8"
                    val html = try {
                        String(result.bytes, charset(charset))
                    } catch (_: Exception) {
                        String(result.bytes, Charsets.UTF_8)
                    }
                    FetchResult.Ok(result.finalUrl, html, result.headers)
                }
            }
        }

    /**
     * Fetch the external classic scripts Rust planned, in
     * order, under the same policy as the page plus script
     * caps (24 scripts, 256 KiB each, 1 MiB total, shared
     * load deadline). Private script targets are allowed
     * only when the page itself is private/local; a public
     * page's scripts can never reach the LAN. Failures are
     * returned as error records so Rust can count them
     * without executing anything. A stale generation stops
     * fetching further scripts.
     */
    private fun fetchScripts(
        plan: List<NativeEngine.ScriptPlanEntry>,
        page: FetchResult.Ok,
        deadlineNanos: Long,
        generation: Int
    ): List<NativeEngine.ExternalScript> {
        if (plan.isEmpty()) return emptyList()
        val pageHost = try { URL(page.finalUrl).host } catch (_: Exception) { "" }
        val pagePrivate = isPrivateHost(pageHost) || resolvesPrivate(pageHost)
        // Fetch scripts in parallel (was strictly sequential:
        // 24 scripts x RTT+TLS each). Order and the total
        // size cap are still applied in document order.
        val entries = plan.take(MAX_SCRIPTS)
        // Script budget: slow third-party scripts must not
        // block first render for the full 30s page deadline
        // (HN/crabbyfiles took 20-33s on Razr, mostly script
        // waits). Scripts not fetched in 6s become error
        // records and the page renders without them.
        val scriptDeadline = minOf(
            deadlineNanos, System.nanoTime() + 6_000_000_000L)
        val pool = Executors.newFixedThreadPool(6) { r ->
            Thread(r, "crabby-script").apply { isDaemon = true }
        }
        val futures = entries.map { entry ->
            pool.submit(Callable<BytesResult> {
                if (generation != loadGeneration ||
                    System.nanoTime() >= scriptDeadline
                ) {
                    BytesResult.Err("timed out before script fetch")
                } else {
                    fetchBytes(
                        entry.url, pagePrivate, scriptDeadline, MAX_SCRIPT_BYTES,
                        "text/javascript,application/javascript,*/*;q=0.1"
                    )
                }
            })
        }
        val out = mutableListOf<NativeEngine.ExternalScript>()
        var totalBytes = 0
        entries.forEachIndexed { i, entry ->
            val result = try {
                futures[i].get()
            } catch (e: Exception) {
                BytesResult.Err("${e.javaClass.simpleName}: ${e.message}")
            }
            when (result) {
                is BytesResult.Err -> out.add(
                    NativeEngine.ExternalScript(
                        entry.index, entry.url, ByteArray(0),
                        result.message, emptyList()
                    )
                )
                is BytesResult.Ok -> {
                    if (totalBytes + result.bytes.size > MAX_TOTAL_SCRIPT_BYTES) {
                        out.add(
                            NativeEngine.ExternalScript(
                                entry.index, result.finalUrl, ByteArray(0),
                                "over the total mobile script size cap", result.headers
                            )
                        )
                    } else {
                        totalBytes += result.bytes.size
                        out.add(
                            NativeEngine.ExternalScript(
                                entry.index, result.finalUrl, result.bytes,
                                null, result.headers
                            )
                        )
                    }
                }
            }
        }
        pool.shutdown()
        return out
    }

    // ------------------------------------------------------------ tabs/menu/store

    private fun showTabs() {
        val labels = tabs.mapIndexed { i, t ->
            (if (i == current) "● " else "○ ") + t.title + "\n" + t.url
        }.toTypedArray()
        AlertDialog.Builder(this)
            .setTitle("Tabs")
            .setItems(labels) { _, which ->
                current = which
                val tab = tabs[current]
                when (tab.url) { HOME -> showHome(); "about:fixture" -> showFixture(); else -> load(tab.url) }
                updateTabButton()
            }
            .setPositiveButton("New tab") { _, _ ->
                tabs.add(Tab(HOME))
                current = tabs.lastIndex
                showHome()
                updateTabButton()
            }
            .setNegativeButton("Close tab") { _, _ ->
                if (tabs.size > 1) {
                    tabs.removeAt(current)
                    current = current.coerceAtMost(tabs.lastIndex)
                    val tab = tabs[current]
                    when (tab.url) { HOME -> showHome(); "about:fixture" -> showFixture(); else -> load(tab.url) }
                    updateTabButton()
                }
            }
            .show()
    }

    private fun updateTabButton() {
        tabButton.text = tabs.size.toString()
    }

    private fun showMenu() {
        val items = arrayOf(
            "Reload",
            if (preferRendered) "Reader view (fallback)" else "Rendered view",
            "Rendering demo (fixture)",
            EnginePolicy.label(engineMode),
            "Open this page in Servo fallback",
            "Download this page/file", "Share page", "Open in other browser", "About"
        )
        AlertDialog.Builder(this)
            .setItems(items) { _, which ->
                when (which) {
                    0 -> if (tabs[current].url != HOME &&
                        tabs[current].url != "about:fixture"
                    ) load(tabs[current].url)
                    1 -> {
                        preferRendered = !preferRendered
                        Toast.makeText(
                            this,
                            if (preferRendered) {
                                "Rendered view preferred (reader fallback)"
                            } else "Reader view",
                            Toast.LENGTH_SHORT
                        ).show()
                        val here = tabs[current].url
                        if (here.startsWith("http")) load(here)
                    }
                    2 -> showFixture()
                    3 -> {
                        engineMode = EnginePolicy.nextMode(engineMode)
                        Toast.makeText(
                            this, EnginePolicy.label(engineMode),
                            Toast.LENGTH_LONG
                        ).show()
                    }
                    4 -> {
                        val here = tabs[current].url
                        if (here.startsWith("http")) {
                            startActivity(
                                Intent(this, ServoFallbackActivity::class.java)
                                    .putExtra("url", here)
                            )
                        } else Toast.makeText(
                            this, "Open a page first", Toast.LENGTH_SHORT
                        ).show()
                    }
                    5 -> {
                        val here = tabs[current].url
                        if (here.startsWith("http")) confirmDownload(here)
                        else Toast.makeText(this, "Nothing to download yet", Toast.LENGTH_SHORT).show()
                    }
                    6 -> {
                        if (!tabs[current].url.startsWith("http")) {
                            Toast.makeText(this, "Nothing to share yet", Toast.LENGTH_SHORT).show()
                            return@setItems
                        }
                        val send = Intent(Intent.ACTION_SEND).apply {
                            type = "text/plain"
                            putExtra(Intent.EXTRA_TEXT, tabs[current].url)
                        }
                        startActivity(Intent.createChooser(send, "Share page"))
                    }
                    7 -> try {
                        if (!tabs[current].url.startsWith("http")) {
                            Toast.makeText(this, "Nothing to open yet", Toast.LENGTH_SHORT).show()
                            return@setItems
                        }
                        startActivity(Intent(Intent.ACTION_VIEW, Uri.parse(tabs[current].url)))
                    } catch (_: Exception) {
                        Toast.makeText(this, "No other browser found", Toast.LENGTH_SHORT).show()
                    }
                    8 -> showMessage(
                        "About Crabby Browser",
                        NativeEngine.version() + "\n\n" +
                            "Own pure-Rust engine by default, Kotlin Android shell, " +
                            "Material You colors, " +
                            "regular black dark mode. Canvas rendering surface with reader " +
                            "fallback, plus a bounded slice " +
                            "of Crabby's own JavaScript (inline + external classic " +
                            "scripts; no script network/storage, no modules yet). " +
                            "Servo (MPL-2.0, some C dependencies) is fallback only " +
                            "for JS-heavy sites or explicit toggle \u2014 scoped " +
                            "Browser exception, not pure Rust while Servo ships. " +
                            "No WebView, no telemetry, no account.\n\n" +
                            "Free and open source (MIT). F-Droid + direct APK."
                    )
                }
            }
            .show()
    }

    private fun isDownloadable(url: String): Boolean {
        val path = try { URL(url).path.lowercase() } catch (_: Exception) { return false }
        return listOf(".pdf", ".zip", ".tar", ".gz", ".tgz", ".xz", ".bz2",
            ".apk", ".dmg", ".iso", ".csv", ".doc", ".docx", ".xls", ".xlsx",
            ".ppt", ".pptx", ".epub", ".bin", ".deb", ".rpm", ".msi", ".exe")
            .any { path.endsWith(it) }
    }

    /** Downloads via system DownloadManager: notification,
     *  Downloads folder, pause/resume handled by Android.
     *  Always confirm first (file name + host shown). */
    private fun confirmDownload(url: String) {
        val name = try {
            URL(url).path.substringAfterLast('/').ifEmpty { "download" }
        } catch (_: Exception) { "download" }
        AlertDialog.Builder(this)
            .setTitle("Download file?")
            .setMessage("$name\n\n$url")
            .setPositiveButton("Download") { _, _ ->
                try {
                    val req = DownloadManager.Request(Uri.parse(url))
                        .setTitle(name)
                        .setDescription(url)
                        .setNotificationVisibility(
                            DownloadManager.Request.VISIBILITY_VISIBLE_NOTIFY_COMPLETED)
                        .setDestinationInExternalPublicDir(
                            Environment.DIRECTORY_DOWNLOADS, name)
                    (getSystemService(Context.DOWNLOAD_SERVICE) as DownloadManager)
                        .enqueue(req)
                    Toast.makeText(this, "Downloading $name", Toast.LENGTH_LONG).show()
                } catch (e: Exception) {
                    Toast.makeText(this, "Download failed: ${e.message}",
                        Toast.LENGTH_LONG).show()
                }
            }
            .setNegativeButton("Cancel") { _, _ -> }
            .show()
    }

    private fun prefs() = getSharedPreferences("crabby-browser", MODE_PRIVATE)

    private fun toggleBookmark() {
        val url = tabs[current].url
        if (url == HOME) return
        val set = (prefs().getStringSet(KEY_BOOKMARKS, emptySet()) ?: emptySet()).toMutableSet()
        val added = if (set.contains(url)) {
            set.remove(url); false
        } else {
            set.add(url); true
        }
        prefs().edit().putStringSet(KEY_BOOKMARKS, set).apply()
        Toast.makeText(
            this,
            if (added) "Bookmarked" else "Bookmark removed",
            Toast.LENGTH_SHORT
        ).show()
    }

    private fun recordHistory(url: String) {
        val old = (prefs().getString(KEY_HISTORY, "") ?: "").split("\n").filter { it.isNotBlank() }
        val next = (listOf(url) + old.filter { it != url }).take(100)
        prefs().edit().putString(KEY_HISTORY, next.joinToString("\n")).apply()
    }

    companion object {
        private const val HOME = "about:home"
        private const val KEY_BOOKMARKS = "bookmarks"
        private const val KEY_RENDERED = "prefer_rendered"
        private const val KEY_HISTORY = "history"
        private const val KEY_TRUSTED_HOSTS = "trusted_hosts"
        private const val KEY_ENGINE_MODE = "engine_mode"
        private const val MAX_FETCH_BYTES = 2 * 1024 * 1024
        private const val MAX_SCRIPTS = 24
        private const val MAX_SCRIPT_BYTES = 256 * 1024
        private const val MAX_TOTAL_SCRIPT_BYTES = 1024 * 1024
        private const val PER_READ_TIMEOUT_MS = 15_000L
        private const val TOTAL_DEADLINE_MS = 30_000L
        private const val SET_VALUE_DEBOUNCE_MS = 200L
        private const val TIMER_MIN_MS = 16L
        private const val TIMER_MAX_MS = 60_000L
        private const val TIMER_POLL_MS = 500L
    }
}
