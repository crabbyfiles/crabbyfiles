package com.crabbyfiles.browser

/**
 * JVM test for form-control hit-testing, shell input state
 * and the page-session protocol (no Android deps in
 * DisplayList.kt / FormState.kt). Run:
 *   kotlinc DisplayList.kt FormState.kt InteractionTest.kt \
 *     -include-runtime -d /tmp/interaction-test.jar
 *   java -jar /tmp/interaction-test.jar
 */
fun main() {
    var checks = 0
    fun check(cond: Boolean, name: String) {
        checks++
        if (!cond) throw AssertionError("FAIL: $name")
        println("ok $checks - $name")
    }

    // Fixture carries interactive controls of every basic kind.
    val fixture = DisplayList.parse(DisplayListFixture.build(390f, dark = false))!!
    check(fixture.controls.size == 7, "fixture has 7 controls")
    check(
        fixture.controls.map { it.kind } == listOf(
            ControlKind.TEXT, ControlKind.PASSWORD, ControlKind.SELECT,
            ControlKind.CHECKBOX, ControlKind.RADIO, ControlKind.RADIO,
            ControlKind.BUTTON
        ),
        "fixture control kinds in order"
    )
    val textField = fixture.controls[0]
    check(
        fixture.controlAt(
            textField.x + textField.w / 2, textField.y + textField.h / 2
        )?.nodeId == 1,
        "controlAt hits text field"
    )
    check(fixture.controlAt(1f, 1f) == null, "controlAt misses empty corner")
    check(
        fixture.controls[2].options == listOf("Alpha", "Beta", "Gamma"),
        "select options round-trip"
    )

    // Paint order decides across kinds, both ways.
    val controlOverLink = DisplayList.parse(
        DisplayListBuilder(300f, 300f, 0, "t", "https://x.example/")
            .link(0f, 0f, 100f, 100f, "https://under.example/")
            .control(0f, 0f, 100f, 100f, 9, ControlKind.BUTTON, value = "Go")
            .build()
    )!!
    check(
        (controlOverLink.hitAt(50f, 50f) as? HitTarget.Control)
            ?.region?.nodeId == 9,
        "later control wins over link"
    )
    check(controlOverLink.linkAt(50f, 50f) == null, "covered link does not hit")
    val linkOverControl = DisplayList.parse(
        DisplayListBuilder(300f, 300f, 0, "t", "https://x.example/")
            .control(0f, 0f, 100f, 100f, 9, ControlKind.BUTTON, value = "Go")
            .link(0f, 0f, 100f, 100f, "https://over.example/")
            .build()
    )!!
    check(
        (linkOverControl.hitAt(50f, 50f) as? HitTarget.Link)
            ?.region?.href == "https://over.example/",
        "later link wins over control"
    )

    // Fail-closed control parsing.
    val v1WithControl = DisplayListBuilder(
        300f, 300f, 0, "t", "https://x.example/", version = 1
    ).control(0f, 0f, 10f, 10f, 1, ControlKind.TEXT).build()
    check(
        DisplayList.parse(v1WithControl) == null,
        "v1 list carrying control region rejected"
    )
    val dupNode = DisplayListBuilder(300f, 300f, 0, "t", "https://x.example/")
        .control(0f, 0f, 10f, 10f, 1, ControlKind.TEXT)
        .control(0f, 20f, 10f, 10f, 1, ControlKind.TEXT)
        .build()
    check(DisplayList.parse(dupNode) == null, "duplicate nodeId rejected")
    val tooManyOptions = DisplayListBuilder(300f, 300f, 0, "t", "https://x.example/")
        .control(
            0f, 0f, 10f, 10f, 1, ControlKind.SELECT,
            options = List(DisplayList.MAX_SELECT_OPTIONS + 1) { "o$it" }
        )
        .build()
    check(
        DisplayList.parse(tooManyOptions) == null,
        "select over option cap rejected"
    )
    val optionsOnText = DisplayListBuilder(300f, 300f, 0, "t", "https://x.example/")
        .control(
            0f, 0f, 10f, 10f, 1, ControlKind.TEXT, options = listOf("x")
        )
        .build()
    check(
        DisplayList.parse(optionsOnText) == null,
        "options on non-select rejected"
    )
    // v1 lists without controls still parse (engine today).
    val v1Plain = DisplayListBuilder(
        300f, 300f, 0, "t", "https://x.example/", version = 1
    ).link(0f, 0f, 10f, 10f, "https://x.example/").build()
    check(DisplayList.parse(v1Plain) != null, "plain v1 list still parses")

    // Form state: focus, echo, masking, cap.
    val state = FormState()
    val all = fixture.controls
    val focus = state.onTap(textField, all)
    check(focus is TapEffect.FocusText, "tap text field focuses")
    check(state.focusedNodeId == 1, "focused node recorded")
    state.setText(1, "hello")
    check(state.effectiveValue(textField) == "hello", "typed echo value")
    val password = fixture.controls[1]
    state.setText(2, "secret")
    check(state.displayText(password) == "••••••", "password echo masked")
    state.setText(1, "x".repeat(FormState.MAX_INPUT_CHARS + 50))
    check(
        state.effectiveValue(textField).length == FormState.MAX_INPUT_CHARS,
        "input capped"
    )
    state.blur()
    check(state.focusedNodeId == null, "blur clears focus")

    // Button dispatch effect; disabled swallows.
    val button = fixture.controls[6]
    check(
        state.onTap(button, all) is TapEffect.DispatchClick,
        "tap button dispatches click"
    )
    val disabled = button.copy(disabled = true)
    check(state.onTap(disabled, all) is TapEffect.None, "disabled tap is none")

    // Checkbox toggle + radio group exclusivity.
    val checkbox = fixture.controls[3]
    val toggled = state.onTap(checkbox, all)
    check(
        toggled is TapEffect.Toggled && toggled.checked,
        "checkbox toggles on"
    )
    check(state.effectiveChecked(checkbox), "checkbox override on")
    val radioTwo = fixture.controls[5]
    state.onTap(radioTwo, all)
    check(state.effectiveChecked(radioTwo), "radio two checked")
    check(
        !state.effectiveChecked(fixture.controls[4]),
        "radio one unchecked by group"
    )

    // Select picker effect + choice validation.
    val select = fixture.controls[2]
    check(
        state.onTap(select, all) is TapEffect.OpenSelect,
        "tap select opens picker"
    )
    state.chooseSelect(select, "Beta")
    check(state.effectiveValue(select) == "Beta", "select choice applied")
    state.chooseSelect(select, "NotAnOption")
    check(state.effectiveValue(select) == "Beta", "bogus choice refused")

    // Reconcile: engine catches up / node vanishes / focus dies.
    state.setText(1, "hello")
    val repaint = DisplayList.parse(
        DisplayListBuilder(390f, 800f, 0, "t", "https://x.example/")
            .control(
                textField.x, textField.y, textField.w, textField.h,
                1, ControlKind.TEXT, value = "hello", label = "Type here"
            )
            .build()
    )!!
    state.onTap(textField, all)
    state.reconcile(repaint)
    check(!state.hasValueOverride(1), "matched override dropped on repaint")
    check(state.focusedNodeId == 1, "focus survives repaint")
    check(!state.hasCheckedOverride(4), "vanished node override dropped")
    val empty = DisplayList.parse(
        DisplayListBuilder(390f, 800f, 0, "t", "https://x.example/").build()
    )!!
    state.reconcile(empty)
    check(state.focusedNodeId == null, "focus dropped when node vanishes")

    // Session protocol (CBSS1 header + CBDL1 tail, the
    // engine's actual format) round-trip + fail-closed parsing.
    val listBytes = DisplayListFixture.build(390f, dark = false)
    fun frame(
        vararg header: Pair<String, String>,
        tail: ByteArray? = null
    ): ByteArray = SessionProtocol.encode(header.toList(), tail)
    val baseHeader = arrayOf(
        "session" to "42", "repaint" to "1", "title" to "T",
        "url" to "https://x.example/", "next_timer_ms" to "250",
        "pending_timers" to "1", "listeners" to "3",
        "default_prevented" to "0", "scripts" to "2,0,1",
        "hit_kind" to "button", "hit_path" to "0,1,2",
        "hit_href" to "", "hit_value" to "", "hit_checked" to "0",
        "hit_disabled" to "0", "hit_tag" to "button", "hit_id" to "go",
        "focus_path" to "", "focus_kind" to "none", "focus_value" to "",
        "console" to "hello", "error" to "boom"
    )
    val update = SessionProtocol.parse(frame(*baseHeader, tail = listBytes))
    check(update != null, "session update parses")
    check(update!!.sessionId == 42L, "session id round-trips")
    check(update.repaint, "repaint flag round-trips")
    check(update.nextTimerDelayMs == 250L, "timer delay round-trips")
    check(update.displayList?.controls?.size == 7, "session list carries controls")
    check(update.hitHref == null, "empty hit_href is null")
    check(update.hitKind == "button" && update.hitId == "go", "hit fields round-trip")
    check(update.scripts == Triple(2, 0, 1), "scripts counts round-trip")
    check(update.console == listOf("hello"), "console lines collected")
    check(update.errors == listOf("boom"), "error lines collected")
    check(!update.focusIsText, "no focus is not text focus")

    val navHeader = baseHeader.map {
        when (it.first) {
            "repaint" -> "repaint" to "0"
            "hit_kind" -> "hit_kind" to "link"
            "hit_href" -> "hit_href" to "https://x.example/next"
            "next_timer_ms" -> "next_timer_ms" to "-1"
            else -> it
        }
    }.toTypedArray()
    val nav = SessionProtocol.parse(frame(*navHeader))
    check(nav?.hitHref == "https://x.example/next", "hit_href round-trips")
    check(nav?.displayList == null, "repaint=0 keeps previous list")
    check(nav?.nextTimerDelayMs == SessionProtocol.NO_TIMER, "no-timer sentinel")

    val focusHeader = baseHeader.map {
        when (it.first) {
            "focus_path" -> "focus_path" to "0,1,4"
            "focus_kind" -> "focus_kind" to "text"
            "focus_value" -> "focus_value" to "typed"
            else -> it
        }
    }.toTypedArray()
    val focused = SessionProtocol.parse(frame(*focusHeader, tail = listBytes))
    check(focused?.focusIsText == true, "text focus detected")
    check(focused?.focusValue == "typed", "focus value round-trips")

    check(
        SessionProtocol.parse(
            frame("session" to "0", "repaint" to "0", "next_timer_ms" to "-1")
        ) == null,
        "zero session id rejected"
    )
    check(
        SessionProtocol.parse(
            frame("session" to "42", "repaint" to "0", "next_timer_ms" to "-2")
        ) == null,
        "bad timer delay rejected"
    )
    check(
        SessionProtocol.parse(
            frame(
                "session" to "42", "repaint" to "1",
                "next_timer_ms" to "-1", tail = byteArrayOf(1, 2, 3)
            )
        ) == null,
        "garbage display list rejected whole"
    )
    check(
        SessionProtocol.parse(
            frame(
                "session" to "42", "repaint" to "0",
                "next_timer_ms" to "-1", tail = listBytes
            )
        ) == null,
        "repaint=0 with tail rejected"
    )
    check(
        SessionProtocol.parse(
            frame("session" to "42", "repaint" to "1", "next_timer_ms" to "-1")
        ) == null,
        "repaint=1 without tail rejected"
    )
    val good = frame(
        "session" to "42", "repaint" to "0", "next_timer_ms" to "-1"
    )
    check(
        SessionProtocol.parse(good.copyOf(good.size - 2)) == null,
        "truncated frame rejected"
    )
    check(
        SessionProtocol.parse(byteArrayOf(1, 2, 3)) == null,
        "short frame rejected"
    )

    // Request encoders: exact wire sizes.
    check(
        SessionProtocol.clickRequest(1L, 3f, 4f).size == 8 + 4 + 4,
        "click request size"
    )
    val setInput = SessionProtocol.setInputRequest(
        1L, "", "hi", SessionProtocol.INPUT_EVENT
    )
    check(
        setInput.size == 8 + 4 + 4 + 2 + 1,
        "set-input request size"
    )
    check(
        setInput.last() == SessionProtocol.INPUT_EVENT.toByte(),
        "set-input mode encodes"
    )
    check(
        SessionProtocol.dispatchRequest(1L, "keydown", "0,1", "Enter", null)
            .size == 8 + (4 + 7) + (4 + 3) + (4 + 5) + 1,
        "dispatch request size"
    )
    check(SessionProtocol.tickRequest(1L).size == 8, "tick request size")
    check(
        SessionProtocol.renderRequest(1L, 390f, 2.625f, true).size ==
            8 + 4 + 4 + 1,
        "render request size"
    )
    check(SessionProtocol.closeRequest(1L).size == 8, "close request size")

    println("ALL $checks CHECKS PASSED")
}
