package com.crabbyfiles.browser

/**
 * JVM test for the CBDL1 parser/writer/fixture (no Android
 * deps in DisplayList.kt). Run:
 *   kotlinc DisplayList.kt DisplayListTest.kt -include-runtime -d /tmp/dl-test.jar
 *   java -jar /tmp/dl-test.jar
 */
fun main() {
    var checks = 0
    fun check(cond: Boolean, name: String) {
        checks++
        if (!cond) throw AssertionError("FAIL: $name")
        println("ok $checks - $name")
    }

    // Fixture round-trip.
    val fixture = DisplayList.parse(DisplayListFixture.build(390f, dark = false))
    check(fixture != null, "fixture parses")
    fixture!!
    check(fixture.docWidthCss == 390f, "fixture width = viewport")
    check(fixture.docHeightCss > 800f, "fixture taller than viewport (scrolls)")
    check(fixture.links.size == 3, "fixture has 3 links")
    check(fixture.ops.any { it is DisplayOp.Rect }, "fixture has rects")
    check(fixture.ops.any { it is DisplayOp.Text }, "fixture has text runs")
    check(fixture.ops.any { it is DisplayOp.ImageBytes }, "fixture has inline image")
    check(fixture.ops.any { it is DisplayOp.ImageUrl }, "fixture has URL image")
    check(fixture.ops.any { it is DisplayOp.ClipPush }, "fixture has clip")

    // Hit-testing: centre of first link hits it; far corner misses.
    val first = fixture.links[0]
    check(
        fixture.linkAt(first.x + first.w / 2, first.y + first.h / 2)?.href ==
            "https://example.com/",
        "linkAt hits first link"
    )
    check(fixture.linkAt(1f, 1f) == null, "linkAt misses empty corner")

    // Topmost region wins.
    val overlap = DisplayList.parse(
        DisplayListBuilder(300f, 300f, 0, "t", "https://x.example/")
            .link(0f, 0f, 100f, 100f, "https://under.example/")
            .link(0f, 0f, 100f, 100f, "https://over.example/")
            .build()
    )!!
    check(
        overlap.linkAt(50f, 50f)?.href == "https://over.example/",
        "later link region is on top"
    )

    // Fail-closed parsing.
    val good = DisplayListFixture.build(390f, dark = true)
    check(DisplayList.parse(good) != null, "dark fixture parses")
    check(DisplayList.parse(good.copyOf(good.size - 3)) == null, "truncated rejected")
    check(DisplayList.parse(good + byteArrayOf(0)) == null, "trailing bytes rejected")
    check(DisplayList.parse(ByteArray(0)) == null, "empty rejected")
    val badMagic = good.copyOf(); badMagic[0] = 'X'.code.toByte()
    check(DisplayList.parse(badMagic) == null, "bad magic rejected")
    val unknownTag = DisplayListBuilder(300f, 300f, 0, "t", "https://x.example/")
        .rect(0f, 0f, 10f, 10f, 0f, 0xFF000000.toInt())
        .build()
    // Flip the single op tag (last 33 bytes are the rect op).
    unknownTag[unknownTag.size - 33] = 99
    check(DisplayList.parse(unknownTag) == null, "unknown op tag rejected")
    val nanCoord = DisplayListBuilder(300f, 300f, 0, "t", "https://x.example/")
        .rect(Float.NaN, 0f, 10f, 10f, 0f, 0xFF000000.toInt())
        .build()
    check(DisplayList.parse(nanCoord) == null, "NaN coordinate rejected")
    val badImageScheme = DisplayListBuilder(300f, 300f, 0, "t", "https://x.example/")
        .imageUrl(0f, 0f, 10f, 10f, "file:///etc/passwd", "x")
        .build()
    check(DisplayList.parse(badImageScheme) == null, "non-http image URL rejected")
    val unbalanced = DisplayListBuilder(300f, 300f, 0, "t", "https://x.example/")
        .clipPush(0f, 0f, 10f, 10f)
        .build()
    check(DisplayList.parse(unbalanced) == null, "unbalanced clip rejected")

    println("ALL $checks CHECKS PASSED")
}
