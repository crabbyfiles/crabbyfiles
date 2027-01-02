package com.crabbyfiles.browser
import org.junit.Assert.assertEquals
import org.junit.Test
class EnginePolicyTest {
    @Test fun ownIsDefault() {
        assertEquals(EnginePolicy.Engine.OWN,
            EnginePolicy.decide("https://example.com/", EnginePolicy.Mode.AUTO))
        assertEquals(EnginePolicy.Engine.OWN,
            EnginePolicy.decide("https://news.ycombinator.com/", EnginePolicy.Mode.AUTO))
    }
    @Test fun jsHeavyAutoFallsBack() {
        assertEquals(EnginePolicy.Engine.SERVO,
            EnginePolicy.decide("https://m.youtube.com/", EnginePolicy.Mode.AUTO))
        assertEquals(EnginePolicy.Engine.SERVO,
            EnginePolicy.decide("https://www.google.com/", EnginePolicy.Mode.AUTO))
    }
    @Test fun ownOnlyNeverFallsBack() {
        assertEquals(EnginePolicy.Engine.OWN,
            EnginePolicy.decide("https://m.youtube.com/", EnginePolicy.Mode.OWN_ONLY))
    }
    @Test fun lookalikeHostStaysOwn() {
        assertEquals(EnginePolicy.Engine.OWN,
            EnginePolicy.decide("https://notyoutube.com/", EnginePolicy.Mode.AUTO))
        assertEquals(EnginePolicy.Engine.OWN,
            EnginePolicy.decide("https://youtube.com.evil.example/", EnginePolicy.Mode.AUTO))
    }
}
