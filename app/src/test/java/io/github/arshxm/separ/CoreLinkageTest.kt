package io.github.arshxm.separ

import io.github.arshxm.separ.core.model.Confidence
import io.github.arshxm.separ.core.model.Finding
import io.github.arshxm.separ.core.model.SeparJson
import io.github.arshxm.separ.core.model.Severity
import io.github.arshxm.separ.core.model.Source
import org.junit.Assert.assertEquals
import org.junit.Test

class CoreLinkageTest {

    @Test
    fun `finding round-trips through SeparJson compact from app module`() {
        val original = Finding(
            id = "linkage-probe",
            title = "Core linkage verified",
            source = Source.HEURISTIC,
            severity = Severity.INFO,
            confidence = Confidence.HIGH,
            location = "AndroidManifest.xml",
            evidence = "smoke-check",
            explanation = "Verifies :app links against :core.",
            references = emptyList(),
            author = null
        )

        val json = SeparJson.compact.encodeToString(Finding.serializer(), original)
        val decoded = SeparJson.compact.decodeFromString(Finding.serializer(), json)
        assertEquals(original, decoded)
    }
}
