package io.github.arshxm.separ.ui.scan

import io.github.arshxm.separ.core.model.Confidence
import io.github.arshxm.separ.core.model.Finding
import io.github.arshxm.separ.core.model.Severity
import io.github.arshxm.separ.core.model.Source
import io.github.arshxm.separ.scan.InstalledAppSummary
import org.junit.Assert.assertEquals
import org.junit.Test

class InstalledAppUiLogicTest {

    private val sampleApps = listOf(
        InstalledAppSummary(
            packageName = "org.fieldnotes.scanner",
            appLabel = "Fieldnotes Scanner",
            versionName = "2.4.1",
            versionCode = 241L,
            isSystemApp = false
        ),
        InstalledAppSummary(
            packageName = "com.northwind.pay",
            appLabel = "Northwind Pay",
            versionName = "4.12.0",
            versionCode = 4120L,
            isSystemApp = false
        ),
        InstalledAppSummary(
            packageName = "com.android.systemui",
            appLabel = "System UI",
            versionName = "15",
            versionCode = 35L,
            isSystemApp = true
        )
    )

    private fun sampleFinding(
        id: String,
        severity: Severity,
        confidence: Confidence = Confidence.MEDIUM,
        location: String = "AndroidManifest.xml"
    ): Finding {
        return Finding(
            id = id,
            title = "Title for $id",
            source = Source.YAML,
            severity = severity,
            confidence = confidence,
            location = location,
            evidence = "evidence",
            explanation = "Explanation for $id.",
            references = emptyList(),
            author = "Separ"
        )
    }

    @Test
    fun `filterInstalledApps excludes system apps by default and matches label or package case-insensitively`() {
        val userOnly = filterInstalledApps(
            apps = sampleApps,
            query = "",
            showSystemApps = false
        )
        assertEquals(
            listOf("org.fieldnotes.scanner", "com.northwind.pay"),
            userOnly.map { it.packageName }
        )

        val withSystem = filterInstalledApps(
            apps = sampleApps,
            query = "   ",
            showSystemApps = true
        )
        assertEquals(
            listOf("org.fieldnotes.scanner", "com.northwind.pay", "com.android.systemui"),
            withSystem.map { it.packageName }
        )

        val labelMatch = filterInstalledApps(
            apps = sampleApps,
            query = "NORTHWIND",
            showSystemApps = false
        )
        assertEquals(listOf("com.northwind.pay"), labelMatch.map { it.packageName })

        val packageMatch = filterInstalledApps(
            apps = sampleApps,
            query = "FIELDNOTES.SCANNER",
            showSystemApps = false
        )
        assertEquals(listOf("org.fieldnotes.scanner"), packageMatch.map { it.packageName })

        val systemMatch = filterInstalledApps(
            apps = sampleApps,
            query = "systemui",
            showSystemApps = true
        )
        assertEquals(listOf("com.android.systemui"), systemMatch.map { it.packageName })

        val hiddenSystemMatch = filterInstalledApps(
            apps = sampleApps,
            query = "systemui",
            showSystemApps = false
        )
        assertEquals(emptyList<InstalledAppSummary>(), hiddenSystemMatch)
    }

    @Test
    fun `filterFindingsBySeverity preserves FindingOrder and handles empty and multi-severity filters`() {
        val infoLow = sampleFinding("rule-info-low", Severity.INFO, Confidence.LOW, "AndroidManifest.xml:20")
        val infoHigh = sampleFinding("rule-info-high", Severity.INFO, Confidence.HIGH, "AndroidManifest.xml:10")
        val suspicious = sampleFinding("rule-suspicious", Severity.SUSPICIOUS, Confidence.MEDIUM, "AndroidManifest.xml:5")
        val malicious = sampleFinding("rule-malicious", Severity.MALICIOUS, Confidence.HIGH, "AndroidManifest.xml:1")

        // Input intentionally out of FindingOrder
        val unsorted = listOf(infoLow, suspicious, infoHigh, malicious)

        val allSorted = filterFindingsBySeverity(unsorted, emptySet())
        assertEquals(
            listOf("rule-malicious", "rule-suspicious", "rule-info-high", "rule-info-low"),
            allSorted.map { it.id }
        )

        val infoOnly = filterFindingsBySeverity(unsorted, setOf(Severity.INFO))
        assertEquals(
            listOf("rule-info-high", "rule-info-low"),
            infoOnly.map { it.id }
        )

        val maliciousAndInfo = filterFindingsBySeverity(unsorted, setOf(Severity.INFO, Severity.MALICIOUS))
        assertEquals(
            listOf("rule-malicious", "rule-info-high", "rule-info-low"),
            maliciousAndInfo.map { it.id }
        )
    }

    @Test
    fun `countFindingsBySeverity returns exact counts for all severities`() {
        val findings = listOf(
            sampleFinding("m1", Severity.MALICIOUS),
            sampleFinding("s1", Severity.SUSPICIOUS),
            sampleFinding("s2", Severity.SUSPICIOUS),
            sampleFinding("i1", Severity.INFO),
            sampleFinding("i2", Severity.INFO),
            sampleFinding("i3", Severity.INFO)
        )

        val counts = countFindingsBySeverity(findings)
        assertEquals(1, counts[Severity.MALICIOUS])
        assertEquals(2, counts[Severity.SUSPICIOUS])
        assertEquals(3, counts[Severity.INFO])

        val emptyCounts = countFindingsBySeverity(emptyList())
        assertEquals(0, emptyCounts[Severity.MALICIOUS])
        assertEquals(0, emptyCounts[Severity.SUSPICIOUS])
        assertEquals(0, emptyCounts[Severity.INFO])
    }
}
