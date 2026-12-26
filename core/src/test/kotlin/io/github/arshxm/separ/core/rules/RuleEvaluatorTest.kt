package io.github.arshxm.separ.core.rules

import io.github.arshxm.separ.core.manifest.ApplicationFlags
import io.github.arshxm.separ.core.manifest.ComponentType
import io.github.arshxm.separ.core.manifest.IntentFilter
import io.github.arshxm.separ.core.manifest.ManifestComponent
import io.github.arshxm.separ.core.manifest.ManifestLineNumbers
import io.github.arshxm.separ.core.manifest.ParsedManifest
import io.github.arshxm.separ.core.model.Confidence
import io.github.arshxm.separ.core.model.Severity
import io.github.arshxm.separ.core.signing.CertificateDetails
import io.github.arshxm.separ.core.signing.SignatureInfo
import io.github.arshxm.separ.core.signing.SignatureSchemeStatus
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.BeforeAll
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.TestInstance
import java.io.File

@TestInstance(TestInstance.Lifecycle.PER_CLASS)
class RuleEvaluatorTest {

    private lateinit var rulesById: Map<String, YamlRule>

    @BeforeAll
    fun setUp() {
        val rulesDir = File("../rules/yaml").takeIf { it.exists() } ?: File("rules/yaml")
        val rules = YamlRuleLoader.loadRulesFromDirectory(rulesDir)
        rulesById = rules.associateBy { it.id }
        assertEquals(9, rulesById.size, "Must load all 9 seed rules for testing")
    }

    private fun rule(id: String): YamlRule = rulesById.getValue(id)

    private fun createDebugSignatureInfo(): SignatureInfo {
        return SignatureInfo(
            v1Status = SignatureSchemeStatus.PRESENT,
            v2Status = SignatureSchemeStatus.PRESENT,
            v3Status = SignatureSchemeStatus.NOT_PRESENT,
            isVerified = true,
            hasDebugCertificate = true,
            certificates = listOf(
                CertificateDetails(
                    subject = "CN=Android Debug, O=Android, C=US",
                    issuer = "CN=Android Debug, O=Android, C=US",
                    validFrom = "2020-01-01",
                    validTo = "2050-01-01",
                    signatureAlgorithm = "SHA256withRSA",
                    sha256Fingerprint = "AA:BB:CC:DD:EE:FF",
                    sha1Fingerprint = "11:22:33:44",
                    isDebugCertificate = true
                )
            )
        )
    }

    private fun createReleaseSignatureInfo(): SignatureInfo {
        return SignatureInfo(
            v1Status = SignatureSchemeStatus.PRESENT,
            v2Status = SignatureSchemeStatus.PRESENT,
            v3Status = SignatureSchemeStatus.PRESENT,
            isVerified = true,
            hasDebugCertificate = false,
            certificates = listOf(
                CertificateDetails(
                    subject = "CN=Release Key, O=Production Corp, C=US",
                    issuer = "CN=Release Key, O=Production Corp, C=US",
                    validFrom = "2020-01-01",
                    validTo = "2050-01-01",
                    signatureAlgorithm = "SHA256withRSA",
                    sha256Fingerprint = "00:11:22:33:44:55",
                    sha1Fingerprint = "55:44:33:22",
                    isDebugCertificate = false
                )
            )
        )
    }

    // --- Rule 1: perm-overlay-accessibility ---

    @Test
    fun `test perm-overlay-accessibility matches when both overlay and accessibility service present`() {
        val manifest = ParsedManifest(
            packageName = "com.example.overlay",
            permissions = listOf("android.permission.SYSTEM_ALERT_WINDOW"),
            components = listOf(
                ManifestComponent(
                    type = ComponentType.SERVICE,
                    name = "com.example.overlay.MyAccessibilityService",
                    permission = "android.permission.BIND_ACCESSIBILITY_SERVICE",
                    effectiveExported = true
                )
            )
        )
        val lineNumbers = ManifestLineNumbers(
            permissionLines = mapOf("android.permission.SYSTEM_ALERT_WINDOW" to 10),
            componentLines = mapOf("com.example.overlay.MyAccessibilityService" to 25)
        )

        val findings = RuleEvaluator.evaluate(listOf(rule("perm-overlay-accessibility")), manifest, null, lineNumbers)
        assertEquals(1, findings.size)
        val f = findings.first()
        assertEquals("perm-overlay-accessibility", f.id)
        assertEquals("Separ", f.author)
        assertEquals(Severity.SUSPICIOUS, f.severity)
        assertEquals(Confidence.MEDIUM, f.confidence)
        assertEquals("AndroidManifest.xml:10", f.location)
        assertTrue(f.evidence.contains("SYSTEM_ALERT_WINDOW"))
        assertTrue(f.evidence.contains("BIND_ACCESSIBILITY_SERVICE"))
    }

    @Test
    fun `test perm-overlay-accessibility does not match when overlay permission is missing`() {
        val manifest = ParsedManifest(
            packageName = "com.example.overlay",
            permissions = listOf("android.permission.INTERNET"),
            components = listOf(
                ManifestComponent(
                    type = ComponentType.SERVICE,
                    name = "com.example.overlay.MyAccessibilityService",
                    permission = "android.permission.BIND_ACCESSIBILITY_SERVICE",
                    effectiveExported = true
                )
            )
        )

        val findings = RuleEvaluator.evaluate(listOf(rule("perm-overlay-accessibility")), manifest, null)
        assertTrue(findings.isEmpty())
    }

    // --- Rule 2: perm-sms-notification-listener ---

    @Test
    fun `test perm-sms-notification-listener matches on SMS permission and notification listener service`() {
        val manifest = ParsedManifest(
            packageName = "com.example.sms",
            permissions = listOf("android.permission.RECEIVE_SMS"),
            components = listOf(
                ManifestComponent(
                    type = ComponentType.SERVICE,
                    name = "com.example.sms.MyNotificationListener",
                    permission = "android.permission.BIND_NOTIFICATION_LISTENER_SERVICE",
                    effectiveExported = true
                )
            )
        )

        val findings = RuleEvaluator.evaluate(listOf(rule("perm-sms-notification-listener")), manifest, null)
        assertEquals(1, findings.size)
        assertEquals("perm-sms-notification-listener", findings.first().id)
        assertEquals(Severity.SUSPICIOUS, findings.first().severity)
        assertEquals(Confidence.MEDIUM, findings.first().confidence)
    }

    @Test
    fun `test perm-sms-notification-listener does not match when no SMS permission declared`() {
        val manifest = ParsedManifest(
            packageName = "com.example.sms",
            permissions = listOf("android.permission.CAMERA"),
            components = listOf(
                ManifestComponent(
                    type = ComponentType.SERVICE,
                    name = "com.example.sms.MyNotificationListener",
                    permission = "android.permission.BIND_NOTIFICATION_LISTENER_SERVICE",
                    effectiveExported = true
                )
            )
        )

        val findings = RuleEvaluator.evaluate(listOf(rule("perm-sms-notification-listener")), manifest, null)
        assertTrue(findings.isEmpty())
    }

    // --- Rule 3: perm-install-query ---

    @Test
    fun `test perm-install-query matches when both REQUEST_INSTALL_PACKAGES and QUERY_ALL_PACKAGES declared`() {
        val manifest = ParsedManifest(
            packageName = "com.example.dropper",
            permissions = listOf(
                "android.permission.REQUEST_INSTALL_PACKAGES",
                "android.permission.QUERY_ALL_PACKAGES"
            )
        )

        val findings = RuleEvaluator.evaluate(listOf(rule("perm-install-query")), manifest, null)
        assertEquals(1, findings.size)
        assertEquals("perm-install-query", findings.first().id)
        assertEquals(Severity.INFO, findings.first().severity)
        assertEquals(Confidence.MEDIUM, findings.first().confidence)
    }

    @Test
    fun `test perm-install-query does not match when only one permission is present`() {
        val manifest = ParsedManifest(
            packageName = "com.example.store",
            permissions = listOf("android.permission.REQUEST_INSTALL_PACKAGES")
        )

        val findings = RuleEvaluator.evaluate(listOf(rule("perm-install-query")), manifest, null)
        assertTrue(findings.isEmpty())
    }

    // --- Rule 4: sign-debug-cert ---

    @Test
    fun `test sign-debug-cert matches debug certificate`() {
        val sigInfo = createDebugSignatureInfo()
        val findings = RuleEvaluator.evaluate(listOf(rule("sign-debug-cert")), null, sigInfo)
        assertEquals(1, findings.size)
        val f = findings.first()
        assertEquals("sign-debug-cert", f.id)
        assertEquals(Severity.INFO, f.severity)
        assertEquals(Confidence.HIGH, f.confidence)
        assertEquals("META-INF/", f.location)
        assertTrue(f.evidence.contains("Android Debug"))
        assertFalse(f.evidence.contains("[signature not verified]"))
    }

    @Test
    fun `test sign-debug-cert appends signature not verified note when isVerified is false`() {
        val sigInfo = createDebugSignatureInfo().copy(isVerified = false)
        val findings = RuleEvaluator.evaluate(listOf(rule("sign-debug-cert")), null, sigInfo)
        assertEquals(1, findings.size)
        val f = findings.first()
        assertTrue(f.evidence.contains("Android Debug"))
        assertTrue(f.evidence.endsWith("[signature not verified]"))
    }

    @Test
    fun `test sign-debug-cert does not match production release certificate`() {
        val sigInfo = createReleaseSignatureInfo()
        val findings = RuleEvaluator.evaluate(listOf(rule("sign-debug-cert")), null, sigInfo)
        assertTrue(findings.isEmpty())
    }

    // --- Rule 5: vuln-debuggable ---

    @Test
    fun `test vuln-debuggable matches explicit debuggable true`() {
        val manifest = ParsedManifest(
            packageName = "com.example.app",
            applicationFlags = ApplicationFlags(debuggable = true)
        )
        val lineNumbers = ManifestLineNumbers(applicationFlagLines = mapOf("debuggable" to 14))

        val findings = RuleEvaluator.evaluate(listOf(rule("vuln-debuggable")), manifest, null, lineNumbers)
        assertEquals(1, findings.size)
        val f = findings.first()
        assertEquals("vuln-debuggable", f.id)
        assertEquals(Severity.INFO, f.severity)
        assertEquals(Confidence.HIGH, f.confidence)
        assertEquals("AndroidManifest.xml:14", f.location)
        assertTrue(f.evidence.contains("android:debuggable=\"true\""))
    }

    @Test
    fun `test vuln-debuggable does not match when debuggable is false`() {
        val manifest = ParsedManifest(
            packageName = "com.example.app",
            applicationFlags = ApplicationFlags(debuggable = false)
        )

        val findings = RuleEvaluator.evaluate(listOf(rule("vuln-debuggable")), manifest, null)
        assertTrue(findings.isEmpty())
    }

    // --- Rule 6: vuln-allow-backup ---

    @Test
    fun `test vuln-allow-backup matches when allowBackup is true`() {
        val manifest = ParsedManifest(
            packageName = "com.example.app",
            applicationFlags = ApplicationFlags(allowBackup = true)
        )

        val findings = RuleEvaluator.evaluate(listOf(rule("vuln-allow-backup")), manifest, null)
        assertEquals(1, findings.size)
        assertEquals("vuln-allow-backup", findings.first().id)
        assertEquals(Severity.INFO, findings.first().severity)
        assertEquals(Confidence.HIGH, findings.first().confidence)
    }

    @Test
    fun `test vuln-allow-backup does not match when allowBackup is false`() {
        val manifest = ParsedManifest(
            packageName = "com.example.app",
            applicationFlags = ApplicationFlags(allowBackup = false)
        )

        val findings = RuleEvaluator.evaluate(listOf(rule("vuln-allow-backup")), manifest, null)
        assertTrue(findings.isEmpty())
    }

    // --- Rule 7: vuln-cleartext-traffic ---

    @Test
    fun `test vuln-cleartext-traffic matches explicit usesCleartextTraffic true`() {
        val manifest = ParsedManifest(
            packageName = "com.example.app",
            applicationFlags = ApplicationFlags(usesCleartextTraffic = true)
        )

        val findings = RuleEvaluator.evaluate(listOf(rule("vuln-cleartext-traffic")), manifest, null)
        assertEquals(1, findings.size)
        assertEquals("vuln-cleartext-traffic", findings.first().id)
        assertEquals(Severity.INFO, findings.first().severity)
        assertEquals(Confidence.HIGH, findings.first().confidence)
    }

    @Test
    fun `test vuln-cleartext-traffic does not match when usesCleartextTraffic is false or null`() {
        val manifestFalse = ParsedManifest(
            packageName = "com.example.app",
            applicationFlags = ApplicationFlags(usesCleartextTraffic = false)
        )
        val manifestNull = ParsedManifest(
            packageName = "com.example.app",
            applicationFlags = ApplicationFlags(usesCleartextTraffic = null)
        )

        assertTrue(RuleEvaluator.evaluate(listOf(rule("vuln-cleartext-traffic")), manifestFalse, null).isEmpty())
        assertTrue(RuleEvaluator.evaluate(listOf(rule("vuln-cleartext-traffic")), manifestNull, null).isEmpty())
    }

    // --- Rule 8: vuln-exported-component-no-permission ---

    @Test
    fun `test vuln-exported-component-no-permission matches exported unguarded activity`() {
        val manifest = ParsedManifest(
            packageName = "com.example.app",
            components = listOf(
                ManifestComponent(
                    type = ComponentType.ACTIVITY,
                    name = "com.example.app.ExposedActivity",
                    permission = null,
                    explicitExported = true,
                    effectiveExported = true
                )
            )
        )
        val lineNumbers = ManifestLineNumbers(componentLines = mapOf("com.example.app.ExposedActivity" to 33))

        val findings = RuleEvaluator.evaluate(listOf(rule("vuln-exported-component-no-permission")), manifest, null, lineNumbers)
        assertEquals(1, findings.size)
        val f = findings.first()
        assertEquals("vuln-exported-component-no-permission", f.id)
        assertEquals(Severity.INFO, f.severity)
        assertEquals(Confidence.HIGH, f.confidence)
        assertEquals("AndroidManifest.xml:33", f.location)
        assertTrue(f.evidence.contains("ExposedActivity"))
        assertTrue(f.evidence.contains("[exported: explicit; no permission]"))
    }

    @Test
    fun `test vuln-exported-component-no-permission skips launcher activity`() {
        val manifest = ParsedManifest(
            packageName = "com.example.app",
            components = listOf(
                ManifestComponent(
                    type = ComponentType.ACTIVITY,
                    name = "com.example.app.MainActivity",
                    permission = null,
                    effectiveExported = true,
                    intentFilters = listOf(
                        IntentFilter(
                            actions = listOf("android.intent.action.MAIN"),
                            categories = listOf("android.intent.category.LAUNCHER")
                        )
                    )
                )
            )
        )

        val findings = RuleEvaluator.evaluate(listOf(rule("vuln-exported-component-no-permission")), manifest, null)
        assertTrue(findings.isEmpty(), "Launcher activity must be excluded")
    }

    @Test
    fun `test vuln-exported-component-no-permission on provider requires both read and write permissions to be absent`() {
        // Provider with readPermission but no general permission: should NOT match permission: none
        val manifestProtected = ParsedManifest(
            packageName = "com.example.app",
            components = listOf(
                ManifestComponent(
                    type = ComponentType.PROVIDER,
                    name = "com.example.app.SecuredProvider",
                    permission = null,
                    readPermission = "com.example.app.READ_DATA",
                    writePermission = null,
                    effectiveExported = true
                )
            )
        )
        assertTrue(RuleEvaluator.evaluate(listOf(rule("vuln-exported-component-no-permission")), manifestProtected, null).isEmpty())

        // Provider with neither permission, readPermission, nor writePermission: MUST match
        val manifestExposed = ParsedManifest(
            packageName = "com.example.app",
            components = listOf(
                ManifestComponent(
                    type = ComponentType.PROVIDER,
                    name = "com.example.app.ExposedProvider",
                    permission = null,
                    readPermission = null,
                    writePermission = null,
                    effectiveExported = true
                )
            )
        )
        val findings = RuleEvaluator.evaluate(listOf(rule("vuln-exported-component-no-permission")), manifestExposed, null)
        assertEquals(1, findings.size)
    }

    // --- Rule 9: vuln-low-target-sdk ---

    @Test
    fun `test vuln-low-target-sdk matches when targetSdkVersion is below 28`() {
        val manifest = ParsedManifest(
            packageName = "com.example.app",
            targetSdkVersion = 26
        )
        val lineNumbers = ManifestLineNumbers(targetSdkLine = 8)

        val findings = RuleEvaluator.evaluate(listOf(rule("vuln-low-target-sdk")), manifest, null, lineNumbers)
        assertEquals(1, findings.size)
        val f = findings.first()
        assertEquals("vuln-low-target-sdk", f.id)
        assertEquals(Severity.INFO, f.severity)
        assertEquals(Confidence.MEDIUM, f.confidence)
        assertEquals("AndroidManifest.xml:8", f.location)
        assertTrue(f.evidence.contains("targetSdkVersion = 26 (less than 28)"))
    }

    @Test
    fun `test vuln-low-target-sdk does not match when targetSdkVersion is 28 or higher`() {
        val manifest = ParsedManifest(
            packageName = "com.example.app",
            targetSdkVersion = 34
        )

        val findings = RuleEvaluator.evaluate(listOf(rule("vuln-low-target-sdk")), manifest, null)
        assertTrue(findings.isEmpty())
    }

    @Test
    fun `test vuln-low-target-sdk matches when targetSdkVersion is omitted (defaults to API 1)`() {
        val manifestNoSdk = ParsedManifest(
            packageName = "com.example.app",
            minSdkVersion = null,
            targetSdkVersion = null
        )

        val findings = RuleEvaluator.evaluate(listOf(rule("vuln-low-target-sdk")), manifestNoSdk, null)
        assertEquals(1, findings.size)
        assertTrue(findings.first().evidence.contains("defaults to 1, less than 28"))
    }

    // --- Granularity & Error Containment Tests ---

    @Test
    fun `test component rule emits one finding per matching component`() {
        val manifest = ParsedManifest(
            packageName = "com.example.multi",
            components = listOf(
                ManifestComponent(
                    type = ComponentType.ACTIVITY,
                    name = "com.example.multi.FirstActivity",
                    permission = null,
                    effectiveExported = true
                ),
                ManifestComponent(
                    type = ComponentType.SERVICE,
                    name = "com.example.multi.SecondService",
                    permission = null,
                    effectiveExported = true
                ),
                ManifestComponent(
                    type = ComponentType.RECEIVER,
                    name = "com.example.multi.ProtectedReceiver",
                    permission = "com.example.MY_PERM",
                    effectiveExported = true
                )
            )
        )
        val lineNumbers = ManifestLineNumbers(
            componentLines = mapOf(
                "com.example.multi.FirstActivity" to 15,
                "com.example.multi.SecondService" to 25
            )
        )

        val findings = RuleEvaluator.evaluate(listOf(rule("vuln-exported-component-no-permission")), manifest, null, lineNumbers)
        assertEquals(2, findings.size, "Must produce exactly 2 findings for the 2 unguarded components")
        assertEquals("AndroidManifest.xml:15", findings[0].location)
        assertTrue(findings[0].evidence.contains("FirstActivity"))
        assertEquals("AndroidManifest.xml:25", findings[1].location)
        assertTrue(findings[1].evidence.contains("SecondService"))
    }

    @Test
    fun `test malformed manifest skips manifest rules without throwing and evaluates signature`() {
        val malformedManifest = ParsedManifest(
            packageName = "",
            isMalformed = true,
            malformedReason = "Damaged string pool"
        )
        val debugSig = createDebugSignatureInfo()

        val allRules = rulesById.values.toList()
        val findings = RuleEvaluator.evaluate(allRules, malformedManifest, debugSig)

        assertEquals(1, findings.size, "Only sign-debug-cert should fire when manifest is malformed")
        assertEquals("sign-debug-cert", findings.first().id)
    }

    @Test
    fun `test null manifest skips manifest rules without throwing and evaluates signature`() {
        val debugSig = createDebugSignatureInfo()
        val allRules = rulesById.values.toList()
        val findings = RuleEvaluator.evaluate(allRules, null, debugSig)

        assertEquals(1, findings.size, "Only sign-debug-cert should fire when manifest is null")
        assertEquals("sign-debug-cert", findings.first().id)
    }

    @Test
    fun `test finding location is the line of the first evidence part when several evidence parts exist`() {
        val manifest = ParsedManifest(
            packageName = "com.example.multipart",
            permissions = listOf("android.permission.SYSTEM_ALERT_WINDOW"),
            components = listOf(
                ManifestComponent(
                    type = ComponentType.SERVICE,
                    name = "com.example.multipart.OverlayService",
                    permission = "android.permission.BIND_ACCESSIBILITY_SERVICE",
                    effectiveExported = true
                )
            )
        )
        // First part (permission) is at line 8; second part (service) is at line 20
        val lineNumbers = ManifestLineNumbers(
            permissionLines = mapOf("android.permission.SYSTEM_ALERT_WINDOW" to 8),
            componentLines = mapOf("com.example.multipart.OverlayService" to 20)
        )

        val findings = RuleEvaluator.evaluate(listOf(rule("perm-overlay-accessibility")), manifest, null, lineNumbers)
        assertEquals(1, findings.size)
        val f = findings.first()
        // ADR 0014: when a finding has several evidence parts, its location is the line of the first part.
        assertEquals("AndroidManifest.xml:8", f.location, "Location must be the line of the first evidence part (permission line 8, not service line 20)")
        assertTrue(f.evidence.startsWith("<uses-permission"))
        assertTrue(f.evidence.contains("<service"))
    }

    @Test
    fun `test YAML finding sanitizes hostile author field`() {
        val hostileRule = YamlRuleLoader.loadRule(
            """
            schema_version: 1
            id: test-hostile-author
            author: "Author\u001B[31m\u202E\n\r"
            title: Test hostile author
            severity: info
            confidence: high
            when:
              all:
                - application:
                    debuggable: true
            explanation: Test explanation.
            """.trimIndent(),
            "hostile-author.yaml"
        )
        val manifest = ParsedManifest(
            packageName = "com.example.hostile",
            applicationFlags = ApplicationFlags(debuggable = true)
        )
        val findings = RuleEvaluator.evaluate(listOf(hostileRule), manifest, null)
        assertEquals(1, findings.size)
        assertEquals("Author\\u001b[31m\\u202e\\n\\r", findings.single().author)
    }
}
