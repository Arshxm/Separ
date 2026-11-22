package io.github.arshxm.separ.core.manifest

import com.reandroid.arsc.chunk.xml.ResXmlDocument
import io.github.arshxm.separ.core.model.Confidence
import io.github.arshxm.separ.core.model.Severity
import io.github.arshxm.separ.core.model.Source
import org.junit.jupiter.api.Assertions.*
import org.junit.jupiter.api.Test

class ManifestParserTest {

    private fun buildAxml(
        packageName: String = "com.example.sample",
        versionName: String? = "1.0.0",
        versionCode: Int? = 100,
        minSdk: Int? = 24,
        targetSdk: Int? = 31,
        permissions: List<String> = listOf("android.permission.INTERNET", "android.permission.RECEIVE_BOOT_COMPLETED"),
        debuggable: Boolean? = true,
        allowBackup: Boolean? = false,
        usesCleartextTraffic: Boolean? = true,
        builderAction: (ResXmlDocument) -> Unit = {}
    ): ByteArray {
        val doc = ResXmlDocument()
        val manifest = doc.newElement("manifest")
        manifest.getOrCreateAttribute("package", 0).valueAsString = packageName
        if (versionName != null) manifest.getOrCreateAttribute("android:versionName", 0).valueAsString = versionName
        if (versionCode != null) manifest.getOrCreateAttribute("android:versionCode", 0).valueAsString = versionCode.toString()

        if (minSdk != null || targetSdk != null) {
            val usesSdk = manifest.newElement("uses-sdk")
            if (minSdk != null) usesSdk.getOrCreateAttribute("android:minSdkVersion", 0).valueAsString = minSdk.toString()
            if (targetSdk != null) usesSdk.getOrCreateAttribute("android:targetSdkVersion", 0).valueAsString = targetSdk.toString()
        }

        for (perm in permissions) {
            val usesPerm = manifest.newElement("uses-permission")
            usesPerm.getOrCreateAttribute("android:name", 0).valueAsString = perm
        }

        val app = manifest.newElement("application")
        if (debuggable != null) app.getOrCreateAttribute("android:debuggable", 0).valueAsString = debuggable.toString()
        if (allowBackup != null) app.getOrCreateAttribute("android:allowBackup", 0).valueAsString = allowBackup.toString()
        if (usesCleartextTraffic != null) app.getOrCreateAttribute("android:usesCleartextTraffic", 0).valueAsString = usesCleartextTraffic.toString()

        builderAction(doc)
        doc.refreshFull()
        return doc.bytes
    }

    @Test
    fun `test benign manifest parsing with flags and permissions`() {
        val bytes = buildAxml()
        val parsed = ManifestParser.parse(bytes)

        assertFalse(parsed.isMalformed)
        assertEquals("com.example.sample", parsed.packageName)
        assertEquals("1.0.0", parsed.versionName)
        assertEquals(100L, parsed.versionCode)
        assertEquals(24, parsed.minSdkVersion)
        assertEquals(31, parsed.targetSdkVersion)
        assertEquals(listOf("android.permission.INTERNET", "android.permission.RECEIVE_BOOT_COMPLETED"), parsed.permissions)
        assertTrue(parsed.applicationFlags.debuggable)
        assertFalse(parsed.applicationFlags.allowBackup)
        assertEquals(true, parsed.applicationFlags.usesCleartextTraffic)
    }

    @Test
    fun `test relative component name resolution`() {
        assertEquals("com.example.app.MainActivity", ManifestParser.resolveComponentName("com.example.app", ".MainActivity"))
        assertEquals("com.example.app.AssistService", ManifestParser.resolveComponentName("com.example.app", "AssistService"))
        assertEquals("com.other.pkg.CustomReceiver", ManifestParser.resolveComponentName("com.example.app", "com.other.pkg.CustomReceiver"))
    }

    @Test
    fun `test component exported status and launcher activity detection`() {
        val bytes = buildAxml { doc ->
            val app = doc.documentElement!!.getElement("application")!!

            // 1. Launcher Activity with explicit exported=true
            val mainAct = app.newElement("activity")
            mainAct.getOrCreateAttribute("android:name", 0).valueAsString = ".MainActivity"
            mainAct.getOrCreateAttribute("android:exported", 0).valueAsString = "true"
            val mainFilter = mainAct.newElement("intent-filter")
            mainFilter.newElement("action").getOrCreateAttribute("android:name", 0).valueAsString = "android.intent.action.MAIN"
            mainFilter.newElement("category").getOrCreateAttribute("android:name", 0).valueAsString = "android.intent.category.LAUNCHER"

            // 2. Component with intent filter and absent exported attribute
            val receiver = app.newElement("receiver")
            receiver.getOrCreateAttribute("android:name", 0).valueAsString = ".BootReceiver"
            val bootFilter = receiver.newElement("intent-filter")
            bootFilter.newElement("action").getOrCreateAttribute("android:name", 0).valueAsString = "android.intent.action.BOOT_COMPLETED"

            // 3. Component without intent filter and absent exported attribute
            val service = app.newElement("service")
            service.getOrCreateAttribute("android:name", 0).valueAsString = ".PrivateService"

            // 4. Component with explicit exported=false
            val provider = app.newElement("provider")
            provider.getOrCreateAttribute("android:name", 0).valueAsString = ".PrivateProvider"
            provider.getOrCreateAttribute("android:exported", 0).valueAsString = "false"
        }

        val parsed = ManifestParser.parse(bytes)
        assertFalse(parsed.isMalformed)
        assertEquals(4, parsed.components.size)

        val mainAct = parsed.activities.first { it.name == "com.example.sample.MainActivity" }
        assertEquals(true, mainAct.explicitExported)
        assertTrue(mainAct.effectiveExported)
        assertTrue(mainAct.hasLauncherIntent)

        val receiver = parsed.receivers.first { it.name == "com.example.sample.BootReceiver" }
        assertNull(receiver.explicitExported)
        assertTrue(receiver.effectiveExported, "Components with intent filters default to effectiveExported = true")

        val service = parsed.services.first { it.name == "com.example.sample.PrivateService" }
        assertNull(service.explicitExported)
        assertFalse(service.effectiveExported, "Components without intent filters default to effectiveExported = false")

        val provider = parsed.providers.first { it.name == "com.example.sample.PrivateProvider" }
        assertEquals(false, provider.explicitExported)
        assertFalse(provider.effectiveExported)
    }

    @Test
    fun `test targetSdk 30 vs 31 parsing`() {
        val bytes30 = buildAxml(targetSdk = 30)
        val parsed30 = ManifestParser.parse(bytes30)
        assertEquals(30, parsed30.targetSdkVersion)

        val bytes31 = buildAxml(targetSdk = 31)
        val parsed31 = ManifestParser.parse(bytes31)
        assertEquals(31, parsed31.targetSdkVersion)
    }

    @Test
    fun `test malformed manifest yields manifest-malformed finding with MEDIUM confidence`() {
        val corruptedBytes = "corrupted non-axml data".toByteArray()
        val parsed = ManifestParser.parse(corruptedBytes)

        assertTrue(parsed.isMalformed)
        assertNotNull(parsed.malformedReason)

        val finding = ManifestParser.toFinding(parsed)
        assertNotNull(finding)
        assertEquals("manifest-malformed", finding!!.id)
        assertEquals("AndroidManifest.xml could not be parsed", finding.title)
        assertEquals(Severity.SUSPICIOUS, finding.severity)
        assertEquals(Confidence.MEDIUM, finding.confidence)
        assertEquals(Source.HEURISTIC, finding.source)
        assertEquals("AndroidManifest.xml", finding.location)
        assertEquals(
            "The manifest could not be read because the file is damaged, malformed, or intentionally tampered with. This is a reason to look, not a conclusion.",
            finding.explanation
        )
    }

    @Test
    fun `test provider default exported rules across API levels`() {
        // TargetSdk 16: provider default exported is true
        val bytes16 = buildAxml(targetSdk = 16) { doc ->
            val app = doc.documentElement!!.getElement("application")!!
            val provider = app.newElement("provider")
            provider.getOrCreateAttribute("android:name", 0).valueAsString = ".LegacyProvider"
        }
        val parsed16 = ManifestParser.parse(bytes16)
        val prov16 = parsed16.providers.first { it.name == "com.example.sample.LegacyProvider" }
        assertNull(prov16.explicitExported)
        assertTrue(prov16.effectiveExported, "Provider on API <= 16 must default to effectiveExported = true")

        // TargetSdk 31: provider default exported is false, even with intent filter
        val bytes31 = buildAxml(targetSdk = 31) { doc ->
            val app = doc.documentElement!!.getElement("application")!!
            val provider = app.newElement("provider")
            provider.getOrCreateAttribute("android:name", 0).valueAsString = ".ModernProvider"
            val filter = provider.newElement("intent-filter")
            filter.newElement("action").getOrCreateAttribute("android:name", 0).valueAsString = "custom.action"
        }
        val parsed31 = ManifestParser.parse(bytes31)
        val prov31 = parsed31.providers.first { it.name == "com.example.sample.ModernProvider" }
        assertNull(prov31.explicitExported)
        assertFalse(prov31.effectiveExported, "Provider on API >= 17 must default to effectiveExported = false even with intent filters")
    }

    @Test
    fun `test activity-alias exported rules and targetActivity resolution`() {
        val bytes = buildAxml { doc ->
            val app = doc.documentElement!!.getElement("application")!!

            // Alias with intent filter and absent exported
            val alias1 = app.newElement("activity-alias")
            alias1.getOrCreateAttribute("android:name", 0).valueAsString = ".LauncherAlias"
            alias1.getOrCreateAttribute("android:targetActivity", 0).valueAsString = ".MainActivity"
            val filter1 = alias1.newElement("intent-filter")
            filter1.newElement("action").getOrCreateAttribute("android:name", 0).valueAsString = "android.intent.action.MAIN"
            filter1.newElement("category").getOrCreateAttribute("android:name", 0).valueAsString = "android.intent.category.LAUNCHER"

            // Alias with no intent filter and absent exported
            val alias2 = app.newElement("activity-alias")
            alias2.getOrCreateAttribute("android:name", 0).valueAsString = ".InternalAlias"
            alias2.getOrCreateAttribute("android:targetActivity", 0).valueAsString = "com.other.TargetActivity"

            // Alias with explicit exported=false despite intent filter
            val alias3 = app.newElement("activity-alias")
            alias3.getOrCreateAttribute("android:name", 0).valueAsString = ".PrivateAlias"
            alias3.getOrCreateAttribute("android:targetActivity", 0).valueAsString = ".MainActivity"
            alias3.getOrCreateAttribute("android:exported", 0).valueAsString = "false"
            val filter3 = alias3.newElement("intent-filter")
            filter3.newElement("action").getOrCreateAttribute("android:name", 0).valueAsString = "custom.action"
        }

        val parsed = ManifestParser.parse(bytes)
        assertEquals(3, parsed.activityAliases.size)

        val a1 = parsed.activityAliases.first { it.name == "com.example.sample.LauncherAlias" }
        assertEquals("com.example.sample.MainActivity", a1.targetActivity)
        assertNull(a1.explicitExported)
        assertTrue(a1.effectiveExported)
        assertTrue(a1.hasLauncherIntent)

        val a2 = parsed.activityAliases.first { it.name == "com.example.sample.InternalAlias" }
        assertEquals("com.other.TargetActivity", a2.targetActivity)
        assertNull(a2.explicitExported)
        assertFalse(a2.effectiveExported)

        val a3 = parsed.activityAliases.first { it.name == "com.example.sample.PrivateAlias" }
        assertEquals(false, a3.explicitExported)
        assertFalse(a3.effectiveExported)
    }

    @Test
    fun `test null manifest bytes returns malformed finding`() {
        val parsed = ManifestParser.parse(null)
        assertTrue(parsed.isMalformed)
        val finding = ManifestParser.toFinding(parsed)
        assertNotNull(finding)
        assertEquals("manifest-malformed", finding!!.id)
        assertEquals("AndroidManifest.xml could not be parsed", finding.title)
        assertEquals(Severity.SUSPICIOUS, finding.severity)
        assertEquals(Confidence.MEDIUM, finding.confidence)
        assertEquals(Source.HEURISTIC, finding.source)
        assertEquals("AndroidManifest.xml", finding.location)
        assertEquals(
            "The manifest could not be read because the file is damaged, malformed, or intentionally tampered with. This is a reason to look, not a conclusion.",
            finding.explanation
        )
    }

    @Test
    fun `test provider readPermission and writePermission extraction`() {
        val bytes = buildAxml { doc ->
            val app = doc.documentElement!!.getElement("application")!!
            val provider = app.newElement("provider")
            provider.getOrCreateAttribute("android:name", 0).valueAsString = ".ProtectedProvider"
            provider.getOrCreateAttribute("android:readPermission", 0).valueAsString = "com.example.READ_DATA"
            provider.getOrCreateAttribute("android:writePermission", 0).valueAsString = "com.example.WRITE_DATA"
            provider.getOrCreateAttribute("android:permission", 0).valueAsString = "com.example.GENERAL_PERMISSION"
        }
        val parsed = ManifestParser.parse(bytes)
        assertFalse(parsed.isMalformed)
        val prov = parsed.providers.first { it.name == "com.example.sample.ProtectedProvider" }
        assertEquals("com.example.READ_DATA", prov.readPermission)
        assertEquals("com.example.WRITE_DATA", prov.writePermission)
        assertEquals("com.example.GENERAL_PERMISSION", prov.permission)
    }
}

