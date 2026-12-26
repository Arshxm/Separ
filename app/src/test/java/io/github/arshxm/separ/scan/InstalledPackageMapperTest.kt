package io.github.arshxm.separ.scan

import io.github.arshxm.separ.core.manifest.ComponentType
import io.github.arshxm.separ.core.pipeline.FindingOrder
import io.github.arshxm.separ.core.rules.YamlRuleLoader
import io.github.arshxm.separ.core.signing.SignatureSchemeStatus
import org.junit.AfterClass
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.BeforeClass
import org.junit.Test
import java.io.File
import java.io.FileInputStream
import java.nio.file.Files
import java.security.KeyStore
import java.security.cert.X509Certificate

class InstalledPackageMapperTest {

    companion object {
        private lateinit var tempDir: File
        private lateinit var debugCertDer: ByteArray
        private lateinit var releaseCertDer: ByteArray
        private lateinit var debugCert: X509Certificate
        private lateinit var releaseCert: X509Certificate

        @JvmStatic
        @BeforeClass
        fun setUpCerts() {
            tempDir = Files.createTempDirectory("separ-installed-mapper-test-").toFile()
            debugCert = generateSelfSignedCert(
                alias = "debugkey",
                dname = "CN=Android Debug, O=Android, C=US",
                keystoreFile = File(tempDir, "debug.p12")
            )
            releaseCert = generateSelfSignedCert(
                alias = "releasekey",
                dname = "CN=Separ Test App, O=Separ, C=US",
                keystoreFile = File(tempDir, "release.p12")
            )
            debugCertDer = debugCert.encoded
            releaseCertDer = releaseCert.encoded
        }

        @JvmStatic
        @AfterClass
        fun tearDownCerts() {
            if (::tempDir.isInitialized) {
                tempDir.deleteRecursively()
            }
        }

        private fun generateSelfSignedCert(
            alias: String,
            dname: String,
            keystoreFile: File
        ): X509Certificate {
            val keytoolBin = File(System.getProperty("java.home"), "bin/keytool")
            val keytoolCmd = if (keytoolBin.exists()) keytoolBin.absolutePath else "keytool"
            val cmd = listOf(
                keytoolCmd,
                "-genkeypair",
                "-alias", alias,
                "-keypass", "changeit",
                "-keystore", keystoreFile.absolutePath,
                "-storepass", "changeit",
                "-dname", dname,
                "-validity", "3650",
                "-keyalg", "RSA",
                "-keysize", "2048",
                "-storetype", "PKCS12"
            )
            val proc = ProcessBuilder(cmd).redirectErrorStream(true).start()
            val output = proc.inputStream.bufferedReader().readText()
            val exitCode = proc.waitFor()
            assertEquals("keytool execution failed: $output", 0, exitCode)

            val ks = KeyStore.getInstance("PKCS12")
            FileInputStream(keystoreFile).use { ks.load(it, "changeit".toCharArray()) }
            return ks.getCertificate(alias) as X509Certificate
        }

        private fun findYamlRulesDir(): File {
            return listOf(File("../rules/yaml"), File("rules/yaml"))
                .firstOrNull { it.isDirectory }
                ?: error("rules/yaml directory not found")
        }
    }

    @Test
    fun `toParsedManifest maps permissions, flags, and components cleanly`() {
        val metadata = InstalledPackageMetadata(
            packageName = "com.example.installed",
            versionName = "2.4.1",
            versionCode = 42L,
            minSdkVersion = 26,
            targetSdkVersion = 34,
            requestedPermissions = listOf(
                "android.permission.INTERNET",
                "android.permission.RECEIVE_BOOT_COMPLETED"
            ),
            applicationFlags = InstalledApplicationFlags(
                debuggable = true,
                allowBackup = false,
                usesCleartextTraffic = true
            ),
            activities = listOf(
                InstalledComponentMetadata(
                    name = "com.example.installed.MainActivity",
                    exported = true,
                    isLauncher = true
                )
            ),
            services = listOf(
                InstalledComponentMetadata(
                    name = "com.example.installed.SyncService",
                    exported = false,
                    permission = "com.example.permission.SYNC"
                )
            ),
            receivers = listOf(
                InstalledComponentMetadata(
                    name = "com.example.installed.BootReceiver",
                    exported = true
                )
            ),
            providers = listOf(
                InstalledComponentMetadata(
                    name = "com.example.installed.OpenProvider",
                    exported = true,
                    readPermission = "com.example.permission.READ_DATA",
                    writePermission = null
                )
            )
        )

        val manifest = InstalledPackageMapper.toParsedManifest(metadata)

        assertEquals("com.example.installed", manifest.packageName)
        assertEquals("2.4.1", manifest.versionName)
        assertEquals(42L, manifest.versionCode)
        assertEquals(26, manifest.minSdkVersion)
        assertEquals(34, manifest.targetSdkVersion)
        assertEquals(
            listOf("android.permission.INTERNET", "android.permission.RECEIVE_BOOT_COMPLETED"),
            manifest.permissions
        )
        assertTrue(manifest.applicationFlags.debuggable)
        assertFalse(manifest.applicationFlags.allowBackup)
        assertEquals(true, manifest.applicationFlags.usesCleartextTraffic)

        assertEquals(4, manifest.components.size)
        val activity = manifest.activities.single()
        assertEquals(ComponentType.ACTIVITY, activity.type)
        assertTrue(activity.effectiveExported)
        assertNull(activity.explicitExported)
        assertTrue(activity.hasLauncherIntent)

        val service = manifest.services.single()
        assertFalse(service.effectiveExported)
        assertEquals("com.example.permission.SYNC", service.permission)

        val receiver = manifest.receivers.single()
        assertTrue(receiver.effectiveExported)
        assertFalse(receiver.hasLauncherIntent)

        val provider = manifest.providers.single()
        assertTrue(provider.effectiveExported)
        assertEquals("com.example.permission.READ_DATA", provider.readPermission)
        assertNull(provider.writePermission)
    }

    @Test
    fun `toSignatureInfo parses debug and non-debug certificates with NOT_CHECKED schemes`() {
        val colonHexPattern = Regex("^([0-9A-F]{2}:){31}[0-9A-F]{2}$")
        val sha1Pattern = Regex("^([0-9A-F]{2}:){19}[0-9A-F]{2}$")

        val debugSig = InstalledPackageMapper.toSignatureInfo(listOf(debugCertDer, debugCertDer))
        assertEquals(SignatureSchemeStatus.NOT_CHECKED, debugSig.v1Status)
        assertEquals(SignatureSchemeStatus.NOT_CHECKED, debugSig.v2Status)
        assertEquals(SignatureSchemeStatus.NOT_CHECKED, debugSig.v3Status)
        assertEquals(SignatureSchemeStatus.NOT_CHECKED, debugSig.v4Status)
        assertFalse(debugSig.isVerified)
        assertFalse(debugSig.isUnreadable)
        assertTrue(debugSig.hasDebugCertificate)
        assertEquals(1, debugSig.certificates.size) // deduplicated
        val debugDetails = debugSig.certificates.single()
        assertTrue(debugDetails.isDebugCertificate)
        assertEquals(debugCert.subjectX500Principal.name, debugDetails.subject)
        assertEquals(debugCert.issuerX500Principal.name, debugDetails.issuer)
        assertEquals(debugCert.notBefore.toInstant().toString(), debugDetails.validFrom)
        assertEquals(debugCert.notAfter.toInstant().toString(), debugDetails.validTo)
        assertEquals(debugCert.sigAlgName, debugDetails.signatureAlgorithm)
        assertTrue(colonHexPattern.matches(debugDetails.sha256Fingerprint))
        assertTrue(sha1Pattern.matches(debugDetails.sha1Fingerprint))

        val releaseSig = InstalledPackageMapper.toSignatureInfo(listOf(releaseCertDer))
        assertFalse(releaseSig.isUnreadable)
        assertFalse(releaseSig.hasDebugCertificate)
        assertEquals(1, releaseSig.certificates.size)
        assertFalse(releaseSig.certificates.single().isDebugCertificate)
        assertEquals(releaseCert.subjectX500Principal.name, releaseSig.certificates.single().subject)
    }

    @Test
    fun `toSignatureInfo handles empty and malformed certificate bytes cleanly`() {
        val emptySig = InstalledPackageMapper.toSignatureInfo(emptyList())
        assertTrue(emptySig.isUnreadable)
        assertTrue(emptySig.certificates.isEmpty())
        assertFalse(emptySig.hasDebugCertificate)
        assertEquals(SignatureSchemeStatus.NOT_CHECKED, emptySig.v1Status)
        assertEquals(SignatureSchemeStatus.NOT_CHECKED, emptySig.v2Status)

        val malformedSig = InstalledPackageMapper.toSignatureInfo(listOf(byteArrayOf(1, 2, 3, 4)))
        assertTrue(malformedSig.isUnreadable)
        assertTrue(malformedSig.certificates.isEmpty())
        assertTrue(malformedSig.errors.isNotEmpty())
        assertFalse(malformedSig.hasDebugCertificate)

        val mixedSig = InstalledPackageMapper.toSignatureInfo(
            listOf(byteArrayOf(9, 8, 7), releaseCertDer)
        )
        assertFalse(mixedSig.isUnreadable)
        assertEquals(1, mixedSig.certificates.size)
        assertEquals(1, mixedSig.errors.size)
        assertFalse(mixedSig.hasDebugCertificate)
    }

    @Test
    fun `InstalledAppRuleRunner evaluates bundled YAML rules and returns sorted findings with Separ author`() {
        val rules = YamlRuleLoader.loadRulesFromDirectory(findYamlRulesDir())
        assertEquals(9, rules.size)

        val metadata = InstalledPackageMetadata(
            packageName = "com.example.risky",
            versionName = "1.0",
            versionCode = 1L,
            minSdkVersion = 24,
            targetSdkVersion = 34,
            requestedPermissions = listOf("android.permission.INTERNET"),
            applicationFlags = InstalledApplicationFlags(
                debuggable = true,
                allowBackup = true,
                usesCleartextTraffic = true
            ),
            activities = listOf(
                InstalledComponentMetadata(
                    name = "com.example.risky.LauncherActivity",
                    exported = true,
                    isLauncher = true
                )
            ),
            providers = listOf(
                InstalledComponentMetadata(
                    name = "com.example.risky.LeakyProvider",
                    exported = true
                )
            ),
            signingCertificateDerBytes = listOf(debugCertDer)
        )

        val result = InstalledAppRuleRunner.scan(metadata, rules)
        val expectedIds = setOf(
            "vuln-debuggable",
            "vuln-allow-backup",
            "vuln-cleartext-traffic",
            "vuln-exported-component-no-permission",
            "sign-debug-cert"
        )

        assertEquals(expectedIds, result.findings.map { it.id }.toSet())
        assertEquals(FindingOrder.sort(result.findings), result.findings)
        assertTrue(result.findings.all { it.author == "Separ" })

        val componentFindings = result.findings.filter { it.id == "vuln-exported-component-no-permission" }
        assertEquals(1, componentFindings.size)
        assertEquals("AndroidManifest.xml", componentFindings.single().location)
        assertTrue(componentFindings.single().evidence.contains("LeakyProvider"))
    }

    @Test
    fun `InstalledAppRuleRunner produces zero findings for clean installed app metadata`() {
        val rules = YamlRuleLoader.loadRulesFromDirectory(findYamlRulesDir())

        val cleanMetadata = InstalledPackageMetadata(
            packageName = "com.example.clean",
            versionName = "1.0.0",
            versionCode = 10L,
            minSdkVersion = 29,
            targetSdkVersion = 35,
            requestedPermissions = listOf("android.permission.INTERNET"),
            applicationFlags = InstalledApplicationFlags(
                debuggable = false,
                allowBackup = false,
                usesCleartextTraffic = false
            ),
            activities = listOf(
                InstalledComponentMetadata(
                    name = "com.example.clean.MainActivity",
                    exported = true,
                    isLauncher = true
                )
            ),
            providers = listOf(
                InstalledComponentMetadata(
                    name = "com.example.clean.PrivateProvider",
                    exported = false
                )
            ),
            signingCertificateDerBytes = listOf(releaseCertDer)
        )

        val result = InstalledAppRuleRunner.scan(cleanMetadata, rules)
        assertTrue(
            "Expected 0 findings on clean metadata, got: ${result.findings.map { it.id }}",
            result.findings.isEmpty()
        )
    }
}
