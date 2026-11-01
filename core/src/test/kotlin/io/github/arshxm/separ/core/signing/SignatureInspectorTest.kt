package io.github.arshxm.separ.core.signing

import com.android.apksig.ApkSigner
import com.reandroid.arsc.chunk.xml.ResXmlDocument
import io.github.arshxm.separ.core.extract.ResilientZipExtractor
import io.github.arshxm.separ.core.fixtures.SyntheticEntry
import io.github.arshxm.separ.core.fixtures.ZipFixtureBuilder
import org.junit.jupiter.api.Assertions.*
import org.junit.jupiter.api.BeforeAll
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import java.io.File
import java.io.FileInputStream
import java.nio.file.Path
import java.security.KeyStore
import java.security.PrivateKey
import java.security.cert.X509Certificate

class SignatureInspectorTest {

    companion object {
        private lateinit var debugCert: X509Certificate
        private lateinit var debugPrivateKey: PrivateKey

        @BeforeAll
        @JvmStatic
        fun setUpKeys(@TempDir tempDir: Path) {
            val keystoreFile = tempDir.resolve("inspector_debug.keystore").toFile()
            val javaHome = System.getProperty("java.home")
            val keytoolBin = File(javaHome, "bin/keytool.exe").takeIf { it.exists() }
                ?: File(javaHome, "bin/keytool")

            val cmd = listOf(
                keytoolBin.absolutePath,
                "-genkeypair",
                "-alias", "androiddebugkey",
                "-keypass", "android",
                "-keystore", keystoreFile.absolutePath,
                "-storepass", "android",
                "-dname", "CN=Android Debug, O=Android, C=US",
                "-validity", "10000",
                "-keyalg", "RSA",
                "-keysize", "2048",
                "-storetype", "PKCS12"
            )

            val proc = ProcessBuilder(cmd).redirectErrorStream(true).start()
            val exitCode = proc.waitFor()
            assertEquals(0, exitCode, "keytool execution failed")

            val ks = KeyStore.getInstance("PKCS12")
            FileInputStream(keystoreFile).use { ks.load(it, "android".toCharArray()) }
            debugCert = ks.getCertificate("androiddebugkey") as X509Certificate
            debugPrivateKey = ks.getKey("androiddebugkey", "android".toCharArray()) as PrivateKey
            keystoreFile.delete()
        }

        private fun createMinimalAxmlBytes(): ByteArray {
            val doc = ResXmlDocument()
            val manifest = doc.newElement("manifest")
            manifest.getOrCreateAttribute("package", 0).valueAsString = "io.github.arshxm.separ.test"
            val usesSdk = manifest.newElement("uses-sdk")
            usesSdk.getOrCreateAttribute("android:minSdkVersion", 0).valueAsString = "21"
            doc.refreshFull()
            return doc.bytes
        }
    }

    private fun createSignedApk(
        outApk: File,
        v1Enabled: Boolean = true,
        v2Enabled: Boolean = true,
        v3Enabled: Boolean = true
    ) {
        val unsignedApk = File(outApk.parentFile, "unsigned_${outApk.name}")
        val zipBytes = ZipFixtureBuilder.createStandardZip(
            listOf(
                "AndroidManifest.xml" to createMinimalAxmlBytes(),
                "classes.dex" to "sample dex bytes".toByteArray()
            )
        )
        unsignedApk.writeBytes(zipBytes)

        val signerConfig = ApkSigner.SignerConfig.Builder(
            "debugKey",
            debugPrivateKey,
            listOf(debugCert)
        ).build()

        ApkSigner.Builder(listOf(signerConfig))
            .setInputApk(unsignedApk)
            .setOutputApk(outApk)
            .setV1SigningEnabled(v1Enabled)
            .setV2SigningEnabled(v2Enabled)
            .setV3SigningEnabled(v3Enabled)
            .setMinSdkVersion(21)
            .build()
            .sign()

        unsignedApk.delete()
    }

    @Test
    fun `test valid signed APK inspection`(@TempDir tempDir: Path) {
        val apk = tempDir.resolve("valid.apk").toFile()
        createSignedApk(apk, v1Enabled = true, v2Enabled = true, v3Enabled = true)

        val info = SignatureInspector.inspect(apk)

        assertTrue(info.isVerified)
        assertFalse(info.isUnreadable)
        assertNull(info.unreadableReason)
        assertEquals(SignatureSchemeStatus.PRESENT, info.v1Status)
        assertEquals(SignatureSchemeStatus.PRESENT, info.v2Status)
        assertEquals(SignatureSchemeStatus.PRESENT, info.v3Status)
        assertEquals(SignatureSchemeStatus.NOT_CHECKED, info.v4Status)
        assertTrue(info.hasDebugCertificate)
        assertFalse(info.certificates.isEmpty())

        val cert = info.certificates[0]
        assertTrue(cert.isDebugCertificate)
        assertTrue(cert.subject.contains("CN=Android Debug"))
        assertTrue(cert.sha256Fingerprint.matches(Regex("([0-9A-F]{2}:){31}[0-9A-F]{2}")))
        assertTrue(cert.sha1Fingerprint.matches(Regex("([0-9A-F]{2}:){19}[0-9A-F]{2}")))
    }

    @Test
    fun `test tampered payload APK returns failed verification but extracts certificates and scheme presence`(@TempDir tempDir: Path) {
        val apk = tempDir.resolve("tampered.apk").toFile()
        createSignedApk(apk, v1Enabled = true, v2Enabled = true, v3Enabled = true)

        // Corrupt entry payload byte
        val bytes = apk.readBytes()
        bytes[50] = (bytes[50].toInt() xor 0xFF).toByte()
        apkFileWrite(apk, bytes)

        val info = SignatureInspector.inspect(apk)

        assertFalse(info.isVerified, "Verification must fail on tampered APK")
        assertFalse(info.isUnreadable)
        assertEquals(SignatureSchemeStatus.PRESENT, info.v1Status)
        assertEquals(SignatureSchemeStatus.PRESENT, info.v2Status)
        assertEquals(SignatureSchemeStatus.PRESENT, info.v3Status)
        assertEquals(SignatureSchemeStatus.NOT_CHECKED, info.v4Status)
        assertFalse(info.certificates.isEmpty(), "Must recover signer certificates from blocks")
        assertTrue(info.hasDebugCertificate)
    }

    @Test
    fun `test v1-only signed APK`(@TempDir tempDir: Path) {
        val apk = tempDir.resolve("v1_only.apk").toFile()
        createSignedApk(apk, v1Enabled = true, v2Enabled = false, v3Enabled = false)

        val info = SignatureInspector.inspect(apk)

        assertEquals(SignatureSchemeStatus.PRESENT, info.v1Status)
        assertEquals(SignatureSchemeStatus.NOT_PRESENT, info.v2Status)
        assertEquals(SignatureSchemeStatus.NOT_PRESENT, info.v3Status)
        assertEquals(SignatureSchemeStatus.NOT_CHECKED, info.v4Status)
        assertTrue(info.isVerified)
        assertFalse(info.isUnreadable)
    }

    @Test
    fun `test v2-only signed APK against API 21 reports v1 NOT_PRESENT and JAR_SIG_NO_SIGNATURES error`(@TempDir tempDir: Path) {
        val apk = tempDir.resolve("v2_only.apk").toFile()
        createSignedApk(apk, v1Enabled = false, v2Enabled = true, v3Enabled = false)

        val info = SignatureInspector.inspect(apk, minCheckedPlatformVersion = 21)

        assertEquals(SignatureSchemeStatus.NOT_PRESENT, info.v1Status)
        assertEquals(SignatureSchemeStatus.PRESENT, info.v2Status)
        assertEquals(SignatureSchemeStatus.NOT_PRESENT, info.v3Status)
        assertEquals(SignatureSchemeStatus.NOT_CHECKED, info.v4Status)
        assertFalse(info.isVerified, "API 21 requires v1 JAR signatures; v2-only APK fails verification on API 21")
        assertTrue(info.errors.any { it.contains("JAR_SIG_NO_MANIFEST") || it.contains("JAR_SIG_NO_SIGNATURES") })
    }

    @Test
    fun `test corrupted APK signing block returns unreadable state without crashing`(@TempDir tempDir: Path) {
        val apk = tempDir.resolve("corrupted_sigblock.apk").toFile()
        createSignedApk(apk, v1Enabled = true, v2Enabled = true, v3Enabled = true)

        val bytes = apk.readBytes()
        val magic = "APK Sig Block 42".toByteArray()
        val magicIndex = bytes.indexOfSequence(magic)
        assertTrue(magicIndex > 16, "APK Sig Block magic must exist in signed APK")

        // Corrupt the 16 bytes preceding the magic (corrupting size of the signing block)
        for (i in (magicIndex - 16) until magicIndex) {
            bytes[i] = 0xFF.toByte()
        }
        apk.writeBytes(bytes)

        val info = SignatureInspector.inspect(apk)

        assertFalse(info.isVerified)
        assertTrue(info.isUnreadable, "Corrupted signing block must mark signing as unreadable")
        assertNotNull(info.unreadableReason)
        assertTrue(info.unreadableReason!!.contains("Signing information could not be read"))
        assertEquals(SignatureSchemeStatus.NOT_CHECKED, info.v4Status)
    }

    @Test
    fun `test ZIP readable by core extract but rejected by apksig returns unreadable without escaping`(@TempDir tempDir: Path) {
        val apk = tempDir.resolve("truncated_cd.apk").toFile()
        val zipBytes = ZipFixtureBuilder.buildCustomZip(
            listOf(
                SyntheticEntry("AndroidManifest.xml", createMinimalAxmlBytes()),
                SyntheticEntry("classes.dex", "sample bytecode".toByteArray())
            ),
            truncateCentralDirectoryBytes = 40
        )
        apk.writeBytes(zipBytes)

        // Confirm core/extract reads it via sequential fallback
        val extracted = ResilientZipExtractor.extract(zipBytes)
        assertEquals(2, extracted.entries.size, "core/extract must recover entries via sequential fallback")

        // Inspect signing: apksig throws ZipFormatException, caught cleanly
        val info = SignatureInspector.inspect(apk)

        assertFalse(info.isVerified)
        assertTrue(info.isUnreadable, "Truncated central directory must result in unreadable signing state")
        assertNotNull(info.unreadableReason)
        assertTrue(info.unreadableReason!!.contains("Signing information could not be read"))
        assertEquals(SignatureSchemeStatus.NOT_CHECKED, info.v4Status)
    }

    @Test
    fun `test non-existent file returns unverified and unreadable without crashing`() {
        val file = File("missing_file.apk")
        val info = SignatureInspector.inspect(file)

        assertFalse(info.isVerified)
        assertTrue(info.isUnreadable)
        assertEquals(SignatureSchemeStatus.NOT_PRESENT, info.v1Status)
        assertEquals(SignatureSchemeStatus.NOT_CHECKED, info.v4Status)
        assertFalse(info.errors.isEmpty())
    }

    @Test
    fun `test signed APK with AndroidManifest removed detects debug cert with unverified status and v2 v3 not reported as NOT_PRESENT`(@TempDir tempDir: Path) {
        val fullApk = tempDir.resolve("full_signed.apk").toFile()
        createSignedApk(fullApk, v1Enabled = true, v2Enabled = true, v3Enabled = true)

        // Extract all entries except AndroidManifest.xml and package into a new APK
        val extracted = ResilientZipExtractor.extract(fullApk)
        val entriesWithoutManifest = extracted.entries
            .filter { it.name != "AndroidManifest.xml" }
            .map { it.name to it.data }
        val noManifestApk = tempDir.resolve("no_manifest.apk").toFile()
        noManifestApk.writeBytes(ZipFixtureBuilder.createStandardZip(entriesWithoutManifest))

        val info = SignatureInspector.inspect(noManifestApk)

        assertTrue(info.hasDebugCertificate, "Debug certificate must be detected via fallback")
        assertFalse(info.isVerified, "isVerified must be false when fallback is used")
        assertNotEquals(SignatureSchemeStatus.NOT_PRESENT, info.v2Status, "v2Status must not be NOT_PRESENT")
        assertNotEquals(SignatureSchemeStatus.NOT_PRESENT, info.v3Status, "v3Status must not be NOT_PRESENT")
        assertEquals(SignatureSchemeStatus.NOT_CHECKED, info.v4Status, "v4Status must be NOT_CHECKED")
        assertFalse(info.certificates.isEmpty(), "Must have extracted certificates")
        val cert = info.certificates.first()
        assertTrue(cert.isDebugCertificate)
        assertTrue(cert.subject.contains("CN=Android Debug"))
    }

    @Test
    fun `test archive with corrupted META-INF RSA entry produces unreadable or empty certificates without escaping`(@TempDir tempDir: Path) {
        val badRsaApk = tempDir.resolve("bad_rsa.apk").toFile()
        val zipBytes = ZipFixtureBuilder.createStandardZip(
            listOf(
                "classes.dex" to "sample dex".toByteArray(),
                "META-INF/CERT.SF" to "Signature-Version: 1.0\r\n".toByteArray(),
                "META-INF/CERT.RSA" to "corrupted not a valid pkcs7 or x509 cert".toByteArray()
            )
        )
        badRsaApk.writeBytes(zipBytes)

        val info = SignatureInspector.inspect(badRsaApk)

        assertFalse(info.isVerified, "Must not be verified")
        assertTrue(info.certificates.isEmpty(), "Must have no valid certificates")
        assertTrue(info.isUnreadable, "Result must be marked unreadable when cert cannot be parsed")
        assertTrue(info.warnings.any { it.contains("META-INF/CERT.RSA") }, "Must record warning naming the failed entry")
        assertNotEquals(SignatureSchemeStatus.NOT_PRESENT, info.v2Status, "v2Status must not be NOT_PRESENT")
        assertNotEquals(SignatureSchemeStatus.NOT_PRESENT, info.v3Status, "v3Status must not be NOT_PRESENT")
        assertEquals(SignatureSchemeStatus.NOT_CHECKED, info.v4Status)
    }

    private fun apkFileWrite(file: File, bytes: ByteArray) {
        file.writeBytes(bytes)
    }

    private fun ByteArray.indexOfSequence(target: ByteArray): Int {
        for (i in 0..this.size - target.size) {
            var found = true
            for (j in target.indices) {
                if (this[i + j] != target[j]) {
                    found = false
                    break
                }
            }
            if (found) return i
        }
        return -1
    }
}
