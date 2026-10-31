package io.github.arshxm.separ.core.signing

import com.android.apksig.ApkSigner
import com.android.apksig.ApkVerifier
import com.reandroid.arsc.chunk.xml.ResXmlDocument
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

class ApkSigBehaviorTest {

    companion object {
        private lateinit var debugCert: X509Certificate
        private lateinit var debugPrivateKey: PrivateKey

        @BeforeAll
        @JvmStatic
        fun setUpKeys(@TempDir tempDir: Path) {
            val keystoreFile = tempDir.resolve("temp_debug.keystore").toFile()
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
                "classes.dex" to "dex bytecode payload".toByteArray()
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
    fun `test valid signed APK verification and cert extraction`(@TempDir tempDir: Path) {
        val apkFile = tempDir.resolve("valid_signed.apk").toFile()
        createSignedApk(apkFile, v1Enabled = true, v2Enabled = true, v3Enabled = true)

        val verifier = ApkVerifier.Builder(apkFile)
            .setMinCheckedPlatformVersion(21)
            .build()
        val result = verifier.verify()

        println("[apksig-valid] isVerified: ${result.isVerified}")
        println("[apksig-valid] isVerifiedUsingV1Scheme: ${result.isVerifiedUsingV1Scheme}")
        println("[apksig-valid] isVerifiedUsingV2Scheme: ${result.isVerifiedUsingV2Scheme}")
        println("[apksig-valid] isVerifiedUsingV3Scheme: ${result.isVerifiedUsingV3Scheme}")
        println("[apksig-valid] v1Signers: ${result.v1SchemeSigners.size}")
        println("[apksig-valid] v2Signers: ${result.v2SchemeSigners.size}")
        println("[apksig-valid] v3Signers: ${result.v3SchemeSigners.size}")
        println("[apksig-valid] Signer certs count: ${result.signerCertificates.size}")

        assertTrue(result.isVerified)
        assertTrue(result.isVerifiedUsingV2Scheme || result.isVerifiedUsingV3Scheme)
        assertTrue(result.v2SchemeSigners.isNotEmpty(), "v2 signer present")
        assertTrue(result.v3SchemeSigners.isNotEmpty(), "v3 signer present")
        assertFalse(result.signerCertificates.isEmpty())
        val cert = result.signerCertificates[0]
        assertTrue(cert.subjectX500Principal.name.contains("CN=Android Debug"))
    }

    @Test
    fun `test tampered payload APK cert extraction and scheme presence`(@TempDir tempDir: Path) {
        val apkFile = tempDir.resolve("tampered.apk").toFile()
        createSignedApk(apkFile, v1Enabled = true, v2Enabled = true, v3Enabled = true)

        // Tamper with the APK payload: flip a byte in the entry data section (offset 50)
        val bytes = apkFile.readBytes()
        bytes[50] = (bytes[50].toInt() xor 0xFF).toByte()
        apkFile.writeBytes(bytes)

        val verifier = ApkVerifier.Builder(apkFile)
            .setMinCheckedPlatformVersion(21)
            .build()
        val result = verifier.verify()

        val v1Signers = result.v1SchemeSigners
        val v2Signers = result.v2SchemeSigners
        val v3Signers = result.v3SchemeSigners

        println("[apksig-tampered] isVerified: ${result.isVerified}")
        println("[apksig-tampered] v1Signers: ${v1Signers.size}, v2Signers: ${v2Signers.size}, v3Signers: ${v3Signers.size}")
        println("[apksig-tampered] v1IgnoredSigners: ${result.v1SchemeIgnoredSigners.size}")
        println("[apksig-tampered] result.errors: ${result.errors.map { it.issue }}")
        println("[apksig-tampered] result.allErrors: ${result.allErrors.map { it.issue }}")

        // Even though verification fails due to digest tampering:
        assertFalse(result.isVerified, "Verification must fail on tampered APK")
        assertTrue(result.containsErrors())

        // Verify scheme presence & cert extraction even when verification fails:
        val recoveredCert = v3Signers.firstOrNull()?.certificate
            ?: v2Signers.firstOrNull()?.certificate
            ?: v1Signers.firstOrNull()?.certificate
        assertNotNull(recoveredCert, "Must recover certificate even when verification fails")
        assertTrue(recoveredCert!!.subjectX500Principal.name.contains("CN=Android Debug"))
    }

    @Test
    fun `test v1-only signed APK`(@TempDir tempDir: Path) {
        val apkFile = tempDir.resolve("v1_only.apk").toFile()
        createSignedApk(apkFile, v1Enabled = true, v2Enabled = false, v3Enabled = false)

        val verifier = ApkVerifier.Builder(apkFile)
            .setMinCheckedPlatformVersion(24)
            .build()
        val result = verifier.verify()

        assertTrue(result.isVerifiedUsingV1Scheme)
        assertFalse(result.isVerifiedUsingV2Scheme)
        assertFalse(result.isVerifiedUsingV3Scheme)
        assertEquals(0, result.v2SchemeSigners.size)
        assertEquals(0, result.v3SchemeSigners.size)
        assertTrue(result.v1SchemeSigners.isNotEmpty())
    }

    @Test
    fun `test v2-only signed APK`(@TempDir tempDir: Path) {
        val apkFile = tempDir.resolve("v2_only.apk").toFile()
        createSignedApk(apkFile, v1Enabled = false, v2Enabled = true, v3Enabled = false)

        val verifier = ApkVerifier.Builder(apkFile)
            .setMinCheckedPlatformVersion(24)
            .build()
        val result = verifier.verify()

        assertFalse(result.isVerifiedUsingV1Scheme)
        assertTrue(result.isVerifiedUsingV2Scheme)
        assertFalse(result.isVerifiedUsingV3Scheme)
        assertTrue(result.v2SchemeSigners.isNotEmpty())
    }

    private fun ByteArray.indexOf(target: ByteArray): Int {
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
