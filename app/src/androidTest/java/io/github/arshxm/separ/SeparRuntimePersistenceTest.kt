package io.github.arshxm.separ

import android.content.ContentValues
import android.database.sqlite.SQLiteDatabase
import android.database.sqlite.SQLiteOpenHelper
import androidx.core.content.FileProvider
import androidx.room.Room
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import io.github.arshxm.separ.data.ReportJsonSharer
import io.github.arshxm.separ.data.SavedReportEntity
import io.github.arshxm.separ.data.SavedReportMapper
import io.github.arshxm.separ.data.SeparDatabase
import io.github.arshxm.separ.scan.AndroidInstalledAppProvider
import io.github.arshxm.separ.scan.InstalledAppRuleRunner
import io.github.arshxm.separ.scan.InstalledAppSummary
import io.github.arshxm.separ.ui.report.ReportScanMode
import java.io.File
import java.util.UUID
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith

@RunWith(AndroidJUnit4::class)
class SeparRuntimePersistenceTest {

    @Test
    fun roomInMemory_insertsOrdersNewestFirst_andDeletesById() = runBlocking {
        val context = InstrumentationRegistry.getInstrumentation().targetContext
        val db = Room.inMemoryDatabaseBuilder(context, SeparDatabase::class.java)
            .allowMainThreadQueries()
            .build()
        try {
            val dao = db.savedReportDao()
            val older = sampleEntity(id = "older-id", createdAtEpochMs = 1_000L, title = "Older App")
            val newer = sampleEntity(id = "newer-id", createdAtEpochMs = 2_000L, title = "Newer App")

            dao.insert(older)
            dao.insert(newer)

            val ordered = dao.observeAllOrderedByNewest().first()
            assertEquals(listOf("newer-id", "older-id"), ordered.map { it.id })

            dao.deleteById("newer-id")
            assertNull(dao.getById("newer-id"))
            val remaining = dao.observeAllOrderedByNewest().first()
            assertEquals(listOf("older-id"), remaining.map { it.id })
        } finally {
            db.close()
        }
    }

    @Test
    fun roomMigration1To2_preservesLegacyRowsWithNullSnapshots() = runBlocking {
        val context = InstrumentationRegistry.getInstrumentation().targetContext
        val dbFile = File(context.cacheDir, "migration-test-${UUID.randomUUID()}.db")
        try {
            val helper = object : SQLiteOpenHelper(context, dbFile.absolutePath, null, 1) {
                override fun onCreate(db: SQLiteDatabase) {
                    db.execSQL(
                        """
                        CREATE TABLE IF NOT EXISTS saved_reports (
                            id TEXT NOT NULL PRIMARY KEY,
                            createdAtEpochMs INTEGER NOT NULL,
                            scanMode TEXT NOT NULL,
                            title TEXT NOT NULL,
                            subtitlePackageOrFile TEXT NOT NULL,
                            versionSummary TEXT,
                            sha256 TEXT,
                            scopeNote TEXT NOT NULL,
                            maliciousCount INTEGER NOT NULL,
                            suspiciousCount INTEGER NOT NULL,
                            infoCount INTEGER NOT NULL,
                            totalFindings INTEGER NOT NULL,
                            findingsJson TEXT NOT NULL,
                            exportJson TEXT NOT NULL
                        )
                        """.trimIndent()
                    )
                }

                override fun onUpgrade(db: SQLiteDatabase, oldVersion: Int, newVersion: Int) = Unit
            }

            helper.writableDatabase.use { sqlite ->
                val values = ContentValues().apply {
                    put("id", "legacy-v1-row")
                    put("createdAtEpochMs", 1_500L)
                    put("scanMode", ReportScanMode.INSTALLED_APP.name)
                    put("title", "Legacy App")
                    put("subtitlePackageOrFile", "org.example.legacy")
                    put("versionSummary", "1.0 (code 1)")
                    putNull("sha256")
                    put("scopeNote", "Legacy scope note.")
                    put("maliciousCount", 0)
                    put("suspiciousCount", 0)
                    put("infoCount", 0)
                    put("totalFindings", 0)
                    put("findingsJson", "[]")
                    put("exportJson", "{\"mode\":\"installed_app\",\"findings\":[]}")
                }
                sqlite.insertOrThrow("saved_reports", null, values)
            }
            helper.close()

            val migratedDb = Room.databaseBuilder(context, SeparDatabase::class.java, dbFile.absolutePath)
                .addMigrations(SeparDatabase.MIGRATION_1_2)
                .allowMainThreadQueries()
                .build()
            try {
                val loaded = migratedDb.savedReportDao().getById("legacy-v1-row")
                assertNotNull("Legacy v1 row must survive migration", loaded)
                val entity = loaded!!
                assertEquals("Legacy App", entity.title)
                assertEquals("org.example.legacy", entity.subtitlePackageOrFile)
                assertNull(entity.manifestSnapshotJson)
                assertNull(entity.signingSnapshotJson)

                val uiModel = SavedReportMapper.toUiModel(entity)
                assertNull(uiModel.manifest)
                assertNull(uiModel.signing)
            } finally {
                migratedDb.close()
            }
        } finally {
            dbFile.delete()
        }
    }

    @Test
    fun reportJsonSharer_writesFileAndResolvesFileProviderContentUri() = runBlocking {
        val context = InstrumentationRegistry.getInstrumentation().targetContext
        val rules = AndroidInstalledAppProvider.loadBundledYamlRules(context.assets)
        val metadata = AndroidInstalledAppProvider.loadInstalledApp(context.packageManager, context.packageName)
        val scanResult = InstalledAppRuleRunner.scan(metadata, rules)
        val entity = SavedReportMapper.fromInstalledApp(
            summary = InstalledAppSummary(
                packageName = metadata.packageName,
                appLabel = "Separ",
                versionName = metadata.versionName,
                versionCode = metadata.versionCode ?: 1L,
                isSystemApp = false
            ),
            scanResult = scanResult,
            id = "share-test-${UUID.randomUUID()}",
            createdAtEpochMs = 1_700_000_000_000L
        )

        val exportedFile = ReportJsonSharer.writeExportFile(
            context = context,
            title = entity.title,
            scanMode = ReportScanMode.INSTALLED_APP,
            exportJson = entity.exportJson
        )
        try {
            assertTrue("Export file must exist", exportedFile.isFile)
            val authority = "${context.packageName}.fileprovider"
            val contentUri = FileProvider.getUriForFile(context, authority, exportedFile)
            assertTrue(
                "Expected content:// URI under FileProvider authority",
                contentUri.toString().startsWith("content://io.github.arshxm.separ.fileprovider/")
            )

            val readBack = context.contentResolver.openInputStream(contentUri)?.use { stream ->
                stream.bufferedReader(Charsets.UTF_8).readText()
            }
            assertNotNull("FileProvider stream must be readable", readBack)
            assertTrue("Exported JSON should be pretty-printed", readBack!!.contains("\n"))
            assertTrue("Exported JSON should include packageName", readBack.contains("io.github.arshxm.separ"))
        } finally {
            exportedFile.delete()
        }
    }

    @Test
    fun bundledRulesAndInstalledSelfScan_produceExpectedDebugFindings() {
        val context = InstrumentationRegistry.getInstrumentation().targetContext
        val rules = AndroidInstalledAppProvider.loadBundledYamlRules(context.assets)
        assertEquals(9, rules.size)

        val metadata = AndroidInstalledAppProvider.loadInstalledApp(context.packageManager, context.packageName)
        assertEquals("io.github.arshxm.separ", metadata.packageName)
        assertTrue("Debug APK under test should be debuggable", metadata.applicationFlags.debuggable)

        val result = InstalledAppRuleRunner.scan(metadata, rules)
        val findingIds = result.findings.map { it.id }.toSet()
        assertTrue("Expected vuln-debuggable finding on debug build", "vuln-debuggable" in findingIds)
        assertTrue("Expected sign-debug-cert finding on debug build", "sign-debug-cert" in findingIds)
    }

    private fun sampleEntity(
        id: String,
        createdAtEpochMs: Long,
        title: String
    ): SavedReportEntity = SavedReportEntity(
        id = id,
        createdAtEpochMs = createdAtEpochMs,
        scanMode = ReportScanMode.INSTALLED_APP.name,
        title = title,
        subtitlePackageOrFile = "io.github.arshxm.separ",
        versionSummary = "1.0 (code 1)",
        sha256 = null,
        scopeNote = "Installed-app metadata check.",
        maliciousCount = 0,
        suspiciousCount = 0,
        infoCount = 0,
        totalFindings = 0,
        findingsJson = "[]",
        exportJson = "{\"mode\":\"installed_app\",\"findings\":[]}",
        manifestSnapshotJson = null,
        signingSnapshotJson = null
    )
}
