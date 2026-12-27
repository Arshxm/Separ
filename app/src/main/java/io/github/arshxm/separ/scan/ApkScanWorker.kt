package io.github.arshxm.separ.scan

import android.content.ContentResolver
import android.content.Context
import android.net.Uri
import android.provider.OpenableColumns
import androidx.work.CoroutineWorker
import androidx.work.WorkerParameters
import androidx.work.workDataOf
import io.github.arshxm.separ.core.model.ScanReport
import io.github.arshxm.separ.core.model.SeparJson
import io.github.arshxm.separ.core.pipeline.ApkSource
import io.github.arshxm.separ.core.pipeline.ScanPipeline
import io.github.arshxm.separ.core.pipeline.UnreadableArchiveException
import java.io.File
import java.io.InputStream
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.withContext

/**
 * Background worker executing :core's [ScanPipeline] on a user-picked APK content URI.
 * Writes the resulting [ScanReport] JSON to a private cache file to stay well under WorkManager's
 * 10 KB Data limit and always deletes the temporary APK copy in `finally`.
 */
class ApkScanWorker(
    appContext: Context,
    params: WorkerParameters
) : CoroutineWorker(appContext, params) {

    override suspend fun doWork(): Result {
        val apkUriString = inputData.getString(KEY_APK_URI)
        val outputPath = inputData.getString(KEY_OUTPUT_REPORT_PATH)
        val displayName = inputData.getString(KEY_DISPLAY_NAME)
            ?.trim()
            ?.takeIf { it.isNotEmpty() }
            ?: "selected.apk"

        if (apkUriString.isNullOrBlank() || outputPath.isNullOrBlank()) {
            return Result.failure(
                workDataOf(KEY_ERROR_MESSAGE to "No APK file or report destination was provided.")
            )
        }

        val cacheCanonical = applicationContext.cacheDir.canonicalFile
        val outputFile = File(outputPath).canonicalFile
        if (!outputFile.path.startsWith(cacheCanonical.path + File.separator)) {
            return Result.failure(
                workDataOf(KEY_ERROR_MESSAGE to "Invalid report destination path.")
            )
        }

        val scansDir = File(cacheCanonical, "separ-scans").apply { mkdirs() }
        val tempApkFile = File(scansDir, "apk-$id.apk")
        val uri = Uri.parse(apkUriString)

        return try {
            setProgress(
                workDataOf(
                    KEY_PROGRESS_STAGE to STAGE_PREPARING,
                    KEY_PROGRESS_LABEL to "Copying APK into private cache..."
                )
            )

            withContext(Dispatchers.IO) {
                val stream = applicationContext.contentResolver.openInputStream(uri)
                    ?: throw IllegalStateException("Couldn't open the selected APK file.")
                stream.use { input ->
                    tempApkFile.outputStream().use { output ->
                        val buffer = ByteArray(DEFAULT_BUFFER_SIZE)
                        while (true) {
                            ensureActive()
                            if (isStopped) {
                                throw CancellationException("Scan cancelled")
                            }
                            val read = input.read(buffer)
                            if (read < 0) break
                            output.write(buffer, 0, read)
                        }
                    }
                }
            }

            val rules = withContext(Dispatchers.IO) {
                AndroidInstalledAppProvider.loadBundledYamlRules(applicationContext.assets)
            }

            val report = withContext(Dispatchers.Default) {
                ScanPipeline.scan(
                    source = NamedFileApkSource(name = displayName, file = tempApkFile),
                    rules = rules,
                    yaraScanner = null,
                    onStage = { stage ->
                        if (isStopped) {
                            throw CancellationException("Scan cancelled")
                        }
                        setProgressAsync(workDataOf(KEY_PROGRESS_STAGE to stage.name))
                    }
                )
            }

            withContext(Dispatchers.IO) {
                outputFile.parentFile?.mkdirs()
                val json = SeparJson.compact.encodeToString(ScanReport.serializer(), report)
                outputFile.writeText(json, Charsets.UTF_8)
            }

            val parsed = report.parsedManifest
            Result.success(
                workDataOf(
                    KEY_OUTPUT_REPORT_PATH to outputFile.absolutePath,
                    KEY_PACKAGE_NAME to parsed?.packageName,
                    KEY_VERSION_NAME to parsed?.versionName,
                    KEY_VERSION_CODE to (parsed?.versionCode ?: -1L)
                )
            )
        } catch (e: CancellationException) {
            outputFile.delete()
            throw e
        } catch (e: UnreadableArchiveException) {
            outputFile.delete()
            Result.failure(
                workDataOf(
                    KEY_ERROR_MESSAGE to (e.message ?: "This file could not be read as an APK archive.")
                )
            )
        } catch (e: Exception) {
            outputFile.delete()
            Result.failure(
                workDataOf(
                    KEY_ERROR_MESSAGE to (e.message ?: "Scan could not be completed.")
                )
            )
        } finally {
            tempApkFile.delete()
        }
    }

    private class NamedFileApkSource(
        override val name: String,
        override val file: File
    ) : ApkSource {
        override val sizeBytes: Long get() = file.length()
        override fun openStream(): InputStream = file.inputStream()
        override fun readBytes(): ByteArray = file.readBytes()
    }

    companion object {
        const val KEY_APK_URI = "apk_uri"
        const val KEY_DISPLAY_NAME = "display_name"
        const val KEY_OUTPUT_REPORT_PATH = "output_report_path"
        const val KEY_PROGRESS_STAGE = "progress_stage"
        const val KEY_PROGRESS_LABEL = "progress_label"
        const val KEY_ERROR_MESSAGE = "error_message"
        const val KEY_PACKAGE_NAME = "package_name"
        const val KEY_VERSION_NAME = "version_name"
        const val KEY_VERSION_CODE = "version_code"
        const val STAGE_PREPARING = "PREPARING"
    }
}

/**
 * Resolves a human-readable filename for a SAF content URI, falling back safely if unavailable.
 */
fun resolveApkDisplayName(contentResolver: ContentResolver, uri: Uri): String {
    try {
        contentResolver.query(uri, arrayOf(OpenableColumns.DISPLAY_NAME), null, null, null)?.use { cursor ->
            if (cursor.moveToFirst()) {
                val index = cursor.getColumnIndex(OpenableColumns.DISPLAY_NAME)
                if (index >= 0) {
                    val name = cursor.getString(index)?.trim()
                    if (!name.isNullOrEmpty()) return name
                }
            }
        }
    } catch (_: Exception) {
        // Fall back to URI segment when the document provider restricts metadata queries.
    }
    return uri.lastPathSegment
        ?.substringAfterLast('/')
        ?.trim()
        ?.takeIf { it.isNotEmpty() }
        ?: "selected.apk"
}
