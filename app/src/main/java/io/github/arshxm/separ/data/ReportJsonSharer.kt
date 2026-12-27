package io.github.arshxm.separ.data

import android.content.ClipData
import android.content.Context
import android.content.Intent
import androidx.core.content.FileProvider
import io.github.arshxm.separ.ui.report.ReportScanMode
import java.io.File
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext

/**
 * Writes pretty-printed JSON reports into private `cacheDir/separ-exports/` and shares them
 * via Android's [FileProvider] and system share sheet.
 */
object ReportJsonSharer {

    suspend fun writeExportFile(
        context: Context,
        title: String,
        scanMode: ReportScanMode,
        exportJson: String
    ): File = withContext(Dispatchers.IO) {
        val exportsDir = File(context.cacheDir, "separ-exports").apply { mkdirs() }
        val fileName = SavedReportMapper.buildExportFileName(title, scanMode)
        val outFile = File(exportsDir, fileName)
        val prettyJson = SavedReportMapper.formatPrettyExportJson(exportJson)
        outFile.writeText(prettyJson, Charsets.UTF_8)
        outFile
    }

    fun shareExportFile(context: Context, file: File) {
        val authority = "${context.packageName}.fileprovider"
        val uri = FileProvider.getUriForFile(context, authority, file)
        val sendIntent = Intent(Intent.ACTION_SEND).apply {
            type = "application/json"
            putExtra(Intent.EXTRA_STREAM, uri)
            putExtra(Intent.EXTRA_SUBJECT, file.name)
            clipData = ClipData.newRawUri(file.name, uri)
            addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
        }
        val chooser = Intent.createChooser(sendIntent, "Share JSON report")
        context.startActivity(chooser)
    }
}
