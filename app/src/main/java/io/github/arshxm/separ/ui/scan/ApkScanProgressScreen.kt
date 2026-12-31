package io.github.arshxm.separ.ui.scan

import androidx.activity.compose.BackHandler
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Button
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.TopAppBar
import androidx.compose.material3.TopAppBarDefaults
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.text.style.TextDirection
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.work.WorkInfo
import androidx.work.WorkManager
import io.github.arshxm.separ.R
import io.github.arshxm.separ.core.model.ScanReport
import io.github.arshxm.separ.core.model.SeparJson
import io.github.arshxm.separ.core.pipeline.ScanStage
import io.github.arshxm.separ.scan.ApkScanProgressModel
import io.github.arshxm.separ.scan.ApkScanStageItem
import io.github.arshxm.separ.scan.ApkScanStageState
import io.github.arshxm.separ.scan.ApkScanWorker
import io.github.arshxm.separ.ui.report.ReportManifestSnapshot
import io.github.arshxm.separ.ui.report.ReportSigningSnapshot
import io.github.arshxm.separ.ui.report.SeparReportUiModel
import io.github.arshxm.separ.ui.theme.SeparFindingCardShape
import io.github.arshxm.separ.ui.theme.SeparGroupedContainerShape
import io.github.arshxm.separ.ui.theme.SeparTheme
import java.io.File
import java.util.UUID
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun ApkScanProgressScreen(
    workId: UUID,
    displayName: String,
    outputReportPath: String,
    onCancel: () -> Unit,
    onScanComplete: (ScanReport, SeparReportUiModel) -> Unit,
    onPickAnother: () -> Unit
) {
    val context = LocalContext.current
    val workManager = remember(context) { WorkManager.getInstance(context) }
    val workInfo by remember(workManager, workId) {
        workManager.getWorkInfoByIdFlow(workId)
    }.collectAsState(initial = null)

    var readError by remember(workId) { mutableStateOf<String?>(null) }

    val cancelAndExit = {
        workManager.cancelWorkById(workId)
        File(outputReportPath).delete()
        workInfo?.outputData?.getString(ApkScanWorker.KEY_MANIFEST_SNAPSHOT_PATH)?.let { File(it).delete() }
        workInfo?.outputData?.getString(ApkScanWorker.KEY_SIGNING_SNAPSHOT_PATH)?.let { File(it).delete() }
        onCancel()
    }

    BackHandler(onBack = cancelAndExit)

    val workState = workInfo?.state
    val activeStageName = workInfo?.progress?.getString(ApkScanWorker.KEY_PROGRESS_STAGE)
    val activeStage = remember(activeStageName) {
        activeStageName?.let { name -> ScanStage.entries.firstOrNull { it.name == name } }
    }
    val isPreparing = activeStageName == ApkScanWorker.STAGE_PREPARING ||
        (activeStage == null && workState != WorkInfo.State.SUCCEEDED)
    val isCompleted = workState == WorkInfo.State.SUCCEEDED
    val isFailed = workState == WorkInfo.State.FAILED
    val isCancelled = workState == WorkInfo.State.CANCELLED

    LaunchedEffect(workState, workId, outputReportPath) {
        if (workState != WorkInfo.State.SUCCEEDED) return@LaunchedEffect
        val info = workInfo ?: return@LaunchedEffect
        val manifestPath = info.outputData.getString(ApkScanWorker.KEY_MANIFEST_SNAPSHOT_PATH)
        val signingPath = info.outputData.getString(ApkScanWorker.KEY_SIGNING_SNAPSHOT_PATH)
        try {
            val (report, manifestSnapshot, signingSnapshot) = withContext(Dispatchers.IO) {
                val reportFile = File(outputReportPath)
                val manifestFile = manifestPath?.let(::File)
                val signingFile = signingPath?.let(::File)
                try {
                    val jsonText = reportFile.readText(Charsets.UTF_8)
                    val decodedReport = SeparJson.compact.decodeFromString(ScanReport.serializer(), jsonText)
                    val decodedManifest = manifestFile
                        ?.takeIf { it.isFile }
                        ?.readText(Charsets.UTF_8)
                        ?.let(ReportManifestSnapshot::decodeFromJson)
                    val decodedSigning = signingFile
                        ?.takeIf { it.isFile }
                        ?.readText(Charsets.UTF_8)
                        ?.let(ReportSigningSnapshot::decodeFromJson)
                    Triple(decodedReport, decodedManifest, decodedSigning)
                } finally {
                    reportFile.delete()
                    manifestFile?.delete()
                    signingFile?.delete()
                }
            }
            val pkg = info.outputData.getString(ApkScanWorker.KEY_PACKAGE_NAME)
            val verName = info.outputData.getString(ApkScanWorker.KEY_VERSION_NAME)
            val rawVerCode = info.outputData.getLong(ApkScanWorker.KEY_VERSION_CODE, -1L)
            val verCode = rawVerCode.takeIf { it >= 0L }
            val yaraApplied = info.outputData.getBoolean(ApkScanWorker.KEY_YARA_ENABLED, false)
            onScanComplete(
                report,
                SeparReportUiModel.fromApkScanReport(
                    report = report,
                    packageName = pkg,
                    versionName = verName,
                    versionCode = verCode,
                    manifestSnapshot = manifestSnapshot ?: report.parsedManifest
                        ?.takeIf { !it.isMalformed }
                        ?.let(ReportManifestSnapshot::fromParsedManifest),
                    signingSnapshot = signingSnapshot,
                    yaraApplied = yaraApplied
                )
            )
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            readError = e.message ?: "Couldn't read the scan report."
        }
    }

    val yaraEnabled = when (workState) {
        WorkInfo.State.SUCCEEDED ->
            workInfo?.outputData?.getBoolean(ApkScanWorker.KEY_YARA_ENABLED, true) ?: true
        else ->
            workInfo?.progress?.getBoolean(ApkScanWorker.KEY_YARA_ENABLED, true) ?: true
    }

    val checklist = remember(activeStage, isCompleted, yaraEnabled) {
        ApkScanProgressModel.buildChecklist(
            activeStage = activeStage,
            isCompleted = isCompleted,
            yaraEnabled = yaraEnabled
        )
    }
    val progress = remember(checklist, isPreparing) {
        ApkScanProgressModel.progressFraction(checklist, isPreparing = isPreparing)
    }

    Scaffold(
        containerColor = MaterialTheme.colorScheme.surface,
        topBar = {
            TopAppBar(
                title = {
                    Text(
                        text = "Scanning APK",
                        style = MaterialTheme.typography.headlineSmall
                    )
                },
                navigationIcon = {
                    IconButton(onClick = cancelAndExit) {
                        Icon(
                            painter = painterResource(R.drawable.ic_arrow_back_24),
                            contentDescription = "Back"
                        )
                    }
                },
                colors = TopAppBarDefaults.topAppBarColors(
                    containerColor = MaterialTheme.colorScheme.surface,
                    titleContentColor = MaterialTheme.colorScheme.onSurface
                )
            )
        }
    ) { innerPadding ->
        Column(
            modifier = Modifier
                .fillMaxSize()
                .padding(innerPadding)
                .verticalScroll(rememberScrollState())
                .padding(horizontal = 16.dp, vertical = 16.dp)
                .widthIn(max = 700.dp),
            verticalArrangement = Arrangement.spacedBy(16.dp)
        ) {
            Text(
                text = displayName,
                style = MaterialTheme.typography.titleMedium.copy(
                    textDirection = TextDirection.Ltr
                ),
                color = MaterialTheme.colorScheme.onSurface,
                maxLines = 2,
                overflow = TextOverflow.Ellipsis
            )

            when {
                isFailed || readError != null -> {
                    val message = readError
                        ?: workInfo?.outputData?.getString(ApkScanWorker.KEY_ERROR_MESSAGE)
                        ?: "The selected file could not be scanned."
                    Surface(
                        shape = SeparFindingCardShape,
                        color = SeparTheme.cardContainerColor(),
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        Column(
                            modifier = Modifier.padding(16.dp),
                            verticalArrangement = Arrangement.spacedBy(12.dp)
                        ) {
                            Text(
                                text = "Scan could not be completed",
                                style = MaterialTheme.typography.titleMedium,
                                color = MaterialTheme.colorScheme.error
                            )
                            Text(
                                text = message,
                                style = MaterialTheme.typography.bodyLarge,
                                color = MaterialTheme.colorScheme.onSurface
                            )
                            Row(horizontalArrangement = Arrangement.spacedBy(12.dp)) {
                                Button(
                                    onClick = {
                                        File(outputReportPath).delete()
                                        onPickAnother()
                                    }
                                ) {
                                    Text("Choose APK file")
                                }
                                TextButton(onClick = cancelAndExit) {
                                    Text("Back to Scan")
                                }
                            }
                        }
                    }
                }

                isCancelled -> {
                    Surface(
                        shape = SeparFindingCardShape,
                        color = SeparTheme.cardContainerColor(),
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        Column(
                            modifier = Modifier.padding(16.dp),
                            verticalArrangement = Arrangement.spacedBy(12.dp)
                        ) {
                            Text(
                                text = "Scan cancelled.",
                                style = MaterialTheme.typography.bodyLarge,
                                color = MaterialTheme.colorScheme.onSurface
                            )
                            TextButton(onClick = cancelAndExit) {
                                Text("Back to Scan")
                            }
                        }
                    }
                }

                else -> {
                    Text(
                        text = if (isPreparing) {
                            workInfo?.progress?.getString(ApkScanWorker.KEY_PROGRESS_LABEL)
                                ?: "Preparing APK copy..."
                        } else {
                            "Running static checks locally on this device..."
                        },
                        style = MaterialTheme.typography.bodyMedium,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )

                    if (progress != null) {
                        LinearProgressIndicator(
                            progress = { progress },
                            modifier = Modifier.fillMaxWidth()
                        )
                    } else {
                        LinearProgressIndicator(modifier = Modifier.fillMaxWidth())
                    }

                    Surface(
                        shape = SeparGroupedContainerShape,
                        color = SeparTheme.cardContainerColor(),
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        Column(modifier = Modifier.fillMaxWidth()) {
                            checklist.forEachIndexed { index, item ->
                                ScanStageRow(item = item)
                                if (index < checklist.lastIndex) {
                                    HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)
                                }
                            }
                        }
                    }

                    Text(
                        text = "Archive, manifest, signing, bundled YAML, and on-device YARA checks run locally on this device.",
                        style = MaterialTheme.typography.bodyMedium,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )

                    Spacer(modifier = Modifier.height(4.dp))
                    OutlinedButton(onClick = cancelAndExit) {
                        Text("Cancel")
                    }
                }
            }
        }
    }
}

@Composable
private fun ScanStageRow(item: ApkScanStageItem) {
    val stateLabel = when (item.state) {
        ApkScanStageState.WAITING -> "Waiting"
        ApkScanStageState.RUNNING -> "Running"
        ApkScanStageState.DONE -> "Done"
        ApkScanStageState.SKIPPED -> "Skipped (M5/M6)"
    }
    val stateColor = when (item.state) {
        ApkScanStageState.DONE -> MaterialTheme.colorScheme.primary
        ApkScanStageState.RUNNING -> MaterialTheme.colorScheme.onSurface
        ApkScanStageState.WAITING, ApkScanStageState.SKIPPED -> MaterialTheme.colorScheme.onSurfaceVariant
    }

    Row(
        modifier = Modifier
            .fillMaxWidth()
            .padding(horizontal = 16.dp, vertical = 12.dp),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        when (item.state) {
            ApkScanStageState.RUNNING -> {
                CircularProgressIndicator(
                    strokeWidth = 2.dp,
                    modifier = Modifier.size(18.dp)
                )
            }
            ApkScanStageState.DONE -> {
                Icon(
                    painter = painterResource(R.drawable.ic_check_24),
                    contentDescription = null,
                    tint = stateColor,
                    modifier = Modifier.size(18.dp)
                )
            }
            ApkScanStageState.WAITING, ApkScanStageState.SKIPPED -> {
                Icon(
                    painter = painterResource(R.drawable.ic_radio_button_unchecked_24),
                    contentDescription = null,
                    tint = stateColor,
                    modifier = Modifier.size(18.dp)
                )
            }
        }
        Text(
            text = item.label,
            style = MaterialTheme.typography.bodyLarge,
            color = MaterialTheme.colorScheme.onSurface,
            modifier = Modifier.weight(1f)
        )
        Text(
            text = stateLabel,
            style = MaterialTheme.typography.labelMedium,
            color = stateColor
        )
    }
}
