package io.github.arshxm.separ.ui

import android.net.Uri
import androidx.activity.compose.BackHandler
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.annotation.DrawableRes
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.BoxWithConstraints
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxHeight
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.NavigationBar
import androidx.compose.material3.NavigationBarItem
import androidx.compose.material3.NavigationRail
import androidx.compose.material3.NavigationRailItem
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Surface
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TopAppBar
import androidx.compose.material3.TopAppBarDefaults
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.tooling.preview.Preview
import androidx.compose.ui.unit.dp
import androidx.work.OneTimeWorkRequestBuilder
import androidx.work.WorkManager
import androidx.work.workDataOf
import io.github.arshxm.separ.R
import io.github.arshxm.separ.core.model.SeparVersion
import io.github.arshxm.separ.data.SavedReportMapper
import io.github.arshxm.separ.data.SeparDatabase
import io.github.arshxm.separ.data.SeparPreferences
import io.github.arshxm.separ.scan.ApkScanWorker
import io.github.arshxm.separ.scan.resolveApkDisplayName
import io.github.arshxm.separ.ui.report.ReportScreen
import io.github.arshxm.separ.ui.report.ReportsScreen
import io.github.arshxm.separ.ui.report.SeparReportUiModel
import io.github.arshxm.separ.ui.rules.RulesScreen
import io.github.arshxm.separ.ui.scan.ApkScanProgressScreen
import io.github.arshxm.separ.ui.scan.InstalledAppsScreen
import io.github.arshxm.separ.ui.settings.NoticesScreen
import io.github.arshxm.separ.ui.theme.SeparShapes
import io.github.arshxm.separ.ui.theme.SeparTheme
import java.io.File
import java.util.UUID
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch

private enum class ReportReturnTarget {
    SCAN,
    INSTALLED_APPS,
    REPORTS
}

@Composable
fun SeparApp() {
    val context = LocalContext.current
    val coroutineScope = rememberCoroutineScope()
    val separPreferences = remember(context) { SeparPreferences(context) }
    var selectedDestination by rememberSaveable { mutableStateOf(SeparDestination.SCAN) }
    var showSettings by rememberSaveable { mutableStateOf(false) }
    var showNotices by rememberSaveable { mutableStateOf(false) }
    var showInstalledApps by rememberSaveable { mutableStateOf(false) }
    var activeWorkIdString by rememberSaveable { mutableStateOf<String?>(null) }
    var activeApkDisplayName by rememberSaveable { mutableStateOf<String?>(null) }
    var activeOutputReportPath by rememberSaveable { mutableStateOf<String?>(null) }
    var reportReturnTarget by rememberSaveable { mutableStateOf(ReportReturnTarget.SCAN) }
    var currentReport by remember { mutableStateOf<SeparReportUiModel?>(null) }
    var expandTechnicalDetailsByDefault by rememberSaveable {
        mutableStateOf(separPreferences.expandTechnicalDetailsByDefault)
    }

    val launchApkScan: (Uri) -> Unit = { uri ->
        val displayName = resolveApkDisplayName(context.contentResolver, uri)
        val scansDir = File(context.cacheDir, "separ-scans").apply { mkdirs() }
        val outputPath = File(scansDir, "report-${UUID.randomUUID()}.json").absolutePath
        val inputData = workDataOf(
            ApkScanWorker.KEY_APK_URI to uri.toString(),
            ApkScanWorker.KEY_DISPLAY_NAME to displayName,
            ApkScanWorker.KEY_OUTPUT_REPORT_PATH to outputPath
        )
        val request = OneTimeWorkRequestBuilder<ApkScanWorker>()
            .setInputData(inputData)
            .build()
        WorkManager.getInstance(context).enqueue(request)
        activeWorkIdString = request.id.toString()
        activeApkDisplayName = displayName
        activeOutputReportPath = outputPath
    }

    val apkPickerLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.OpenDocument()
    ) { uri: Uri? ->
        if (uri != null) {
            launchApkScan(uri)
        }
    }

    val openApkPicker: () -> Unit = {
        apkPickerLauncher.launch(
            arrayOf("application/vnd.android.package-archive", "application/octet-stream")
        )
    }

    val clearActiveApkScan: () -> Unit = {
        activeWorkIdString = null
        activeApkDisplayName = null
        activeOutputReportPath = null
    }

    if (showSettings) {
        if (showNotices) {
            NoticesScreen(
                onBack = { showNotices = false }
            )
        } else {
            SettingsScreen(
                expandTechnicalDetailsByDefault = expandTechnicalDetailsByDefault,
                onExpandTechnicalDetailsChange = { expanded ->
                    expandTechnicalDetailsByDefault = expanded
                    separPreferences.expandTechnicalDetailsByDefault = expanded
                },
                onOpenNotices = { showNotices = true },
                onBack = {
                    showNotices = false
                    showSettings = false
                }
            )
        }
        return
    }

    val report = currentReport
    if (report != null) {
        ReportScreen(
            report = report,
            expandTechnicalDetailsByDefault = expandTechnicalDetailsByDefault,
            onBack = {
                currentReport = null
                when (reportReturnTarget) {
                    ReportReturnTarget.SCAN -> showInstalledApps = false
                    ReportReturnTarget.INSTALLED_APPS -> showInstalledApps = true
                    ReportReturnTarget.REPORTS -> {
                        showInstalledApps = false
                        selectedDestination = SeparDestination.REPORTS
                    }
                }
            }
        )
        return
    }

    val activeWorkId = activeWorkIdString?.let { runCatching { UUID.fromString(it) }.getOrNull() }
    val activeReportPath = activeOutputReportPath
    if (activeWorkId != null && activeReportPath != null) {
        ApkScanProgressScreen(
            workId = activeWorkId,
            displayName = activeApkDisplayName ?: "selected.apk",
            outputReportPath = activeReportPath,
            onCancel = clearActiveApkScan,
            onScanComplete = { scanReport, apkReport ->
                clearActiveApkScan()
                val entity = SavedReportMapper.fromApkScan(
                    scanReport = scanReport,
                    uiModel = apkReport,
                    id = UUID.randomUUID().toString(),
                    createdAtEpochMs = System.currentTimeMillis()
                )
                coroutineScope.launch(Dispatchers.IO) {
                    SeparDatabase.getInstance(context).savedReportDao().insert(entity)
                }
                reportReturnTarget = ReportReturnTarget.SCAN
                currentReport = SavedReportMapper.toUiModel(entity)
            },
            onPickAnother = {
                clearActiveApkScan()
                openApkPicker()
            }
        )
        return
    }

    if (showInstalledApps) {
        InstalledAppsScreen(
            onBack = { showInstalledApps = false },
            onScanComplete = { summary, scanResult ->
                val entity = SavedReportMapper.fromInstalledApp(
                    summary = summary,
                    scanResult = scanResult,
                    id = UUID.randomUUID().toString(),
                    createdAtEpochMs = System.currentTimeMillis()
                )
                coroutineScope.launch(Dispatchers.IO) {
                    SeparDatabase.getInstance(context).savedReportDao().insert(entity)
                }
                reportReturnTarget = ReportReturnTarget.INSTALLED_APPS
                currentReport = SavedReportMapper.toUiModel(entity)
            }
        )
        return
    }

    BoxWithConstraints(modifier = Modifier.fillMaxSize()) {
        val useNavigationRail = maxWidth >= 600.dp

        if (useNavigationRail) {
            Row(modifier = Modifier.fillMaxSize()) {
                NavigationRail(
                    modifier = Modifier.fillMaxHeight(),
                    containerColor = MaterialTheme.colorScheme.surfaceContainerLow
                ) {
                    Spacer(modifier = Modifier.height(12.dp))
                    SeparDestination.entries.forEach { destination ->
                        NavigationRailItem(
                            selected = selectedDestination == destination,
                            onClick = { selectedDestination = destination },
                            icon = {
                                Icon(
                                    painter = painterResource(destination.iconRes()),
                                    contentDescription = null
                                )
                            },
                            label = { Text(destination.label) }
                        )
                    }
                }
                SeparMainScaffold(
                    selectedDestination = selectedDestination,
                    useCompactBottomBar = false,
                    onSelectDestination = { selectedDestination = it },
                    onOpenSettings = { showSettings = true },
                    onOpenInstalledApps = { showInstalledApps = true },
                    onOpenApkPicker = openApkPicker,
                    onOpenSavedReport = { savedModel ->
                        reportReturnTarget = ReportReturnTarget.REPORTS
                        currentReport = savedModel
                    }
                )
            }
        } else {
            SeparMainScaffold(
                selectedDestination = selectedDestination,
                useCompactBottomBar = true,
                onSelectDestination = { selectedDestination = it },
                onOpenSettings = { showSettings = true },
                onOpenInstalledApps = { showInstalledApps = true },
                onOpenApkPicker = openApkPicker,
                onOpenSavedReport = { savedModel ->
                    reportReturnTarget = ReportReturnTarget.REPORTS
                    currentReport = savedModel
                }
            )
        }
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
private fun SeparMainScaffold(
    selectedDestination: SeparDestination,
    useCompactBottomBar: Boolean,
    onSelectDestination: (SeparDestination) -> Unit,
    onOpenSettings: () -> Unit,
    onOpenInstalledApps: () -> Unit,
    onOpenApkPicker: () -> Unit,
    onOpenSavedReport: (SeparReportUiModel) -> Unit
) {
    val horizontalMargin = if (useCompactBottomBar) 16.dp else 24.dp

    Scaffold(
        containerColor = MaterialTheme.colorScheme.surface,
        topBar = {
            TopAppBar(
                title = {
                    Text(
                        text = "Separ",
                        style = MaterialTheme.typography.headlineSmall
                    )
                },
                actions = {
                    IconButton(onClick = onOpenSettings) {
                        Icon(
                            painter = painterResource(R.drawable.ic_settings_24),
                            contentDescription = "Settings"
                        )
                    }
                },
                colors = TopAppBarDefaults.topAppBarColors(
                    containerColor = MaterialTheme.colorScheme.surface,
                    titleContentColor = MaterialTheme.colorScheme.onSurface
                )
            )
        },
        bottomBar = {
            if (useCompactBottomBar) {
                NavigationBar(
                    containerColor = MaterialTheme.colorScheme.surfaceContainerLow
                ) {
                    SeparDestination.entries.forEach { destination ->
                        NavigationBarItem(
                            selected = selectedDestination == destination,
                            onClick = { onSelectDestination(destination) },
                            icon = {
                                Icon(
                                    painter = painterResource(destination.iconRes()),
                                    contentDescription = null
                                )
                            },
                            label = { Text(destination.label) }
                        )
                    }
                }
            }
        }
    ) { innerPadding ->
        Box(
            modifier = Modifier
                .fillMaxSize()
                .padding(innerPadding)
        ) {
            when (selectedDestination) {
                SeparDestination.SCAN -> Column(
                    modifier = Modifier
                        .fillMaxSize()
                        .verticalScroll(rememberScrollState())
                        .padding(horizontal = horizontalMargin, vertical = 16.dp)
                        .widthIn(max = 700.dp)
                ) {
                    ScanPlaceholderScreen(
                        onOpenInstalledApps = onOpenInstalledApps,
                        onOpenApkPicker = onOpenApkPicker
                    )
                }
                SeparDestination.REPORTS -> ReportsScreen(
                    horizontalMargin = horizontalMargin,
                    onOpenReport = onOpenSavedReport
                )
                SeparDestination.RULES -> RulesScreen(
                    horizontalMargin = horizontalMargin
                )
            }
        }
    }
}

@Composable
private fun ScanPlaceholderScreen(
    onOpenInstalledApps: () -> Unit,
    onOpenApkPicker: () -> Unit
) {
    Text(
        text = "Scan",
        style = MaterialTheme.typography.titleLarge,
        modifier = Modifier.semantics { heading() }
    )
    Spacer(modifier = Modifier.height(8.dp))
    Text(
        text = "Check an installed app or an APK file locally on this device. Every finding explains what was found, where, and why it matters.",
        style = MaterialTheme.typography.bodyLarge,
        color = MaterialTheme.colorScheme.onSurfaceVariant
    )
    Spacer(modifier = Modifier.height(24.dp))

    ScanActionRow(
        iconRes = R.drawable.ic_apps_24,
        title = "Scan installed apps",
        supportingText = "Browse installed apps and check manifest metadata and signing rules.",
        onClick = onOpenInstalledApps
    )
    Spacer(modifier = Modifier.height(12.dp))
    ScanActionRow(
        iconRes = R.drawable.ic_apk_file_24,
        title = "Pick an APK file",
        supportingText = "Choose an APK file from device storage to check archive, manifest, signing, and YAML rules.",
        onClick = onOpenApkPicker
    )

    Spacer(modifier = Modifier.height(24.dp))
    Text(
        text = "Core engine ${SeparVersion.CURRENT} linked. Scans run offline with no score or verdict.",
        style = MaterialTheme.typography.bodyMedium,
        color = MaterialTheme.colorScheme.onSurfaceVariant
    )
}

@Composable
private fun ScanActionRow(
    @DrawableRes iconRes: Int,
    title: String,
    supportingText: String,
    onClick: (() -> Unit)?
) {
    val enabled = onClick != null
    val titleColor = if (enabled) {
        MaterialTheme.colorScheme.onSurface
    } else {
        MaterialTheme.colorScheme.onSurfaceVariant
    }
    val iconTint = if (enabled) {
        MaterialTheme.colorScheme.primary
    } else {
        MaterialTheme.colorScheme.onSurfaceVariant
    }

    if (onClick != null) {
        Surface(
            onClick = onClick,
            shape = MaterialTheme.shapes.medium,
            color = MaterialTheme.colorScheme.surfaceContainerLow,
            modifier = Modifier
                .fillMaxWidth()
                .heightIn(min = 64.dp)
        ) {
            ScanActionRowContent(
                iconRes = iconRes,
                title = title,
                supportingText = supportingText,
                titleColor = titleColor,
                iconTint = iconTint
            )
        }
    } else {
        Surface(
            shape = MaterialTheme.shapes.medium,
            color = MaterialTheme.colorScheme.surfaceContainerLow,
            modifier = Modifier
                .fillMaxWidth()
                .heightIn(min = 64.dp)
        ) {
            ScanActionRowContent(
                iconRes = iconRes,
                title = title,
                supportingText = supportingText,
                titleColor = titleColor,
                iconTint = iconTint
            )
        }
    }
}

@Composable
private fun ScanActionRowContent(
    @DrawableRes iconRes: Int,
    title: String,
    supportingText: String,
    titleColor: androidx.compose.ui.graphics.Color,
    iconTint: androidx.compose.ui.graphics.Color
) {
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .padding(horizontal = 16.dp, vertical = 14.dp),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(16.dp)
    ) {
        Icon(
            painter = painterResource(iconRes),
            contentDescription = null,
            tint = iconTint,
            modifier = Modifier.size(24.dp)
        )
        Column(modifier = Modifier.weight(1f)) {
            Text(
                text = title,
                style = MaterialTheme.typography.titleMedium,
                color = titleColor
            )
            Spacer(modifier = Modifier.height(2.dp))
            Text(
                text = supportingText,
                style = MaterialTheme.typography.bodyMedium,
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )
        }
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
private fun SettingsScreen(
    expandTechnicalDetailsByDefault: Boolean,
    onExpandTechnicalDetailsChange: (Boolean) -> Unit,
    onOpenNotices: () -> Unit,
    onBack: () -> Unit
) {
    BackHandler(onBack = onBack)
    Scaffold(
        containerColor = MaterialTheme.colorScheme.surface,
        topBar = {
            TopAppBar(
                title = {
                    Text(
                        text = "Settings",
                        style = MaterialTheme.typography.headlineSmall
                    )
                },
                navigationIcon = {
                    IconButton(onClick = onBack) {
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
                .widthIn(max = 700.dp)
        ) {
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .heightIn(min = 56.dp),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(16.dp)
            ) {
                Column(modifier = Modifier.weight(1f)) {
                    Text(
                        text = "Expand technical details by default",
                        style = MaterialTheme.typography.titleMedium
                    )
                    Text(
                        text = "Keep technical evidence and rule metadata expanded when opening a finding.",
                        style = MaterialTheme.typography.bodyMedium,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                }
                Switch(
                    checked = expandTechnicalDetailsByDefault,
                    onCheckedChange = onExpandTechnicalDetailsChange
                )
            }

            Spacer(modifier = Modifier.height(16.dp))
            HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)
            Spacer(modifier = Modifier.height(16.dp))

            Text(
                text = "Offline operation",
                style = MaterialTheme.typography.titleMedium
            )
            Spacer(modifier = Modifier.height(4.dp))
            Text(
                text = "Files and reports stay on this device.",
                style = MaterialTheme.typography.bodyMedium,
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )

            Spacer(modifier = Modifier.height(16.dp))
            HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)
            Spacer(modifier = Modifier.height(16.dp))

            Surface(
                onClick = onOpenNotices,
                shape = SeparShapes.medium,
                color = MaterialTheme.colorScheme.surfaceContainerLow,
                modifier = Modifier
                    .fillMaxWidth()
                    .heightIn(min = 56.dp)
            ) {
                Column(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(horizontal = 16.dp, vertical = 14.dp),
                    verticalArrangement = Arrangement.spacedBy(2.dp)
                ) {
                    Text(
                        text = "Licenses & notices",
                        style = MaterialTheme.typography.titleMedium,
                        color = MaterialTheme.colorScheme.onSurface
                    )
                    Text(
                        text = "Separ license, DRL 1.1 rules notice, and open-source libraries.",
                        style = MaterialTheme.typography.bodyMedium,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                }
            }

            Spacer(modifier = Modifier.height(16.dp))
            HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)
            Spacer(modifier = Modifier.height(16.dp))

            Text(
                text = "About Separ",
                style = MaterialTheme.typography.titleMedium
            )
            Spacer(modifier = Modifier.height(4.dp))
            Text(
                text = "App version 1.0 (core ${SeparVersion.CURRENT})",
                style = MaterialTheme.typography.bodyMedium,
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )
        }
    }
}

@DrawableRes
private fun SeparDestination.iconRes(): Int = when (this) {
    SeparDestination.SCAN -> R.drawable.ic_scan_24
    SeparDestination.REPORTS -> R.drawable.ic_reports_24
    SeparDestination.RULES -> R.drawable.ic_rules_24
}

@Preview(showBackground = true)
@Composable
private fun SeparAppPreview() {
    SeparTheme {
        SeparApp()
    }
}
