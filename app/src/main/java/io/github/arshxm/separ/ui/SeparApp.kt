package io.github.arshxm.separ.ui

import android.net.Uri
import androidx.activity.compose.BackHandler
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.annotation.DrawableRes
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.BoxWithConstraints
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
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
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.NavigationBar
import androidx.compose.material3.NavigationBarItem
import androidx.compose.material3.NavigationBarItemDefaults
import androidx.compose.material3.NavigationRail
import androidx.compose.material3.NavigationRailItem
import androidx.compose.material3.NavigationRailItemDefaults
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Surface
import androidx.compose.material3.Switch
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
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.tooling.preview.Preview
import androidx.compose.ui.unit.dp
import androidx.work.OneTimeWorkRequestBuilder
import androidx.work.WorkManager
import androidx.work.workDataOf
import io.github.arshxm.separ.R
import io.github.arshxm.separ.core.model.SeparVersion
import io.github.arshxm.separ.core.model.Severity
import io.github.arshxm.separ.data.SavedReportEntity
import io.github.arshxm.separ.data.SavedReportMapper
import io.github.arshxm.separ.data.SeparDatabase
import io.github.arshxm.separ.data.SeparPreferences
import io.github.arshxm.separ.scan.AndroidInstalledAppProvider
import io.github.arshxm.separ.scan.ApkScanWorker
import io.github.arshxm.separ.scan.resolveApkDisplayName
import io.github.arshxm.separ.ui.components.MonogramAvatar
import io.github.arshxm.separ.ui.components.OfflineStatusPill
import io.github.arshxm.separ.ui.components.SeverityCountPill
import io.github.arshxm.separ.ui.components.TonalBadgePill
import io.github.arshxm.separ.ui.report.ReportScreen
import io.github.arshxm.separ.ui.report.ReportSummaryLogic
import io.github.arshxm.separ.ui.report.ReportsScreen
import io.github.arshxm.separ.ui.report.SeparReportUiModel
import io.github.arshxm.separ.ui.rules.RulesScreen
import io.github.arshxm.separ.ui.scan.ApkScanProgressScreen
import io.github.arshxm.separ.ui.scan.InstalledAppsScreen
import io.github.arshxm.separ.ui.settings.NoticesScreen
import io.github.arshxm.separ.ui.theme.SeparExpressiveActionShape
import io.github.arshxm.separ.ui.theme.SeparFindingCardShape
import io.github.arshxm.separ.ui.theme.SeparGroupedContainerShape
import io.github.arshxm.separ.ui.theme.SeparTheme
import io.github.arshxm.separ.yara.AndroidYaraScanner
import io.github.arshxm.separ.yara.YaraBundleStatus
import io.github.arshxm.separ.yara.formatYaraBundleSummary
import java.io.File
import java.util.UUID
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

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
                            label = { Text(destination.label) },
                            colors = NavigationRailItemDefaults.colors(
                                indicatorColor = MaterialTheme.colorScheme.secondaryContainer,
                                selectedIconColor = MaterialTheme.colorScheme.onSecondaryContainer,
                                selectedTextColor = MaterialTheme.colorScheme.onSurface,
                                unselectedIconColor = MaterialTheme.colorScheme.onSurfaceVariant,
                                unselectedTextColor = MaterialTheme.colorScheme.onSurfaceVariant
                            )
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
                        style = MaterialTheme.typography.titleLarge.copy(fontWeight = FontWeight.Bold)
                    )
                },
                actions = {
                    OfflineStatusPill(modifier = Modifier.padding(end = 4.dp))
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
                            label = { Text(destination.label) },
                            colors = NavigationBarItemDefaults.colors(
                                indicatorColor = MaterialTheme.colorScheme.secondaryContainer,
                                selectedIconColor = MaterialTheme.colorScheme.onSecondaryContainer,
                                selectedTextColor = MaterialTheme.colorScheme.onSurface,
                                unselectedIconColor = MaterialTheme.colorScheme.onSurfaceVariant,
                                unselectedTextColor = MaterialTheme.colorScheme.onSurfaceVariant
                            )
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
                        .padding(horizontal = horizontalMargin, vertical = 12.dp)
                        .widthIn(max = 700.dp)
                ) {
                    ScanHomeScreen(
                        onOpenInstalledApps = onOpenInstalledApps,
                        onOpenApkPicker = onOpenApkPicker,
                        onOpenRules = { onSelectDestination(SeparDestination.RULES) },
                        onOpenReports = { onSelectDestination(SeparDestination.REPORTS) },
                        onOpenSavedReport = onOpenSavedReport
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

/**
 * Reviewer recommendation (not a decision): Material 3 Expressive Scan home layout ported from Stitch v2-r2.
 */
@Composable
private fun ScanHomeScreen(
    onOpenInstalledApps: () -> Unit,
    onOpenApkPicker: () -> Unit,
    onOpenRules: () -> Unit,
    onOpenReports: () -> Unit,
    onOpenSavedReport: (SeparReportUiModel) -> Unit
) {
    val context = LocalContext.current
    var bundledRuleCount by remember { mutableStateOf<Int?>(null) }
    val dao = remember(context) { SeparDatabase.getInstance(context).savedReportDao() }
    val recentReports by remember(dao) {
        dao.observeAllOrderedByNewest()
    }.collectAsState(initial = emptyList())

    LaunchedEffect(context) {
        try {
            val rules = withContext(Dispatchers.IO) {
                AndroidInstalledAppProvider.loadBundledYamlRules(context.assets)
            }
            bundledRuleCount = rules.size
        } catch (e: CancellationException) {
            throw e
        } catch (_: Exception) {
            bundledRuleCount = null
        }
    }

    Text(
        text = "Inspect APKs and installed apps locally on this device.",
        style = MaterialTheme.typography.bodyLarge,
        color = MaterialTheme.colorScheme.onSurfaceVariant
    )
    Spacer(modifier = Modifier.height(16.dp))

    FeaturedApkScanCard(onClick = onOpenApkPicker)
    Spacer(modifier = Modifier.height(12.dp))
    SecondaryInstalledAppsCard(onClick = onOpenInstalledApps)

    Spacer(modifier = Modifier.height(16.dp))
    RulesStatusRow(
        bundledRuleCount = bundledRuleCount,
        onClick = onOpenRules
    )

    Spacer(modifier = Modifier.height(20.dp))
    Row(
        modifier = Modifier.fillMaxWidth(),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.SpaceBetween
    ) {
        Text(
            text = "Recent reports",
            style = MaterialTheme.typography.titleMedium,
            color = MaterialTheme.colorScheme.onSurface,
            modifier = Modifier.semantics { heading() }
        )
        TextButton(onClick = onOpenReports) {
            Text("View all")
        }
    }
    Spacer(modifier = Modifier.height(8.dp))

    val visibleRecent = remember(recentReports) { recentReports.take(3) }
    Surface(
        shape = SeparGroupedContainerShape,
        color = SeparTheme.cardContainerColor(),
        modifier = Modifier.fillMaxWidth()
    ) {
        if (visibleRecent.isEmpty()) {
            Text(
                text = "No saved reports yet. Pick an APK file or scan an installed app to inspect it locally.",
                style = MaterialTheme.typography.bodyMedium,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
                modifier = Modifier.padding(20.dp)
            )
        } else {
            Column(modifier = Modifier.fillMaxWidth()) {
                visibleRecent.forEachIndexed { index, entity ->
                    RecentReportRow(
                        entity = entity,
                        useAlternateMonogram = index % 2 == 1,
                        onClick = { onOpenSavedReport(SavedReportMapper.toUiModel(entity)) }
                    )
                    if (index < visibleRecent.lastIndex) {
                        HorizontalDivider(
                            modifier = Modifier.padding(horizontal = 16.dp),
                            color = MaterialTheme.colorScheme.outlineVariant.copy(alpha = 0.5f)
                        )
                    }
                }
            }
        }
    }
}

@Composable
private fun FeaturedApkScanCard(
    onClick: () -> Unit
) {
    val isDark = SeparTheme.isDark
    val containerColor = if (isDark) {
        MaterialTheme.colorScheme.primaryContainer
    } else {
        MaterialTheme.colorScheme.primary
    }
    val contentColor = if (isDark) {
        MaterialTheme.colorScheme.onPrimaryContainer
    } else {
        MaterialTheme.colorScheme.onPrimary
    }
    val iconWellColor = contentColor.copy(alpha = 0.16f)
    val arrowCircleColor = if (isDark) {
        MaterialTheme.colorScheme.primary
    } else {
        MaterialTheme.colorScheme.onPrimary
    }
    val arrowIconTint = if (isDark) {
        MaterialTheme.colorScheme.onPrimary
    } else {
        MaterialTheme.colorScheme.primary
    }

    Surface(
        onClick = onClick,
        shape = SeparExpressiveActionShape,
        color = containerColor,
        contentColor = contentColor,
        modifier = Modifier.fillMaxWidth()
    ) {
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .padding(20.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(16.dp)
        ) {
            Surface(
                shape = RoundedCornerShape(16.dp),
                color = iconWellColor,
                contentColor = contentColor,
                modifier = Modifier.size(48.dp)
            ) {
                Box(contentAlignment = Alignment.Center) {
                    Icon(
                        painter = painterResource(R.drawable.ic_apk_file_24),
                        contentDescription = null,
                        modifier = Modifier.size(26.dp)
                    )
                }
            }

            Column(modifier = Modifier.weight(1f)) {
                Text(
                    text = "Pick an APK file",
                    style = MaterialTheme.typography.titleMedium.copy(fontWeight = FontWeight.SemiBold),
                    color = contentColor
                )
                Spacer(modifier = Modifier.height(2.dp))
                Text(
                    text = "Full archive, manifest, signing, and rule scan",
                    style = MaterialTheme.typography.bodyMedium,
                    color = contentColor.copy(alpha = 0.9f)
                )
            }

            Surface(
                shape = CircleShape,
                color = arrowCircleColor,
                contentColor = arrowIconTint,
                modifier = Modifier.size(40.dp)
            ) {
                Box(contentAlignment = Alignment.Center) {
                    Icon(
                        painter = painterResource(R.drawable.ic_arrow_forward_24),
                        contentDescription = null,
                        modifier = Modifier.size(20.dp)
                    )
                }
            }
        }
    }
}

@Composable
private fun SecondaryInstalledAppsCard(
    onClick: () -> Unit
) {
    val iconWellColor = if (SeparTheme.isDark) {
        MaterialTheme.colorScheme.surfaceContainerHighest
    } else {
        MaterialTheme.colorScheme.surface
    }

    Surface(
        onClick = onClick,
        shape = SeparExpressiveActionShape,
        color = MaterialTheme.colorScheme.surfaceContainerHigh,
        contentColor = MaterialTheme.colorScheme.onSurface,
        modifier = Modifier.fillMaxWidth()
    ) {
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .padding(20.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(16.dp)
        ) {
            Surface(
                shape = RoundedCornerShape(16.dp),
                color = iconWellColor,
                contentColor = MaterialTheme.colorScheme.primary,
                modifier = Modifier.size(48.dp)
            ) {
                Box(contentAlignment = Alignment.Center) {
                    Icon(
                        painter = painterResource(R.drawable.ic_apps_24),
                        contentDescription = null,
                        modifier = Modifier.size(26.dp)
                    )
                }
            }

            Column(modifier = Modifier.weight(1f)) {
                Text(
                    text = "Scan installed apps",
                    style = MaterialTheme.typography.titleMedium.copy(fontWeight = FontWeight.SemiBold),
                    color = MaterialTheme.colorScheme.onSurface
                )
                Spacer(modifier = Modifier.height(2.dp))
                Text(
                    text = "Check manifest metadata and signing certificates",
                    style = MaterialTheme.typography.bodyMedium,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
            }

            Icon(
                painter = painterResource(R.drawable.ic_chevron_right_24),
                contentDescription = null,
                tint = MaterialTheme.colorScheme.onSurfaceVariant,
                modifier = Modifier.size(24.dp)
            )
        }
    }
}

@Composable
private fun RulesStatusRow(
    bundledRuleCount: Int?,
    onClick: () -> Unit
) {
    val statusLabel = if (bundledRuleCount != null) {
        "$bundledRuleCount bundled rules active"
    } else {
        "Bundled rules active"
    }
    val shieldTint = if (SeparTheme.isDark) {
        MaterialTheme.colorScheme.secondary
    } else {
        MaterialTheme.colorScheme.primary
    }

    Surface(
        onClick = onClick,
        shape = SeparFindingCardShape,
        color = SeparTheme.cardContainerColor(),
        modifier = Modifier.fillMaxWidth()
    ) {
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = 16.dp, vertical = 14.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.SpaceBetween
        ) {
            Row(
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(12.dp),
                modifier = Modifier.weight(1f)
            ) {
                Icon(
                    painter = painterResource(R.drawable.ic_verified_user_24),
                    contentDescription = null,
                    tint = shieldTint,
                    modifier = Modifier.size(20.dp)
                )
                Text(
                    text = statusLabel,
                    style = MaterialTheme.typography.titleSmall,
                    color = MaterialTheme.colorScheme.onSurface,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis
                )
            }
            Row(
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(2.dp)
            ) {
                Text(
                    text = "View rules",
                    style = MaterialTheme.typography.labelLarge,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
                Icon(
                    painter = painterResource(R.drawable.ic_chevron_right_24),
                    contentDescription = null,
                    tint = MaterialTheme.colorScheme.onSurfaceVariant,
                    modifier = Modifier.size(18.dp)
                )
            }
        }
    }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun RecentReportRow(
    entity: SavedReportEntity,
    useAlternateMonogram: Boolean,
    onClick: () -> Unit
) {
    val monogramContainer = if (useAlternateMonogram) {
        MaterialTheme.colorScheme.tertiaryContainer
    } else {
        MaterialTheme.colorScheme.secondaryContainer
    }
    val monogramContent = if (useAlternateMonogram) {
        MaterialTheme.colorScheme.onTertiaryContainer
    } else {
        MaterialTheme.colorScheme.onSecondaryContainer
    }
    val headline = buildString {
        append(entity.title)
        val ver = entity.versionSummary?.trim()
        if (!ver.isNullOrEmpty()) {
            append(" · ")
            append(ver)
        }
    }
    val dayLabel = remember(entity.createdAtEpochMs) {
        ReportSummaryLogic.formatRelativeDayLabel(entity.createdAtEpochMs)
    }

    Row(
        modifier = Modifier
            .fillMaxWidth()
            .clickable(onClick = onClick)
            .padding(16.dp),
        verticalAlignment = Alignment.Top,
        horizontalArrangement = Arrangement.spacedBy(14.dp)
    ) {
        MonogramAvatar(
            initial = ReportSummaryLogic.extractMonogramInitial(entity.title),
            containerColor = monogramContainer,
            contentColor = monogramContent,
            size = 40.dp
        )

        Column(modifier = Modifier.weight(1f)) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                Text(
                    text = headline,
                    style = MaterialTheme.typography.titleMedium,
                    color = MaterialTheme.colorScheme.onSurface,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                    modifier = Modifier.weight(1f)
                )
                Text(
                    text = dayLabel,
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
            }

            Spacer(modifier = Modifier.height(8.dp))
            FlowRow(
                horizontalArrangement = Arrangement.spacedBy(8.dp),
                verticalArrangement = Arrangement.spacedBy(6.dp)
            ) {
                if (entity.totalFindings == 0) {
                    TonalBadgePill(
                        text = "0 findings",
                        containerColor = MaterialTheme.colorScheme.surfaceContainerHigh,
                        contentColor = MaterialTheme.colorScheme.onSurfaceVariant,
                        shape = RoundedCornerShape(8.dp)
                    )
                } else {
                    if (entity.maliciousCount > 0) {
                        SeverityCountPill(severity = Severity.MALICIOUS, count = entity.maliciousCount)
                    }
                    if (entity.suspiciousCount > 0) {
                        SeverityCountPill(severity = Severity.SUSPICIOUS, count = entity.suspiciousCount)
                    }
                    if (entity.infoCount > 0) {
                        SeverityCountPill(severity = Severity.INFO, count = entity.infoCount)
                    }
                }
            }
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
    val context = LocalContext.current
    var yaraBundleStatus by remember { mutableStateOf<YaraBundleStatus?>(null) }

    LaunchedEffect(context) {
        yaraBundleStatus = withContext(Dispatchers.IO) {
            AndroidYaraScanner.fromAssets(context.assets).inspectBundleStatus()
        }
    }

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
                .widthIn(max = 700.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp)
        ) {
            Surface(
                shape = SeparFindingCardShape,
                color = SeparTheme.cardContainerColor(),
                modifier = Modifier.fillMaxWidth()
            ) {
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .heightIn(min = 56.dp)
                        .padding(horizontal = 16.dp, vertical = 14.dp),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(16.dp)
                ) {
                    Column(modifier = Modifier.weight(1f)) {
                        Text(
                            text = "Expand technical details by default",
                            style = MaterialTheme.typography.titleMedium
                        )
                        Spacer(modifier = Modifier.height(2.dp))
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
            }

            Surface(
                shape = SeparFindingCardShape,
                color = SeparTheme.cardContainerColor(),
                modifier = Modifier.fillMaxWidth()
            ) {
                Column(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(16.dp),
                    verticalArrangement = Arrangement.spacedBy(4.dp)
                ) {
                    Text(
                        text = "Offline operation",
                        style = MaterialTheme.typography.titleMedium
                    )
                    Text(
                        text = "Files and reports stay on this device.",
                        style = MaterialTheme.typography.bodyMedium,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                }
            }

            Surface(
                onClick = onOpenNotices,
                shape = SeparFindingCardShape,
                color = SeparTheme.cardContainerColor(),
                modifier = Modifier
                    .fillMaxWidth()
                    .heightIn(min = 56.dp)
            ) {
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(horizontal = 16.dp, vertical = 14.dp),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(12.dp)
                ) {
                    Column(
                        modifier = Modifier.weight(1f),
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
                    Icon(
                        painter = painterResource(R.drawable.ic_chevron_right_24),
                        contentDescription = null,
                        tint = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                }
            }

            Surface(
                shape = SeparFindingCardShape,
                color = SeparTheme.cardContainerColor(),
                modifier = Modifier.fillMaxWidth()
            ) {
                Column(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(16.dp),
                    verticalArrangement = Arrangement.spacedBy(4.dp)
                ) {
                    Text(
                        text = "Rule bundle",
                        style = MaterialTheme.typography.titleMedium
                    )
                    Text(
                        text = formatYaraBundleSummary(yaraBundleStatus),
                        style = MaterialTheme.typography.bodyMedium,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                }
            }

            Surface(
                shape = SeparFindingCardShape,
                color = SeparTheme.cardContainerColor(),
                modifier = Modifier.fillMaxWidth()
            ) {
                Column(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(16.dp),
                    verticalArrangement = Arrangement.spacedBy(4.dp)
                ) {
                    Text(
                        text = "About Separ",
                        style = MaterialTheme.typography.titleMedium
                    )
                    Text(
                        text = "App version 1.0 (core ${SeparVersion.CURRENT})",
                        style = MaterialTheme.typography.bodyMedium,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                }
            }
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
