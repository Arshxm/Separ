package io.github.arshxm.separ.ui.report

import android.content.ClipData
import android.content.ClipboardManager
import androidx.activity.compose.BackHandler
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.itemsIndexed
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.FilterChip
import androidx.compose.material3.FilterChipDefaults
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.PrimaryScrollableTabRow
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Surface
import androidx.compose.material3.Tab
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.TopAppBar
import androidx.compose.material3.TopAppBarDefaults
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextDirection
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import io.github.arshxm.separ.R
import io.github.arshxm.separ.core.model.Finding
import io.github.arshxm.separ.core.model.Severity
import io.github.arshxm.separ.core.pipeline.FindingOrder
import io.github.arshxm.separ.data.ReportJsonSharer
import io.github.arshxm.separ.ui.components.MonogramAvatar
import io.github.arshxm.separ.ui.components.SeverityIconTile
import io.github.arshxm.separ.ui.components.TonalBadgePill
import io.github.arshxm.separ.ui.scan.countFindingsBySeverity
import io.github.arshxm.separ.ui.scan.filterFindingsBySeverity
import io.github.arshxm.separ.ui.theme.SeparEvidenceTextStyle
import io.github.arshxm.separ.ui.theme.SeparFindingCardShape
import io.github.arshxm.separ.ui.theme.SeparGroupedContainerShape
import io.github.arshxm.separ.ui.theme.SeparShapes
import io.github.arshxm.separ.ui.theme.SeparTheme
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.launch

private enum class ReportTab(val label: String) {
    FINDINGS("Findings"),
    MANIFEST("Manifest"),
    SIGNING("Signing"),
    EVIDENCE("Evidence")
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun ReportScreen(
    report: SeparReportUiModel,
    expandTechnicalDetailsByDefault: Boolean,
    onBack: () -> Unit
) {
    BackHandler(onBack = onBack)

    val context = LocalContext.current
    val coroutineScope = rememberCoroutineScope()
    var isSharing by remember { mutableStateOf(false) }

    var selectedTab by remember(report.savedReportId, report.title, report.subtitlePackageOrFile, report.sha256) {
        mutableStateOf(ReportTab.FINDINGS)
    }
    var selectedSeverities by remember(report.savedReportId, report.title, report.subtitlePackageOrFile, report.sha256) {
        mutableStateOf(emptySet<Severity>())
    }
    var selectedFinding by remember(report.savedReportId, report.title, report.subtitlePackageOrFile, report.sha256) {
        mutableStateOf<Finding?>(null)
    }

    val allFindings = remember(report.findings) {
        FindingOrder.sort(report.findings)
    }
    val severityCounts = remember(allFindings) {
        countFindingsBySeverity(allFindings)
    }
    val filteredFindings = remember(allFindings, selectedSeverities) {
        filterFindingsBySeverity(allFindings, selectedSeverities)
    }
    val groupedFindings = remember(filteredFindings) {
        listOf(Severity.MALICIOUS, Severity.SUSPICIOUS, Severity.INFO).mapNotNull { severity ->
            val groupItems = filteredFindings.filter { it.severity == severity }
            if (groupItems.isEmpty()) null else severity to groupItems
        }
    }

    val shareButtonContainer = if (SeparTheme.isDark) {
        MaterialTheme.colorScheme.surfaceContainerHigh
    } else {
        MaterialTheme.colorScheme.surfaceContainerLow
    }

    Scaffold(
        containerColor = MaterialTheme.colorScheme.surface,
        topBar = {
            TopAppBar(
                title = {
                    Text(
                        text = report.title,
                        style = MaterialTheme.typography.titleLarge.copy(fontWeight = FontWeight.SemiBold),
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis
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
                actions = {
                    val exportJson = report.exportJson
                    if (exportJson != null) {
                        Surface(
                            shape = CircleShape,
                            color = shareButtonContainer,
                            modifier = Modifier
                                .padding(end = 8.dp)
                                .size(44.dp)
                        ) {
                            IconButton(
                                enabled = !isSharing,
                                onClick = {
                                    isSharing = true
                                    coroutineScope.launch {
                                        try {
                                            val exportFile = ReportJsonSharer.writeExportFile(
                                                context = context,
                                                title = report.title,
                                                scanMode = report.mode,
                                                exportJson = exportJson
                                            )
                                            ReportJsonSharer.shareExportFile(context, exportFile)
                                        } catch (e: CancellationException) {
                                            throw e
                                        } catch (_: Exception) {
                                            // Share sheet unavailable or I/O error
                                        } finally {
                                            isSharing = false
                                        }
                                    }
                                }
                            ) {
                                Icon(
                                    painter = painterResource(R.drawable.ic_share_24),
                                    contentDescription = "Share JSON",
                                    modifier = Modifier.size(20.dp)
                                )
                            }
                        }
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
        ) {
            ReportSummaryHeaderCard(
                report = report,
                severityCounts = severityCounts,
                modifier = Modifier
                    .fillMaxWidth()
                    .widthIn(max = 700.dp)
                    .padding(horizontal = 16.dp, vertical = 8.dp)
            )

            PrimaryScrollableTabRow(
                selectedTabIndex = selectedTab.ordinal,
                edgePadding = 16.dp,
                containerColor = MaterialTheme.colorScheme.surface
            ) {
                ReportTab.entries.forEach { tab ->
                    Tab(
                        selected = selectedTab == tab,
                        onClick = { selectedTab = tab },
                        text = { Text(tab.label) }
                    )
                }
            }

            Box(
                modifier = Modifier
                    .fillMaxSize()
                    .weight(1f)
            ) {
                when (selectedTab) {
                    ReportTab.FINDINGS -> LazyColumn(
                        modifier = Modifier
                            .fillMaxSize()
                            .widthIn(max = 700.dp),
                        contentPadding = PaddingValues(horizontal = 16.dp, vertical = 12.dp),
                        verticalArrangement = Arrangement.spacedBy(10.dp)
                    ) {
                        item(key = "filters") {
                            Row(
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .horizontalScroll(rememberScrollState()),
                                horizontalArrangement = Arrangement.spacedBy(8.dp)
                            ) {
                                FilterChip(
                                    selected = selectedSeverities.isEmpty(),
                                    onClick = { selectedSeverities = emptySet() },
                                    shape = CircleShape,
                                    border = null,
                                    label = { Text("All (${allFindings.size})") },
                                    colors = FilterChipDefaults.filterChipColors(
                                        selectedContainerColor = MaterialTheme.colorScheme.secondaryContainer,
                                        selectedLabelColor = MaterialTheme.colorScheme.onSecondaryContainer,
                                        containerColor = MaterialTheme.colorScheme.surfaceContainerHigh,
                                        labelColor = MaterialTheme.colorScheme.onSurfaceVariant
                                    )
                                )
                                for (severity in listOf(Severity.MALICIOUS, Severity.SUSPICIOUS, Severity.INFO)) {
                                    val spec = severitySpec(severity)
                                    val count = severityCounts.getValue(severity)
                                    val isSelected = severity in selectedSeverities
                                    FilterChip(
                                        selected = isSelected,
                                        onClick = {
                                            selectedSeverities = if (isSelected) {
                                                selectedSeverities - severity
                                            } else {
                                                selectedSeverities + severity
                                            }
                                        },
                                        shape = CircleShape,
                                        border = null,
                                        leadingIcon = {
                                            Icon(
                                                painter = painterResource(spec.iconRes),
                                                contentDescription = null,
                                                modifier = Modifier.size(18.dp)
                                            )
                                        },
                                        label = { Text("${spec.label} ($count)") },
                                        colors = FilterChipDefaults.filterChipColors(
                                            selectedContainerColor = spec.roleColors.container,
                                            selectedLabelColor = spec.roleColors.onContainer,
                                            selectedLeadingIconColor = spec.roleColors.color,
                                            containerColor = MaterialTheme.colorScheme.surfaceContainerHigh,
                                            labelColor = MaterialTheme.colorScheme.onSurfaceVariant,
                                            iconColor = MaterialTheme.colorScheme.onSurfaceVariant
                                        )
                                    )
                                }
                            }
                        }

                        if (allFindings.isEmpty()) {
                            item(key = "empty_report") {
                                Surface(
                                    shape = SeparFindingCardShape,
                                    color = SeparTheme.cardContainerColor(),
                                    modifier = Modifier.fillMaxWidth()
                                ) {
                                    Text(
                                        text = "No rules matched. This does not mean the app is safe. Packed or encrypted code can hide from static rules.",
                                        style = MaterialTheme.typography.bodyLarge,
                                        color = MaterialTheme.colorScheme.onSurface,
                                        modifier = Modifier.padding(16.dp)
                                    )
                                }
                            }
                        } else if (filteredFindings.isEmpty()) {
                            item(key = "empty_filtered") {
                                Surface(
                                    shape = SeparFindingCardShape,
                                    color = SeparTheme.cardContainerColor(),
                                    modifier = Modifier.fillMaxWidth()
                                ) {
                                    Column(modifier = Modifier.padding(16.dp)) {
                                        Text(
                                            text = "No findings match the selected filter.",
                                            style = MaterialTheme.typography.bodyLarge,
                                            color = MaterialTheme.colorScheme.onSurface
                                        )
                                        Spacer(modifier = Modifier.height(8.dp))
                                        TextButton(onClick = { selectedSeverities = emptySet() }) {
                                            Text("Show all")
                                        }
                                    }
                                }
                            }
                        } else {
                            groupedFindings.forEach { (severity, findingsInGroup) ->
                                item(key = "group_header_${severity.name}") {
                                    val spec = severitySpec(severity)
                                    Text(
                                        text = spec.label,
                                        style = MaterialTheme.typography.titleSmall,
                                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                                        modifier = Modifier
                                            .padding(top = 6.dp, start = 4.dp)
                                            .semantics { heading() }
                                    )
                                }
                                itemsIndexed(
                                    items = findingsInGroup,
                                    key = { index, finding -> "${severity.name}|$index|${finding.id}|${finding.location}" }
                                ) { _, finding ->
                                    FindingCard(
                                        finding = finding,
                                        onClick = { selectedFinding = finding }
                                    )
                                }
                            }
                        }

                        item(key = "footer") {
                            Column(
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .padding(top = 8.dp, bottom = 8.dp),
                                horizontalAlignment = Alignment.CenterHorizontally
                            ) {
                                Text(
                                    text = "Severity describes the rule, not the app.",
                                    style = MaterialTheme.typography.bodySmall,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                                    textAlign = TextAlign.Center
                                )
                            }
                        }
                    }

                    ReportTab.MANIFEST -> ReportManifestTab(manifest = report.manifest)
                    ReportTab.SIGNING -> ReportSigningTab(signing = report.signing)
                    ReportTab.EVIDENCE -> ReportEvidenceTab(
                        findings = allFindings,
                        onSelectFinding = { selectedFinding = it }
                    )
                }
            }
        }
    }

    val currentFinding = selectedFinding
    if (currentFinding != null) {
        FindingDetailSheet(
            finding = currentFinding,
            expandTechnicalDetailsByDefault = expandTechnicalDetailsByDefault,
            onDismiss = { selectedFinding = null }
        )
    }
}

/**
 * Reviewer recommendation (not a decision): Material 3 Expressive summary header card (Stitch v2-r2).
 */
@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun ReportSummaryHeaderCard(
    report: SeparReportUiModel,
    severityCounts: Map<Severity, Int>,
    modifier: Modifier = Modifier
) {
    val context = LocalContext.current
    var shaCopied by remember(report.sha256) { mutableStateOf(false) }
    val scanModeLabel = if (report.mode == ReportScanMode.APK_FILE) "APK file" else "Installed app"
    val shaChipColor = if (SeparTheme.isDark) {
        MaterialTheme.colorScheme.surfaceContainerHigh
    } else {
        MaterialTheme.colorScheme.surfaceContainer
    }

    Surface(
        shape = SeparGroupedContainerShape,
        color = SeparTheme.cardContainerColor(),
        modifier = modifier
    ) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .padding(16.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp)
        ) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(14.dp)
            ) {
                MonogramAvatar(
                    initial = ReportSummaryLogic.extractMonogramInitial(report.title),
                    containerColor = MaterialTheme.colorScheme.primaryContainer,
                    contentColor = MaterialTheme.colorScheme.onPrimaryContainer,
                    size = 44.dp
                )
                Column(
                    modifier = Modifier.weight(1f),
                    verticalArrangement = Arrangement.spacedBy(2.dp)
                ) {
                    Text(
                        text = report.subtitlePackageOrFile,
                        style = SeparEvidenceTextStyle.copy(
                            textDirection = TextDirection.Ltr
                        ),
                        color = MaterialTheme.colorScheme.onSurface,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis
                    )
                    FlowRow(
                        horizontalArrangement = Arrangement.spacedBy(8.dp),
                        verticalArrangement = Arrangement.spacedBy(4.dp)
                    ) {
                        if (report.versionSummary != null) {
                            Text(
                                text = report.versionSummary,
                                style = MaterialTheme.typography.bodyMedium,
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                                modifier = Modifier.align(Alignment.CenterVertically)
                            )
                        }
                        TonalBadgePill(
                            text = scanModeLabel,
                            containerColor = MaterialTheme.colorScheme.surfaceContainerHigh,
                            contentColor = MaterialTheme.colorScheme.onSurfaceVariant,
                            shape = SeparShapes.small
                        )
                    }
                }
            }

            if (report.sha256 != null) {
                Surface(
                    onClick = {
                        val clipboard = context.getSystemService(ClipboardManager::class.java)
                        clipboard?.setPrimaryClip(ClipData.newPlainText("APK SHA-256", report.sha256))
                        shaCopied = true
                    },
                    shape = SeparShapes.small,
                    color = shaChipColor
                ) {
                    Row(
                        modifier = Modifier.padding(horizontal = 12.dp, vertical = 8.dp),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(8.dp)
                    ) {
                        Text(
                            text = "SHA-256 ${ReportSummaryLogic.formatTruncatedSha256(report.sha256)}",
                            style = SeparEvidenceTextStyle.copy(
                                textDirection = TextDirection.Ltr
                            ),
                            color = MaterialTheme.colorScheme.onSurface
                        )
                        Icon(
                            painter = painterResource(
                                if (shaCopied) R.drawable.ic_check_24 else R.drawable.ic_copy_24
                            ),
                            contentDescription = "Copy SHA-256",
                            tint = MaterialTheme.colorScheme.onSurfaceVariant,
                            modifier = Modifier.size(16.dp)
                        )
                    }
                }
            }

            Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
                Text(
                    text = ReportSummaryLogic.formatPlainFindingSummary(severityCounts),
                    style = MaterialTheme.typography.bodyLarge,
                    color = MaterialTheme.colorScheme.onSurface
                )
                Text(
                    text = report.scopeNote,
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
            }
        }
    }
}

@Composable
private fun FindingCard(
    finding: Finding,
    onClick: () -> Unit
) {
    Surface(
        onClick = onClick,
        shape = SeparFindingCardShape,
        color = SeparTheme.cardContainerColor(),
        modifier = Modifier.fillMaxWidth()
    ) {
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .padding(16.dp),
            verticalAlignment = Alignment.Top,
            horizontalArrangement = Arrangement.spacedBy(14.dp)
        ) {
            SeverityIconTile(severity = finding.severity)

            Column(
                modifier = Modifier.weight(1f),
                verticalArrangement = Arrangement.spacedBy(4.dp)
            ) {
                Text(
                    text = finding.title,
                    style = MaterialTheme.typography.titleMedium,
                    color = MaterialTheme.colorScheme.onSurface
                )
                if (finding.location.isNotBlank()) {
                    Text(
                        text = finding.location,
                        style = SeparEvidenceTextStyle.copy(
                            textDirection = TextDirection.Ltr
                        ),
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis
                    )
                }
            }

            TonalBadgePill(
                text = confidenceLabel(finding.confidence),
                containerColor = MaterialTheme.colorScheme.surfaceContainerHigh,
                contentColor = MaterialTheme.colorScheme.onSurface,
                shape = CircleShape
            )
        }
    }
}
