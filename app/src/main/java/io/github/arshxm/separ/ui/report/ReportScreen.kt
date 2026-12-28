package io.github.arshxm.separ.ui.report

import androidx.activity.compose.BackHandler
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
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
import androidx.compose.foundation.text.selection.SelectionContainer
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
import androidx.compose.ui.text.style.TextDirection
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import io.github.arshxm.separ.R
import io.github.arshxm.separ.core.model.Finding
import io.github.arshxm.separ.core.model.Severity
import io.github.arshxm.separ.core.pipeline.FindingOrder
import io.github.arshxm.separ.data.ReportJsonSharer
import io.github.arshxm.separ.ui.scan.countFindingsBySeverity
import io.github.arshxm.separ.ui.scan.filterFindingsBySeverity
import io.github.arshxm.separ.ui.theme.SeparEvidenceTextStyle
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

    Scaffold(
        containerColor = MaterialTheme.colorScheme.surface,
        topBar = {
            TopAppBar(
                title = {
                    Text(
                        text = report.title,
                        style = MaterialTheme.typography.headlineSmall,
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
                                contentDescription = "Share JSON"
                            )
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
                        contentPadding = PaddingValues(horizontal = 16.dp, vertical = 16.dp),
                        verticalArrangement = Arrangement.spacedBy(12.dp)
                    ) {
                        item(key = "header") {
                            Column(modifier = Modifier.fillMaxWidth()) {
                                Text(
                                    text = report.subtitlePackageOrFile,
                                    style = MaterialTheme.typography.bodyMedium.copy(
                                        textDirection = TextDirection.Ltr
                                    ),
                                    color = MaterialTheme.colorScheme.onSurfaceVariant
                                )
                                if (report.versionSummary != null) {
                                    Spacer(modifier = Modifier.height(2.dp))
                                    Text(
                                        text = report.versionSummary,
                                        style = MaterialTheme.typography.bodyMedium,
                                        color = MaterialTheme.colorScheme.onSurfaceVariant
                                    )
                                }
                                if (report.sha256 != null) {
                                    Spacer(modifier = Modifier.height(4.dp))
                                    SelectionContainer {
                                        Text(
                                            text = "SHA-256 ${report.sha256}",
                                            style = SeparEvidenceTextStyle.copy(
                                                textDirection = TextDirection.Ltr
                                            ),
                                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                                            modifier = Modifier.horizontalScroll(rememberScrollState())
                                        )
                                    }
                                }
                                Spacer(modifier = Modifier.height(12.dp))
                                Surface(
                                    shape = MaterialTheme.shapes.small,
                                    color = MaterialTheme.colorScheme.surfaceContainerLow,
                                    modifier = Modifier.fillMaxWidth()
                                ) {
                                    Text(
                                        text = report.scopeNote,
                                        style = MaterialTheme.typography.bodyMedium,
                                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                                        modifier = Modifier.padding(12.dp)
                                    )
                                }
                            }
                        }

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
                                    label = { Text("All (${allFindings.size})") }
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
                                            selectedLeadingIconColor = spec.roleColors.onContainer
                                        )
                                    )
                                }
                            }
                        }

                        if (allFindings.isEmpty()) {
                            item(key = "empty_report") {
                                Surface(
                                    shape = MaterialTheme.shapes.medium,
                                    color = MaterialTheme.colorScheme.surfaceContainerLow,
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
                                    shape = MaterialTheme.shapes.medium,
                                    color = MaterialTheme.colorScheme.surfaceContainerLow,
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
                            itemsIndexed(
                                items = filteredFindings,
                                key = { index, finding -> "$index|${finding.id}|${finding.location}" }
                            ) { _, finding ->
                                FindingCard(
                                    finding = finding,
                                    onClick = { selectedFinding = finding }
                                )
                            }
                        }

                        item(key = "footer") {
                            Column(
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .padding(top = 4.dp)
                            ) {
                                HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)
                                Spacer(modifier = Modifier.height(12.dp))
                                Text(
                                    text = "Severity describes the rule, not the app.",
                                    style = MaterialTheme.typography.bodyMedium,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant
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

@Composable
private fun FindingCard(
    finding: Finding,
    onClick: () -> Unit
) {
    Surface(
        onClick = onClick,
        shape = MaterialTheme.shapes.medium,
        color = MaterialTheme.colorScheme.surfaceContainerLow,
        modifier = Modifier.fillMaxWidth()
    ) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .padding(16.dp),
            verticalArrangement = Arrangement.spacedBy(8.dp)
        ) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.SpaceBetween
            ) {
                SeverityBadge(severity = finding.severity)
                Text(
                    text = "${confidenceLabel(finding.confidence)} confidence · ${sourceLabel(finding.source)}",
                    style = MaterialTheme.typography.bodyMedium,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
            }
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
            Text(
                text = finding.explanation,
                style = MaterialTheme.typography.bodyMedium,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
                maxLines = 2,
                overflow = TextOverflow.Ellipsis
            )
        }
    }
}
