package io.github.arshxm.separ.ui.report

import androidx.compose.foundation.layout.Arrangement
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
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.itemsIndexed
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.collectAsState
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
import androidx.compose.ui.text.style.TextDirection
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import io.github.arshxm.separ.R
import io.github.arshxm.separ.core.model.Severity
import io.github.arshxm.separ.data.SavedReportEntity
import io.github.arshxm.separ.data.SavedReportMapper
import io.github.arshxm.separ.data.SeparDatabase
import io.github.arshxm.separ.ui.components.MonogramAvatar
import io.github.arshxm.separ.ui.components.SeverityCountPill
import io.github.arshxm.separ.ui.components.TonalBadgePill
import io.github.arshxm.separ.ui.theme.SeparEvidenceTextStyle
import io.github.arshxm.separ.ui.theme.SeparFindingCardShape
import io.github.arshxm.separ.ui.theme.SeparShapes
import io.github.arshxm.separ.ui.theme.SeparTheme
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch

@Composable
fun ReportsScreen(
    horizontalMargin: androidx.compose.ui.unit.Dp,
    onOpenReport: (SeparReportUiModel) -> Unit
) {
    val context = LocalContext.current
    val dao = remember(context) { SeparDatabase.getInstance(context).savedReportDao() }
    val savedReports by remember(dao) {
        dao.observeAllOrderedByNewest()
    }.collectAsState(initial = null)

    val coroutineScope = rememberCoroutineScope()
    var pendingDelete by remember { mutableStateOf<SavedReportEntity?>(null) }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .widthIn(max = 700.dp)
    ) {
        val reportsList = savedReports
        when {
            reportsList == null -> {
                Column(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(horizontal = horizontalMargin, vertical = 16.dp)
                ) {
                    Text(
                        text = "Reports",
                        style = MaterialTheme.typography.titleLarge,
                        modifier = Modifier.semantics { heading() }
                    )
                    Spacer(modifier = Modifier.height(8.dp))
                    Text(
                        text = "Loading saved reports...",
                        style = MaterialTheme.typography.bodyMedium,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                }
            }

            reportsList.isEmpty() -> {
                Column(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(horizontal = horizontalMargin, vertical = 16.dp)
                ) {
                    Text(
                        text = "Reports",
                        style = MaterialTheme.typography.titleLarge,
                        modifier = Modifier.semantics { heading() }
                    )
                    Spacer(modifier = Modifier.height(8.dp))
                    Text(
                        text = "No saved reports yet. Run a scan to save a report here.",
                        style = MaterialTheme.typography.bodyLarge,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                }
            }

            else -> {
                LazyColumn(
                    modifier = Modifier.fillMaxSize(),
                    contentPadding = PaddingValues(horizontal = horizontalMargin, vertical = 16.dp),
                    verticalArrangement = Arrangement.spacedBy(12.dp)
                ) {
                    item(key = "reports_header") {
                        Text(
                            text = "Reports",
                            style = MaterialTheme.typography.titleLarge,
                            modifier = Modifier
                                .padding(bottom = 4.dp)
                                .semantics { heading() }
                        )
                    }
                    itemsIndexed(
                        items = reportsList,
                        key = { _, item -> item.id }
                    ) { index, entity ->
                        SavedReportCard(
                            entity = entity,
                            useAlternateMonogram = index % 2 == 1,
                            onClick = { onOpenReport(SavedReportMapper.toUiModel(entity)) },
                            onRequestDelete = { pendingDelete = entity }
                        )
                    }
                }
            }
        }
    }

    val deleteTarget = pendingDelete
    if (deleteTarget != null) {
        AlertDialog(
            onDismissRequest = { pendingDelete = null },
            title = { Text("Delete report?") },
            text = {
                Text("Remove the saved report for ${deleteTarget.title} from this device?")
            },
            confirmButton = {
                TextButton(
                    onClick = {
                        val idToDelete = deleteTarget.id
                        pendingDelete = null
                        coroutineScope.launch(Dispatchers.IO) {
                            dao.deleteById(idToDelete)
                        }
                    }
                ) {
                    Text("Delete")
                }
            },
            dismissButton = {
                TextButton(onClick = { pendingDelete = null }) {
                    Text("Cancel")
                }
            }
        )
    }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun SavedReportCard(
    entity: SavedReportEntity,
    useAlternateMonogram: Boolean,
    onClick: () -> Unit,
    onRequestDelete: () -> Unit
) {
    val modeLabel = if (entity.scanMode == ReportScanMode.INSTALLED_APP.name) {
        "Installed app"
    } else {
        "APK file"
    }
    val formattedTime = remember(entity.createdAtEpochMs) {
        ReportSummaryLogic.formatRelativeDayLabel(entity.createdAtEpochMs)
    }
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

    Surface(
        onClick = onClick,
        shape = SeparFindingCardShape,
        color = SeparTheme.cardContainerColor(),
        modifier = Modifier.fillMaxWidth()
    ) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .padding(start = 16.dp, top = 14.dp, end = 8.dp, bottom = 14.dp),
            verticalArrangement = Arrangement.spacedBy(8.dp)
        ) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(12.dp)
            ) {
                MonogramAvatar(
                    initial = ReportSummaryLogic.extractMonogramInitial(entity.title),
                    containerColor = monogramContainer,
                    contentColor = monogramContent,
                    size = 40.dp
                )
                Column(modifier = Modifier.weight(1f)) {
                    Text(
                        text = entity.title,
                        style = MaterialTheme.typography.titleMedium,
                        color = MaterialTheme.colorScheme.onSurface,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis
                    )
                    Text(
                        text = entity.subtitlePackageOrFile,
                        style = SeparEvidenceTextStyle.copy(
                            textDirection = TextDirection.Ltr
                        ),
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis
                    )
                }
                IconButton(onClick = onRequestDelete) {
                    Icon(
                        painter = painterResource(R.drawable.ic_delete_24),
                        contentDescription = "Delete report",
                        tint = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                }
            }

            FlowRow(
                horizontalArrangement = Arrangement.spacedBy(8.dp),
                verticalArrangement = Arrangement.spacedBy(6.dp),
                modifier = Modifier.padding(end = 8.dp)
            ) {
                TonalBadgePill(
                    text = modeLabel,
                    containerColor = MaterialTheme.colorScheme.surfaceContainerHigh,
                    contentColor = MaterialTheme.colorScheme.onSurfaceVariant,
                    shape = SeparShapes.small
                )
                Text(
                    text = formattedTime,
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    modifier = Modifier.align(Alignment.CenterVertically)
                )
            }

            FlowRow(
                horizontalArrangement = Arrangement.spacedBy(8.dp),
                verticalArrangement = Arrangement.spacedBy(6.dp),
                modifier = Modifier.padding(end = 8.dp)
            ) {
                if (entity.totalFindings == 0) {
                    TonalBadgePill(
                        text = "0 findings",
                        containerColor = MaterialTheme.colorScheme.surfaceContainerHigh,
                        contentColor = MaterialTheme.colorScheme.onSurfaceVariant,
                        shape = SeparShapes.small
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
