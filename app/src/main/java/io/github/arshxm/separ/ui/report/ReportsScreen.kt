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
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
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
import io.github.arshxm.separ.ui.theme.SeparShapes
import java.text.DateFormat
import java.util.Date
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
                    items(
                        items = reportsList,
                        key = { it.id }
                    ) { entity ->
                        SavedReportCard(
                            entity = entity,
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
    onClick: () -> Unit,
    onRequestDelete: () -> Unit
) {
    val modeLabel = if (entity.scanMode == ReportScanMode.INSTALLED_APP.name) {
        "Installed app"
    } else {
        "APK file"
    }
    val formattedTime = remember(entity.createdAtEpochMs) {
        DateFormat.getDateTimeInstance(DateFormat.MEDIUM, DateFormat.SHORT)
            .format(Date(entity.createdAtEpochMs))
    }

    Surface(
        onClick = onClick,
        shape = MaterialTheme.shapes.medium,
        color = MaterialTheme.colorScheme.surfaceContainerLow,
        modifier = Modifier.fillMaxWidth()
    ) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .padding(start = 16.dp, top = 12.dp, end = 8.dp, bottom = 14.dp),
            verticalArrangement = Arrangement.spacedBy(6.dp)
        ) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                verticalAlignment = Alignment.CenterVertically
            ) {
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
                        style = MaterialTheme.typography.bodyMedium.copy(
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

            Text(
                text = "$modeLabel · $formattedTime",
                style = MaterialTheme.typography.bodyMedium,
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )

            FlowRow(
                horizontalArrangement = Arrangement.spacedBy(8.dp),
                verticalArrangement = Arrangement.spacedBy(6.dp),
                modifier = Modifier.padding(top = 2.dp, end = 8.dp)
            ) {
                if (entity.totalFindings == 0) {
                    Surface(
                        shape = SeparShapes.small,
                        color = MaterialTheme.colorScheme.surfaceContainerHigh,
                        contentColor = MaterialTheme.colorScheme.onSurfaceVariant
                    ) {
                        Text(
                            text = "0 findings",
                            style = MaterialTheme.typography.labelMedium,
                            modifier = Modifier.padding(horizontal = 8.dp, vertical = 4.dp)
                        )
                    }
                } else {
                    if (entity.maliciousCount > 0) {
                        SeverityCountChip(severity = Severity.MALICIOUS, count = entity.maliciousCount)
                    }
                    if (entity.suspiciousCount > 0) {
                        SeverityCountChip(severity = Severity.SUSPICIOUS, count = entity.suspiciousCount)
                    }
                    if (entity.infoCount > 0) {
                        SeverityCountChip(severity = Severity.INFO, count = entity.infoCount)
                    }
                }
            }
        }
    }
}

@Composable
private fun SeverityCountChip(
    severity: Severity,
    count: Int
) {
    val spec = severitySpec(severity)
    Surface(
        shape = SeparShapes.small,
        color = spec.roleColors.container,
        contentColor = spec.roleColors.onContainer
    ) {
        Row(
            modifier = Modifier.padding(horizontal = 8.dp, vertical = 4.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(4.dp)
        ) {
            Icon(
                painter = painterResource(spec.iconRes),
                contentDescription = null,
                modifier = Modifier.size(16.dp)
            )
            Text(
                text = "$count ${spec.label.lowercase()}",
                style = MaterialTheme.typography.labelMedium
            )
        }
    }
}
