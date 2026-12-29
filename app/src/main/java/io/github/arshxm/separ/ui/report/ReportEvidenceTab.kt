package io.github.arshxm.separ.ui.report

import android.content.ClipData
import android.content.ClipboardManager
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.itemsIndexed
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.text.selection.SelectionContainer
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.text.style.TextDirection
import androidx.compose.ui.unit.dp
import io.github.arshxm.separ.R
import io.github.arshxm.separ.core.model.Finding
import io.github.arshxm.separ.ui.theme.SeparEvidenceTextStyle
import io.github.arshxm.separ.ui.theme.SeparFindingCardShape
import io.github.arshxm.separ.ui.theme.SeparTheme

@Composable
internal fun ReportEvidenceTab(
    findings: List<Finding>,
    onSelectFinding: (Finding) -> Unit
) {
    val evidenceItems = remember(findings) {
        extractEvidenceItems(findings)
    }

    LazyColumn(
        modifier = Modifier
            .fillMaxSize()
            .widthIn(max = 700.dp),
        contentPadding = PaddingValues(horizontal = 16.dp, vertical = 16.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        if (evidenceItems.isEmpty()) {
            item(key = "evidence_empty") {
                Surface(
                    shape = SeparFindingCardShape,
                    color = SeparTheme.cardContainerColor(),
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Text(
                        text = "No matched rule evidence to display.",
                        style = MaterialTheme.typography.bodyLarge,
                        color = MaterialTheme.colorScheme.onSurface,
                        modifier = Modifier.padding(16.dp)
                    )
                }
            }
        } else {
            item(key = "evidence_scope_note") {
                Surface(
                    shape = MaterialTheme.shapes.small,
                    color = SeparTheme.cardContainerColor(),
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Text(
                        text = "Evidence snippets are sanitized static excerpts captured during the scan.",
                        style = MaterialTheme.typography.bodyMedium,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                        modifier = Modifier.padding(12.dp)
                    )
                }
            }

            itemsIndexed(
                items = evidenceItems,
                key = { index, item -> "ev|$index|${item.id}|${item.location}" }
            ) { _, item ->
                val matchingFinding = remember(findings, item) {
                    findFindingForEvidenceItem(findings, item)
                }
                EvidenceItemCard(
                    item = item,
                    onClick = matchingFinding?.let { finding -> { onSelectFinding(finding) } }
                )
            }
        }
    }
}

@Composable
private fun EvidenceItemCard(
    item: ReportEvidenceItem,
    onClick: (() -> Unit)?
) {
    val context = LocalContext.current
    var copied by remember(item.id, item.location, item.evidence) { mutableStateOf(false) }

    val cardContent: @Composable () -> Unit = {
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
                SeverityBadge(severity = item.severity)
                Text(
                    text = "${confidenceLabel(item.confidence)} confidence · ${sourceLabel(item.source)}",
                    style = MaterialTheme.typography.bodyMedium,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
            }

            Text(
                text = item.id,
                style = SeparEvidenceTextStyle.copy(textDirection = TextDirection.Ltr),
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )

            Text(
                text = item.title,
                style = MaterialTheme.typography.titleMedium,
                color = MaterialTheme.colorScheme.onSurface
            )

            if (item.location.isNotBlank()) {
                Column(verticalArrangement = Arrangement.spacedBy(2.dp)) {
                    Text(
                        text = "Location",
                        style = MaterialTheme.typography.labelMedium,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                    SelectionContainer {
                        Text(
                            text = item.location,
                            style = SeparEvidenceTextStyle.copy(textDirection = TextDirection.Ltr),
                            color = MaterialTheme.colorScheme.onSurface,
                            modifier = Modifier
                                .fillMaxWidth()
                                .horizontalScroll(rememberScrollState())
                        )
                    }
                }
            }

            if (item.evidence.isNotBlank()) {
                Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.SpaceBetween
                    ) {
                        Text(
                            text = if (copied) "Evidence (Copied)" else "Evidence",
                            style = MaterialTheme.typography.labelMedium,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                        IconButton(
                            onClick = {
                                val clipboard = context.getSystemService(ClipboardManager::class.java)
                                clipboard?.setPrimaryClip(
                                    ClipData.newPlainText("Separ finding evidence", item.evidence)
                                )
                                copied = true
                            },
                            modifier = Modifier.size(36.dp)
                        ) {
                            Icon(
                                painter = painterResource(
                                    if (copied) R.drawable.ic_check_24 else R.drawable.ic_copy_24
                                ),
                                contentDescription = "Copy evidence",
                                modifier = Modifier.size(18.dp)
                            )
                        }
                    }
                    Surface(
                        shape = MaterialTheme.shapes.small,
                        color = MaterialTheme.colorScheme.surfaceContainerHigh,
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        SelectionContainer {
                            Text(
                                text = item.evidence,
                                style = SeparEvidenceTextStyle.copy(textDirection = TextDirection.Ltr),
                                color = MaterialTheme.colorScheme.onSurface,
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .horizontalScroll(rememberScrollState())
                                    .padding(10.dp)
                            )
                        }
                    }
                }
            }
        }
    }

    if (onClick != null) {
        Surface(
            onClick = onClick,
            shape = SeparFindingCardShape,
            color = SeparTheme.cardContainerColor(),
            modifier = Modifier.fillMaxWidth()
        ) {
            cardContent()
        }
    } else {
        Surface(
            shape = SeparFindingCardShape,
            color = SeparTheme.cardContainerColor(),
            modifier = Modifier.fillMaxWidth()
        ) {
            cardContent()
        }
    }
}
