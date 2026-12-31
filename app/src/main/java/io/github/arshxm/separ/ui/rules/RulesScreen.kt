package io.github.arshxm.separ.ui.rules

import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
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
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.material3.FilterChip
import androidx.compose.material3.FilterChipDefaults
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.style.TextDirection
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import io.github.arshxm.separ.R
import io.github.arshxm.separ.core.model.Severity
import io.github.arshxm.separ.core.rules.YamlRule
import io.github.arshxm.separ.scan.AndroidInstalledAppProvider
import io.github.arshxm.separ.ui.components.SeverityIconTile
import io.github.arshxm.separ.ui.components.TonalBadgePill
import io.github.arshxm.separ.ui.report.confidenceLabel
import io.github.arshxm.separ.ui.report.severitySpec
import io.github.arshxm.separ.ui.theme.SeparEvidenceTextStyle
import io.github.arshxm.separ.ui.theme.SeparFindingCardShape
import io.github.arshxm.separ.ui.theme.SeparTheme
import io.github.arshxm.separ.yara.AndroidYaraScanner
import io.github.arshxm.separ.yara.YaraBundleStatus
import io.github.arshxm.separ.yara.formatYaraBundleSummary
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext

@Composable
fun RulesScreen(
    horizontalMargin: Dp
) {
    val context = LocalContext.current
    var searchQuery by rememberSaveable { mutableStateOf("") }
    var selectedSeverities by remember { mutableStateOf(emptySet<Severity>()) }
    var reloadCounter by remember { mutableIntStateOf(0) }

    var allRules by remember { mutableStateOf<List<YamlRule>>(emptyList()) }
    var yaraBundleStatus by remember { mutableStateOf<YaraBundleStatus?>(null) }
    var isLoading by remember { mutableStateOf(true) }
    var loadError by remember { mutableStateOf<String?>(null) }
    var selectedRule by remember { mutableStateOf<YamlRule?>(null) }

    LaunchedEffect(reloadCounter) {
        isLoading = true
        loadError = null
        try {
            val (loaded, bundleStatus) = withContext(Dispatchers.IO) {
                AndroidInstalledAppProvider.loadBundledYamlRules(context.assets) to
                    AndroidYaraScanner.fromAssets(context.assets).inspectBundleStatus()
            }
            allRules = sortRulesForDisplay(loaded)
            yaraBundleStatus = bundleStatus
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            loadError = e.message ?: "Couldn't load bundled rules."
        } finally {
            isLoading = false
        }
    }

    val severityCounts = remember(allRules) { countRulesBySeverity(allRules) }
    val filteredRules = remember(allRules, searchQuery, selectedSeverities) {
        filterRules(
            rules = allRules,
            query = searchQuery,
            selectedSeverities = selectedSeverities
        )
    }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .widthIn(max = 700.dp)
    ) {
        when {
            isLoading -> {
                Column(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(horizontal = horizontalMargin, vertical = 16.dp),
                    verticalArrangement = Arrangement.spacedBy(12.dp)
                ) {
                    Text(
                        text = "Rules",
                        style = MaterialTheme.typography.titleLarge,
                        modifier = Modifier.semantics { heading() }
                    )
                    LinearProgressIndicator(modifier = Modifier.fillMaxWidth())
                    Text(
                        text = "Loading bundled rules...",
                        style = MaterialTheme.typography.bodyMedium,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                }
            }

            loadError != null -> {
                Column(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(horizontal = horizontalMargin, vertical = 16.dp),
                    verticalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    Text(
                        text = "Rules",
                        style = MaterialTheme.typography.titleLarge,
                        modifier = Modifier.semantics { heading() }
                    )
                    Text(
                        text = loadError ?: "Couldn't load bundled rules.",
                        style = MaterialTheme.typography.bodyLarge,
                        color = MaterialTheme.colorScheme.onSurface
                    )
                    TextButton(onClick = { reloadCounter++ }) {
                        Text("Try again")
                    }
                }
            }

            else -> {
                LazyColumn(
                    modifier = Modifier.fillMaxSize(),
                    contentPadding = PaddingValues(horizontal = horizontalMargin, vertical = 16.dp),
                    verticalArrangement = Arrangement.spacedBy(12.dp)
                ) {
                    item(key = "rules_header") {
                        Column(
                            modifier = Modifier.fillMaxWidth(),
                            verticalArrangement = Arrangement.spacedBy(8.dp)
                        ) {
                            Text(
                                text = "Rules",
                                style = MaterialTheme.typography.titleLarge,
                                modifier = Modifier.semantics { heading() }
                            )
                            Surface(
                                shape = SeparFindingCardShape,
                                color = SeparTheme.cardContainerColor(),
                                modifier = Modifier.fillMaxWidth()
                            ) {
                                Column(
                                    modifier = Modifier.padding(14.dp),
                                    verticalArrangement = Arrangement.spacedBy(4.dp)
                                ) {
                                    Text(
                                        text = "${allRules.size} bundled YAML rules active for manifest, permission, and signing checks.",
                                        style = MaterialTheme.typography.bodyMedium,
                                        color = MaterialTheme.colorScheme.onSurfaceVariant
                                    )
                                    Text(
                                        text = formatYaraBundleSummary(yaraBundleStatus),
                                        style = MaterialTheme.typography.bodyMedium,
                                        color = MaterialTheme.colorScheme.onSurface
                                    )
                                    Text(
                                        text = "Detection rules licensed under DRL 1.1.",
                                        style = MaterialTheme.typography.bodySmall,
                                        color = MaterialTheme.colorScheme.onSurfaceVariant
                                    )
                                }
                            }
                        }
                    }

                    item(key = "rules_search") {
                        OutlinedTextField(
                            value = searchQuery,
                            onValueChange = { searchQuery = it },
                            modifier = Modifier.fillMaxWidth(),
                            shape = SeparFindingCardShape,
                            singleLine = true,
                            placeholder = { Text("Search rules by title, ID, or author") },
                            leadingIcon = {
                                Icon(
                                    painter = painterResource(R.drawable.ic_scan_24),
                                    contentDescription = null
                                )
                            },
                            trailingIcon = {
                                if (searchQuery.isNotEmpty()) {
                                    IconButton(onClick = { searchQuery = "" }) {
                                        Icon(
                                            painter = painterResource(R.drawable.ic_close_24),
                                            contentDescription = "Clear search"
                                        )
                                    }
                                }
                            }
                        )
                    }

                    item(key = "rules_filters") {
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
                                label = { Text("All (${allRules.size})") },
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

                    if (filteredRules.isEmpty()) {
                        item(key = "rules_empty") {
                            Surface(
                                shape = SeparFindingCardShape,
                                color = SeparTheme.cardContainerColor(),
                                modifier = Modifier.fillMaxWidth()
                            ) {
                                Column(modifier = Modifier.padding(16.dp)) {
                                    Text(
                                        text = "No rules match the current filter.",
                                        style = MaterialTheme.typography.bodyLarge,
                                        color = MaterialTheme.colorScheme.onSurface
                                    )
                                    Spacer(modifier = Modifier.height(8.dp))
                                    TextButton(
                                        onClick = {
                                            searchQuery = ""
                                            selectedSeverities = emptySet()
                                        }
                                    ) {
                                        Text("Reset filters")
                                    }
                                }
                            }
                        }
                    } else {
                        items(
                            items = filteredRules,
                            key = { it.id }
                        ) { rule ->
                            RuleCard(
                                rule = rule,
                                onClick = { selectedRule = rule }
                            )
                        }
                    }
                }
            }
        }
    }

    val currentRule = selectedRule
    if (currentRule != null) {
        RuleDetailSheet(
            rule = currentRule,
            onDismiss = { selectedRule = null }
        )
    }
}

@Composable
private fun RuleCard(
    rule: YamlRule,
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
            SeverityIconTile(severity = rule.resolvedSeverity)

            Column(
                modifier = Modifier.weight(1f),
                verticalArrangement = Arrangement.spacedBy(4.dp)
            ) {
                Text(
                    text = rule.title,
                    style = MaterialTheme.typography.titleMedium,
                    color = MaterialTheme.colorScheme.onSurface
                )
                Text(
                    text = rule.id,
                    style = SeparEvidenceTextStyle.copy(
                        textDirection = TextDirection.Ltr
                    ),
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis
                )
                Text(
                    text = rule.explanation,
                    style = MaterialTheme.typography.bodyMedium,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    maxLines = 2,
                    overflow = TextOverflow.Ellipsis
                )
            }

            TonalBadgePill(
                text = confidenceLabel(rule.resolvedConfidence),
                containerColor = MaterialTheme.colorScheme.surfaceContainerHigh,
                contentColor = MaterialTheme.colorScheme.onSurface,
                shape = CircleShape
            )
        }
    }
}
