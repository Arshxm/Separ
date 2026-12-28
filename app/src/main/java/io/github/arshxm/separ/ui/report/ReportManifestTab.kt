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
import androidx.compose.foundation.text.selection.SelectionContainer
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.remember
import androidx.compose.ui.Modifier
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.style.TextDirection
import androidx.compose.ui.unit.dp
import io.github.arshxm.separ.core.manifest.ComponentType
import io.github.arshxm.separ.ui.scan.formatVersionSummary
import io.github.arshxm.separ.ui.theme.SeparEvidenceTextStyle
import io.github.arshxm.separ.ui.theme.SeparShapes
import io.github.arshxm.separ.ui.theme.SeparTheme

@Composable
internal fun ReportManifestTab(
    manifest: ReportManifestSnapshot?
) {
    if (manifest == null) {
        LazyColumn(
            modifier = Modifier
                .fillMaxSize()
                .widthIn(max = 700.dp),
            contentPadding = PaddingValues(horizontal = 16.dp, vertical = 16.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp)
        ) {
            item(key = "manifest_unavailable") {
                Surface(
                    shape = MaterialTheme.shapes.medium,
                    color = MaterialTheme.colorScheme.surfaceContainerLow,
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Text(
                        text = "Manifest details are not available for this report. The manifest may be damaged, missing, or from a saved report created before manifest snapshots were stored.",
                        style = MaterialTheme.typography.bodyLarge,
                        color = MaterialTheme.colorScheme.onSurface,
                        modifier = Modifier.padding(16.dp)
                    )
                }
            }
        }
        return
    }

    val activities = remember(manifest.components) {
        manifest.components.filter { it.type == ComponentType.ACTIVITY }
    }
    val activityAliases = remember(manifest.components) {
        manifest.components.filter { it.type == ComponentType.ACTIVITY_ALIAS }
    }
    val services = remember(manifest.components) {
        manifest.components.filter { it.type == ComponentType.SERVICE }
    }
    val receivers = remember(manifest.components) {
        manifest.components.filter { it.type == ComponentType.RECEIVER }
    }
    val providers = remember(manifest.components) {
        manifest.components.filter { it.type == ComponentType.PROVIDER }
    }

    val componentGroups = remember(activities, activityAliases, services, receivers, providers) {
        buildList {
            add("Activities" to activities)
            if (activityAliases.isNotEmpty()) {
                add("Activity aliases" to activityAliases)
            }
            add("Services" to services)
            add("Receivers" to receivers)
            add("Providers" to providers)
        }
    }

    LazyColumn(
        modifier = Modifier
            .fillMaxSize()
            .widthIn(max = 700.dp),
        contentPadding = PaddingValues(horizontal = 16.dp, vertical = 16.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        item(key = "package_overview") {
            Surface(
                shape = MaterialTheme.shapes.medium,
                color = MaterialTheme.colorScheme.surfaceContainerLow,
                modifier = Modifier.fillMaxWidth()
            ) {
                Column(
                    modifier = Modifier.padding(16.dp),
                    verticalArrangement = Arrangement.spacedBy(10.dp)
                ) {
                    Text(
                        text = "Package metadata",
                        style = MaterialTheme.typography.titleMedium,
                        color = MaterialTheme.colorScheme.onSurface,
                        modifier = Modifier.semantics { heading() }
                    )
                    ManifestKeyValueRow(
                        label = "Package name",
                        value = manifest.packageName.ifBlank { "Not specified" },
                        ltrValue = true
                    )
                    ManifestKeyValueRow(
                        label = "Version",
                        value = if (!manifest.versionName.isNullOrBlank() || manifest.versionCode != null) {
                            formatVersionSummary(manifest.versionName, manifest.versionCode)
                        } else {
                            "Not specified"
                        }
                    )
                    ManifestKeyValueRow(
                        label = "Minimum SDK",
                        value = manifest.minSdkVersion?.toString() ?: "Not specified"
                    )
                    ManifestKeyValueRow(
                        label = "Target SDK",
                        value = manifest.targetSdkVersion?.toString() ?: "Not specified"
                    )
                }
            }
        }

        item(key = "application_flags") {
            Surface(
                shape = MaterialTheme.shapes.medium,
                color = MaterialTheme.colorScheme.surfaceContainerLow,
                modifier = Modifier.fillMaxWidth()
            ) {
                Column(
                    modifier = Modifier.padding(16.dp),
                    verticalArrangement = Arrangement.spacedBy(10.dp)
                ) {
                    Text(
                        text = "Application flags",
                        style = MaterialTheme.typography.titleMedium,
                        color = MaterialTheme.colorScheme.onSurface,
                        modifier = Modifier.semantics { heading() }
                    )
                    ManifestKeyValueRow(
                        label = "Debuggable",
                        value = if (manifest.debuggable) "Enabled (true)" else "Disabled (false)"
                    )
                    ManifestKeyValueRow(
                        label = "Allow backup",
                        value = if (manifest.allowBackup) "Allowed (true)" else "Disabled (false)"
                    )
                    ManifestKeyValueRow(
                        label = "Cleartext traffic",
                        value = when (manifest.usesCleartextTraffic) {
                            true -> "Allowed (true)"
                            false -> "Disabled (false)"
                            null -> "Not specified (uses platform default)"
                        }
                    )
                }
            }
        }

        item(key = "permissions_header") {
            Spacer(modifier = Modifier.height(4.dp))
            Text(
                text = "Permissions (${manifest.permissions.size})",
                style = MaterialTheme.typography.titleMedium,
                color = MaterialTheme.colorScheme.onSurface,
                modifier = Modifier.semantics { heading() }
            )
        }

        if (manifest.permissions.isEmpty()) {
            item(key = "permissions_empty") {
                Surface(
                    shape = MaterialTheme.shapes.small,
                    color = MaterialTheme.colorScheme.surfaceContainerLow,
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Text(
                        text = "No permissions declared.",
                        style = MaterialTheme.typography.bodyMedium,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                        modifier = Modifier.padding(12.dp)
                    )
                }
            }
        } else {
            itemsIndexed(
                items = manifest.permissions,
                key = { index, permission -> "perm|$index|$permission" }
            ) { _, permission ->
                Surface(
                    shape = MaterialTheme.shapes.small,
                    color = MaterialTheme.colorScheme.surfaceContainerLow,
                    modifier = Modifier.fillMaxWidth()
                ) {
                    SelectionContainer {
                        Text(
                            text = permission,
                            style = SeparEvidenceTextStyle.copy(textDirection = TextDirection.Ltr),
                            color = MaterialTheme.colorScheme.onSurface,
                            modifier = Modifier.padding(horizontal = 12.dp, vertical = 10.dp)
                        )
                    }
                }
            }
        }

        componentGroups.forEach { (groupTitle, components) ->
            item(key = "group_header_$groupTitle") {
                Spacer(modifier = Modifier.height(4.dp))
                Text(
                    text = "$groupTitle (${components.size})",
                    style = MaterialTheme.typography.titleMedium,
                    color = MaterialTheme.colorScheme.onSurface,
                    modifier = Modifier.semantics { heading() }
                )
            }
            if (components.isEmpty()) {
                item(key = "group_empty_$groupTitle") {
                    Surface(
                        shape = MaterialTheme.shapes.small,
                        color = MaterialTheme.colorScheme.surfaceContainerLow,
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        Text(
                            text = "None declared.",
                            style = MaterialTheme.typography.bodyMedium,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                            modifier = Modifier.padding(12.dp)
                        )
                    }
                }
            } else {
                itemsIndexed(
                    items = components,
                    key = { index, component -> "comp|$groupTitle|$index|${component.name}" }
                ) { _, component ->
                    ManifestComponentCard(component = component)
                }
            }
        }
    }
}

@Composable
private fun ManifestKeyValueRow(
    label: String,
    value: String,
    ltrValue: Boolean = false
) {
    Column(modifier = Modifier.fillMaxWidth()) {
        Text(
            text = label,
            style = MaterialTheme.typography.labelMedium,
            color = MaterialTheme.colorScheme.onSurfaceVariant
        )
        Spacer(modifier = Modifier.height(2.dp))
        SelectionContainer {
            Text(
                text = value,
                style = if (ltrValue) {
                    SeparEvidenceTextStyle.copy(textDirection = TextDirection.Ltr)
                } else {
                    MaterialTheme.typography.bodyMedium
                },
                color = MaterialTheme.colorScheme.onSurface
            )
        }
    }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun ManifestComponentCard(component: ReportComponentSnapshot) {
    Surface(
        shape = MaterialTheme.shapes.small,
        color = MaterialTheme.colorScheme.surfaceContainerLow,
        modifier = Modifier.fillMaxWidth()
    ) {
        Column(
            modifier = Modifier.padding(12.dp),
            verticalArrangement = Arrangement.spacedBy(8.dp)
        ) {
            SelectionContainer {
                Text(
                    text = component.name,
                    style = SeparEvidenceTextStyle.copy(textDirection = TextDirection.Ltr),
                    color = MaterialTheme.colorScheme.onSurface
                )
            }
            FlowRow(
                horizontalArrangement = Arrangement.spacedBy(8.dp),
                verticalArrangement = Arrangement.spacedBy(6.dp)
            ) {
                ManifestStatusTag(
                    text = if (component.effectiveExported) "Exported" else "Not exported",
                    highlighted = component.effectiveExported
                )
                if (component.hasLauncherIntent) {
                    ManifestStatusTag(
                        text = "Launcher",
                        highlighted = false
                    )
                }
            }
            val permissionsLines = buildList {
                component.permission?.let { add("Permission: $it") }
                component.readPermission?.let { add("Read permission: $it") }
                component.writePermission?.let { add("Write permission: $it") }
            }
            if (permissionsLines.isNotEmpty()) {
                HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)
                permissionsLines.forEach { line ->
                    SelectionContainer {
                        Text(
                            text = line,
                            style = MaterialTheme.typography.bodyMedium.copy(
                                textDirection = TextDirection.Ltr
                            ),
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                    }
                }
            }
        }
    }
}

@Composable
private fun ManifestStatusTag(
    text: String,
    highlighted: Boolean
) {
    val infoColors = SeparTheme.severityColors.info
    Surface(
        shape = SeparShapes.small,
        color = if (highlighted) infoColors.container else MaterialTheme.colorScheme.surfaceContainerHigh,
        contentColor = if (highlighted) infoColors.onContainer else MaterialTheme.colorScheme.onSurfaceVariant
    ) {
        Row(modifier = Modifier.padding(horizontal = 8.dp, vertical = 4.dp)) {
            Text(
                text = text,
                style = MaterialTheme.typography.labelMedium
            )
        }
    }
}
