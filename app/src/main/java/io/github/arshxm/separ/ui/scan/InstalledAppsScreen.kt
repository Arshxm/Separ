package io.github.arshxm.separ.ui.scan

import androidx.activity.compose.BackHandler
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.itemsIndexed
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Surface
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.TopAppBar
import androidx.compose.material3.TopAppBarDefaults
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
import androidx.compose.ui.text.style.TextDirection
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import io.github.arshxm.separ.R
import io.github.arshxm.separ.core.rules.YamlRule
import io.github.arshxm.separ.scan.AndroidInstalledAppProvider
import io.github.arshxm.separ.scan.InstalledAppRuleRunner
import io.github.arshxm.separ.scan.InstalledAppScanResult
import io.github.arshxm.separ.scan.InstalledAppSummary
import io.github.arshxm.separ.ui.components.MonogramAvatar
import io.github.arshxm.separ.ui.components.TonalBadgePill
import io.github.arshxm.separ.ui.report.ReportSummaryLogic
import io.github.arshxm.separ.ui.theme.SeparEvidenceTextStyle
import io.github.arshxm.separ.ui.theme.SeparFindingCardShape
import io.github.arshxm.separ.ui.theme.SeparTheme
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun InstalledAppsScreen(
    onBack: () -> Unit,
    onScanComplete: (InstalledAppSummary, InstalledAppScanResult) -> Unit
) {
    val context = LocalContext.current
    var searchQuery by rememberSaveable { mutableStateOf("") }
    var showSystemApps by rememberSaveable { mutableStateOf(false) }
    var reloadCounter by remember { mutableIntStateOf(0) }

    var allApps by remember { mutableStateOf<List<InstalledAppSummary>>(emptyList()) }
    var isLoadingApps by remember { mutableStateOf(true) }
    var loadError by remember { mutableStateOf<String?>(null) }

    var cachedRules by remember { mutableStateOf<List<YamlRule>?>(null) }
    var pendingScanApp by remember { mutableStateOf<InstalledAppSummary?>(null) }
    var scanError by remember { mutableStateOf<String?>(null) }

    BackHandler {
        if (pendingScanApp != null) {
            pendingScanApp = null
        } else {
            onBack()
        }
    }

    LaunchedEffect(reloadCounter) {
        isLoadingApps = true
        loadError = null
        try {
            val loaded = withContext(Dispatchers.IO) {
                AndroidInstalledAppProvider.listInstalledAppSummaries(context.packageManager)
            }
            allApps = loaded
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            loadError = e.message ?: "Couldn't load installed apps."
        } finally {
            isLoadingApps = false
        }
    }

    LaunchedEffect(pendingScanApp) {
        val target = pendingScanApp ?: return@LaunchedEffect
        scanError = null
        try {
            val metadata = withContext(Dispatchers.IO) {
                AndroidInstalledAppProvider.loadInstalledApp(context.packageManager, target.packageName)
            }
            val rules = cachedRules ?: withContext(Dispatchers.IO) {
                AndroidInstalledAppProvider.loadBundledYamlRules(context.assets)
            }.also { cachedRules = it }
            val result = withContext(Dispatchers.Default) {
                InstalledAppRuleRunner.scan(metadata, rules)
            }
            pendingScanApp = null
            onScanComplete(target, result)
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            pendingScanApp = null
            scanError = "Couldn't scan ${target.appLabel}: ${e.message ?: "Unknown error"}"
        }
    }

    val filteredApps = remember(allApps, searchQuery, showSystemApps) {
        filterInstalledApps(
            apps = allApps,
            query = searchQuery,
            showSystemApps = showSystemApps
        )
    }

    Scaffold(
        containerColor = MaterialTheme.colorScheme.surface,
        topBar = {
            TopAppBar(
                title = {
                    Text(
                        text = "Installed apps",
                        style = MaterialTheme.typography.headlineSmall
                    )
                },
                navigationIcon = {
                    IconButton(
                        onClick = {
                            if (pendingScanApp != null) {
                                pendingScanApp = null
                            } else {
                                onBack()
                            }
                        }
                    ) {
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
                .widthIn(max = 700.dp)
        ) {
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(horizontal = 16.dp, vertical = 12.dp),
                verticalArrangement = Arrangement.spacedBy(12.dp)
            ) {
                OutlinedTextField(
                    value = searchQuery,
                    onValueChange = { searchQuery = it },
                    modifier = Modifier.fillMaxWidth(),
                    shape = SeparFindingCardShape,
                    singleLine = true,
                    placeholder = { Text("Search by app or package name") },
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

                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .heightIn(min = 48.dp),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(16.dp)
                ) {
                    Column(modifier = Modifier.weight(1f)) {
                        Text(
                            text = "Show system apps",
                            style = MaterialTheme.typography.titleMedium,
                            color = MaterialTheme.colorScheme.onSurface
                        )
                        if (!isLoadingApps && loadError == null) {
                            Text(
                                text = "${filteredApps.size} apps shown",
                                style = MaterialTheme.typography.bodyMedium,
                                color = MaterialTheme.colorScheme.onSurfaceVariant
                            )
                        }
                    }
                    Switch(
                        checked = showSystemApps,
                        onCheckedChange = { showSystemApps = it }
                    )
                }

                val activeScan = pendingScanApp
                if (activeScan != null) {
                    Surface(
                        shape = SeparFindingCardShape,
                        color = SeparTheme.cardContainerColor(),
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        Column(
                            modifier = Modifier.padding(12.dp),
                            verticalArrangement = Arrangement.spacedBy(8.dp)
                        ) {
                            Text(
                                text = "Scanning ${activeScan.appLabel}...",
                                style = MaterialTheme.typography.bodyMedium,
                                color = MaterialTheme.colorScheme.onSurface
                            )
                            LinearProgressIndicator(modifier = Modifier.fillMaxWidth())
                        }
                    }
                }

                val currentScanError = scanError
                if (currentScanError != null) {
                    Surface(
                        shape = SeparFindingCardShape,
                        color = SeparTheme.cardContainerColor(),
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        Row(
                            modifier = Modifier
                                .fillMaxWidth()
                                .padding(horizontal = 12.dp, vertical = 8.dp),
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.spacedBy(8.dp)
                        ) {
                            Text(
                                text = currentScanError,
                                style = MaterialTheme.typography.bodyMedium,
                                color = MaterialTheme.colorScheme.error,
                                modifier = Modifier.weight(1f)
                            )
                            TextButton(onClick = { scanError = null }) {
                                Text("Dismiss")
                            }
                        }
                    }
                }
            }

            HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)

            when {
                isLoadingApps -> {
                    Column(
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(16.dp),
                        verticalArrangement = Arrangement.spacedBy(12.dp)
                    ) {
                        LinearProgressIndicator(modifier = Modifier.fillMaxWidth())
                        Text(
                            text = "Loading installed apps...",
                            style = MaterialTheme.typography.bodyMedium,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                    }
                }

                loadError != null -> {
                    Column(
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(16.dp),
                        verticalArrangement = Arrangement.spacedBy(8.dp)
                    ) {
                        Text(
                            text = loadError ?: "Couldn't load installed apps.",
                            style = MaterialTheme.typography.bodyLarge,
                            color = MaterialTheme.colorScheme.onSurface
                        )
                        TextButton(onClick = { reloadCounter++ }) {
                            Text("Try again")
                        }
                    }
                }

                filteredApps.isEmpty() -> {
                    Column(
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(16.dp)
                    ) {
                        Text(
                            text = if (allApps.isEmpty()) {
                                "No installed apps were reported by this device."
                            } else {
                                "No installed apps match the current filter."
                            },
                            style = MaterialTheme.typography.bodyLarge,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                    }
                }

                else -> {
                    LazyColumn(
                        modifier = Modifier.fillMaxSize(),
                        contentPadding = PaddingValues(bottom = 24.dp)
                    ) {
                        itemsIndexed(
                            items = filteredApps,
                            key = { _, item -> item.packageName }
                        ) { index, app ->
                            InstalledAppRow(
                                app = app,
                                useAlternateMonogram = index % 2 == 1,
                                enabled = pendingScanApp == null,
                                onClick = { pendingScanApp = app }
                            )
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
}

@Composable
private fun InstalledAppRow(
    app: InstalledAppSummary,
    useAlternateMonogram: Boolean,
    enabled: Boolean,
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

    Row(
        modifier = Modifier
            .fillMaxWidth()
            .clickable(enabled = enabled, onClick = onClick)
            .padding(horizontal = 16.dp, vertical = 14.dp),
        verticalAlignment = Alignment.Top,
        horizontalArrangement = Arrangement.spacedBy(14.dp)
    ) {
        MonogramAvatar(
            initial = ReportSummaryLogic.extractMonogramInitial(app.appLabel),
            containerColor = monogramContainer,
            contentColor = monogramContent,
            size = 40.dp
        )

        Column(
            modifier = Modifier.weight(1f),
            verticalArrangement = Arrangement.spacedBy(2.dp)
        ) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                Text(
                    text = app.appLabel,
                    style = MaterialTheme.typography.titleMedium,
                    color = MaterialTheme.colorScheme.onSurface,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                    modifier = Modifier.weight(1f)
                )
                if (app.isSystemApp) {
                    TonalBadgePill(
                        text = "System",
                        containerColor = MaterialTheme.colorScheme.surfaceContainerHigh,
                        contentColor = MaterialTheme.colorScheme.onSurfaceVariant,
                        shape = CircleShape
                    )
                }
            }
            Text(
                text = app.packageName,
                style = SeparEvidenceTextStyle.copy(
                    textDirection = TextDirection.Ltr
                ),
                color = MaterialTheme.colorScheme.onSurfaceVariant,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis
            )
            Text(
                text = formatVersionSummary(app.versionName, app.versionCode),
                style = MaterialTheme.typography.bodyMedium,
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )
        }
    }
}
