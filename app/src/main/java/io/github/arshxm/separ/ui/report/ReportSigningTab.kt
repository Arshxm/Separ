package io.github.arshxm.separ.ui.report

import android.content.ClipData
import android.content.ClipboardManager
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
import androidx.compose.foundation.lazy.itemsIndexed
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.text.selection.SelectionContainer
import androidx.compose.material3.HorizontalDivider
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
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.style.TextDirection
import androidx.compose.ui.unit.dp
import io.github.arshxm.separ.R
import io.github.arshxm.separ.core.signing.SignatureSchemeStatus
import io.github.arshxm.separ.ui.theme.SeparEvidenceTextStyle
import io.github.arshxm.separ.ui.theme.SeparShapes
import io.github.arshxm.separ.ui.theme.SeparTheme

@Composable
internal fun ReportSigningTab(
    signing: ReportSigningSnapshot?
) {
    if (signing == null) {
        LazyColumn(
            modifier = Modifier
                .fillMaxSize()
                .widthIn(max = 700.dp),
            contentPadding = PaddingValues(horizontal = 16.dp, vertical = 16.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp)
        ) {
            item(key = "signing_unavailable") {
                Surface(
                    shape = MaterialTheme.shapes.medium,
                    color = MaterialTheme.colorScheme.surfaceContainerLow,
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Text(
                        text = "Signing details are not available for this report.",
                        style = MaterialTheme.typography.bodyLarge,
                        color = MaterialTheme.colorScheme.onSurface,
                        modifier = Modifier.padding(16.dp)
                    )
                }
            }
        }
        return
    }

    val allSchemesNotChecked = signing.v1Status == SignatureSchemeStatus.NOT_CHECKED &&
        signing.v2Status == SignatureSchemeStatus.NOT_CHECKED &&
        signing.v3Status == SignatureSchemeStatus.NOT_CHECKED &&
        signing.v4Status == SignatureSchemeStatus.NOT_CHECKED

    LazyColumn(
        modifier = Modifier
            .fillMaxSize()
            .widthIn(max = 700.dp),
        contentPadding = PaddingValues(horizontal = 16.dp, vertical = 16.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        if (signing.isUnreadable) {
            item(key = "signing_unreadable") {
                Surface(
                    shape = MaterialTheme.shapes.medium,
                    color = MaterialTheme.colorScheme.surfaceContainerLow,
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Column(
                        modifier = Modifier.padding(16.dp),
                        verticalArrangement = Arrangement.spacedBy(6.dp)
                    ) {
                        Text(
                            text = "Signing information could not be read.",
                            style = MaterialTheme.typography.titleMedium,
                            color = MaterialTheme.colorScheme.onSurface
                        )
                        if (!signing.unreadableReason.isNullOrBlank()) {
                            Text(
                                text = signing.unreadableReason,
                                style = MaterialTheme.typography.bodyMedium,
                                color = MaterialTheme.colorScheme.onSurfaceVariant
                            )
                        }
                    }
                }
            }
        } else {
            item(key = "signing_schemes") {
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
                            text = "Signature verification & schemes",
                            style = MaterialTheme.typography.titleMedium,
                            color = MaterialTheme.colorScheme.onSurface,
                            modifier = Modifier.semantics { heading() }
                        )
                        SigningStatusRow(
                            label = "Verification status",
                            value = when {
                                allSchemesNotChecked && !signing.isVerified ->
                                    "Not checked (installed-app metadata only)"
                                signing.isVerified -> "Verified"
                                else -> "Not verified"
                            }
                        )
                        HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)
                        SigningStatusRow(
                            label = "v1 (JAR signing)",
                            value = schemeStatusLabel(signing.v1Status)
                        )
                        SigningStatusRow(
                            label = "v2 (APK Signature Scheme v2)",
                            value = schemeStatusLabel(signing.v2Status)
                        )
                        SigningStatusRow(
                            label = "v3 (APK Signature Scheme v3)",
                            value = schemeStatusLabel(signing.v3Status)
                        )
                        SigningStatusRow(
                            label = "v4 (Streaming signature)",
                            value = schemeStatusLabel(signing.v4Status)
                        )
                        if (!allSchemesNotChecked && signing.v4Status == SignatureSchemeStatus.NOT_CHECKED) {
                            Text(
                                text = "v4 signature metadata uses a separate .idsig companion file and is not checked from the APK container alone.",
                                style = MaterialTheme.typography.bodyMedium,
                                color = MaterialTheme.colorScheme.onSurfaceVariant
                            )
                        }
                    }
                }
            }
        }

        if (signing.hasDebugCertificate) {
            item(key = "debug_cert_notice") {
                val infoColors = SeparTheme.severityColors.info
                Surface(
                    shape = MaterialTheme.shapes.medium,
                    color = infoColors.container,
                    contentColor = infoColors.onContainer,
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Row(
                        modifier = Modifier.padding(16.dp),
                        horizontalArrangement = Arrangement.spacedBy(10.dp),
                        verticalAlignment = Alignment.Top
                    ) {
                        Icon(
                            painter = painterResource(R.drawable.ic_info_24),
                            contentDescription = null,
                            modifier = Modifier.size(20.dp)
                        )
                        Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
                            Text(
                                text = "Signed with an Android debug certificate",
                                style = MaterialTheme.typography.titleSmall
                            )
                            Text(
                                text = "Apps distributed through stores are normally signed with a private release key.",
                                style = MaterialTheme.typography.bodyMedium
                            )
                        }
                    }
                }
            }
        }

        item(key = "certificates_header") {
            Spacer(modifier = Modifier.height(4.dp))
            Text(
                text = "Certificates (${signing.certificates.size})",
                style = MaterialTheme.typography.titleMedium,
                color = MaterialTheme.colorScheme.onSurface,
                modifier = Modifier.semantics { heading() }
            )
        }

        if (signing.certificates.isEmpty()) {
            item(key = "certificates_empty") {
                Surface(
                    shape = MaterialTheme.shapes.small,
                    color = MaterialTheme.colorScheme.surfaceContainerLow,
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Text(
                        text = "No certificate details available.",
                        style = MaterialTheme.typography.bodyMedium,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                        modifier = Modifier.padding(12.dp)
                    )
                }
            }
        } else {
            itemsIndexed(
                items = signing.certificates,
                key = { index, cert -> "cert|$index|${cert.sha256Fingerprint}" }
            ) { index, cert ->
                CertificateCard(index = index, cert = cert)
            }
        }

        if (signing.warnings.isNotEmpty()) {
            item(key = "warnings_header") {
                Spacer(modifier = Modifier.height(4.dp))
                Text(
                    text = "Warnings (${signing.warnings.size})",
                    style = MaterialTheme.typography.titleMedium,
                    color = MaterialTheme.colorScheme.onSurface,
                    modifier = Modifier.semantics { heading() }
                )
            }
            itemsIndexed(
                items = signing.warnings,
                key = { index, warning -> "warn|$index|$warning" }
            ) { _, warning ->
                SigningNoteCard(text = warning)
            }
        }

        if (signing.errors.isNotEmpty()) {
            item(key = "errors_header") {
                Spacer(modifier = Modifier.height(4.dp))
                Text(
                    text = "Errors (${signing.errors.size})",
                    style = MaterialTheme.typography.titleMedium,
                    color = MaterialTheme.colorScheme.onSurface,
                    modifier = Modifier.semantics { heading() }
                )
            }
            itemsIndexed(
                items = signing.errors,
                key = { index, error -> "err|$index|$error" }
            ) { _, error ->
                SigningNoteCard(text = error)
            }
        }
    }
}

private fun schemeStatusLabel(status: SignatureSchemeStatus): String = when (status) {
    SignatureSchemeStatus.PRESENT -> "Present"
    SignatureSchemeStatus.NOT_PRESENT -> "Not present"
    SignatureSchemeStatus.NOT_CHECKED -> "Not checked"
}

@Composable
private fun SigningStatusRow(
    label: String,
    value: String
) {
    Row(
        modifier = Modifier.fillMaxWidth(),
        horizontalArrangement = Arrangement.SpaceBetween,
        verticalAlignment = Alignment.CenterVertically
    ) {
        Text(
            text = label,
            style = MaterialTheme.typography.bodyMedium,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
            modifier = Modifier.weight(1f)
        )
        Text(
            text = value,
            style = MaterialTheme.typography.bodyMedium,
            color = MaterialTheme.colorScheme.onSurface
        )
    }
}

@Composable
private fun CertificateCard(
    index: Int,
    cert: ReportCertificateSnapshot
) {
    val context = LocalContext.current
    var copiedLabel by remember(cert.sha256Fingerprint) { mutableStateOf<String?>(null) }

    Surface(
        shape = MaterialTheme.shapes.medium,
        color = MaterialTheme.colorScheme.surfaceContainerLow,
        modifier = Modifier.fillMaxWidth()
    ) {
        Column(
            modifier = Modifier.padding(16.dp),
            verticalArrangement = Arrangement.spacedBy(10.dp)
        ) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically
            ) {
                Text(
                    text = "Signer #${index + 1}",
                    style = MaterialTheme.typography.titleSmall,
                    color = MaterialTheme.colorScheme.onSurface
                )
                if (cert.isDebugCertificate) {
                    val infoColors = SeparTheme.severityColors.info
                    Surface(
                        shape = SeparShapes.small,
                        color = infoColors.container,
                        contentColor = infoColors.onContainer
                    ) {
                        Text(
                            text = "Debug certificate",
                            style = MaterialTheme.typography.labelMedium,
                            modifier = Modifier.padding(horizontal = 8.dp, vertical = 4.dp)
                        )
                    }
                }
            }

            CertTextBlock(label = "Subject", value = cert.subject, ltr = true)
            CertTextBlock(label = "Issuer", value = cert.issuer, ltr = true)
            CertTextBlock(
                label = "Validity window",
                value = "${cert.validFrom} to ${cert.validTo}",
                ltr = false
            )
            CertTextBlock(label = "Signature algorithm", value = cert.signatureAlgorithm, ltr = true)

            HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)

            FingerprintCopyBlock(
                label = "SHA-256 fingerprint",
                value = cert.sha256Fingerprint,
                copied = copiedLabel == "SHA-256",
                onCopy = {
                    val clipboard = context.getSystemService(ClipboardManager::class.java)
                    clipboard?.setPrimaryClip(ClipData.newPlainText("SHA-256 fingerprint", cert.sha256Fingerprint))
                    copiedLabel = "SHA-256"
                }
            )
            FingerprintCopyBlock(
                label = "SHA-1 fingerprint",
                value = cert.sha1Fingerprint,
                copied = copiedLabel == "SHA-1",
                onCopy = {
                    val clipboard = context.getSystemService(ClipboardManager::class.java)
                    clipboard?.setPrimaryClip(ClipData.newPlainText("SHA-1 fingerprint", cert.sha1Fingerprint))
                    copiedLabel = "SHA-1"
                }
            )
        }
    }
}

@Composable
private fun CertTextBlock(
    label: String,
    value: String,
    ltr: Boolean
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
                style = MaterialTheme.typography.bodyMedium.let { base ->
                    if (ltr) base.copy(textDirection = TextDirection.Ltr) else base
                },
                color = MaterialTheme.colorScheme.onSurface
            )
        }
    }
}

@Composable
private fun FingerprintCopyBlock(
    label: String,
    value: String,
    copied: Boolean,
    onCopy: () -> Unit
) {
    Column(modifier = Modifier.fillMaxWidth()) {
        Row(
            modifier = Modifier.fillMaxWidth(),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.SpaceBetween
        ) {
            Text(
                text = if (copied) "$label (Copied)" else label,
                style = MaterialTheme.typography.labelMedium,
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )
            IconButton(
                onClick = onCopy,
                modifier = Modifier.size(36.dp)
            ) {
                Icon(
                    painter = painterResource(
                        if (copied) R.drawable.ic_check_24 else R.drawable.ic_copy_24
                    ),
                    contentDescription = "Copy $label",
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
                    text = value,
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

@Composable
private fun SigningNoteCard(text: String) {
    Surface(
        shape = MaterialTheme.shapes.small,
        color = MaterialTheme.colorScheme.surfaceContainerLow,
        modifier = Modifier.fillMaxWidth()
    ) {
        Text(
            text = text,
            style = MaterialTheme.typography.bodyMedium,
            color = MaterialTheme.colorScheme.onSurface,
            modifier = Modifier.padding(12.dp)
        )
    }
}
