package io.github.arshxm.separ.ui.report

import androidx.annotation.DrawableRes
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Shape
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.unit.dp
import io.github.arshxm.separ.R
import io.github.arshxm.separ.core.model.Confidence
import io.github.arshxm.separ.core.model.Severity
import io.github.arshxm.separ.core.model.Source
import io.github.arshxm.separ.ui.theme.SeparShapes
import io.github.arshxm.separ.ui.theme.SeparTheme
import io.github.arshxm.separ.ui.theme.SeverityRoleColors

internal data class SeverityUiSpec(
    val label: String,
    @param:DrawableRes val iconRes: Int,
    val roleColors: SeverityRoleColors
)

@Composable
internal fun severitySpec(severity: Severity): SeverityUiSpec {
    val colors = SeparTheme.severityColors
    return when (severity) {
        Severity.MALICIOUS -> SeverityUiSpec(
            label = "Malicious",
            iconRes = R.drawable.ic_error_24,
            roleColors = colors.malicious
        )
        Severity.SUSPICIOUS -> SeverityUiSpec(
            label = "Suspicious",
            iconRes = R.drawable.ic_warning_24,
            roleColors = colors.suspicious
        )
        Severity.INFO -> SeverityUiSpec(
            label = "Info",
            iconRes = R.drawable.ic_info_24,
            roleColors = colors.info
        )
    }
}

internal fun confidenceLabel(confidence: Confidence): String = when (confidence) {
    Confidence.HIGH -> "High"
    Confidence.MEDIUM -> "Medium"
    Confidence.LOW -> "Low"
}

internal fun sourceLabel(source: Source): String = when (source) {
    Source.YARA -> "YARA"
    Source.YAML -> "YAML"
    Source.HEURISTIC -> "Heuristic"
}

@Composable
internal fun SeverityBadge(
    severity: Severity,
    modifier: Modifier = Modifier,
    shape: Shape = SeparShapes.small
) {
    val spec = severitySpec(severity)
    Surface(
        shape = shape,
        color = spec.roleColors.container,
        contentColor = spec.roleColors.onContainer,
        modifier = modifier
    ) {
        Row(
            modifier = Modifier.padding(horizontal = 10.dp, vertical = 4.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(4.dp)
        ) {
            Icon(
                painter = painterResource(spec.iconRes),
                contentDescription = null,
                tint = spec.roleColors.color,
                modifier = Modifier.size(16.dp)
            )
            Text(
                text = spec.label,
                style = MaterialTheme.typography.labelMedium
            )
        }
    }
}
