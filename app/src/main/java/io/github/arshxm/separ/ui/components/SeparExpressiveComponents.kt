package io.github.arshxm.separ.ui.components

import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.Shape
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import io.github.arshxm.separ.core.model.Severity
import io.github.arshxm.separ.ui.report.severitySpec
import io.github.arshxm.separ.ui.theme.SeparMonogramShape
import io.github.arshxm.separ.ui.theme.SeparShapes
import io.github.arshxm.separ.ui.theme.SeparTheme

/**
 * Shared Material 3 Expressive components ported from Stitch v2-r2.
 * Reviewer recommendation (not a decision).
 */
@Composable
fun OfflineStatusPill(
    modifier: Modifier = Modifier
) {
    val containerColor = if (SeparTheme.isDark) {
        MaterialTheme.colorScheme.surfaceContainerHigh
    } else {
        MaterialTheme.colorScheme.surfaceContainer
    }
    val contentColor = if (SeparTheme.isDark) {
        MaterialTheme.colorScheme.onSurface
    } else {
        MaterialTheme.colorScheme.onSurfaceVariant
    }

    Surface(
        shape = CircleShape,
        color = containerColor,
        contentColor = contentColor,
        modifier = modifier
    ) {
        Row(
            modifier = Modifier.padding(horizontal = 12.dp, vertical = 6.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(6.dp)
        ) {
            Box(
                modifier = Modifier
                    .size(6.dp)
                    .clip(CircleShape)
                    .background(MaterialTheme.colorScheme.primary)
            )
            Text(
                text = "Offline",
                style = MaterialTheme.typography.labelMedium
            )
        }
    }
}

@Composable
fun MonogramAvatar(
    initial: String,
    containerColor: Color,
    contentColor: Color,
    size: Dp = 40.dp,
    modifier: Modifier = Modifier
) {
    Surface(
        shape = SeparMonogramShape,
        color = containerColor,
        contentColor = contentColor,
        modifier = modifier.size(size)
    ) {
        Box(contentAlignment = Alignment.Center) {
            Text(
                text = initial,
                style = if (size >= 44.dp) {
                    MaterialTheme.typography.titleLarge.copy(fontWeight = FontWeight.SemiBold)
                } else {
                    MaterialTheme.typography.titleMedium
                }
            )
        }
    }
}

@Composable
fun TonalBadgePill(
    text: String,
    containerColor: Color = MaterialTheme.colorScheme.surfaceContainerHigh,
    contentColor: Color = MaterialTheme.colorScheme.onSurface,
    shape: Shape = CircleShape,
    modifier: Modifier = Modifier
) {
    Surface(
        shape = shape,
        color = containerColor,
        contentColor = contentColor,
        modifier = modifier
    ) {
        Text(
            text = text,
            style = MaterialTheme.typography.labelMedium,
            modifier = Modifier.padding(horizontal = 10.dp, vertical = 4.dp)
        )
    }
}

@Composable
fun SeverityIconTile(
    severity: Severity,
    size: Dp = 40.dp,
    modifier: Modifier = Modifier
) {
    val spec = severitySpec(severity)
    Surface(
        shape = SeparMonogramShape,
        color = spec.roleColors.container,
        contentColor = spec.roleColors.color,
        modifier = modifier.size(size)
    ) {
        Box(contentAlignment = Alignment.Center) {
            Icon(
                painter = painterResource(spec.iconRes),
                contentDescription = spec.label,
                modifier = Modifier.size(20.dp)
            )
        }
    }
}

@Composable
fun SeverityCountPill(
    severity: Severity,
    count: Int,
    modifier: Modifier = Modifier
) {
    val spec = severitySpec(severity)
    Surface(
        shape = SeparShapes.small,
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
                modifier = Modifier.size(15.dp)
            )
            Text(
                text = "$count ${spec.label.lowercase()}",
                style = MaterialTheme.typography.labelMedium
            )
        }
    }
}
