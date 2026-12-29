package io.github.arshxm.separ.ui.theme

import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.Shapes
import androidx.compose.ui.unit.dp

/**
 * Shape scale per DESIGN.md section 6.4 (varied by component role).
 */
val SeparShapes = Shapes(
    extraSmall = RoundedCornerShape(4.dp),
    small = RoundedCornerShape(8.dp),     // chips and evidence blocks
    medium = RoundedCornerShape(12.dp),   // list-item containers and cards
    large = RoundedCornerShape(16.dp),
    extraLarge = RoundedCornerShape(28.dp) // bottom sheets and dialogs
)

val SeparEvidenceBlockShape = RoundedCornerShape(8.dp)
val SeparBottomSheetShape = RoundedCornerShape(topStart = 28.dp, topEnd = 28.dp)

// Reviewer recommendation (not a decision): Material 3 Expressive container shapes (Stitch v2-r2)
val SeparExpressiveActionShape = RoundedCornerShape(24.dp)
val SeparGroupedContainerShape = RoundedCornerShape(20.dp)
val SeparFindingCardShape = RoundedCornerShape(16.dp)
val SeparMonogramShape = RoundedCornerShape(12.dp)
