package io.github.arshxm.separ.core.model

/**
 * Single source of truth for tool version across Separ.
 * Loaded from generated resource 'separ-version.txt' produced from the Gradle version property.
 */
object SeparVersion {
    val CURRENT: String by lazy {
        SeparVersion::class.java.getResourceAsStream("/separ-version.txt")
            ?.bufferedReader()?.use { it.readText().trim() }
            ?: "0.1.0"
    }
}
