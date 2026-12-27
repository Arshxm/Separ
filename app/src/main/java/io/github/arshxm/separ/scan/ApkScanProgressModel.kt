package io.github.arshxm.separ.scan

import io.github.arshxm.separ.core.pipeline.ScanStage

/**
 * Execution state of an individual stage row in the APK scan progress checklist.
 */
enum class ApkScanStageState {
    WAITING,
    RUNNING,
    DONE,
    SKIPPED
}

/**
 * Immutable UI row model for an ordered stage in [ApkScanProgressModel].
 */
data class ApkScanStageItem(
    val stage: ScanStage,
    val label: String,
    val state: ApkScanStageState
)

/**
 * Pure-Kotlin state mapper translating :core [ScanStage] callbacks into an ordered stage checklist.
 */
object ApkScanProgressModel {

    private val orderedDefinitions: List<Pair<ScanStage, String>> = listOf(
        ScanStage.EXTRACT to "Reading archive",
        ScanStage.MANIFEST to "Reading manifest",
        ScanStage.SIGNING to "Inspecting signing",
        ScanStage.RULES to "Checking manifest rules",
        ScanStage.YARA to "Running YARA rules"
    )

    fun buildChecklist(
        activeStage: ScanStage?,
        isCompleted: Boolean = false,
        yaraEnabled: Boolean = false
    ): List<ApkScanStageItem> {
        if (isCompleted) {
            return orderedDefinitions.map { (stage, label) ->
                val state = if (stage == ScanStage.YARA && !yaraEnabled) {
                    ApkScanStageState.SKIPPED
                } else {
                    ApkScanStageState.DONE
                }
                ApkScanStageItem(stage = stage, label = label, state = state)
            }
        }

        val activeIndex = activeStage?.let { target ->
            orderedDefinitions.indexOfFirst { it.first == target }
        } ?: -1

        return orderedDefinitions.mapIndexed { index, (stage, label) ->
            val state = when {
                stage == ScanStage.YARA && !yaraEnabled -> ApkScanStageState.SKIPPED
                activeIndex < 0 -> ApkScanStageState.WAITING
                index < activeIndex -> ApkScanStageState.DONE
                index == activeIndex -> ApkScanStageState.RUNNING
                else -> ApkScanStageState.WAITING
            }
            ApkScanStageItem(stage = stage, label = label, state = state)
        }
    }

    /**
     * Returns determinate progress in [0f, 1f] once pipeline stages begin, or null while preparing.
     */
    fun progressFraction(
        checklist: List<ApkScanStageItem>,
        isPreparing: Boolean = false
    ): Float? {
        if (isPreparing) return null
        val executable = checklist.filter { it.state != ApkScanStageState.SKIPPED }
        if (executable.isEmpty()) return null
        val hasStarted = executable.any {
            it.state == ApkScanStageState.RUNNING || it.state == ApkScanStageState.DONE
        }
        if (!hasStarted) return null
        val doneCount = executable.count { it.state == ApkScanStageState.DONE }
        return doneCount.toFloat() / executable.size.toFloat()
    }
}
