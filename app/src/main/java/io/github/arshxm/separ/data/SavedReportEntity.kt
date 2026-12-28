package io.github.arshxm.separ.data

import androidx.room.Entity
import androidx.room.PrimaryKey

@Entity(tableName = "saved_reports")
data class SavedReportEntity(
    @PrimaryKey
    val id: String,
    val createdAtEpochMs: Long,
    val scanMode: String,
    val title: String,
    val subtitlePackageOrFile: String,
    val versionSummary: String?,
    val sha256: String?,
    val scopeNote: String,
    val maliciousCount: Int,
    val suspiciousCount: Int,
    val infoCount: Int,
    val totalFindings: Int,
    val findingsJson: String,
    val exportJson: String,
    val manifestSnapshotJson: String? = null,
    val signingSnapshotJson: String? = null
)
