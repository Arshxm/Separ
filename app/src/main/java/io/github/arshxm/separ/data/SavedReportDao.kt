package io.github.arshxm.separ.data

import androidx.room.Dao
import androidx.room.Insert
import androidx.room.OnConflictStrategy
import androidx.room.Query
import kotlinx.coroutines.flow.Flow

@Dao
interface SavedReportDao {
    @Query("SELECT * FROM saved_reports ORDER BY createdAtEpochMs DESC")
    fun observeAllOrderedByNewest(): Flow<List<SavedReportEntity>>

    @Query("SELECT * FROM saved_reports WHERE id = :id LIMIT 1")
    suspend fun getById(id: String): SavedReportEntity?

    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun insert(entity: SavedReportEntity)

    @Query("DELETE FROM saved_reports WHERE id = :id")
    suspend fun deleteById(id: String)
}
