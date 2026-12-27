package io.github.arshxm.separ.data

import android.content.Context
import androidx.room.Database
import androidx.room.Room
import androidx.room.RoomDatabase

@Database(
    entities = [SavedReportEntity::class],
    version = 1,
    exportSchema = false
)
abstract class SeparDatabase : RoomDatabase() {
    abstract fun savedReportDao(): SavedReportDao

    companion object {
        @Volatile
        private var instance: SeparDatabase? = null

        fun getInstance(context: Context): SeparDatabase {
            return instance ?: synchronized(this) {
                instance ?: Room.databaseBuilder(
                    context.applicationContext,
                    SeparDatabase::class.java,
                    "separ-reports.db"
                ).build().also { instance = it }
            }
        }
    }
}
