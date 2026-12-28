package io.github.arshxm.separ.data

import android.content.Context
import androidx.room.Database
import androidx.room.Room
import androidx.room.RoomDatabase
import androidx.room.migration.Migration
import androidx.sqlite.db.SupportSQLiteDatabase

@Database(
    entities = [SavedReportEntity::class],
    version = 2,
    exportSchema = false
)
abstract class SeparDatabase : RoomDatabase() {
    abstract fun savedReportDao(): SavedReportDao

    companion object {
        val MIGRATION_1_2 = object : Migration(1, 2) {
            override fun migrate(db: SupportSQLiteDatabase) {
                db.execSQL("ALTER TABLE saved_reports ADD COLUMN manifestSnapshotJson TEXT")
                db.execSQL("ALTER TABLE saved_reports ADD COLUMN signingSnapshotJson TEXT")
            }
        }

        @Volatile
        private var instance: SeparDatabase? = null

        fun getInstance(context: Context): SeparDatabase {
            return instance ?: synchronized(this) {
                instance ?: Room.databaseBuilder(
                    context.applicationContext,
                    SeparDatabase::class.java,
                    "separ-reports.db"
                ).addMigrations(MIGRATION_1_2)
                    .build()
                    .also { instance = it }
            }
        }
    }
}
