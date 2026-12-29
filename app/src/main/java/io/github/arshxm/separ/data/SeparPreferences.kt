package io.github.arshxm.separ.data

import android.content.Context
import android.content.SharedPreferences

/**
 * SharedPreferences-backed store for user preferences that persist across app restarts.
 */
class SeparPreferences(private val prefs: SharedPreferences) {
    constructor(context: Context) : this(
        context.applicationContext.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
    )

    var expandTechnicalDetailsByDefault: Boolean
        get() = prefs.getBoolean(KEY_EXPAND_TECHNICAL_DETAILS_BY_DEFAULT, true)
        set(value) {
            prefs.edit()
                .putBoolean(KEY_EXPAND_TECHNICAL_DETAILS_BY_DEFAULT, value)
                .apply()
        }

    companion object {
        const val PREFS_NAME = "separ_settings"
        const val KEY_EXPAND_TECHNICAL_DETAILS_BY_DEFAULT = "expand_technical_details_by_default"
    }
}
