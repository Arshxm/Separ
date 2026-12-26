package io.github.arshxm.separ

import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import io.github.arshxm.separ.ui.SeparApp
import io.github.arshxm.separ.ui.theme.SeparTheme

class MainActivity : ComponentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        enableEdgeToEdge()
        setContent {
            SeparTheme {
                SeparApp()
            }
        }
    }
}
