package sn.cfc.sunuguard

import android.content.Intent
import android.net.Uri
import android.os.Build
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.safeDrawingPadding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Button
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import sn.cfc.sunuguard.shield.ApkVerdict
import sn.cfc.sunuguard.shield.ApkWatcher
import sn.cfc.sunuguard.shield.UriScan
import sn.cfc.sunuguard.ui.ApkVerdictCard
import sn.cfc.sunuguard.ui.ShieldIcons
import sn.cfc.sunuguard.ui.ShieldTheme

/**
 * « Ouvrir avec CFC-Shield » / « Partager vers CFC-Shield » sur un fichier APK :
 * analyse le fichier et affiche le verdict, sans rien installer.
 */
class ApkScanActivity : ComponentActivity() {

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val uri: Uri? = when (intent?.action) {
            Intent.ACTION_SEND -> streamUri(intent)
            else -> intent?.data
        }

        setContent {
            ShieldTheme {
                var verdict by remember { mutableStateOf<ApkVerdict?>(null) }
                LaunchedEffect(uri) {
                    if (uri != null) {
                        val v = withContext(Dispatchers.IO) { UriScan.analyze(this@ApkScanActivity, uri) }
                        ApkWatcher.report(this@ApkScanActivity, v, silentIfSafe = false)
                        verdict = v
                    }
                }
                Column(
                    Modifier.fillMaxSize().background(MaterialTheme.colorScheme.background).safeDrawingPadding()
                        .verticalScroll(rememberScrollState()).padding(20.dp)
                ) {
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Icon(ShieldIcons.ShieldCheck, null, tint = MaterialTheme.colorScheme.primary, modifier = Modifier.size(28.dp))
                        Spacer(Modifier.width(10.dp))
                        Text("Analyse du fichier", style = MaterialTheme.typography.titleLarge, color = MaterialTheme.colorScheme.onBackground)
                    }
                    Spacer(Modifier.height(16.dp))
                    val v = verdict
                    when {
                        uri == null -> Text("Aucun fichier reçu.", color = MaterialTheme.colorScheme.onSurfaceVariant)
                        v == null -> Row(verticalAlignment = Alignment.CenterVertically) {
                            CircularProgressIndicator(Modifier.size(22.dp), strokeWidth = 2.dp)
                            Spacer(Modifier.width(12.dp))
                            Text("CFC-Shield inspecte le fichier sans l'installer…", color = MaterialTheme.colorScheme.onSurface)
                        }
                        else -> ApkVerdictCard(v)
                    }
                    Spacer(Modifier.height(20.dp))
                    Button(onClick = { finish() }, modifier = Modifier.fillMaxWidth().heightIn(min = 52.dp)) { Text("Fermer") }
                }
            }
        }
    }

    @Suppress("DEPRECATION")
    private fun streamUri(i: Intent): Uri? =
        if (Build.VERSION.SDK_INT >= 33) i.getParcelableExtra(Intent.EXTRA_STREAM, Uri::class.java)
        else i.getParcelableExtra<Uri>(Intent.EXTRA_STREAM)
}
