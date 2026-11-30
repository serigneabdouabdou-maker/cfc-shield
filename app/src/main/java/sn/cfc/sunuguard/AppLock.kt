package sn.cfc.sunuguard

import android.content.Context
import android.widget.Toast
import androidx.biometric.BiometricManager
import androidx.biometric.BiometricManager.Authenticators.BIOMETRIC_WEAK
import androidx.biometric.BiometricManager.Authenticators.DEVICE_CREDENTIAL
import androidx.biometric.BiometricPrompt
import androidx.compose.runtime.staticCompositionLocalOf
import androidx.core.content.ContextCompat
import androidx.fragment.app.FragmentActivity
import sn.cfc.sunuguard.data.Prefs

/**
 * Verrouillage de CFC-Shield : empreinte, visage ou code du téléphone.
 * Protège l'ouverture de l'appli et les actions sensibles (couper le pare-feu, effacer le journal,
 * faire confiance à une appli), pour qu'un malware ou un voleur ne puisse pas désarmer la protection.
 */
object AppLock {

    private const val AUTH = BIOMETRIC_WEAK or DEVICE_CREDENTIAL

    fun available(ctx: Context): Boolean =
        BiometricManager.from(ctx).canAuthenticate(AUTH) == BiometricManager.BIOMETRIC_SUCCESS

    fun authenticate(activity: FragmentActivity, reason: String, onSuccess: () -> Unit, onFail: () -> Unit = {}) {
        if (!available(activity)) {
            Toast.makeText(activity, "Aucun verrouillage d'écran sur ce téléphone : configurez un code dans les réglages.",
                Toast.LENGTH_LONG).show()
            onFail()
            return
        }
        val prompt = BiometricPrompt(activity, ContextCompat.getMainExecutor(activity),
            object : BiometricPrompt.AuthenticationCallback() {
                override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) = onSuccess()
                override fun onAuthenticationError(errorCode: Int, errString: CharSequence) = onFail()
            })
        val info = BiometricPrompt.PromptInfo.Builder()
            .setTitle("CFC-Shield verrouillé")
            .setSubtitle(reason)
            .setAllowedAuthenticators(AUTH)
            .build()
        runCatching { prompt.authenticate(info) }.onFailure { onFail() }
    }
}

/** Demande l'empreinte/le code avant une action sensible (si le verrouillage est activé). */
fun interface SensitiveGuard {
    fun require(reason: String, action: () -> Unit)
}

val LocalSensitiveGuard = staticCompositionLocalOf { SensitiveGuard { _, action -> action() } }

fun guardFor(activity: FragmentActivity) = SensitiveGuard { reason, action ->
    if (!Prefs.appLock(activity)) action() else AppLock.authenticate(activity, reason, action)
}
