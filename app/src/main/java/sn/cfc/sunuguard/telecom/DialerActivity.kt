package sn.cfc.sunuguard.telecom

import android.app.Activity
import android.content.Intent
import android.os.Bundle
import sn.cfc.sunuguard.MainActivity

/**
 * Point d'entrée « Composer un numéro » (ACTION_DIAL / liens tel:) exigé par Android
 * pour être l'appli Téléphone par défaut. Ouvre l'onglet Téléphone avec le numéro prérempli.
 */
class DialerActivity : Activity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val number = intent?.data?.schemeSpecificPart
        startActivity(
            Intent(this, MainActivity::class.java)
                .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_SINGLE_TOP or Intent.FLAG_ACTIVITY_CLEAR_TOP)
                .putExtra(MainActivity.EXTRA_DIAL, number ?: "")
        )
        finish()
    }
}
