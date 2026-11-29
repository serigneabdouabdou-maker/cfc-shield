package sn.cfc.sunuguard.service

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import sn.cfc.sunuguard.Protection
import sn.cfc.sunuguard.data.Prefs

/** Relance la protection après redémarrage du téléphone ou mise à jour de CFC-Shield. */
class BootReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent) {
        when (intent.action) {
            Intent.ACTION_BOOT_COMPLETED, Intent.ACTION_MY_PACKAGE_REPLACED -> {
                Protection.startRealtime(context)
                if (Prefs.firewallWanted(context) && Protection.vpnPrepareIntent(context) == null) {
                    Protection.startFirewall(context)
                }
            }
        }
    }
}
