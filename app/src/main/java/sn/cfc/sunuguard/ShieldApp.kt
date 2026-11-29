package sn.cfc.sunuguard

import android.app.Application
import sn.cfc.sunuguard.data.ScamDatabase
import sn.cfc.sunuguard.net.ThreatIntel

class ShieldApp : Application() {
    override fun onCreate() {
        super.onCreate()
        ScamDatabase.ensureLoaded(this)
        Notifier.createChannels(this)
        ThreatIntel.syncNow(this)
    }
}
