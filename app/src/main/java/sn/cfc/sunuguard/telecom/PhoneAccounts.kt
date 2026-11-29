package sn.cfc.sunuguard.telecom

import android.Manifest
import android.annotation.SuppressLint
import android.app.role.RoleManager
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.net.Uri
import android.os.Build
import android.os.Bundle
import android.provider.CallLog
import android.telecom.PhoneAccountHandle
import android.telecom.TelecomManager
import androidx.core.content.ContextCompat

/** Cartes SIM, appli Téléphone par défaut, passage d'appel, journal d'appels. */
object PhoneAccounts {

    data class Sim(val handle: PhoneAccountHandle, val label: String)

    val phonePermissions: Array<String>
        get() = arrayOf(
            Manifest.permission.CALL_PHONE,
            Manifest.permission.READ_CALL_LOG,
            Manifest.permission.READ_CONTACTS,
            Manifest.permission.READ_PHONE_STATE
        )

    fun hasPhonePermissions(ctx: Context) = phonePermissions.all {
        ContextCompat.checkSelfPermission(ctx, it) == PackageManager.PERMISSION_GRANTED
    }

    private fun granted(ctx: Context, p: String) =
        ContextCompat.checkSelfPermission(ctx, p) == PackageManager.PERMISSION_GRANTED

    @SuppressLint("MissingPermission")
    fun list(ctx: Context): List<Sim> {
        if (!granted(ctx, Manifest.permission.READ_PHONE_STATE)) return emptyList()
        val tm = ctx.getSystemService(TelecomManager::class.java) ?: return emptyList()
        return runCatching {
            tm.callCapablePhoneAccounts.mapIndexed { i, h ->
                val label = tm.getPhoneAccount(h)?.label?.toString()?.ifBlank { null } ?: "SIM ${i + 1}"
                Sim(h, label)
            }
        }.getOrDefault(emptyList())
    }

    fun isDefaultDialer(ctx: Context): Boolean =
        runCatching { ctx.getSystemService(TelecomManager::class.java)?.defaultDialerPackage == ctx.packageName }
            .getOrDefault(false)

    fun defaultDialerRequestIntent(ctx: Context): Intent? =
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            val rm = ctx.getSystemService(RoleManager::class.java)
            if (rm != null && rm.isRoleAvailable(RoleManager.ROLE_DIALER)) rm.createRequestRoleIntent(RoleManager.ROLE_DIALER) else null
        } else {
            Intent(TelecomManager.ACTION_CHANGE_DEFAULT_DIALER)
                .putExtra(TelecomManager.EXTRA_CHANGE_DEFAULT_DIALER_PACKAGE_NAME, ctx.packageName)
        }

    /** Passe un appel (codes USSD comme *144# compris). Retourne false si la permission manque. */
    @SuppressLint("MissingPermission")
    fun call(ctx: Context, number: String, sim: PhoneAccountHandle? = null): Boolean {
        if (!granted(ctx, Manifest.permission.CALL_PHONE)) return false
        val tm = ctx.getSystemService(TelecomManager::class.java) ?: return false
        val extras = Bundle()
        if (sim != null) extras.putParcelable(TelecomManager.EXTRA_PHONE_ACCOUNT_HANDLE, sim)
        return runCatching { tm.placeCall(Uri.fromParts("tel", number, null), extras); true }.getOrDefault(false)
    }

    // ------------------------------------------------------------ journal d'appels
    data class LogEntry(val number: String, val name: String?, val type: Int, val date: Long, val duration: Long)

    fun recentCalls(ctx: Context, limit: Int = 150): List<LogEntry> {
        if (!granted(ctx, Manifest.permission.READ_CALL_LOG)) return emptyList()
        return runCatching {
            ctx.contentResolver.query(
                CallLog.Calls.CONTENT_URI,
                arrayOf(CallLog.Calls.NUMBER, CallLog.Calls.CACHED_NAME, CallLog.Calls.TYPE, CallLog.Calls.DATE, CallLog.Calls.DURATION),
                null, null, "${CallLog.Calls.DATE} DESC"
            )?.use { c ->
                val out = mutableListOf<LogEntry>()
                while (c.moveToNext() && out.size < limit) {
                    out += LogEntry(c.getString(0) ?: "", c.getString(1), c.getInt(2), c.getLong(3), c.getLong(4))
                }
                out
            } ?: emptyList()
        }.getOrDefault(emptyList())
    }

    fun typeLabel(type: Int): String = when (type) {
        CallLog.Calls.INCOMING_TYPE -> "Reçu"
        CallLog.Calls.OUTGOING_TYPE -> "Émis"
        CallLog.Calls.MISSED_TYPE -> "Manqué"
        CallLog.Calls.REJECTED_TYPE -> "Refusé"
        CallLog.Calls.BLOCKED_TYPE -> "Bloqué"
        CallLog.Calls.VOICEMAIL_TYPE -> "Messagerie"
        else -> "Appel"
    }
}
