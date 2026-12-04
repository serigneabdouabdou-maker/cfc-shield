package sn.cfc.sunuguard.telecom

import android.Manifest
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.net.Uri
import android.provider.CallLog
import android.provider.ContactsContract
import androidx.core.content.ContextCompat
import com.google.i18n.phonenumbers.PhoneNumberUtil
import sn.cfc.sunuguard.data.ScamDatabase
import java.net.URLEncoder
import java.util.Locale

/**
 * Fiche d'identité d'un numéro, calculée localement et instantanément (pendant la sonnerie) :
 * pays, opérateur, type de ligne, contact, historique, réputation (base d'arnaques + liste noire).
 * Moteur : libphonenumber (Google, Apache 2.0) + règles CFC.
 */
data class CallerIntel(
    val raw: String,
    val display: String,
    val e164: String?,
    val country: String?,
    val regionCode: String?,
    val operator: String?,
    val lineType: String?,
    val contactName: String?,
    val pastCalls: Int,
    val international: Boolean,
    val hidden: Boolean,
    val risk: Risk,
    val reasons: List<String>
) {
    enum class Risk { SAFE, UNKNOWN, WARN, DANGER }

    val title: String get() = contactName ?: display
    val summary: String
        get() = listOfNotNull(country, operator, lineType).joinToString(" · ").ifEmpty { "Origine inconnue" }

    fun webSearchIntent(): Intent {
        val q = URLEncoder.encode("\"$display\" OR \"${raw.filter { it.isDigit() }}\" arnaque", "UTF-8")
        return Intent(Intent.ACTION_VIEW, Uri.parse("https://www.google.com/search?q=$q"))
    }
}

object CallerIntelEngine {

    private val util by lazy { PhoneNumberUtil.getInstance() }

    /** Préfixes mobiles et fixes du Sénégal (numérotation à 9 chiffres). */
    private fun senegalOperator(national: String): String? = when {
        national.startsWith("77") || national.startsWith("78") -> "Orange"
        national.startsWith("76") -> "Yas (ex-Free)"
        national.startsWith("70") -> "Expresso"
        national.startsWith("75") -> "Promobile"
        national.startsWith("33") -> "Fixe Sonatel"
        else -> null
    }

    fun lookup(ctx: Context, raw: String?, presentationHidden: Boolean = false, light: Boolean = false): CallerIntel {
        ScamDatabase.ensureLoaded(ctx)
        val number = raw?.trim().orEmpty()
        if (number.isEmpty() || presentationHidden) {
            return CallerIntel(number, "Numéro masqué", null, null, null, null, null, null, 0,
                international = false, hidden = true, risk = CallerIntel.Risk.WARN,
                reasons = listOf("L'appelant cache son numéro"))
        }

        var e164: String? = null
        var region: String? = null
        var country: String? = null
        var operator: String? = null
        var lineType: String? = null
        var valid = true
        var premium = false
        var voip = false
        var display = number

        runCatching {
            val p = util.parse(number, "SN")
            valid = util.isValidNumber(p)
            e164 = util.format(p, PhoneNumberUtil.PhoneNumberFormat.E164)
            display = util.format(p, PhoneNumberUtil.PhoneNumberFormat.INTERNATIONAL)
            region = util.getRegionCodeForNumber(p)
            region?.let { country = Locale("", it).getDisplayCountry(Locale.FRENCH).ifBlank { null } }
            val national = util.getNationalSignificantNumber(p)
            if (region == "SN") operator = senegalOperator(national)
            val t = util.getNumberType(p)
            premium = t == PhoneNumberUtil.PhoneNumberType.PREMIUM_RATE
            voip = t == PhoneNumberUtil.PhoneNumberType.VOIP
            lineType = when (t) {
                PhoneNumberUtil.PhoneNumberType.MOBILE -> "Mobile"
                PhoneNumberUtil.PhoneNumberType.FIXED_LINE -> "Fixe"
                PhoneNumberUtil.PhoneNumberType.FIXED_LINE_OR_MOBILE -> "Fixe ou mobile"
                PhoneNumberUtil.PhoneNumberType.VOIP -> "Ligne Internet (VoIP)"
                PhoneNumberUtil.PhoneNumberType.TOLL_FREE -> "Numéro gratuit"
                PhoneNumberUtil.PhoneNumberType.PREMIUM_RATE -> "Numéro surtaxé"
                PhoneNumberUtil.PhoneNumberType.SHARED_COST -> "Coût partagé"
                else -> null
            }
        }.onFailure { valid = false }

        val international = region != null && region != "SN"
        val contact = if (light) null else contactName(ctx, number)
        val past = if (light) 0 else pastCalls(ctx, number)
        val reasons = mutableListOf<String>()
        var score = 0

        val community = sn.cfc.sunuguard.data.CommunityThreats.phone(ctx, number)
        if (community?.confirmed == true) { score += 10; reasons += "Arnaque confirmée par CFC (${community.reporters} signalement(s))" }
        else if (ScamDatabase.isScamNumber(number)) { score += 10; reasons += "Numéro signalé comme arnaque" }
        if (community != null && !community.confirmed) { score += 6; reasons += "Signalé par ${community.reporters} membre(s) de la communauté CFC" }
        if (!valid && number.filter { it.isDigit() }.length >= 6) { score += 3; reasons += "Numéro invalide : possible usurpation" }
        if (premium) { score += 6; reasons += "Numéro surtaxé : rappeler coûte cher" }
        if (voip) { score += 2; reasons += "Ligne Internet, facile à falsifier" }
        if (international) { score += 2; reasons += "Appel depuis l'étranger (${country ?: region})" }

        val risk = when {
            score >= 6 -> CallerIntel.Risk.DANGER
            score >= 2 -> CallerIntel.Risk.WARN
            contact != null -> CallerIntel.Risk.SAFE
            past > 0 -> CallerIntel.Risk.SAFE
            else -> CallerIntel.Risk.UNKNOWN
        }
        if (contact != null) reasons += "Dans vos contacts"
        else if (past > 0) reasons += "Vous avez déjà échangé $past appel(s) avec ce numéro"
        else if (risk == CallerIntel.Risk.UNKNOWN) reasons += "Inconnu : ne donnez aucun code ni information personnelle"

        return CallerIntel(number, display, e164, country, region, operator, lineType, contact, past,
            international, false, risk, reasons)
    }

    private fun contactName(ctx: Context, number: String): String? {
        if (ContextCompat.checkSelfPermission(ctx, Manifest.permission.READ_CONTACTS) != PackageManager.PERMISSION_GRANTED) return null
        return runCatching {
            val uri = Uri.withAppendedPath(ContactsContract.PhoneLookup.CONTENT_FILTER_URI, Uri.encode(number))
            ctx.contentResolver.query(uri, arrayOf(ContactsContract.PhoneLookup.DISPLAY_NAME), null, null, null)?.use { c ->
                if (c.moveToFirst()) c.getString(0) else null
            }
        }.getOrNull()
    }

    private fun pastCalls(ctx: Context, number: String): Int {
        if (ContextCompat.checkSelfPermission(ctx, Manifest.permission.READ_CALL_LOG) != PackageManager.PERMISSION_GRANTED) return 0
        val tail = number.filter { it.isDigit() }.takeLast(9)
        if (tail.length < 6) return 0
        return runCatching {
            ctx.contentResolver.query(
                CallLog.Calls.CONTENT_URI, arrayOf(CallLog.Calls._ID),
                "${CallLog.Calls.NUMBER} LIKE ? AND ${CallLog.Calls.DURATION} > 0", arrayOf("%$tail"), null
            )?.use { it.count } ?: 0
        }.getOrDefault(0)
    }
}
