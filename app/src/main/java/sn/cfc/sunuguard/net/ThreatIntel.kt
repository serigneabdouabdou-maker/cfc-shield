package sn.cfc.sunuguard.net

import android.content.Context
import org.json.JSONObject
import sn.cfc.sunuguard.data.ScamDatabase
import java.net.HttpURLConnection
import java.net.URL
import kotlin.concurrent.thread

/**
 * Client de la base de menaces en ligne.
 *
 * Deux usages :
 *  - syncNow()  : télécharge les dernières menaces et les fusionne dans la base locale.
 *  - report()   : signale une menace observée (numéro, lien, appli, intrusion) au serveur.
 *
 * Architecture : les décisions synchrones (filtrage d'appel) s'appuient TOUJOURS sur la base
 * locale (rapide, hors ligne). Le réseau ne sert qu'à alimenter cette base et à signaler.
 * Toutes les opérations réseau tournent en arrière-plan et échouent silencieusement
 * (l'app reste fonctionnelle sans connexion).
 *
 * NOTE : BASE_URL est un espace réservé tant que le serveur n'existe pas. Mets ton
 * domaine quand le backend sera prêt. Sans backend, l'app fonctionne avec les menaces locales.
 */
object ThreatIntel {

    // À remplacer par l'URL de ton serveur quand il existera. Vide = mode hors-ligne.
    private const val BASE_URL = ""

    fun syncNow(context: Context) {
        if (BASE_URL.isBlank()) return
        thread(name = "threat-sync") {
            runCatching {
                val body = httpGet("$BASE_URL/v1/threats")
                if (body != null) ScamDatabase.mergeFromServer(context, body)
            }
        }
    }

    /** Signale une menace. Type : "number" | "link" | "apk" | "intrusion". */
    fun report(context: Context, type: String, value: String, note: String = "") {
        if (BASE_URL.isBlank()) return
        thread(name = "threat-report") {
            runCatching {
                val payload = JSONObject()
                    .put("type", type)
                    .put("value", value)
                    .put("note", note)
                    .put("ts", System.currentTimeMillis())
                httpPost("$BASE_URL/v1/report", payload.toString())
            }
        }
    }

    private fun httpGet(url: String): String? {
        val conn = (URL(url).openConnection() as HttpURLConnection).apply {
            requestMethod = "GET"
            connectTimeout = 8000
            readTimeout = 8000
        }
        return try {
            if (conn.responseCode == 200) conn.inputStream.bufferedReader().use { it.readText() } else null
        } finally {
            conn.disconnect()
        }
    }

    private fun httpPost(url: String, json: String) {
        val conn = (URL(url).openConnection() as HttpURLConnection).apply {
            requestMethod = "POST"
            connectTimeout = 8000
            readTimeout = 8000
            doOutput = true
            setRequestProperty("Content-Type", "application/json")
        }
        try {
            conn.outputStream.use { it.write(json.toByteArray()) }
            conn.responseCode // déclenche l'envoi
        } finally {
            conn.disconnect()
        }
    }
}
