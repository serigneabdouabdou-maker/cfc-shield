package sn.cfc.sunuguard.shield

import java.io.ByteArrayOutputStream
import java.io.InputStream
import java.net.HttpURLConnection
import java.net.InetAddress
import java.net.URL
import java.security.cert.X509Certificate
import javax.net.ssl.HttpsURLConnection

/** Une étape de la chaîne de redirections. */
data class Hop(val url: String, val code: Int)

data class CertInfo(val issuer: String?, val ageDays: Long, val daysLeft: Long)

/** Rapport de l'analyse approfondie (lecture sûre, sans ouvrir le lien). */
data class DeepReport(
    val startUrl: String,
    val hops: List<Hop>,
    val finalUrl: String?,
    val finalHost: String?,
    val cert: CertInfo?,
    val page: PageReport?,
    val level: LinkVerdict.Level,
    val reasons: List<String>,
    val notes: List<String>,
    val error: String?
)

/**
 * « Lecture sûre » d'un lien : l'appli télécharge la page comme un simple texte, SANS l'afficher, SANS exécuter de
 * JavaScript, SANS cookie, SANS rien enregistrer. Elle suit les redirections à la main (8 au plus), refuse tout ce qui
 * vise le réseau local ou un schéma dangereux, ne lit jamais un fichier proposé en téléchargement et s'arrête à 1 Mo.
 * À appeler hors du fil principal. Le site visité voit l'adresse réseau du téléphone : à lancer à la demande seulement.
 */
object DeepLinkScan {
    private const val UA = "Mozilla/5.0 (Linux; Android 13; Pixel 7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Mobile Safari/537.36"
    private const val MAX_BODY = 1_000_000
    private const val TIMEOUT_CONNECT = 6_000
    private const val TIMEOUT_READ = 8_000

    fun scan(rawUrl: String): DeepReport {
        val first = LinkAnalyzer.analyzeUrl(rawUrl.trim())          // avis rapide sur l'adresse elle-même (peut être nul)
        val firstReasons: List<String> = first?.reasons ?: emptyList()
        val firstScore: Int = first?.score ?: 0
        val firstLevel = first?.level ?: LinkVerdict.Level.SAFE
        val start = normalizeStart(rawUrl)
        val hops = mutableListOf<Hop>()
        val notes = mutableListOf<String>()
        val extra = mutableListOf<Pair<Int, String>>()
        var cert: CertInfo? = null
        var page: PageReport? = null
        var finalUrl: String? = null
        var error: String? = null

        if (start == null) return DeepReport(rawUrl, hops, null, null, null, null, firstLevel, firstReasons,
            listOf("Adresse non valide : seules les adresses http et https sont lues."), "adresse invalide")

        var cur: String = start
        var triedUpgrade = false
        loop@ for (i in 0..RedirectPolicy.MAX_HOPS) {
            if (!RedirectPolicy.isAllowedUrl(cur)) { notes += "Redirection refusée (adresse non autorisée)."; extra += 3 to "le lien redirige vers une adresse dangereuse ou non web"; break }
            val host = URL(cur).host
            if (RedirectPolicy.isPrivateHostName(host)) { notes += "Redirection vers le réseau local bloquée."; extra += 4 to "le lien tente d'atteindre un appareil de votre réseau local"; break }
            val addrs = runCatching { InetAddress.getAllByName(host) }.getOrNull()
            if (addrs == null) { error = "domaine introuvable"; notes += "Le nom de domaine $host n'existe pas ou ne répond pas."; break }
            if (addrs.any { RedirectPolicy.isPrivateIp(it.address) }) { notes += "Le domaine $host pointe vers une adresse privée : bloqué."; extra += 4 to "le domaine pointe vers votre réseau local"; break }
            if (i == RedirectPolicy.MAX_HOPS) { notes += "Trop de redirections (plus de ${RedirectPolicy.MAX_HOPS})."; extra += 2 to "chaîne de redirections anormalement longue"; break }

            var conn: HttpURLConnection? = null
            try {
                conn = (URL(cur).openConnection() as HttpURLConnection).apply {
                    instanceFollowRedirects = false
                    connectTimeout = TIMEOUT_CONNECT; readTimeout = TIMEOUT_READ
                    useCaches = false; requestMethod = "GET"
                    setRequestProperty("User-Agent", UA)
                    setRequestProperty("Accept", "text/html,application/xhtml+xml;q=0.9,*/*;q=0.5")
                    setRequestProperty("Accept-Language", "fr-SN,fr;q=0.9")
                    setRequestProperty("DNT", "1")
                }
                val code = conn.responseCode
                hops += Hop(cur, code)
                val loc = conn.getHeaderField("Location")
                if (code in 300..399 && loc != null) {
                    cur = RedirectPolicy.resolve(cur, loc) ?: run {
                        notes += "Redirection vers une adresse refusée : ${loc.take(80)}"; extra += 3 to "le lien redirige vers une adresse dangereuse ou non web"; null
                    } ?: break@loop
                    continue
                }
                finalUrl = cur
                if (conn is HttpsURLConnection) cert = certOf(conn)
                else extra += 1 to "le site n'est pas chiffré (http)"

                val type = conn.contentType?.lowercase().orEmpty()
                val disp = conn.getHeaderField("Content-Disposition")?.lowercase().orEmpty()
                val isFile = type.contains("android.package-archive") || type.contains("octet-stream") ||
                    disp.contains("attachment") || Regex("""(?i)\.apk(?:[?#]|$)""").containsMatchIn(cur)
                if (isFile) {
                    notes += "Le lien déclenche le téléchargement d'un fichier : il n'a PAS été lu ni enregistré."
                    extra += (if (type.contains("android") || cur.contains(".apk", true)) 6 else 3) to "le lien télécharge directement un fichier (application) sans afficher de page"
                } else if (type.isEmpty() || type.startsWith("text/html") || type.contains("xhtml")) {
                    val stream = if (code >= 400) conn.errorStream else conn.inputStream
                    val html = stream?.let { readLimited(it, MAX_BODY) }.orEmpty()
                    page = PageInspector.inspect(cur, html, LinkAnalyzer::isOfficial)
                } else notes += "Contenu de type « ${type.substringBefore(';')} » : non lu."
                break@loop
            } catch (e: javax.net.ssl.SSLException) {
                error = "certificat invalide"; extra += 4 to "le certificat de sécurité du site est invalide ou falsifié"; break@loop
            } catch (e: java.net.SocketTimeoutException) {
                error = "délai dépassé"; notes += "Le site ne répond pas à temps."; break@loop
            } catch (e: java.io.IOException) {
                val clear = e.message?.contains("Cleartext", true) == true && !triedUpgrade && cur.startsWith("http://")
                if (clear) {                       // Android refuse le http : on essaie la même adresse en https
                    triedUpgrade = true; extra += 1 to "le site n'est pas chiffré (http)"
                    cur = "https://" + cur.removePrefix("http://"); continue@loop
                }
                error = "connexion impossible"; notes += "Connexion impossible : ${e.message?.take(80) ?: "erreur réseau"}"; break@loop
            } finally { runCatching { conn?.disconnect() } }
        }

        // ---- verdict : avis sur l'adresse + ce qu'on a vu dans la page
        val reasons = firstReasons.toMutableList()
        var score = firstScore
        extra.forEach { (p, t) -> score += p; reasons += t }
        page?.findings?.forEach { f -> if (f.points > 0) { score += f.points; reasons += f.text } else notes += f.text }
        cert?.let { c -> if (c.ageDays in 0..13) { score += 2; reasons += "certificat de sécurité créé il y a ${c.ageDays} jour(s) seulement" } }
        val finalHost = finalUrl?.let { runCatching { URL(it).host.lowercase().removePrefix("www.") }.getOrNull() }
        if (finalHost != null && hops.size > 1) {
            val origin = runCatching { URL(start).host.lowercase().removePrefix("www.") }.getOrNull()
            if (origin != null && origin != finalHost) reasons += "le lien mène en réalité vers $finalHost"
        }
        val level = when {
            score >= 8 -> LinkVerdict.Level.DANGER
            score >= 3 -> LinkVerdict.Level.WARN
            else -> LinkVerdict.Level.SAFE
        }
        return DeepReport(rawUrl, hops, finalUrl, finalHost, cert, page, level, reasons.distinct(), notes.distinct(), error)
    }

    private fun normalizeStart(raw: String): String? {
        val t = raw.trim()
        val url = if (t.startsWith("http://", true) || t.startsWith("https://", true)) t else if (t.contains("://")) return null else "https://$t"
        return url.takeIf { RedirectPolicy.isAllowedUrl(it) }
    }

    private fun certOf(c: HttpsURLConnection): CertInfo? = runCatching {
        val x = c.serverCertificates.firstOrNull() as? X509Certificate ?: return null
        val day = 86_400_000L
        val now = System.currentTimeMillis()
        CertInfo(x.issuerX500Principal.name.substringAfter("O=", x.issuerX500Principal.name).substringBefore(',').take(60),
            (now - x.notBefore.time) / day, (x.notAfter.time - now) / day)
    }.getOrNull()

    /** Lit au plus [max] octets : une page géante ne peut ni saturer la mémoire ni durer indéfiniment. */
    private fun readLimited(s: InputStream, max: Int): String {
        val out = ByteArrayOutputStream()
        val buf = ByteArray(8192)
        s.use { while (out.size() < max) { val n = it.read(buf, 0, minOf(buf.size, max - out.size())); if (n <= 0) break; out.write(buf, 0, n) } }
        return out.toString("UTF-8")
    }
}
