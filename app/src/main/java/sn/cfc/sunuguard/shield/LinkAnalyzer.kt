package sn.cfc.sunuguard.shield

import sn.cfc.sunuguard.data.ScamDatabase
import sn.cfc.sunuguard.data.TrustPolicy

/** Verdict sur un lien reçu dans un message. */
data class LinkVerdict(
    val url: String,
    val host: String,
    val level: Level,
    val reasons: List<String>,
    val score: Int,
    /** Score sans l'avis du réseau CFC : seule cette part peut être renvoyée au serveur comme observation. */
    val localScore: Int = score
) {
    enum class Level { SAFE, WARN, DANGER }
}

/**
 * Analyse des liens contenus dans un texte (SMS, WhatsApp, Telegram…).
 * Tout est local : base de menaces + règles qui reconnaissent les liens piégés typiques
 * (imitation de Wave/Orange, sous-domaines jetables, extensions douteuses, liens raccourcis,
 * téléchargement direct d'application).
 */
object LinkAnalyzer {

    private val urlRegex = Regex(
        """(?i)((?:https?://|www\.)[^\s<>"'()]+|(?<![@\w.-])(?:[a-z0-9-]+\.)+(?:com|net|org|info|xyz|top|beer|click|icu|monster|cfd|sbs|shop|live|buzz|rest|lol|zip|mov|quest|cyou|bond|site|online|store|app|link|io|me|co|cc|tk|ml|ga|cf|gq|sn|ci|bf|cm|fr|ly|gl|gd|at|to|ru|cn|ws|su|id|us|pw|biz|club|fun|life|space|tech|website|pro|in|uk|de|ae|vip|win)(?![\w@-])(?:/[^\s<>"'()]*)?)"""
    )

    private val shorteners = setOf(
        "bit.ly", "tinyurl.com", "cutt.ly", "is.gd", "t.ly", "rb.gy", "shorturl.at", "s.id", "tiny.cc",
        "ow.ly", "rebrand.ly", "t.co", "goo.su", "clck.ru", "v.gd", "shorturl.asia", "u.to", "qr.ae"
    )

    private val suspiciousTlds = setOf(
        "xyz", "top", "beer", "click", "icu", "monster", "cfd", "sbs", "shop", "live", "buzz", "rest", "lol",
        "zip", "mov", "quest", "cyou", "bond", "tk", "ml", "ga", "cf", "gq", "site", "online", "store", "win", "vip"
    )

    /** Domaines officiels (et leurs sous-domaines) : jamais signalés comme imitation. Liste commune : TrustPolicy. */
    private val officialDomains = TrustPolicy.OFFICIAL_DOMAINS

    private val brandTokens = listOf(
        "wave", "orangemoney", "orange-money", "omoney", "freemoney", "free-money", "wizall", "yas-money",
        "senelec", "sonatel", "bceao", "ecobank", "cbao", "sgbs", "maxit", "orange", "freemoney"
    )

    private val lureWords = listOf(
        "mise à jour", "mise a jour", "update", "gagné", "gagne", "gagnant", "bonus", "cadeau", "gratuit",
        "remboursement", "bloqué", "bloque", "suspendu", "vérifier votre compte", "verifier votre compte",
        "cliquez", "clique", "vidéo", "video", "promo", "crédit offert", "credit offert"
    )

    fun extractUrls(text: String): List<String> =
        urlRegex.findAll(text).map { it.value.trimEnd('.', ',', ';', ':', '!', '?', ')') }.distinct().toList()

    fun hostOf(url: String): String? {
        val u = url.lowercase().removePrefix("https://").removePrefix("http://")
        val h = u.substringBefore('/').substringBefore('?').substringBefore('#').substringAfter('@').substringBefore(':')
        return h.trimEnd('.').ifEmpty { null }
    }

    private fun isOfficial(host: String) = officialDomains.any { host == it || host.endsWith(".$it") }

    fun analyzeText(text: String): List<LinkVerdict> {
        val lower = text.lowercase()
        val lure = lureWords.any { lower.contains(it) }
        return extractUrls(text).mapNotNull { analyzeUrl(it, lure) }
    }

    fun analyzeUrl(url: String, lureContext: Boolean = false): LinkVerdict? {
        val host = hostOf(url) ?: return null
        if (!host.contains('.')) return null
        val reasons = mutableListOf<String>()
        var score = 0
        val labels = host.split('.')
        val tld = labels.last()
        val path = url.lowercase().substringAfter(host, "")

        var communityScore = 0
        if (ScamDatabase.isScamDomain(host)) { score += 10; reasons += "site connu comme malveillant" }
        else if (ScamDatabase.domainWarning(host)) {
            // « suspect » : avertissement seulement, jamais un blocage, et jamais renvoyé au serveur (pas de boucle).
            score += 3; communityScore += 3; reasons += "signalé comme suspect par d'autres téléphones CFC (non confirmé)"
        }
        if (sn.cfc.sunuguard.data.StalkerwareDb.isTrackerHost(host)) { score += 10; reasons += "serveur d'un logiciel de traque" }

        if (isOfficial(host)) {
            return LinkVerdict(url, host, if (score >= 7) LinkVerdict.Level.DANGER else LinkVerdict.Level.SAFE, reasons, score)
        }

        if (path.contains(".apk") || path.endsWith("/download") && lureContext) {
            score += 6; reasons += "télécharge directement une application"
        }
        val tokens = host.split('.', '-')
        val imitates = brandTokens.any { b ->
            host.contains(b) && b.contains('-') ||
                tokens.any { t -> t == b || (b.length >= 4 && t.startsWith(b) && t.length <= b.length + 4) }
        }
        if (imitates) {
            score += 5; reasons += "imite une marque (Wave, Orange, banque…) sans être son site officiel"
        }
        if (labels.size >= 3 && Heuristics.looksRandomLabel(labels.first())) {
            score += 4; reasons += "sous-domaine jetable (${labels.first()})"
        }
        if (tld in suspiciousTlds) { score += 2; reasons += "extension de site souvent utilisée pour les arnaques (.$tld)" }
        if (host in shorteners) { score += 2; reasons += "lien raccourci : la vraie destination est cachée" }
        if (Regex("""^\d{1,3}(\.\d{1,3}){3}$""").matches(host)) { score += 3; reasons += "adresse IP brute au lieu d'un nom de site" }
        if (host.startsWith("xn--") || host.contains(".xn--")) { score += 3; reasons += "nom de site déguisé (caractères spéciaux)" }
        if (host.count { it == '-' } >= 3) { score += 1; reasons += "nom de site anormalement long" }
        if (lureContext && score > 0) { score += 2; reasons += "message d'appât (mise à jour, gain, compte bloqué…)" }

        val level = when {
            score >= 6 -> LinkVerdict.Level.DANGER
            score >= 3 -> LinkVerdict.Level.WARN
            else -> LinkVerdict.Level.SAFE
        }
        return LinkVerdict(url, host, level, reasons, score, score - communityScore)
    }
}
