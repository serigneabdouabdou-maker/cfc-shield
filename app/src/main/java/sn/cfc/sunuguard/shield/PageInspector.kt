package sn.cfc.sunuguard.shield

import java.net.URI

/** Un constat sur la page : `points` de risque (0 = simple information) et sa phrase en français. */
data class PageFinding(val points: Int, val text: String)

/** Ce qu'on a lu dans la page, SANS jamais l'afficher ni exécuter son code. */
data class PageReport(
    val title: String?,
    val passwordFields: Int,
    val otpFields: Int,
    val cardFields: Int,
    val formHosts: List<String>,
    val externalHosts: List<String>,
    val apkLinks: List<String>,
    val findings: List<PageFinding>
) {
    val score: Int get() = findings.sumOf { it.points }
}

/**
 * Lecture statique d'une page web (texte HTML) pour y repérer les pièges classiques :
 * faux formulaires de connexion / code PIN / carte, imitation de marque, téléchargement d'APK, redirections cachées,
 * code brouillé. Aucune exécution de JavaScript, aucun rendu. Conçu pour du contenu hostile :
 * tailles et nombres d'éléments bornés, aucun motif qui peut s'emballer.
 */
object PageInspector {
    private const val MAX_HTML = 1_000_000
    private const val MAX_TAGS = 300

    private val BRANDS: Map<String, List<String>> = mapOf(
        "wave" to listOf("wave.com", "sendwave.com"),
        "orange money" to listOf("orange.sn", "orangemoney.sn", "orange.com", "orange-sonatel.com"),
        "whatsapp" to listOf("whatsapp.com", "wa.me"),
        "facebook" to listOf("facebook.com", "fb.com"),
        "paypal" to listOf("paypal.com"),
        "western union" to listOf("westernunion.com"),
        "moneygram" to listOf("moneygram.com")
    )

    private val inputRe = Regex("""(?i)<input\b[^>]{0,600}>""")
    private val formRe = Regex("""(?i)<form\b[^>]{0,600}>""")
    private val scriptSrcRe = Regex("""(?i)<(?:script|iframe)\b[^>]{0,500}?\bsrc\s*=\s*["']?([^"'\s>]{1,500})""")
    private val hrefRe = Regex("""(?i)(?:href|src)\s*=\s*["']?([^"'\s>]{1,500})""")
    private val metaRe = Regex("""(?i)<meta\b[^>]{0,500}>""")
    private val jsRedirectRe = Regex("""(?i)\b(?:window|document|top|self)\.location(?:\.href)?\s*=|location\.(?:replace|assign)\s*\(""")
    private val otpNameRe = Regex("""(?i)otp|one-time|verif|sms|pin\b|code|chiffres|digit""")
    private val cardNameRe = Regex("""(?i)card|carte|cvv|cvc|cc-|expir|iban""")

    /** @param isOfficial dit si un nom de domaine est un site officiel connu (fourni par l'appelant, pour garder ce code pur). */
    fun inspect(finalUrl: String, htmlIn: String, isOfficial: (String) -> Boolean = { false }): PageReport {
        val html = if (htmlIn.length > MAX_HTML) htmlIn.substring(0, MAX_HTML) else htmlIn
        val pageHost = hostOf(finalUrl) ?: ""
        val findings = mutableListOf<PageFinding>()

        val title = extractTitle(html)
        val text = visibleText(html)

        // ---- champs de saisie
        var password = 0; var otp = 0; var card = 0
        inputRe.findAll(html).take(MAX_TAGS).forEach { m ->
            val tag = m.value
            val type = attr(tag, "type")?.lowercase() ?: "text"
            val label = listOfNotNull(attr(tag, "name"), attr(tag, "id"), attr(tag, "placeholder"), attr(tag, "autocomplete")).joinToString(" ")
            when {
                type == "password" -> password++
                label.contains("one-time-code", true) || (type in setOf("text", "tel", "number") && otpNameRe.containsMatchIn(label)) -> otp++
                cardNameRe.containsMatchIn(label) -> card++
            }
        }

        // ---- formulaires : où partent les données ?
        val formHosts = linkedSetOf<String>()
        formRe.findAll(html).take(MAX_TAGS).forEach { m ->
            val action = attr(m.value, "action")?.trim().orEmpty()
            if (action.isNotEmpty() && !action.startsWith("#") && !action.startsWith("javascript:", true)) {
                val resolved = RedirectPolicy.resolve(finalUrl, action)
                hostOf(resolved ?: action)?.let { formHosts += it }
            }
        }
        val foreignForm = formHosts.filter { !sameSite(it, pageHost) }

        // ---- domaines tiers appelés (scripts, cadres)
        val external = linkedSetOf<String>()
        scriptSrcRe.findAll(html).take(MAX_TAGS).forEach { m ->
            val r = RedirectPolicy.resolve(finalUrl, m.groupValues[1].replace("&amp;", "&"))
            hostOf(r ?: "")?.takeIf { !sameSite(it, pageHost) }?.let { external += it }
        }

        // ---- APK proposés
        val apks = linkedSetOf<String>()
        hrefRe.findAll(html).take(2000).forEach { m ->
            val u = m.groupValues[1]
            if (Regex("""(?i)\.apk(?:[?#&]|$)""").containsMatchIn(u)) apks += u.take(120)
        }

        // ---- redirections cachées
        var hiddenRedirect = false
        metaRe.findAll(html).take(MAX_TAGS).forEach { m ->
            if (attr(m.value, "http-equiv")?.equals("refresh", true) == true) {
                val to = Regex("""(?i)url\s*=\s*['"]?([^'";]+)""").find(attr(m.value, "content") ?: "")?.groupValues?.get(1)
                if (to != null) {
                    hiddenRedirect = true
                    val h = hostOf(RedirectPolicy.resolve(finalUrl, to) ?: to)
                    findings += PageFinding(1, "la page vous redirige automatiquement vers ${h ?: "un autre site"}")
                }
            }
        }
        val scriptsLower = html.lowercase()
        if (jsRedirectRe.containsMatchIn(html)) { hiddenRedirect = true; findings += PageFinding(1, "la page contient une redirection par programme (JavaScript)") }

        // ---- code brouillé
        val obf = listOf("eval(", "atob(", "unescape(", "string.fromcharcode", "document.write(", "\\x").count { scriptsLower.contains(it) }
        val hexRuns = Regex("""(?i)(?:\\x[0-9a-f]{2}){20,}""").containsMatchIn(html)
        if (obf >= 3 || hexRuns) findings += PageFinding(3, "code de la page volontairement brouillé (cache son vrai comportement)")

        // ---- formulaires sensibles
        val official = isOfficial(pageHost)
        if (password > 0 && !official) findings += PageFinding(3, "la page demande un mot de passe")
        if (otp > 0 && !official) findings += PageFinding(4, "la page demande un code (PIN / OTP / SMS) : ne le donnez jamais")
        if (card > 0 && !official) findings += PageFinding(4, "la page demande des informations de carte bancaire")
        if (foreignForm.isNotEmpty())
            findings += PageFinding(3, "les informations saisies partent vers un autre site : ${foreignForm.take(2).joinToString(", ")}")
        if (apks.isNotEmpty()) findings += PageFinding(5, "la page propose de télécharger une application (APK) hors Google Play")

        // ---- imitation de marque
        val sensitive = password + otp + card > 0 || apks.isNotEmpty()
        val haystackTitle = title?.lowercase().orEmpty()
        val lowerText = text.lowercase()
        for ((brand, domains) in BRANDS) {
            val re = Regex("""\b${Regex.escape(brand)}\b""")
            val inTitle = re.containsMatchIn(haystackTitle)
            val many = re.findAll(lowerText).take(3).count() >= 2
            val brandHost = domains.any { pageHost == it || pageHost.endsWith(".$it") }
            if ((inTitle || many) && sensitive && !brandHost) {
                findings += PageFinding(5, "la page se fait passer pour « ${brand.replaceFirstChar { it.uppercase() }} » mais n'est pas sur son site officiel")
                break
            }
        }

        // ---- limites de la lecture
        val scriptCount = Regex("""(?i)<script\b""").findAll(html).take(30).count()
        if (text.length < 200 && scriptCount >= 3)
            findings += PageFinding(0, "page presque vide : son contenu est chargé par JavaScript, la lecture est limitée")
        if (hiddenRedirect && text.length < 100 && findings.none { it.text.contains("limitée") })
            findings += PageFinding(0, "page presque vide : elle sert de relais vers un autre site")

        return PageReport(title, password, otp, card, formHosts.toList(), external.toList().take(12), apks.toList().take(5), findings)
    }

    // ------------------------------------------------------------------------------------ outils

    private fun hostOf(url: String): String? = runCatching { URI(url.trim()).host?.lowercase()?.removePrefix("www.") }.getOrNull()

    /** Même site : égal ou sous-domaine l'un de l'autre. */
    private fun sameSite(a: String, b: String): Boolean = a == b || a.endsWith(".$b") || b.endsWith(".$a")

    private val attrCache = HashMap<String, Regex>()
    private fun attr(tag: String, name: String): String? {
        val re = synchronized(attrCache) {
            attrCache.getOrPut(name) { Regex("""(?i)(?<![\w-])${Regex.escape(name)}\s*=\s*(?:"([^"]{0,500})"|'([^']{0,500})'|([^\s>"']{1,500}))""") }
        }
        val m = re.find(tag) ?: return null
        return m.groups[1]?.value ?: m.groups[2]?.value ?: m.groups[3]?.value
    }

    private fun extractTitle(html: String): String? {
        val lower = html.lowercase()
        val s = lower.indexOf("<title")
        if (s < 0) return null
        val gt = lower.indexOf('>', s)
        val e = lower.indexOf("</title", gt + 1)
        if (gt < 0 || e < 0 || e - gt > 400) return null
        return decode(html.substring(gt + 1, e)).replace(Regex("\\s+"), " ").trim().take(120).ifBlank { null }
    }

    /** Texte visible approximatif : on retire scripts, styles, commentaires et balises, sans motif récursif. */
    private fun visibleText(html: String): String {
        var s = removeBlocks(html, "<script", "</script>")
        s = removeBlocks(s, "<style", "</style>")
        s = removeBlocks(s, "<!--", "-->")
        val sb = StringBuilder()
        var inTag = false
        for (c in s) {
            if (c == '<') { inTag = true; sb.append(' ') } else if (c == '>') inTag = false else if (!inTag) sb.append(c)
        }
        return decode(sb.toString()).replace(Regex("\\s+"), " ").trim()
    }

    private fun removeBlocks(src: String, open: String, close: String): String {
        val lower = src.lowercase()
        val sb = StringBuilder()
        var i = 0
        while (i < src.length) {
            val s = lower.indexOf(open, i)
            if (s < 0) { sb.append(src, i, src.length); break }
            sb.append(src, i, s)
            val e = lower.indexOf(close, s + open.length)
            if (e < 0) break                        // bloc jamais fermé : on jette la suite
            i = e + close.length
        }
        return sb.toString()
    }

    private fun decode(s: String) = s.replace("&amp;", "&").replace("&lt;", "<").replace("&gt;", ">")
        .replace("&quot;", "\"").replace("&#39;", "'").replace("&nbsp;", " ")
}
