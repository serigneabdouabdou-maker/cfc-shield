package sn.cfc.sunuguard.data

/**
 * Règles de confiance communes (MISSION 01).
 *
 * Le téléphone et le serveur appliquent les MÊMES règles : voir supabase/migrations/20261205120000_cfc_collective_hardening.sql
 * (listes `allowlist` et `generic_suffixes`). Un test (TrustPolicyTest) vérifie que les listes restent identiques.
 *
 *  - une détection envoyée par un téléphone est une OBSERVATION non fiable ;
 *  - « suspect » → avertissement seulement, jamais de blocage ;
 *  - seuls les domaines confirmés par CFC, les indicateurs intégrés et les listes de l'utilisateur bloquent ;
 *  - les domaines officiels et les noms trop génériques (com.sn, github.io…) ne sont jamais signalés ni bloqués
 *    par la protection collective ; un nom générique n'est jamais utilisé comme « domaine parent ».
 */
object TrustPolicy {

    /** Domaines officiels (et leurs sous-domaines). Même liste que `allowlist` côté serveur. */
    val OFFICIAL_DOMAINS: Set<String> = setOf(
        "wave.com", "sendwave.com", "orange.sn", "orangemoney.orange.sn", "sonatel.sn", "free.sn", "expresso.sn",
        "google.com", "youtube.com", "whatsapp.com", "wa.me", "facebook.com", "instagram.com", "tiktok.com",
        "gouv.sn", "github.com", "supabase.co",
        "orange.com", "orange-sonatel.com", "orangemoney.sn", "yas.sn", "expressotelecom.sn", "senelec.sn",
        "t.me", "telegram.org", "apple.com", "microsoft.com"
    )

    /** Applis officielles. Même liste que `allowlist` (kind = app) côté serveur. */
    val OFFICIAL_PACKAGES: Set<String> = setOf(
        "com.wave.personal", "com.wave.business", "sn.orange.orangemoney", "com.whatsapp", "sn.cfc.sunuguard"
    )

    /** Suffixes publics et hébergeurs partagés. Même liste que `generic_suffixes` côté serveur. */
    val GENERIC_SUFFIXES: Set<String> = setOf(
        "com.sn", "org.sn", "gouv.sn", "edu.sn", "art.sn", "univ.sn", "co.uk", "org.uk", "gov.uk", "ac.uk",
        "com.ng", "com.gh", "co.za", "com.br", "com.au", "co.in", "co.jp", "com.cn", "co.ke", "com.eg",
        "github.io", "gitlab.io", "pages.dev", "workers.dev", "vercel.app", "netlify.app", "herokuapp.com",
        "blogspot.com", "wordpress.com", "wixsite.com", "weebly.com", "web.app", "firebaseapp.com",
        "onrender.com", "ngrok.io", "ngrok-free.app", "trycloudflare.com", "azurewebsites.net", "cloudfront.net",
        "amazonaws.com", "appspot.com", "fly.dev", "glitch.me", "repl.co", "000webhostapp.com",
        "duckdns.org", "no-ip.org", "ddns.net", "s3.amazonaws.com", "myshopify.com", "notion.site"
    )

    private val GENERIC_SECOND_LEVEL = setOf(
        "com", "co", "net", "org", "gov", "gouv", "edu", "ac", "or", "go", "ne", "mil", "asso", "nom", "presse", "univ"
    )

    private val hostRegex = Regex("""^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,}$""")

    /** Même normalisation que `cfc_normalize('domain', …)` côté serveur ; null si invalide. */
    fun normalizeHost(raw: String?): String? {
        var v = raw?.lowercase()?.trim() ?: return null
        v = v.replace(Regex("^[a-z]+://"), "")
        v = v.substringBefore('/').substringBefore('?').substringBefore('#').substringAfterLast('@').substringBefore(':')
        v = v.trimEnd('.').removePrefix("www.")
        return v.takeIf { it.length <= 253 && hostRegex.matches(it) }
    }

    /** Suffixe public ou hébergeur partagé : bloquer ce nom bloquerait des milliers de sites sans rapport. */
    fun isGenericDomain(host: String): Boolean {
        if (host in GENERIC_SUFFIXES) return true
        val labels = host.split('.')
        return labels.size == 2 && labels[0] in GENERIC_SECOND_LEVEL && labels[1].length == 2
    }

    fun isOfficialDomain(host: String): Boolean = OFFICIAL_DOMAINS.any { host == it || host.endsWith(".$it") }

    fun isSystemPackage(pkg: String): Boolean =
        pkg == "android" || pkg.startsWith("com.android.") || pkg.startsWith("com.google.android.") || pkg.startsWith("com.samsung.android.")

    fun isProtectedApp(pkg: String): Boolean = pkg in OFFICIAL_PACKAGES || isSystemPackage(pkg)

    /** Une valeur qu'on n'a pas le droit d'envoyer ni d'accepter comme menace collective. */
    fun isProtectedDomain(host: String): Boolean = isOfficialDomain(host) || isGenericDomain(host)

    /** Vrai si l'entrée venue du serveur est acceptable (défense en profondeur contre une liste empoisonnée). */
    fun acceptsCommunityKey(kind: String, key: String): Boolean = when (kind) {
        "domain" -> !isProtectedDomain(key)
        "app" -> !isProtectedApp(key)
        else -> true
    }

    // ------------------------------------------------------------------------------------------ décisions

    enum class Verdict { NONE, WARN, BLOCK }

    /** Réaction à un statut communautaire : seul « confirme » bloque, « suspect » avertit. */
    fun verdictFor(status: String?): Verdict = when (status) {
        "confirme" -> Verdict.BLOCK
        "suspect" -> Verdict.WARN
        else -> Verdict.NONE
    }

    /**
     * Décision sur un nom de domaine, identique pour toutes les sources.
     * @param own   indicateurs intégrés + listes de l'utilisateur (décision explicite : bloque toujours)
     * @param feed  flux publics en ligne (bloque, sauf domaines officiels ou génériques)
     * @param community statut communautaire d'un nom (« confirme », « suspect »…) ou null
     * Les noms trop génériques ne sont jamais utilisés comme « domaine parent ».
     */
    fun domainVerdict(host: String?, own: (String) -> Boolean, feed: (String) -> Boolean, community: (String) -> String?): Verdict {
        val h = host?.lowercase()?.trim()?.trimEnd('.')?.removePrefix("www.")?.takeIf { it.contains('.') } ?: return Verdict.NONE
        var best = Verdict.NONE
        var cur = h
        while (cur.contains('.')) {
            if (own(cur)) return Verdict.BLOCK
            if (!isGenericDomain(cur) && !isOfficialDomain(h)) {
                if (feed(cur)) return Verdict.BLOCK
                val v = verdictFor(community(cur))
                if (v == Verdict.BLOCK) return v
                if (v == Verdict.WARN) best = Verdict.WARN
            }
            cur = cur.substringAfter('.')
        }
        return best
    }
}
