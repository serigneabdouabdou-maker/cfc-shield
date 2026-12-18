package sn.cfc.sunuguard.shield

import java.net.URI

/**
 * Règles de sécurité pour la « lecture sûre » d'un lien (sans Android, donc testables).
 * Un lien piégé ne doit jamais pouvoir faire lire au téléphone un appareil du réseau local (box, imprimante, caméra)
 * ni un schéma dangereux (intent://, market://, file://, javascript:).
 */
object RedirectPolicy {
    const val MAX_HOPS = 8

    /** Seuls http et https avec un nom d'hôte sont lus. Les identifiants dans l'adresse (user@) sont refusés. */
    fun isAllowedUrl(url: String): Boolean = runCatching {
        val u = URI(url.trim())
        (u.scheme == "http" || u.scheme == "https") && !u.host.isNullOrEmpty() && u.userInfo == null && url.length <= 2000
    }.getOrDefault(false)

    /** Adresse de la redirection par rapport à la page courante, ou null si elle n'est pas autorisée. */
    fun resolve(base: String, location: String): String? = runCatching {
        URI(base).resolve(location.trim()).toString()
    }.getOrNull()?.takeIf { isAllowedUrl(it) }

    /** Noms d'hôte qui désignent le réseau local ou une machine interne. */
    fun isPrivateHostName(rawHost: String): Boolean {
        val h = rawHost.lowercase().trimEnd('.')
        if (h.isEmpty() || h.startsWith("[")) return true                       // adresse IPv6 directe : refusée
        if (h == "localhost" || h.endsWith(".localhost") || h.endsWith(".local") || h.endsWith(".internal")
            || h.endsWith(".lan") || h.endsWith(".home") || h.endsWith(".localdomain") || h.endsWith(".intranet")) return true
        if (!h.contains('.')) return true                                        // nom sans point = réseau interne
        if (h.contains("0x") || h.all { it.isDigit() }) return true              // formes d'IP déguisées (0x7f.1, 2130706433)
        val ip = parseIpv4(h)
        if (ip != null) return isPrivateIp(ip)
        return false
    }

    private fun parseIpv4(h: String): ByteArray? {
        val p = h.split('.')
        if (p.size != 4) return null
        val b = ByteArray(4)
        for (i in 0..3) {
            if (p[i].isEmpty() || p[i].length > 3 || !p[i].all { it.isDigit() }) return null
            val v = p[i].toInt()
            if (v > 255) return null
            b[i] = v.toByte()
        }
        return b
    }

    /** Vrai pour toute adresse non publique (IPv4 ou IPv6) : à vérifier aussi sur le résultat de la résolution DNS. */
    fun isPrivateIp(a: ByteArray): Boolean {
        fun u(i: Int) = a[i].toInt() and 0xff
        if (a.size == 4) {
            return u(0) == 0 || u(0) == 10 || u(0) == 127 || u(0) >= 224 ||
                (u(0) == 169 && u(1) == 254) || (u(0) == 172 && u(1) in 16..31) || (u(0) == 192 && u(1) == 168) ||
                (u(0) == 100 && u(1) in 64..127) || (u(0) == 192 && u(1) == 0 && u(2) == 0)
        }
        if (a.size == 16) {
            val allZeroPrefix = (0 until 10).all { a[it].toInt() == 0 }
            if (allZeroPrefix && u(10) == 0xff && u(11) == 0xff) return isPrivateIp(a.copyOfRange(12, 16))   // IPv4 inclus
            if ((0 until 15).all { a[it].toInt() == 0 } && (u(15) == 0 || u(15) == 1)) return true            // :: et ::1
            return (u(0) and 0xfe) == 0xfc || (u(0) == 0xfe && (u(1) and 0xc0) == 0x80) || u(0) == 0xff
        }
        return true
    }
}
