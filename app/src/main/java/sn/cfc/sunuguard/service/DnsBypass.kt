package sn.cfc.sunuguard.service

/**
 * Contournements DNS connus que le pare-feu neutralise (logique pure, testée).
 *
 * Certains navigateurs et applis envoient leurs requêtes DNS chiffrées (DNS-over-HTTPS) directement à un
 * fournisseur, sans passer par le DNS du téléphone : le pare-feu ne les verrait pas. En répondant
 * « n'existe pas » pour ces adresses précises, l'appli revient au DNS normal… donc au pare-feu.
 *
 * Volontairement limité aux adresses réservées au DNS-over-HTTPS des navigateurs : on ne bloque PAS
 * les noms utilisés par le « DNS privé » d'Android (dns.google, one.one.one.one…), sinon Internet
 * serait coupé chez l'utilisateur qui l'a configuré (il est averti à la place, voir net/PrivateDns).
 */
object DnsBypass {

    /** Domaine « canari » : s'il n'existe pas, Firefox désactive son DNS-over-HTTPS automatique. */
    const val FIREFOX_CANARY = "use-application-dns.net"

    private val dohOnly = setOf(
        FIREFOX_CANARY,
        "mozilla.cloudflare-dns.com",
        "chrome.cloudflare-dns.com",
        "doh.opendns.com",
        "doh.familyshield.opendns.com",
        "doh.cleanbrowsing.org",
        "doh.dns.sb",
        "doh.mullvad.net",
        "dns.nextdns.io",
        "doh.libredns.gr"
    )

    /** Vrai si [host] est un point d'accès DNS-over-HTTPS de navigateur (correspondance exacte). */
    fun isDohEndpoint(host: String?): Boolean {
        val h = host?.lowercase()?.trim()?.trimEnd('.') ?: return false
        return h in dohOnly
    }
}
