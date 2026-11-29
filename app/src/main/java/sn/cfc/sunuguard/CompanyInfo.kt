package sn.cfc.sunuguard

/**
 * Identité de l'éditeur, affichée dans « À propos ».
 * Pour modifier les coordonnées, changer uniquement ce fichier.
 */
object CompanyInfo {
    const val COMPANY = "CFC — Cissé Family Company"
    const val SHORT = "CFC"
    const val RESPONSIBLE = "Fallou Cissé"
    const val TAGLINE = "Sécurité numérique · Maintenance smartphones et ordinateurs"
    const val DESCRIPTION =
        "CFC (Cissé Family Company) est une entreprise sénégalaise basée dans la région de Kaolack, " +
            "spécialisée en sécurité numérique, en maintenance et en réparation de smartphones et d'ordinateurs. " +
            "CFC-Shield est né de l'analyse d'un vrai vol d'argent sur Wave par une fausse mise à jour : " +
            "il protège votre argent mobile, vos appels, vos messages et votre vie privée."
    const val PHONE = "+221 78 472 33 55"
    const val PHONE_DIAL = "+221784723355"
    const val WHATSAPP = "221784723355"
    /** Laisser vide tant qu'il n'y a pas d'adresse e-mail officielle. */
    const val EMAIL = ""
    const val LOCATION = "Mboulougne, Guinguinéo — Kaolack, Sénégal"
    const val COPYRIGHT = "© 2026 CFC — Cissé Family Company. Tous droits réservés."
    const val LAB_NOTICE = "Outil de laboratoire : CFC-Shield observe, alerte et bloque ; il ne pilote jamais vos applications " +
        "et n'envoie aucune donnée personnelle à CFC."

    val credits = listOf(
        "Indicateurs de logiciels de traque : Echap — stalkerware-indicators (CC BY 4.0)",
        "Sites de malwares : URLhaus (abuse.ch / Spamhaus) via urlhaus-filter (CC0)",
        "Sites d'hameçonnage : phishing-filter (malware-filter)",
        "Analyse des numéros : libphonenumber (Google, Apache 2.0)"
    )
}
