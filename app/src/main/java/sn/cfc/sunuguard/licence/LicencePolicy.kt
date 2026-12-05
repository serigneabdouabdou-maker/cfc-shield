package sn.cfc.sunuguard.licence

/**
 * Règles de décision de la licence (logique pure, testée par des tests automatiques).
 *
 * Ce qui est protégé :
 *  - Reculer l'horloge du téléphone ne rallonge plus l'essai ni la licence : on retient la plus grande heure
 *    jamais vue (téléphone ou serveur CFC) et on ne revient jamais en arrière.
 *  - Un essai jamais confirmé par le serveur (téléphone resté hors ligne, données effacées) est limité à 3 jours.
 *    Dès la première connexion, la date de fin vient du serveur, qui se souvient du téléphone même après réinstallation.
 *
 * Ce qui ne peut pas être protégé dans l'appli : le code étant public, une personne compétente peut recompiler une
 * version modifiée. Elle ne recevra jamais les mises à jour CFC (signature différente). La vraie valeur payante doit
 * donc rester côté serveur et service (voir docs/LICENCE-SECURITE.md).
 */
object LicencePolicy {
    const val DAY_MS = 86_400_000L
    const val TRIAL_DAYS = 7
    const val UNCONFIRMED_TRIAL_DAYS = 3

    /** Heure de référence : jamais antérieure à la dernière heure fiable connue. */
    fun trustedNow(localNow: Long, maxSeen: Long): Long = maxOf(localNow, maxSeen)

    /** Fin d'essai effective : celle du serveur si confirmée, sinon au plus 3 jours après la première ouverture. */
    fun effectiveTrialEnd(serverTrialEnd: Long?, firstLocal: Long): Long =
        serverTrialEnd ?: (firstLocal + UNCONFIRMED_TRIAL_DAYS * DAY_MS)

    fun isFull(now: Long, licenceActive: Boolean, licenceExpires: Long, trialEnd: Long): Boolean =
        (licenceActive && licenceExpires > now) || trialEnd > now

    fun daysLeft(now: Long, end: Long): Long = ((end - now) / DAY_MS + 1).coerceAtLeast(0)
}
