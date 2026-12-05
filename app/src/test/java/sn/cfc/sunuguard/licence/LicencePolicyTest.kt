package sn.cfc.sunuguard.licence

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import sn.cfc.sunuguard.licence.LicencePolicy.DAY_MS

class LicencePolicyTest {

    private val t0 = 1_780_000_000_000L // date de référence quelconque

    @Test fun reculer_l_horloge_ne_rallonge_pas_l_essai() {
        val trialEnd = t0 + 7 * DAY_MS
        val maxSeen = t0 + 8 * DAY_MS              // le téléphone a déjà vu le 8e jour
        val horlogeReculee = t0 + 1 * DAY_MS       // l'utilisateur remet la date au 1er jour
        val now = LicencePolicy.trustedNow(horlogeReculee, maxSeen)
        assertEquals(maxSeen, now)
        assertFalse(LicencePolicy.isFull(now, licenceActive = false, licenceExpires = 0L, trialEnd = trialEnd))
    }

    @Test fun heure_normale_utilisee_quand_elle_avance() {
        assertEquals(t0 + 5, LicencePolicy.trustedNow(t0 + 5, t0))
    }

    @Test fun essai_non_confirme_limite_a_3_jours() {
        assertEquals(t0 + 3 * DAY_MS, LicencePolicy.effectiveTrialEnd(serverTrialEnd = null, firstLocal = t0))
        assertTrue(LicencePolicy.isFull(t0 + 2 * DAY_MS, false, 0L, t0 + 3 * DAY_MS))
        assertFalse(LicencePolicy.isFull(t0 + 4 * DAY_MS, false, 0L, t0 + 3 * DAY_MS))
    }

    @Test fun essai_confirme_par_le_serveur_fait_foi() {
        val serverEnd = t0 + 7 * DAY_MS
        assertEquals(serverEnd, LicencePolicy.effectiveTrialEnd(serverEnd, firstLocal = t0 - 30 * DAY_MS))
    }

    @Test fun licence_active_donne_l_acces_complet_apres_l_essai() {
        val now = t0 + 30 * DAY_MS
        assertTrue(LicencePolicy.isFull(now, licenceActive = true, licenceExpires = now + DAY_MS, trialEnd = t0))
        assertFalse(LicencePolicy.isFull(now, licenceActive = true, licenceExpires = now - 1, trialEnd = t0))
        assertFalse(LicencePolicy.isFull(now, licenceActive = false, licenceExpires = now + DAY_MS, trialEnd = t0))
    }

    @Test fun jours_restants() {
        assertEquals(7L, LicencePolicy.daysLeft(t0, t0 + 7 * DAY_MS - 1))
        assertEquals(0L, LicencePolicy.daysLeft(t0 + 10 * DAY_MS, t0))
    }
}
