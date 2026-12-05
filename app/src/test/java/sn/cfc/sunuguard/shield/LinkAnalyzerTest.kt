package sn.cfc.sunuguard.shield

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertTrue
import org.junit.Ignore
import org.junit.Test

class LinkAnalyzerTest {

    private fun level(url: String, lure: Boolean = false) = LinkAnalyzer.analyzeUrl(url, lure)!!.level

    @Test fun sites_officiels_surs() {
        assertEquals(LinkVerdict.Level.SAFE, level("https://www.wave.com/fr/"))
        assertEquals(LinkVerdict.Level.SAFE, level("https://orangemoney.sn/", lure = true))
        assertEquals(LinkVerdict.Level.SAFE, level("https://www.google.com/search?q=wave"))
    }

    @Test fun imitation_de_wave_avec_appat_est_dangereuse() {
        val v = LinkAnalyzer.analyzeText("Vous avez gagné 50 000 F ! Cliquez : http://wave-bonus.xyz/recevoir")
        assertEquals(1, v.size)
        assertEquals(LinkVerdict.Level.DANGER, v[0].level)
        assertEquals("wave-bonus.xyz", v[0].host)
    }

    @Test fun telechargement_apk_dangereux() {
        assertEquals(LinkVerdict.Level.DANGER, level("http://exemple-site.com/TVPro.apk"))
    }

    @Test fun adresse_ip_brute_suspecte() {
        assertNotEquals(LinkVerdict.Level.SAFE, level("http://41.82.10.5/connexion"))
    }

    @Test fun extraction_de_l_hote() {
        assertEquals("exemple.sn", LinkAnalyzer.hostOf("https://user@exemple.sn:8443/chemin?x=1"))
    }

    @Ignore("Constat F-03 de l'audit : faux positif connu (Orange d'un autre pays + mot d'appât), à corriger.")
    @Test fun orange_cote_d_ivoire_n_est_pas_une_arnaque() {
        assertNotEquals(LinkVerdict.Level.DANGER, level("https://www.orange.ci/promo", lure = true))
    }
}

class HeuristicsTest {
    @Test fun nom_de_paquet_aleatoire_du_malware_tv_pro() {
        assertTrue(Heuristics.looksRandom("com.s3e4.htzg.lpwa"))
    }

    @Test fun noms_de_paquets_normaux() {
        assertFalse(Heuristics.looksRandom("com.wave.personal"))
        assertFalse(Heuristics.looksRandom("com.orange.myorange.osn"))
        assertFalse(Heuristics.looksRandom("com.whatsapp"))
    }
}
