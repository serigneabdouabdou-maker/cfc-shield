package sn.cfc.sunuguard.data

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import sn.cfc.sunuguard.data.TrustPolicy.Verdict
import java.io.File

/** MISSION 01 — règles de confiance de la protection collective (côté téléphone). */
class TrustPolicyTest {

    // ---- helpers : une « base » fictive de statuts communautaires
    private fun verdict(host: String, community: Map<String, String> = emptyMap(), own: Set<String> = emptySet(), feed: Set<String> = emptySet()) =
        TrustPolicy.domainVerdict(host, { it in own }, { it in feed }, { community[it] })

    // ---------------------------------------------------------------- suspect = avertissement, confirmé = blocage
    @Test fun suspect_avertit_sans_bloquer() {
        assertEquals(Verdict.WARN, verdict("faux-lien.example.sn", mapOf("faux-lien.example.sn" to "suspect")))
    }

    @Test fun confirme_bloque() {
        assertEquals(Verdict.BLOCK, verdict("faux-lien.example.sn", mapOf("faux-lien.example.sn" to "confirme")))
    }

    @Test fun statuts_non_publics_ne_font_rien() {
        for (s in listOf("en_attente", "conteste", "rejete", "", "inconnu"))
            assertEquals(Verdict.NONE, verdict("x.example.sn", mapOf("x.example.sn" to s)))
        assertEquals(Verdict.NONE, TrustPolicy.verdictFor(null))
    }

    @Test fun un_sous_domaine_herite_du_statut_de_son_domaine() {
        assertEquals(Verdict.BLOCK, verdict("a.b.faux.example.sn", mapOf("faux.example.sn" to "confirme")))
        assertEquals(Verdict.WARN, verdict("a.b.faux.example.sn", mapOf("faux.example.sn" to "suspect")))
    }

    @Test fun un_confirme_l_emporte_sur_un_suspect_plus_proche() {
        val c = mapOf("a.faux.example.sn" to "suspect", "faux.example.sn" to "confirme")
        assertEquals(Verdict.BLOCK, verdict("a.faux.example.sn", c))
    }

    // ---------------------------------------------------------------- domaines officiels protégés
    @Test fun domaines_officiels_jamais_bloques_par_la_communaute() {
        val poison = mapOf("wave.com" to "confirme", "orange.com" to "suspect", "telegram.org" to "confirme")
        assertEquals(Verdict.NONE, verdict("wave.com", poison))
        assertEquals(Verdict.NONE, verdict("app.wave.com", poison))
        assertEquals(Verdict.NONE, verdict("www.orange.com", poison))
        assertEquals(Verdict.NONE, verdict("web.telegram.org", poison))
    }

    @Test fun domaines_officiels_jamais_bloques_par_les_flux_publics() {
        assertEquals(Verdict.NONE, verdict("wave.com", feed = setOf("wave.com")))
        assertEquals(Verdict.NONE, verdict("pay.orange.sn", feed = setOf("orange.sn")))
    }

    @Test fun imitations_de_wave_ne_sont_pas_proteges() {
        assertFalse(TrustPolicy.isOfficialDomain("wave.com.evil.example"))
        assertFalse(TrustPolicy.isOfficialDomain("evilwave.com"))
        assertFalse(TrustPolicy.isOfficialDomain("wave-bonus.xyz"))
        assertEquals(Verdict.BLOCK, verdict("wave.com.evil.example", mapOf("wave.com.evil.example" to "confirme")))
    }

    @Test fun choix_explicite_de_l_utilisateur_bloque_toujours() {
        assertEquals(Verdict.BLOCK, verdict("monsite.example.sn", own = setOf("monsite.example.sn")))
    }

    // ---------------------------------------------------------------- domaines trop génériques
    @Test fun suffixes_publics_sont_generiques() {
        for (h in listOf("com.sn", "gouv.sn", "co.uk", "github.io", "pages.dev", "vercel.app", "amazonaws.com", "co.za"))
            assertTrue(h, TrustPolicy.isGenericDomain(h))
        // règle générale : second niveau générique + extension de pays
        assertTrue(TrustPolicy.isGenericDomain("com.ml"))
        assertTrue(TrustPolicy.isGenericDomain("org.ci"))
    }

    @Test fun domaines_normaux_ne_sont_pas_generiques() {
        for (h in listOf("exemple.sn", "wave-bonus.xyz", "arnaque.com", "info.com", "free.fr", "monsite.github.io"))
            assertFalse(h, TrustPolicy.isGenericDomain(h))
    }

    @Test fun un_nom_generique_empoisonne_ne_bloque_pas_des_milliers_de_sites() {
        val poison = mapOf("com.sn" to "confirme", "github.io" to "confirme", "co.uk" to "confirme", "pages.dev" to "suspect")
        assertEquals(Verdict.NONE, verdict("banque.com.sn", poison))
        assertEquals(Verdict.NONE, verdict("utilisateur.github.io", poison))
        assertEquals(Verdict.NONE, verdict("bbc.co.uk", poison))
        assertEquals(Verdict.NONE, verdict("projet.pages.dev", poison))
    }

    @Test fun un_sous_domaine_precis_d_un_hebergeur_reste_bloquable() {
        assertEquals(Verdict.BLOCK, verdict("faux-wave.github.io", mapOf("faux-wave.github.io" to "confirme")))
        assertEquals(Verdict.BLOCK, verdict("page.faux-wave.github.io", mapOf("faux-wave.github.io" to "confirme")))
    }

    @Test fun liste_communautaire_empoisonnee_refusee_a_la_synchronisation() {
        assertFalse(TrustPolicy.acceptsCommunityKey("domain", "wave.com"))
        assertFalse(TrustPolicy.acceptsCommunityKey("domain", "com.sn"))
        assertFalse(TrustPolicy.acceptsCommunityKey("app", "com.wave.personal"))
        assertFalse(TrustPolicy.acceptsCommunityKey("app", "com.android.chrome"))
        assertTrue(TrustPolicy.acceptsCommunityKey("domain", "faux-lien.example.sn"))
        assertTrue(TrustPolicy.acceptsCommunityKey("app", "com.s3e4.htzg.lpwa"))
        assertTrue(TrustPolicy.acceptsCommunityKey("phone", "abc"))
    }

    // ---------------------------------------------------------------- applis
    @Test fun applis_officielles_et_systeme_protegees() {
        assertTrue(TrustPolicy.isProtectedApp("com.wave.personal"))
        assertTrue(TrustPolicy.isProtectedApp("sn.cfc.sunuguard"))
        assertTrue(TrustPolicy.isProtectedApp("android"))
        assertTrue(TrustPolicy.isProtectedApp("com.google.android.gms"))
        assertFalse(TrustPolicy.isProtectedApp("com.s3e4.htzg.lpwa"))
        assertFalse(TrustPolicy.isProtectedApp("com.wave.personal.fake"))
    }

    // ---------------------------------------------------------------- normalisation (même règle que le serveur)
    @Test fun normalisation_des_noms_de_domaine() {
        assertEquals("exemple.sn", TrustPolicy.normalizeHost("HTTPS://www.Exemple.sn:8443/chemin?x=1#a"))
        assertEquals("exemple.sn", TrustPolicy.normalizeHost("user@exemple.sn."))
        assertNull(TrustPolicy.normalizeHost("pas un domaine"))
        assertNull(TrustPolicy.normalizeHost("localhost"))
        assertNull(TrustPolicy.normalizeHost("a..b.sn"))
        assertNull(TrustPolicy.normalizeHost("-mauvais.sn"))
        assertNull(TrustPolicy.normalizeHost("192.168.1.1"))
        assertNull(TrustPolicy.normalizeHost(null))
    }

    // ---------------------------------------------------------------- mêmes règles que le serveur
    private fun migrations(): String {
        val dir = listOf(File("../supabase/migrations"), File("supabase/migrations")).first { it.isDirectory }
        return dir.listFiles { f -> f.name.endsWith(".sql") }!!.sortedBy { it.name }.joinToString("\n") { it.readText() }
    }

    @Test fun listes_identiques_au_serveur() {
        val sql = migrations()
        val domains = Regex("""\('domain', '([^']+\.[^']+)', '[^']*'\)""").findAll(sql).map { it.groupValues[1] }.toSet()
        val apps = Regex("""\('app', '([^']+)', '[^']*'\)""").findAll(sql).map { it.groupValues[1] }.toSet()
        assertEquals("domaines officiels (SQL ≠ Kotlin)", domains, TrustPolicy.OFFICIAL_DOMAINS)
        assertEquals("applis officielles (SQL ≠ Kotlin)", apps, TrustPolicy.OFFICIAL_PACKAGES)

        val block = sql.substringAfter("insert into public.generic_suffixes").substringBefore("on conflict")
        val suffixes = Regex("""\('([a-z0-9.-]+)'\)""").findAll(block).map { it.groupValues[1] }.toSet()
        assertEquals("suffixes génériques (SQL ≠ Kotlin)", suffixes, TrustPolicy.GENERIC_SUFFIXES)
    }
}
