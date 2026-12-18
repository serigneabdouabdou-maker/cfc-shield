package sn.cfc.sunuguard.shield

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/** Lecture sûre d'une page : de fausses pages piégées (jamais de vrai site) et des pages normales. */
class PageInspectorTest {

    private val fakeWave = """
        <html><head><title>Wave - Récupérez votre bonus</title>
        <meta http-equiv="refresh" content="30; url=https://autre-relais.example.xyz/go">
        <script src="https://cdn.suspect-stats.example.top/t.js"></script></head>
        <body><h1>Wave</h1><p>Gagnez 50 000 FCFA avec Wave. Confirmez votre compte Wave.</p>
        <form action="https://collecte.example.xyz/post.php" method="post">
          <input type="tel" name="phone" placeholder="Numéro"><input type="password" name="pin" placeholder="Code PIN">
          <input type="text" name="otp_code" placeholder="Code reçu par SMS">
        </form>
        <a href="/files/wave-bonus.apk?v=2">Télécharger l'application</a></body></html>
    """.trimIndent()

    private val newsPage = """
        <html><head><title>Actualités du jour</title></head><body>
        <h1>Le marché de Kaolack</h1>
        <p>${"Article de presse sans formulaire. ".repeat(20)}</p>
        <a href="/autre-page">Lire la suite</a></body></html>
    """.trimIndent()

    private val official = setOf("wave.com")
    private fun inspect(url: String, html: String) =
        PageInspector.inspect(url, html) { h -> official.any { h == it || h.endsWith(".$it") } }
    private fun PageReport.has(part: String) = findings.any { it.text.contains(part, true) }

    @Test fun fausse_page_wave_est_reperee() {
        val r = inspect("https://wave-bonus.example.xyz/promo", fakeWave)
        assertEquals("Wave - Récupérez votre bonus", r.title)
        assertEquals(1, r.passwordFields)
        assertEquals(1, r.otpFields)
        assertTrue(r.has("mot de passe"))
        assertTrue(r.has("code (PIN"))
        assertTrue(r.has("partent vers un autre site"))
        assertTrue(r.has("collecte.example.xyz"))
        assertTrue(r.has("APK"))
        assertTrue(r.has("se fait passer pour « Wave »"))
        assertTrue(r.has("redirige automatiquement"))
        assertEquals(listOf("cdn.suspect-stats.example.top"), r.externalHosts)
        assertEquals(1, r.apkLinks.size)
        assertTrue("score élevé", r.score >= 15)
    }

    @Test fun vrai_domaine_wave_n_est_pas_accuse_d_imitation() {
        val r = inspect("https://www.wave.com/fr/", fakeWave.replace("https://collecte.example.xyz/post.php", "/login"))
        assertFalse(r.has("se fait passer pour"))
        assertFalse(r.has("mot de passe"))          // domaine officiel : un formulaire de connexion est normal
    }

    @Test fun page_de_presse_normale_reste_sans_signal() {
        val r = inspect("https://journal.example.sn/article", newsPage)
        assertEquals("Actualités du jour", r.title)
        assertEquals(0, r.score)
        assertTrue(r.findings.isEmpty())
    }

    @Test fun formulaire_vers_le_meme_site_n_est_pas_un_vol() {
        val html = """<title>Contact</title><form action="/envoyer"><input type="text" name="nom"></form>"""
        val r = inspect("https://boutique.example.sn/contact", html)
        assertFalse(r.has("partent vers un autre site"))
        assertEquals(listOf("boutique.example.sn"), r.formHosts)
    }

    @Test fun page_vide_chargee_par_javascript_est_signalee_comme_limite() {
        val html = "<html><head><script src=a.js></script><script src=b.js></script><script>x()</script></head><body><div id=app></div></body></html>"
        val r = inspect("https://appli.example.sn/", html)
        assertTrue(r.has("lecture est limitée"))
        assertEquals(0, r.score)                     // une limite n'est pas un risque
    }

    @Test fun code_brouille_est_repere() {
        val html = "<title>x</title><script>eval(atob(unescape('%41'))); document.write(String.fromCharCode(65));</script>"
        assertTrue(inspect("https://x.example.sn", html).has("brouillé"))
    }

    @Test fun redirection_javascript_est_reperee() {
        val html = "<title>x</title><script>window.location.href = 'https://ailleurs.example.xyz';</script>"
        assertTrue(inspect("https://x.example.sn", html).has("redirection par programme"))
    }

    @Test fun titre_absent_ou_trop_long() {
        assertNull(inspect("https://x.example.sn", "<p>sans titre</p>").title)
        assertNull(inspect("https://x.example.sn", "<title>" + "a".repeat(500) + "</title>").title)
    }

    @Test fun html_mal_forme_ne_plante_pas() {
        val bad = listOf("", "<", "<input", "<form action=", "<script", "<title>", "<<<<>>>>", "<meta http-equiv=refresh", "\u0000\u0001<input type=password")
        for (b in bad) inspect("https://x.example.sn", b)
    }

    @Test fun contenu_hostile_geant_reste_rapide() {
        val hostile = listOf(
            "<input ".repeat(150_000),
            "<script ".repeat(120_000),
            "<form ".repeat(150_000),
            "<!--".repeat(250_000),
            "<a href=".repeat(120_000),
            "<input type=password ".repeat(40_000)
        )
        for (h in hostile) {
            val t0 = System.nanoTime()
            val r = inspect("https://x.example.sn", h)
            val ms = (System.nanoTime() - t0) / 1_000_000
            assertTrue("trop lent : $ms ms", ms < 3000)
            assertTrue(r.passwordFields <= 300)       // nombre d'éléments borné
        }
    }

    @Test fun taille_maximale_respectee() {
        val big = "<title>t</title>" + "a".repeat(5_000_000) + "<input type=password>"
        assertEquals(0, inspect("https://x.example.sn", big).passwordFields)   // au-delà de 1 Mo : ignoré
    }
}
