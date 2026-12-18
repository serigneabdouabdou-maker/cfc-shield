package sn.cfc.sunuguard.shield

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.net.InetAddress
import java.net.ServerSocket

/** La lecture sûre ne doit JAMAIS contacter le réseau local ni suivre un schéma dangereux (aucun accès internet requis). */
class DeepLinkScanTest {

    @Test fun un_serveur_local_n_est_jamais_contacte() {
        ServerSocket(0, 5, InetAddress.getByName("127.0.0.1")).use { srv ->
            srv.soTimeout = 1500
            val r = DeepLinkScan.scan("http://127.0.0.1:${srv.localPort}/admin")
            assertTrue("aucune étape réseau", r.hops.isEmpty())
            assertTrue(r.notes.any { it.contains("réseau local") })
            assertTrue(r.level != LinkVerdict.Level.SAFE)
            val connected = runCatching { srv.accept(); true }.getOrDefault(false)   // timeout = personne ne s'est connecté
            assertFalse("le serveur local a été contacté !", connected)
        }
    }

    @Test fun cibles_privees_ou_deguisees_bloquees() {
        for (u in listOf("http://192.168.1.1/", "http://localhost/", "http://[::1]/", "http://2130706433/", "https://10.0.0.1/x",
            "192.168.0.254", "http://169.254.169.254/latest/meta-data/", "http://routeur.local/")) {
            val r = DeepLinkScan.scan(u)
            assertTrue("$u : $r", r.hops.isEmpty())
            assertTrue(u, r.notes.isNotEmpty())
        }
    }

    @Test fun schemas_dangereux_refuses() {
        for (u in listOf("intent://scan/#Intent;scheme=zxing;end", "javascript:alert(1)", "file:///etc/passwd", "market://details?id=x", "ftp://exemple.sn/a")) {
            val r = DeepLinkScan.scan(u)
            assertEquals(u, "adresse invalide", r.error)
            assertTrue(r.hops.isEmpty())
        }
    }
}
