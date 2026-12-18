package sn.cfc.sunuguard.shield

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class RedirectPolicyTest {
    private fun ip(vararg b: Int) = ByteArray(b.size) { b[it].toByte() }

    @Test fun seuls_http_et_https_sont_lus() {
        assertTrue(RedirectPolicy.isAllowedUrl("https://exemple.sn/a?b=1"))
        assertTrue(RedirectPolicy.isAllowedUrl("http://exemple.sn"))
        for (u in listOf("intent://x#Intent;end", "market://details?id=a", "file:///sdcard/a", "javascript:alert(1)",
            "ftp://exemple.sn", "content://x", "data:text/html,<b>", "https://user:pw@exemple.sn", "https://wave.com@evil.example.sn", "", "pas une url"))
            assertFalse(u, RedirectPolicy.isAllowedUrl(u))
    }

    @Test fun redirections_relatives_sont_resolues() {
        assertEquals("https://exemple.sn/suite", RedirectPolicy.resolve("https://exemple.sn/a/b", "/suite"))
        assertEquals("https://exemple.sn/a/c", RedirectPolicy.resolve("https://exemple.sn/a/b", "c"))
        assertEquals("https://autre.example.xyz/", RedirectPolicy.resolve("https://exemple.sn/a", "https://autre.example.xyz/"))
    }

    @Test fun redirection_vers_schema_dangereux_refusee() {
        assertNull(RedirectPolicy.resolve("https://exemple.sn/", "intent://scan/#Intent;scheme=zxing;end"))
        assertNull(RedirectPolicy.resolve("https://exemple.sn/", "javascript:alert(1)"))
        assertNull(RedirectPolicy.resolve("https://exemple.sn/", "file:///etc/hosts"))
    }

    @Test fun noms_du_reseau_local_refuses() {
        for (h in listOf("localhost", "box.local", "serveur.internal", "routeur", "192.168.1.1", "10.0.0.5", "127.0.0.1", "169.254.169.254",
            "172.16.0.1", "172.31.255.255", "100.64.0.1", "0.0.0.0", "2130706433", "0x7f.0.0.1", "[::1]", "[fe80::1]", "mon.routeur.lan", "LOCALHOST."))
            assertTrue(h, RedirectPolicy.isPrivateHostName(h))
    }

    @Test fun noms_publics_acceptes() {
        for (h in listOf("exemple.sn", "wave.com", "8.8.8.8", "172.32.0.1", "100.63.0.1", "sous.domaine.example.xyz"))
            assertFalse(h, RedirectPolicy.isPrivateHostName(h))
    }

    @Test fun adresses_resolues_privees_refusees() {
        assertTrue(RedirectPolicy.isPrivateIp(ip(127, 0, 0, 1)))
        assertTrue(RedirectPolicy.isPrivateIp(ip(192, 168, 0, 10)))
        assertTrue(RedirectPolicy.isPrivateIp(ip(224, 0, 0, 1)))
        assertFalse(RedirectPolicy.isPrivateIp(ip(8, 8, 4, 4)))
        val v6 = ByteArray(16)
        v6[15] = 1; assertTrue(RedirectPolicy.isPrivateIp(v6))                                       // ::1
        val ula = ByteArray(16); ula[0] = 0xfd.toByte(); assertTrue(RedirectPolicy.isPrivateIp(ula)) // fc00::/7
        val ll = ByteArray(16); ll[0] = 0xfe.toByte(); ll[1] = 0x80.toByte(); assertTrue(RedirectPolicy.isPrivateIp(ll))
        val mapped = ByteArray(16); mapped[10] = 0xff.toByte(); mapped[11] = 0xff.toByte(); mapped[12] = 10; mapped[15] = 1
        assertTrue(RedirectPolicy.isPrivateIp(mapped))                                               // ::ffff:10.0.0.1
        val pub = ByteArray(16); pub[0] = 0x20; pub[1] = 0x01; pub[2] = 0x48; pub[3] = 0x60
        assertFalse(RedirectPolicy.isPrivateIp(pub))
        assertTrue(RedirectPolicy.isPrivateIp(ByteArray(5)))                                         // longueur invalide : refusée
    }
}
