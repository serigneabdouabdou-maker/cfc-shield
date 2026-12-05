package sn.cfc.sunuguard.service

import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class DnsBypassTest {
    @Test fun canari_firefox_et_doh_des_navigateurs_bloques() {
        assertTrue(DnsBypass.isDohEndpoint("use-application-dns.net"))
        assertTrue(DnsBypass.isDohEndpoint("mozilla.cloudflare-dns.com."))
        assertTrue(DnsBypass.isDohEndpoint("DOH.OPENDNS.COM"))
    }

    @Test fun dns_prive_android_et_sites_normaux_non_touches() {
        // Bloquer ces noms couperait Internet chez qui a réglé « DNS privé » : on avertit à la place.
        assertFalse(DnsBypass.isDohEndpoint("dns.google"))
        assertFalse(DnsBypass.isDohEndpoint("one.one.one.one"))
        assertFalse(DnsBypass.isDohEndpoint("1dot1dot1dot1.cloudflare-dns.com"))
        assertFalse(DnsBypass.isDohEndpoint("wave.com"))
        assertFalse(DnsBypass.isDohEndpoint(null))
    }
}
