package sn.cfc.sunuguard.data

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test

/** Doit donner la même forme que cfc_normalize côté serveur, sinon les empreintes ne correspondent pas. */
class PhoneNormalizeTest {
    @Test fun formats_senegalais() {
        val e164 = "+221771234567"
        assertEquals(e164, CommunityThreats.normalizePhone("77 123 45 67"))
        assertEquals(e164, CommunityThreats.normalizePhone("771234567"))
        assertEquals(e164, CommunityThreats.normalizePhone("00221 77 123 45 67"))
        assertEquals(e164, CommunityThreats.normalizePhone("+221 77-123-45-67"))
    }

    @Test fun vide() {
        assertNull(CommunityThreats.normalizePhone(""))
        assertNull(CommunityThreats.normalizePhone(null))
    }

    @Test fun empreinte_sha256_stable() {
        assertEquals("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad", CommunityThreats.sha256("abc"))
    }
}
