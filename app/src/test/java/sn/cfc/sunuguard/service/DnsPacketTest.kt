package sn.cfc.sunuguard.service

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Test

class DnsPacketTest {

    /** Requête DNS « A wave.com » (identifiant 0x1234, récursion demandée). */
    private fun query(name: String): ByteArray {
        val out = mutableListOf<Byte>()
        listOf(0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0).forEach { out += it.toByte() }
        name.split('.').forEach { label -> out += label.length.toByte(); label.forEach { out += it.code.toByte() } }
        out += 0.toByte()
        listOf(0x00, 0x01, 0x00, 0x01).forEach { out += it.toByte() }
        return out.toByteArray()
    }

    @Test fun lit_le_nom_demande() {
        assertEquals("wave.com", Dns.questionName(query("Wave.com")))
        assertEquals("cloud.huohaishnfv.beer", Dns.questionName(query("cloud.huohaishnfv.beer")))
    }

    @Test fun refuse_un_paquet_tronque() {
        assertNull(Dns.questionName(ByteArray(10)))
    }

    @Test fun reponse_n_existe_pas() {
        val q = query("arnaque.xyz")
        val r = Dns.nxdomain(q)
        assertNotNull(r)
        r!!
        assertEquals(q.size, r.size)
        assertEquals(0x12, r[0].toInt() and 0xFF)           // même identifiant
        assertEquals(0x34, r[1].toInt() and 0xFF)
        assertEquals(0x80, r[2].toInt() and 0x80)           // c'est une réponse
        assertEquals(3, r[3].toInt() and 0x0F)              // RCODE 3 = NXDOMAIN
        assertEquals(0, Ipv4Udp.u16(r, 6))                  // aucune réponse
        assertEquals("arnaque.xyz", Dns.questionName(r))
    }

    @Test fun paquet_ipv4_udp_aller_retour() {
        val src = byteArrayOf(10, 111, 222.toByte(), 1)
        val dst = byteArrayOf(10, 111, 222.toByte(), 2)
        val payload = query("wave.com")
        val pkt = Ipv4Udp.build(src, dst, 40000, 53, payload)
        val p = Ipv4Udp.parse(pkt)
        assertNotNull(p)
        p!!
        assertArrayEquals(src, p.src)
        assertArrayEquals(dst, p.dst)
        assertEquals(40000, p.srcPort)
        assertEquals(53, p.dstPort)
        assertArrayEquals(payload, p.payload)
        // Somme de contrôle de l'en-tête IPv4 valide : la somme complète vaut 0xFFFF.
        var sum = 0L
        for (i in 0 until 20 step 2) sum += Ipv4Udp.u16(pkt, i)
        while (sum shr 16 != 0L) sum = (sum and 0xFFFF) + (sum shr 16)
        assertEquals(0xFFFF, sum.toInt())
    }

    @Test fun ignore_ce_qui_n_est_pas_ipv4_udp() {
        val pkt = Ipv4Udp.build(ByteArray(4), ByteArray(4), 1, 53, ByteArray(4))
        pkt[9] = 6 // TCP
        assertNull(Ipv4Udp.parse(pkt))
        pkt[0] = 0x60 // IPv6
        assertNull(Ipv4Udp.parse(pkt))
    }
}
