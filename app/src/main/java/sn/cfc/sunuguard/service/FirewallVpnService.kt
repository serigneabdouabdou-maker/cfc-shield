package sn.cfc.sunuguard.service

import android.app.PendingIntent
import android.content.Intent
import android.net.ConnectivityManager
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import android.system.OsConstants
import sn.cfc.sunuguard.MainActivity
import sn.cfc.sunuguard.Notifier
import sn.cfc.sunuguard.data.EventLog
import sn.cfc.sunuguard.data.Prefs
import sn.cfc.sunuguard.data.ScamDatabase
import sn.cfc.sunuguard.data.ShieldEvent
import java.io.FileInputStream
import java.io.FileOutputStream
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.Inet4Address
import java.net.InetAddress
import java.net.InetSocketAddress
import sn.cfc.sunuguard.net.NetLog
import java.util.concurrent.ArrayBlockingQueue
import java.util.concurrent.ThreadPoolExecutor
import java.util.concurrent.TimeUnit

/**
 * Pare-feu réseau LOCAL par filtrage DNS.
 *
 * Principe : un VPN local qui ne capture QUE les requêtes DNS (« quelle est l'adresse de ce site ? »).
 * Si le site est dans la base des domaines malveillants (sites piégés, serveurs de commande des
 * logiciels espions), la réponse est « ce site n'existe pas » : la connexion n'a jamais lieu,
 * pour toutes les applications du téléphone, y compris un malware déjà installé.
 * Les autres requêtes sont transmises normalement. Le reste du trafic ne passe pas par le VPN.
 * Les requêtes DNS ne sont jamais envoyées à CFC (seuls les domaines jugés dangereux par l'analyse des liens
 * peuvent être partagés, si l'utilisateur laisse la protection collective activée).
 *
 * Limites : seul le DNS classique (UDP 53) est filtré. Le « DNS privé » d'Android en mode « nom d'hôte »
 * passe à côté (détecté et signalé, voir net/PrivateDns) ; le DNS-over-HTTPS des navigateurs est
 * neutralisé (voir DnsBypass) ; une appli qui contacte directement une adresse IP n'est pas filtrée.
 */
class FirewallVpnService : VpnService() {

    private var tun: ParcelFileDescriptor? = null
    private var reader: Thread? = null
    // File bornée : sur un réseau lent, les requêtes en trop sont abandonnées (l'appli redemande)
    // au lieu de s'accumuler sans fin en mémoire.
    private val pool = ThreadPoolExecutor(4, 4, 30L, TimeUnit.SECONDS, ArrayBlockingQueue(MAX_PENDING),
        ThreadPoolExecutor.DiscardPolicy())
    private var upstream: List<InetAddress> = emptyList()
    private val lastNotified = HashMap<String, Long>()

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (intent?.action == ACTION_STOP) {
            stopVpn()
            stopSelf()
            return START_NOT_STICKY
        }
        if (!sn.cfc.sunuguard.licence.Licence.full(this)) {
            sn.cfc.sunuguard.Notifier.info(this, 7801, "Pare-feu CFC en pause",
                "L'essai gratuit est terminé : activez une licence CFC pour relancer le pare-feu.")
            stopSelf()
            return START_NOT_STICKY
        }
        startVpn()
        return START_STICKY
    }

    override fun onRevoke() {
        Prefs.setFirewallWanted(this, false)
        stopVpn()
        super.onRevoke()
    }

    override fun onDestroy() {
        stopVpn()
        pool.shutdownNow()
        super.onDestroy()
    }

    private fun startVpn() {
        if (tun != null) return
        ScamDatabase.ensureLoaded(this)
        sn.cfc.sunuguard.data.StalkerwareDb.ensureLoaded(this)
        upstream = findUpstreamDns()

        val configure = PendingIntent.getActivity(
            this, 0, Intent(this, MainActivity::class.java),
            PendingIntent.FLAG_UPDATE_CURRENT or (if (Build.VERSION.SDK_INT >= 23) PendingIntent.FLAG_IMMUTABLE else 0)
        )
        val builder = Builder()
            .setSession("CFC-Shield pare-feu")
            .addAddress(VPN_ADDRESS, 32)
            .addRoute(VPN_DNS, 32)
            .addDnsServer(VPN_DNS)
            .setBlocking(true)
            .setConfigureIntent(configure)
        runCatching { builder.addDisallowedApplication(packageName) }
        // Laisser passer l'IPv6 normalement (sinon Android le bloquerait).
        runCatching { builder.allowFamily(OsConstants.AF_INET6) }
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) builder.setMetered(false)

        val fd = runCatching { builder.establish() }.getOrNull() ?: return
        tun = fd
        running = true
        EventLog.add(this, ShieldEvent.Kind.NETWORK, ShieldEvent.Severity.INFO, "Pare-feu activé",
            "Filtrage des sites malveillants pour toutes les applications.")
        reader = Thread({ readLoop(fd) }, "cfc-dns-reader").also { it.start() }
        sn.cfc.sunuguard.net.PrivateDns.warnIfStrict(this)
    }

    private fun stopVpn() {
        running = false
        runCatching { NetLog.save(this) }
        reader?.interrupt()
        reader = null
        runCatching { tun?.close() }
        tun = null
    }

    private fun findUpstreamDns(): List<InetAddress> {
        val out = mutableListOf<InetAddress>()
        runCatching {
            val cm = getSystemService(ConnectivityManager::class.java)
            val net = cm.activeNetwork
            cm.getLinkProperties(net)?.dnsServers?.filterIsInstance<Inet4Address>()?.forEach { out += it }
        }
        out.removeAll { it.hostAddress == VPN_DNS }
        out += InetAddress.getByName("1.1.1.1")
        out += InetAddress.getByName("8.8.8.8")
        return out.distinct()
    }

    private fun readLoop(fd: ParcelFileDescriptor) {
        val input = FileInputStream(fd.fileDescriptor)
        val output = FileOutputStream(fd.fileDescriptor)
        val buf = ByteArray(32767)
        while (!Thread.currentThread().isInterrupted) {
            val n = try { input.read(buf) } catch (e: Exception) { break }
            if (n <= 0) { if (n < 0) break else continue }
            val pkt = buf.copyOf(n)
            runCatching { handlePacket(pkt, output) }
        }
    }

    private fun handlePacket(pkt: ByteArray, out: FileOutputStream) {
        val ip = Ipv4Udp.parse(pkt) ?: return
        if (ip.dstPort != 53) return
        val query = ip.payload
        val qname = Dns.questionName(query) ?: return
        val uid = ownerUid(ip)
        val pkg = if (uid >= 0) runCatching { packageManager.getPackagesForUid(uid)?.firstOrNull() }.getOrNull() else null

        if (DnsBypass.isDohEndpoint(qname)) {
            // DNS chiffré d'un navigateur : réponse « n'existe pas » pour qu'il repasse par le pare-feu.
            Dns.nxdomain(query)?.let { write(out, Ipv4Udp.build(ip.dst, ip.src, 53, ip.srcPort, it)) }
            return
        }
        // Politique MISSION 01 : seuls les sites confirmés par CFC, les indicateurs intégrés, les flux publics et les listes de
        // l'utilisateur sont bloqués. Un site « suspect » ou jugé par une simple analyse locale n'est jamais bloqué ici.
        val malicious = ScamDatabase.isScamDomain(qname) || sn.cfc.sunuguard.data.StalkerwareDb.isTrackerHost(qname)
        val appBlocked = pkg != null && pkg in Prefs.netBlockedApps(this)
        if (uid >= 0) runCatching { NetLog.record(this, uid, qname, malicious || appBlocked) }
        if (malicious || appBlocked) {
            val reply = Dns.nxdomain(query) ?: return
            write(out, Ipv4Udp.build(ip.dst, ip.src, 53, ip.srcPort, reply))
            if (malicious) onBlocked(qname, pkg)
            return
        }
        pool.execute {
            val reply = forward(query) ?: return@execute
            runCatching { write(out, Ipv4Udp.build(ip.dst, ip.src, 53, ip.srcPort, reply)) }
        }
    }

    private fun forward(query: ByteArray): ByteArray? {
        for (server in upstream) {
            val r = runCatching {
                DatagramSocket().use { s ->
                    protect(s)
                    s.soTimeout = UPSTREAM_TIMEOUT_MS
                    s.send(DatagramPacket(query, query.size, server, 53))
                    val rb = ByteArray(4096)
                    val p = DatagramPacket(rb, rb.size)
                    s.receive(p)
                    rb.copyOf(p.length)
                }
            }.getOrNull()
            if (r != null) return r
        }
        return null
    }

    @Synchronized
    private fun write(out: FileOutputStream, packet: ByteArray) = out.write(packet)

    /** Android 10+ : quelle application a envoyé cette requête DNS. */
    private fun ownerUid(ip: Ipv4Udp.Packet): Int {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.Q) return -1
        return runCatching {
            val cm = getSystemService(ConnectivityManager::class.java)
            cm.getConnectionOwnerUid(OsConstants.IPPROTO_UDP,
                InetSocketAddress(InetAddress.getByAddress(ip.src), ip.srcPort),
                InetSocketAddress(InetAddress.getByAddress(ip.dst), ip.dstPort))
        }.getOrDefault(-1)
    }

    private fun onBlocked(domain: String, pkg: String?) {
        Prefs.incBlockedDns(this)
        val now = System.currentTimeMillis()
        synchronized(lastNotified) {
            if (now - (lastNotified[domain] ?: 0L) < 5 * 60_000L) return
            lastNotified[domain] = now
        }
        val who = pkg?.let { p -> runCatching { packageManager.getApplicationLabel(packageManager.getApplicationInfo(p, 0)).toString() }.getOrNull() ?: p }
        EventLog.add(this, ShieldEvent.Kind.NETWORK, ShieldEvent.Severity.DANGER, "Site malveillant bloqué",
            domain + (who?.let { " — demandé par $it ($pkg)" } ?: ""))
        Notifier.info(this, domain.hashCode(), "Connexion dangereuse bloquée",
            "${who ?: "Une application"} a tenté de joindre $domain, connu comme malveillant. La connexion a été coupée.")
    }

    companion object {
        const val ACTION_START = "sn.cfc.sunuguard.FW_START"
        const val ACTION_STOP = "sn.cfc.sunuguard.FW_STOP"
        private const val VPN_ADDRESS = "10.111.222.1"
        private const val VPN_DNS = "10.111.222.2"
        private const val MAX_PENDING = 256
        private const val UPSTREAM_TIMEOUT_MS = 2500
        @Volatile var running = false
    }
}

/** Lecture/écriture minimale de paquets IPv4 + UDP. */
internal object Ipv4Udp {
    class Packet(val src: ByteArray, val dst: ByteArray, val srcPort: Int, val dstPort: Int, val payload: ByteArray)

    fun parse(p: ByteArray): Packet? {
        if (p.size < 28) return null
        val version = (p[0].toInt() shr 4) and 0xF
        if (version != 4) return null
        val ihl = (p[0].toInt() and 0x0F) * 4
        if (p[9].toInt() != 17 || p.size < ihl + 8) return null // UDP uniquement
        val total = u16(p, 2).coerceAtMost(p.size)
        val srcPort = u16(p, ihl)
        val dstPort = u16(p, ihl + 2)
        val udpLen = u16(p, ihl + 4)
        val end = (ihl + udpLen).coerceAtMost(total)
        if (end <= ihl + 8) return null
        return Packet(p.copyOfRange(12, 16), p.copyOfRange(16, 20), srcPort, dstPort, p.copyOfRange(ihl + 8, end))
    }

    fun build(src: ByteArray, dst: ByteArray, srcPort: Int, dstPort: Int, payload: ByteArray): ByteArray {
        val udpLen = 8 + payload.size
        val total = 20 + udpLen
        val b = ByteArray(total)
        b[0] = 0x45
        put16(b, 2, total)
        b[6] = 0x40 // ne pas fragmenter
        b[8] = 64   // TTL
        b[9] = 17   // UDP
        System.arraycopy(src, 0, b, 12, 4)
        System.arraycopy(dst, 0, b, 16, 4)
        put16(b, 10, checksum(b, 0, 20))
        put16(b, 20, srcPort)
        put16(b, 22, dstPort)
        put16(b, 24, udpLen)
        // somme de contrôle UDP = 0 (autorisé en IPv4)
        System.arraycopy(payload, 0, b, 28, payload.size)
        return b
    }

    private fun checksum(b: ByteArray, off: Int, len: Int): Int {
        var sum = 0L
        var i = off
        while (i < off + len) {
            sum += ((b[i].toInt() and 0xFF) shl 8) or (b[i + 1].toInt() and 0xFF)
            i += 2
        }
        while (sum shr 16 != 0L) sum = (sum and 0xFFFF) + (sum shr 16)
        return (sum.inv() and 0xFFFF).toInt()
    }

    fun u16(b: ByteArray, o: Int) = ((b[o].toInt() and 0xFF) shl 8) or (b[o + 1].toInt() and 0xFF)
    private fun put16(b: ByteArray, o: Int, v: Int) {
        b[o] = (v shr 8).toByte(); b[o + 1] = v.toByte()
    }
}

/** Lecture du nom demandé dans une requête DNS et fabrication d'une réponse « n'existe pas ». */
internal object Dns {
    fun questionName(q: ByteArray): String? {
        if (q.size < 17) return null
        if (Ipv4Udp.u16(q, 4) < 1) return null // QDCOUNT
        val sb = StringBuilder()
        var i = 12
        while (i < q.size) {
            val len = q[i].toInt() and 0xFF
            if (len == 0) return sb.toString().lowercase()
            if (len and 0xC0 != 0) return null
            if (i + 1 + len > q.size) return null
            if (sb.isNotEmpty()) sb.append('.')
            for (k in 1..len) sb.append((q[i + k].toInt() and 0xFF).toChar())
            i += len + 1
        }
        return null
    }

    private fun questionEnd(q: ByteArray): Int? {
        var i = 12
        while (i < q.size) {
            val len = q[i].toInt() and 0xFF
            if (len == 0) return (i + 1 + 4).takeIf { it <= q.size }
            i += len + 1
        }
        return null
    }

    fun nxdomain(q: ByteArray): ByteArray? {
        val end = questionEnd(q) ?: return null
        val r = q.copyOf(end)
        r[2] = (0x80 or (q[2].toInt() and 0x79)).toByte() // QR=1, opcode et RD conservés
        r[3] = (0x80 or 0x03).toByte()                    // RA=1, RCODE=3 (NXDOMAIN)
        r[4] = 0; r[5] = 1                                // 1 question
        for (k in 6..11) r[k] = 0                         // pas de réponse
        return r
    }
}
