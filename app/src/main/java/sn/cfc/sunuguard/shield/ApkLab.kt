package sn.cfc.sunuguard.shield

import android.content.Context
import android.content.pm.PackageInfo
import android.content.pm.PackageManager
import android.os.Build
import sn.cfc.sunuguard.CompanyInfo
import java.io.File
import java.io.InputStream
import java.security.MessageDigest
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import java.util.zip.ZipFile

/**
 * Analyseur d'APK de laboratoire (analyse statique, sans exécution).
 * Extrait les indicateurs cachés dans le code et les ressources (serveurs, domaines, IP, clés Firebase,
 * jetons Telegram…), liste les composants, les capacités sensibles et les familles mentionnées,
 * et produit une fiche exportable — comme la fiche d'indicateurs remise à Wave.
 */
object ApkLab {

    data class Result(
        val fileName: String,
        val verdict: ApkVerdict,
        val sha256: String?, val sha1: String?, val md5: String?,
        val size: Long,
        val packageName: String?, val versionName: String?, val minSdk: Int?, val targetSdk: Int?,
        val permissions: List<String>,
        val activities: Int, val services: List<String>, val receivers: List<String>, val providers: Int,
        val dexFiles: List<Pair<String, Long>>, val nativeLibs: List<String>, val bigAssets: List<Pair<String, Long>>,
        val urls: List<String>, val domains: List<String>, val ips: List<String>,
        val firebase: List<String>, val telegram: List<String>, val emails: List<String>,
        val capabilities: List<String>, val families: List<String>,
        val encryptedHint: Boolean
    )

    private val urlRx = Regex("""(?i)\b(?:https?|wss?|ftp)://[A-Za-z0-9._~:/?#\[\]@!$&'*+,;=%-]{4,200}""")
    private val tlds = "com|net|org|info|xyz|top|beer|click|icu|monster|cfd|sbs|shop|live|buzz|rest|lol|site|online|store|app|link|io|me|co|cc|tk|ml|ga|cf|gq|sn|ci|ru|cn|su|pw|biz|club|fun|vip|win|work|space|tech|website|pro|in|ly|to|ws"
    private val domainRx = Regex("""(?i)\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?:$tlds)\b""")
    private val ipRx = Regex("""\b(?:25[0-5]|2[0-4]\d|1?\d?\d)(?:\.(?:25[0-5]|2[0-4]\d|1?\d?\d)){3}\b""")
    private val fbKeyRx = Regex("""AIza[0-9A-Za-z_-]{35}""")
    private val fbAppRx = Regex("""\b1:\d{9,14}:android:[0-9a-f]{10,}\b""")
    private val fbDbRx = Regex("""(?i)\b[a-z0-9-]+\.(?:firebaseio\.com|firebaseapp\.com|appspot\.com)\b""")
    private val tgRx = Regex("""\b\d{8,10}:[A-Za-z0-9_-]{35}\b""")
    private val mailRx = Regex("""\b[A-Za-z0-9._%+-]{2,40}@[A-Za-z0-9.-]{2,60}\.[A-Za-z]{2,10}\b""")

    private val codePrefixes = setOf("com", "org", "net", "io", "java", "javax", "kotlin", "kotlinx", "android", "androidx",
        "dalvik", "sun", "okhttp3", "retrofit2", "me", "in", "co", "app", "cn")
    private val benign = listOf("android.com", "google.com", "googleapis.com", "gstatic.com", "w3.org", "apache.org",
        "xmlpull.org", "jetbrains.org", "kotlinlang.org", "firebase.google.com", "crashlytics.com", "github.com",
        "schemas.microsoft.com", "ns.adobe.com", "purl.org", "xml.org", "json.org", "example.com", "googleadservices.com",
        "doubleclick.net", "googlesyndication.com", "facebook.com", "fb.com", "gradle.org", "mozilla.org", "unicode.org")

    private val capabilityMarkers = linkedMapOf(
        "dispatchGesture" to "Simule des gestes (clics à la place de l'utilisateur)",
        "performGlobalAction" to "Actions système à distance (retour, accueil, notifications)",
        "TYPE_APPLICATION_OVERLAY" to "Affiche des écrans par-dessus les autres applis",
        "MediaProjection" to "Capture ou diffuse l'écran",
        "sendTextMessage" to "Envoie des SMS",
        "SMS_RECEIVED" to "Intercepte les SMS reçus",
        "DevicePolicyManager" to "Utilise les droits d'administrateur",
        "lockNow" to "Peut verrouiller le téléphone",
        "DexClassLoader" to "Charge du code caché à l'exécution",
        "InMemoryDexClassLoader" to "Charge du code en mémoire sans fichier",
        "WebSocket" to "Canal temps réel avec un serveur",
        "getInstalledPackages" to "Liste les applis installées",
        "setComponentEnabledSetting" to "Peut masquer son icône",
        "REQUEST_IGNORE_BATTERY_OPTIMIZATIONS" to "Évite d'être endormi par la batterie",
        "addJavascriptInterface" to "Pont JavaScript dans une page web (injection)",
        "KeyguardManager" to "Interagit avec l'écran de verrouillage",
        "AudioRecord" to "Enregistre le micro",
        "Camera2" to "Utilise l'appareil photo",
        "getLastKnownLocation" to "Lit la position"
    )

    private val familyMarkers = listOf("cerberus", "anubis", "hydra", "ermac", "octo", "sharkbot", "teabot", "spynote",
        "ahmyth", "craxs", "cypher", "medusa", "xenomorph", "godfather", "brata", "flubot", "alien", "gigabud", "spyagent")

    fun analyze(ctx: Context, file: File, displayName: String = file.name): Result {
        val verdict = ApkAnalyzer(ctx).analyze(file, displayName)
        val info = readInfo(ctx, file.absolutePath)
        val strings = LinkedHashSet<String>()
        val dex = mutableListOf<Pair<String, Long>>()
        val libs = sortedSetOf<String>()
        val assets = mutableListOf<Pair<String, Long>>()
        var budget = 80L * 1024 * 1024

        runCatching {
            ZipFile(file).use { zip ->
                for (e in zip.entries()) {
                    if (e.isDirectory) continue
                    val n = e.name
                    when {
                        n.endsWith(".dex") -> dex += n to e.size
                        n.startsWith("lib/") && n.endsWith(".so") -> libs += n.substringAfterLast('/') + " (" + n.split('/').getOrNull(1) + ")"
                        n.startsWith("assets/") && e.size > 300_000 -> assets += n to e.size
                    }
                    val scan = n.endsWith(".dex") || n.endsWith(".so") || n.startsWith("assets/") ||
                        n.endsWith(".json") || n.endsWith(".xml") && !n.startsWith("res/") || n.endsWith(".js") || n.endsWith(".html")
                    if (!scan || budget <= 0) continue
                    val max = minOf(e.size.takeIf { it > 0 } ?: 8_000_000L, 24L * 1024 * 1024, budget)
                    budget -= max
                    zip.getInputStream(e).use { extractStrings(it, max, strings) }
                }
            }
        }

        val all = strings.joinToString("\n")
        val urls = urlRx.findAll(all).map { it.value.trimEnd('.', ',', ')', '"', '\'') }.filterNot { u -> benign.any { u.contains(it) } }
            .distinct().take(150).toList()
        val domains = domainRx.findAll(all).map { it.value.lowercase() }
            .filter { d -> d.substringBefore('.') !in codePrefixes && benign.none { d == it || d.endsWith(".$it") } && d.length <= 80 }
            .distinct().take(200).toList()
        val ips = ipRx.findAll(all).map { it.value }
            .filter { it != "0.0.0.0" && !it.startsWith("127.") && !it.startsWith("255.") && it.split('.').count { p -> p.length > 1 } >= 2 }
            .distinct().take(80).toList()
        val firebase = (fbKeyRx.findAll(all) + fbAppRx.findAll(all) + fbDbRx.findAll(all)).map { it.value }.distinct().take(30).toList()
        val telegram = tgRx.findAll(all).map { it.value }.distinct().take(10).toList()
        val emails = mailRx.findAll(all).map { it.value }.filterNot { m -> benign.any { m.endsWith(it) } }.distinct().take(30).toList()
        val caps = capabilityMarkers.filterKeys { all.contains(it) }.values.toList()
        val lower = all.lowercase()
        val fams = familyMarkers.filter { Regex("""\b$it\b""").containsMatchIn(lower) }
        val encrypted = verdict.reasons.any { it.contains("chiffr") || it.contains("caché") }

        return Result(
            fileName = displayName, verdict = verdict,
            sha256 = hash(file, "SHA-256"), sha1 = hash(file, "SHA-1"), md5 = hash(file, "MD5"), size = file.length(),
            packageName = info?.packageName, versionName = info?.versionName,
            minSdk = if (Build.VERSION.SDK_INT >= 24) info?.applicationInfo?.minSdkVersion else null,
            targetSdk = info?.applicationInfo?.targetSdkVersion,
            permissions = info?.requestedPermissions?.map { it.removePrefix("android.permission.") }?.sorted() ?: emptyList(),
            activities = info?.activities?.size ?: 0,
            services = info?.services?.map { s -> s.name + (s.permission?.let { p -> " [" + p.substringAfterLast('.') + "]" } ?: "") } ?: emptyList(),
            receivers = info?.receivers?.map { r -> r.name + (r.permission?.let { p -> " [" + p.substringAfterLast('.') + "]" } ?: "") } ?: emptyList(),
            providers = info?.providers?.size ?: 0,
            dexFiles = dex, nativeLibs = libs.toList(), bigAssets = assets.sortedByDescending { it.second },
            urls = urls, domains = domains, ips = ips, firebase = firebase, telegram = telegram, emails = emails,
            capabilities = caps, families = fams, encryptedHint = encrypted
        )
    }

    /** Applique les chaînes ASCII imprimables (≥ 5 caractères) d'un flux, comme la commande « strings ». */
    private fun extractStrings(input: InputStream, max: Long, out: MutableSet<String>) {
        val buf = ByteArray(64 * 1024)
        val sb = StringBuilder()
        var read = 0L
        while (read < max && out.size < 200_000) {
            val n = input.read(buf); if (n <= 0) break
            read += n
            for (i in 0 until n) {
                val b = buf[i].toInt() and 0xFF
                if (b in 0x20..0x7E) { if (sb.length < 400) sb.append(b.toChar()) }
                else { if (sb.length >= 5) out += sb.toString(); sb.setLength(0) }
            }
        }
        if (sb.length >= 5) out += sb.toString()
    }

    @Suppress("DEPRECATION")
    private fun readInfo(ctx: Context, path: String): PackageInfo? = runCatching {
        val flags = PackageManager.GET_PERMISSIONS or PackageManager.GET_ACTIVITIES or PackageManager.GET_SERVICES or
            PackageManager.GET_RECEIVERS or PackageManager.GET_PROVIDERS
        if (Build.VERSION.SDK_INT >= 33) ctx.packageManager.getPackageArchiveInfo(path, PackageManager.PackageInfoFlags.of(flags.toLong()))
        else ctx.packageManager.getPackageArchiveInfo(path, flags)
    }.getOrNull()

    private fun hash(f: File, algo: String): String? = runCatching {
        val md = MessageDigest.getInstance(algo)
        f.inputStream().use { s -> val b = ByteArray(64 * 1024); while (true) { val n = s.read(b); if (n <= 0) break; md.update(b, 0, n) } }
        md.digest().joinToString("") { "%02x".format(it) }
    }.getOrNull()

    /** Fiche texte exportable (indicateurs + profil), au format de la fiche remise à Wave. */
    fun toText(r: Result): String = buildString {
        val fmt = SimpleDateFormat("dd/MM/yyyy HH:mm", Locale.FRENCH)
        appendLine("# Fiche d'analyse de laboratoire — CFC-Shield")
        appendLine("# ${CompanyInfo.COMPANY} — ${fmt.format(Date())}")
        appendLine("# Analyse statique, sans exécution. Indicateurs extraits automatiquement : à vérifier.")
        appendLine()
        appendLine("Fichier\t${r.fileName} (${r.size} octets)")
        appendLine("Verdict\t${r.verdict.level} — ${r.verdict.reasons.joinToString(" ; ")}")
        r.sha256?.let { appendLine("SHA-256\t$it") }
        r.sha1?.let { appendLine("SHA-1\t$it") }
        r.md5?.let { appendLine("MD5\t$it") }
        r.packageName?.let { appendLine("Paquet\t$it (version ${r.versionName}, minSdk ${r.minSdk}, targetSdk ${r.targetSdk})") }
        appendLine("Code\t${r.dexFiles.size} DEX : ${r.dexFiles.joinToString { "${it.first} ${it.second} o" }}")
        if (r.nativeLibs.isNotEmpty()) appendLine("Natif\t${r.nativeLibs.joinToString()}")
        if (r.bigAssets.isNotEmpty()) appendLine("Gros fichiers\t${r.bigAssets.joinToString { "${it.first} ${it.second} o" }}")
        if (r.encryptedHint) appendLine("Note\tCharge chiffrée détectée : les indicateurs du code caché n'apparaissent qu'après déchiffrement.")
        fun sec(title: String, l: List<String>) { if (l.isNotEmpty()) { appendLine(); appendLine("## $title (${l.size})"); l.forEach { appendLine(it) } } }
        sec("URL", r.urls); sec("Domaines", r.domains); sec("Adresses IP", r.ips); sec("Firebase", r.firebase)
        sec("Jetons Telegram", r.telegram); sec("E-mails", r.emails); sec("Capacités repérées", r.capabilities)
        sec("Familles mentionnées (indice faible)", r.families); sec("Services", r.services); sec("Récepteurs", r.receivers)
        sec("Permissions", r.permissions)
    }

    fun saveText(ctx: Context, r: Result): File {
        val dir = File(ctx.cacheDir, "lab").apply { mkdirs() }
        val name = "CFC-Labo_" + (r.packageName ?: r.fileName).replace(Regex("[^A-Za-z0-9._-]"), "_").take(40) + ".txt"
        return File(dir, name).apply { writeText(toText(r)) }
    }
}
