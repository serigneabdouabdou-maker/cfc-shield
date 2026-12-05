package sn.cfc.sunuguard.shield

import android.content.Context
import android.content.pm.PackageInfo
import android.content.pm.PackageManager
import android.os.Build
import sn.cfc.sunuguard.data.MoneyApps
import sn.cfc.sunuguard.data.ScamDatabase
import java.io.File
import java.io.FileInputStream
import java.security.MessageDigest
import java.util.zip.ZipFile
import kotlin.math.ln

/** Résultat de l'analyse d'un fichier APK AVANT son installation. */
data class ApkVerdict(
    val level: Level,
    val fileName: String,
    val path: String,
    val label: String,
    val packageName: String?,
    val sha256: String?,
    val reasons: List<String>,
    val score: Int
) {
    enum class Level { SAFE, WARN, DANGER, INVALID }

    val summary: String
        get() = when (level) {
            Level.DANGER -> "N'installez pas ce fichier : signature d'un cheval de Troie bancaire ou d'un logiciel espion."
            Level.WARN -> "Fichier à risque : installez-le seulement si vous connaissez sa source."
            Level.SAFE -> "Aucun signe malveillant détecté dans ce fichier."
            Level.INVALID -> "Ce fichier n'est pas une application Android lisible."
        }
}

/**
 * Analyse statique d'un APK, sans l'installer ni l'exécuter.
 * Lit le manifeste (permissions, services, récepteurs), l'empreinte SHA-256,
 * et la structure du fichier (charge cachée/chiffrée, comme dans le malware du faux Wave).
 */
class ApkAnalyzer(private val context: Context) {

    fun analyze(file: File, displayName: String = file.name): ApkVerdict {
        ScamDatabase.ensureLoaded(context)
        val path = file.absolutePath
        if (!file.exists() || file.length() < 1024) {
            return ApkVerdict(ApkVerdict.Level.INVALID, displayName, path, displayName, null, null, listOf("fichier vide ou illisible"), 0)
        }
        val hash = sha256(file)
        val info = readPackage(path)
        if (info == null) {
            return if (ScamDatabase.isBadApkHash(hash)) {
                ApkVerdict(ApkVerdict.Level.DANGER, displayName, path, displayName, null, hash,
                    listOf("empreinte identique à un malware connu"), 10)
            } else {
                ApkVerdict(ApkVerdict.Level.INVALID, displayName, path, displayName, null, hash,
                    listOf("manifeste Android illisible"), 0)
            }
        }

        val pkg = info.packageName
        val label = runCatching {
            info.applicationInfo?.let { ai ->
                ai.sourceDir = path; ai.publicSourceDir = path
                context.packageManager.getApplicationLabel(ai).toString()
            }
        }.getOrNull() ?: pkg

        val perms = info.requestedPermissions?.toSet() ?: emptySet()
        val reasons = mutableListOf<String>()
        var score = 0

        // --- Indicateurs connus
        if (ScamDatabase.isBadApkHash(hash)) { score += 10; reasons += "empreinte identique à un malware connu" }
        if (ScamDatabase.isBadPackage(pkg)) { score += 10; reasons += "nom de paquet d'un malware connu ($pkg)" }
        sn.cfc.sunuguard.data.StalkerwareDb.ensureLoaded(context)
        sn.cfc.sunuguard.data.StalkerwareDb.byPackage(pkg)?.let {
            score += if (it.isStalkerware) 10 else 5; reasons += "logiciel de traque connu : ${it.name}"
        }

        // --- Capacités dangereuses déclarées
        val accessibility = info.services.orEmpty().any { it.permission == "android.permission.BIND_ACCESSIBILITY_SERVICE" }
        val notifListener = info.services.orEmpty().any { it.permission == "android.permission.BIND_NOTIFICATION_LISTENER_SERVICE" }
        val deviceAdmin = info.receivers.orEmpty().any { it.permission == "android.permission.BIND_DEVICE_ADMIN" }
        val readsSms = "android.permission.READ_SMS" in perms || "android.permission.RECEIVE_SMS" in perms
        val sendsSms = "android.permission.SEND_SMS" in perms
        val overlay = "android.permission.SYSTEM_ALERT_WINDOW" in perms
        val installs = "android.permission.REQUEST_INSTALL_PACKAGES" in perms
        val allApps = "android.permission.QUERY_ALL_PACKAGES" in perms
        val calls = "android.permission.CALL_PHONE" in perms || "android.permission.READ_CALL_LOG" in perms

        if (accessibility) { score += 3; reasons += "demande le contrôle total de l'écran (accessibilité)" }
        if (readsSms) { score += 2; reasons += "lit les SMS (codes de confirmation)" }
        if (sendsSms) { score += 1; reasons += "envoie des SMS" }
        if (notifListener) { score += 2; reasons += "lit toutes les notifications" }
        if (deviceAdmin) { score += 2; reasons += "veut devenir administrateur de l'appareil" }
        if (overlay) { score += 1; reasons += "peut afficher un écran par-dessus les autres applis" }
        if (installs) { score += 1; reasons += "peut installer d'autres applications" }
        if (allApps && accessibility) { score += 1; reasons += "liste toutes vos applications" }
        if (calls) { score += 1; reasons += "accède aux appels" }

        // --- Déguisement
        val lower = label.lowercase()
        if (!MoneyApps.isOfficial(pkg) && MoneyApps.impersonatedNames.any { lower.contains(it) }) {
            score += 3; reasons += "se présente sous le nom « $label »"
        }
        if (Heuristics.looksRandom(pkg)) { score += 2; reasons += "nom de paquet aléatoire ($pkg)" }

        // --- Structure : code principal minuscule + gros bloc chiffré = chargeur de malware
        packedPayload(file)?.let { score += 3; reasons += it }

        // --- Protection collective : déjà détecté sur d'autres téléphones
        // « suspect » = simple avertissement (jamais DANGER à lui seul) ; seul « confirmé » pèse lourd.
        val localScore = score
        sn.cfc.sunuguard.data.CommunityThreats.apk(context, hash)?.let { e ->
            score += if (e.confirmed) 10 else 3
            reasons += if (e.confirmed) "fichier confirmé comme malveillant par CFC" else "fichier signalé comme suspect par d'autres téléphones (non confirmé)"
        }
        if (!sn.cfc.sunuguard.data.TrustPolicy.isProtectedApp(pkg)) sn.cfc.sunuguard.data.CommunityThreats.app(context, pkg)?.let { e ->
            score += if (e.confirmed) 10 else 3
            reasons += if (e.confirmed) "application confirmée comme malveillante par CFC" else "application signalée comme suspecte par le réseau CFC (non confirmé)"
        }

        val level = when {
            score >= 7 -> ApkVerdict.Level.DANGER
            score >= 4 -> ApkVerdict.Level.WARN
            else -> ApkVerdict.Level.SAFE
        }
        // Seule l'analyse locale est renvoyée au serveur : jamais l'avis du réseau (sinon boucle d'auto-confirmation).
        if (level == ApkVerdict.Level.DANGER && localScore >= 7) {
            val why = reasons.take(3).joinToString(" · ")
            sn.cfc.sunuguard.data.Detections.add(context, "apk", hash, true, why)
            if (!MoneyApps.isOfficial(pkg)) sn.cfc.sunuguard.data.Detections.add(context, "app", pkg, true, why)
            sn.cfc.sunuguard.data.Detections.flushAsync(context)
        }
        return ApkVerdict(level, displayName, path, label, pkg, hash, reasons, score)
    }

    @Suppress("DEPRECATION")
    private fun readPackage(path: String): PackageInfo? = runCatching {
        val flags = PackageManager.GET_PERMISSIONS or PackageManager.GET_SERVICES or PackageManager.GET_RECEIVERS
        if (Build.VERSION.SDK_INT >= 33) {
            context.packageManager.getPackageArchiveInfo(path, PackageManager.PackageInfoFlags.of(flags.toLong()))
        } else {
            context.packageManager.getPackageArchiveInfo(path, flags)
        }
    }.getOrNull()

    /** Détecte un chargeur : peu de code visible et un gros fichier interne à contenu aléatoire (chiffré). */
    private fun packedPayload(file: File): String? = runCatching {
        ZipFile(file).use { zip ->
            var dexSize = 0L
            var biggest: java.util.zip.ZipEntry? = null
            for (e in zip.entries()) {
                if (e.isDirectory) continue
                val n = e.name
                if (n.endsWith(".dex")) { dexSize += e.size; continue }
                if (n.startsWith("res/") || n.startsWith("META-INF/") || n == "resources.arsc" || n.endsWith(".png") ||
                    n.endsWith(".jpg") || n.endsWith(".webp") || n.endsWith(".ttf") || n.endsWith(".otf")
                ) continue
                if (biggest == null || e.size > biggest!!.size) biggest = e
            }
            val b = biggest ?: return@use null
            if (b.size < 1_000_000L) return@use null
            val sample = ByteArray(65_536)
            val n = zip.getInputStream(b).use { readFully(it, sample) }
            if (n < 4096) return@use null
            val h = entropy(sample, n)
            val unknownFormat = !knownMagic(sample, n)
            val mb = b.size / 1_048_576
            when {
                // Chargeur : code visible minuscule + énorme bloc binaire de format inconnu (cas du faux Wave)
                dexSize < 100_000L && b.size > dexSize * 20 && unknownFormat && h > 6.0 ->
                    "code visible minuscule (${dexSize / 1024} Ko) qui cache un gros bloc binaire chiffré (${b.name}, $mb Mo) : technique des chargeurs de malware"
                // Bloc au contenu totalement aléatoire, plus gros que tout le code
                b.size >= dexSize * 2 && unknownFormat && h > 7.9 ->
                    "contient un bloc de code chiffré caché (${b.name}, $mb Mo)"
                // Code Android brut rangé hors de son emplacement normal
                isDex(sample, n) -> "contient du code Android caché dans ${b.name} (chargement dynamique)"
                else -> null
            }
        }
    }.getOrNull()

    private fun isDex(b: ByteArray, n: Int) = n > 4 && b[0] == 'd'.code.toByte() && b[1] == 'e'.code.toByte() &&
        b[2] == 'x'.code.toByte() && b[3] == '\n'.code.toByte()

    /** Formats connus et inoffensifs (images, sons, vidéos, polices, archives, JSON…). */
    private fun knownMagic(b: ByteArray, n: Int): Boolean {
        if (n < 12) return true
        fun at(i: Int) = b[i].toInt() and 0xFF
        val sig4 = (at(0).toLong() shl 24) or (at(1).toLong() shl 16) or (at(2).toLong() shl 8) or at(3).toLong()
        return when {
            sig4 == 0x89504E47L -> true                          // PNG
            at(0) == 0xFF && at(1) == 0xD8 -> true              // JPEG
            sig4 == 0x504B0304L -> true                          // ZIP
            sig4 == 0x4F676753L -> true                          // OGG
            sig4 == 0x52494646L -> true                          // RIFF (WebP, WAV)
            at(0) == 0x49 && at(1) == 0x44 && at(2) == 0x33 -> true // MP3 (ID3)
            at(0) == 0xFF && (at(1) and 0xE0) == 0xE0 -> true   // MP3
            at(4) == 0x66 && at(5) == 0x74 && at(6) == 0x79 && at(7) == 0x70 -> true // MP4
            sig4 == 0x00010000L || sig4 == 0x4F54544FL -> true    // polices TTF / OTF
            sig4 == 0x7F454C46L -> true                          // bibliothèque native ELF
            sig4 == 0x1F8B0800L || (at(0) == 0x1F && at(1) == 0x8B) -> true // GZIP
            at(0) == '{'.code || at(0) == '['.code || at(0) == '<'.code -> true // JSON / XML / HTML
            sig4 == 0x53514C69L -> true                          // SQLite
            sig4 == 0x556E6974L -> true                          // UnityFS (jeux Unity)
            at(0) == 0xC6 && at(1) == 0x1F && at(2) == 0xBC && at(3) == 0x03 -> true // Hermes (React Native)
            else -> false
        }
    }

    private fun readFully(input: java.io.InputStream, buf: ByteArray): Int {
        var total = 0
        while (total < buf.size) {
            val r = input.read(buf, total, buf.size - total)
            if (r <= 0) break
            total += r
        }
        return total
    }

    private fun entropy(b: ByteArray, n: Int): Double {
        val counts = IntArray(256)
        for (i in 0 until n) counts[b[i].toInt() and 0xFF]++
        var h = 0.0
        for (c in counts) if (c > 0) { val p = c.toDouble() / n; h -= p * ln(p) / ln(2.0) }
        return h
    }

    private fun sha256(f: File): String? = runCatching {
        if (f.length() > 300L * 1024 * 1024) return@runCatching null
        val md = MessageDigest.getInstance("SHA-256")
        FileInputStream(f).use { input ->
            val buf = ByteArray(64 * 1024)
            while (true) { val r = input.read(buf); if (r <= 0) break; md.update(buf, 0, r) }
        }
        md.digest().joinToString("") { "%02x".format(it) }
    }.getOrNull()

    companion object {
        /** Vrai si le fichier ressemble à un APK (extension, ou archive contenant un manifeste Android). */
        fun looksLikeApk(f: File): Boolean {
            val n = f.name.lowercase()
            if (n.endsWith(".apk")) return true
            if (n.endsWith(".crdownload") || n.endsWith(".tmp") || n.startsWith(".")) return false
            if (n.contains('.') && !n.endsWith(".bin") && !n.endsWith(".zip")) return false
            if (f.length() < 50_000 || f.length() > 300L * 1024 * 1024) return false
            return runCatching {
                FileInputStream(f).use { s -> val m = ByteArray(2); s.read(m) == 2 && m[0] == 'P'.code.toByte() && m[1] == 'K'.code.toByte() } &&
                    ZipFile(f).use { it.getEntry("AndroidManifest.xml") != null && it.getEntry("classes.dex") != null }
            }.getOrDefault(false)
        }
    }
}

object Heuristics {
    /** Ex. com.s3e4.htzg.lpwa : segments courts, peu de voyelles, chiffres mélangés. */
    fun looksRandom(pkg: String): Boolean {
        val parts = pkg.split('.').drop(1).filter { it.isNotEmpty() }
        if (parts.size < 2) return false
        val weird = parts.count { p ->
            val vowels = p.count { it in "aeiouy" }
            val digitsMixed = p.any { it.isDigit() } && p.any { it.isLetter() }
            p.length in 3..6 && (vowels <= 1 || digitsMixed)
        }
        return weird >= 2 && weird >= parts.size - 1
    }

    /** Ex. psa9739qia5w : long mélange de lettres et de chiffres (sous-domaine jetable). */
    fun looksRandomLabel(label: String): Boolean {
        if (label.length < 9) return false
        val digits = label.count { it.isDigit() }
        val letters = label.count { it.isLetter() }
        return digits >= 2 && letters >= 3 && label.all { it.isLetterOrDigit() }
    }
}
