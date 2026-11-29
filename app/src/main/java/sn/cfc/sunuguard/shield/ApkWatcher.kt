package sn.cfc.sunuguard.shield

import android.content.Context
import android.os.Build
import android.os.Environment
import android.os.FileObserver
import android.os.Handler
import sn.cfc.sunuguard.AlertActivity
import sn.cfc.sunuguard.Notifier
import sn.cfc.sunuguard.Protection
import sn.cfc.sunuguard.data.EventLog
import sn.cfc.sunuguard.data.ShieldEvent
import java.io.File

/**
 * Bouclier anti-APK : surveille les dossiers où arrivent les fichiers téléchargés
 * (Téléchargements, WhatsApp, Telegram, Bluetooth…) et analyse chaque APK dès qu'il apparaît,
 * AVANT que l'utilisateur ne l'ouvre pour l'installer.
 */
class ApkWatcher(private val context: Context, private val handler: Handler) {

    private val observers = mutableListOf<FileObserver>()
    private val seen = HashMap<String, Long>() // chemin -> taille+date déjà analysés
    private val analyzer = ApkAnalyzer(context)

    fun watchedDirs(): List<File> {
        val root = Environment.getExternalStorageDirectory()
        val dl = Environment.getExternalStoragePublicDirectory(Environment.DIRECTORY_DOWNLOADS)
        return listOf(
            dl,
            File(dl, "Telegram"),
            File(dl, "WhatsApp"),
            File(dl, "Nearby Share"),
            File(dl, "Quick Share"),
            File(root, "Bluetooth"),
            File(root, "Telegram/Telegram Documents"),
            File(root, "Android/media/com.whatsapp/WhatsApp/Media/WhatsApp Documents"),
            File(root, "Android/media/com.whatsapp.w4b/WhatsApp Business/Media/WhatsApp Business Documents"),
            File(root, "Android/media/org.telegram.messenger/Telegram/Telegram Documents"),
            File(root, "Xender"), File(root, "SHAREit/apps"), File(root, "XShare")
        ).filter { it.isDirectory }
    }

    fun start() {
        if (!Protection.allFilesAccess(context)) return
        stop()
        watchedDirs().forEach { dir ->
            val mask = FileObserver.CLOSE_WRITE or FileObserver.MOVED_TO
            val obs = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                object : FileObserver(dir, mask) {
                    override fun onEvent(event: Int, path: String?) { onFile(dir, path) }
                }
            } else {
                @Suppress("DEPRECATION")
                object : FileObserver(dir.absolutePath, mask) {
                    override fun onEvent(event: Int, path: String?) { onFile(dir, path) }
                }
            }
            runCatching { obs.startWatching(); observers += obs }
        }
        handler.post { sweep() }
    }

    fun stop() {
        observers.forEach { runCatching { it.stopWatching() } }
        observers.clear()
    }

    private fun onFile(dir: File, name: String?) {
        name ?: return
        // laisser le temps à l'écriture de se terminer
        handler.postDelayed({ check(File(dir, name)) }, 1500)
    }

    /** Balayage complet (au démarrage puis périodiquement, au cas où un événement serait manqué). */
    fun sweep() {
        if (!Protection.allFilesAccess(context)) return
        watchedDirs().forEach { dir ->
            dir.listFiles()?.forEach { f -> if (f.isFile) check(f) }
        }
    }

    private fun check(f: File) {
        if (!f.isFile) return
        val key = f.absolutePath
        val stamp = f.length() * 31 + f.lastModified()
        if (seen[key] == stamp) return
        if (!ApkAnalyzer.looksLikeApk(f)) { seen[key] = stamp; return }
        seen[key] = stamp
        val v = analyzer.analyze(f)
        report(context, v, silentIfSafe = false)
    }

    companion object {
        /** Journalise et alerte selon le verdict (utilisé aussi pour les analyses manuelles). */
        fun report(context: Context, v: ApkVerdict, silentIfSafe: Boolean = true) {
            when (v.level) {
                ApkVerdict.Level.DANGER -> {
                    EventLog.add(context, ShieldEvent.Kind.FILE, ShieldEvent.Severity.DANGER,
                        "APK dangereux : ${v.label}", "${v.fileName} — ${v.reasons.joinToString(" · ")}")
                    Notifier.critical(
                        context, "Fichier piégé détecté",
                        "« ${v.fileName} » (${v.label}) est un cheval de Troie : ${v.reasons.take(4).joinToString(", ")}. " +
                            "Ne l'installez pas et supprimez-le.",
                        pkg = null, kind = AlertActivity.KIND_FILE, path = v.path.ifEmpty { null }
                    )
                }
                ApkVerdict.Level.WARN -> {
                    EventLog.add(context, ShieldEvent.Kind.FILE, ShieldEvent.Severity.WARN,
                        "APK à risque : ${v.label}", "${v.fileName} — ${v.reasons.joinToString(" · ")}")
                    Notifier.info(context, v.path.hashCode(), "Fichier APK à risque : ${v.label}",
                        "${v.reasons.take(3).joinToString(", ")}. Installez-le seulement si vous connaissez sa source.")
                }
                ApkVerdict.Level.SAFE -> if (!silentIfSafe) {
                    EventLog.add(context, ShieldEvent.Kind.FILE, ShieldEvent.Severity.INFO,
                        "APK analysé : ${v.label}", "${v.fileName} — aucun signe malveillant")
                }
                ApkVerdict.Level.INVALID -> {}
            }
        }
    }
}
