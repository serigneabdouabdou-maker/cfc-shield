package sn.cfc.sunuguard.shield

import android.content.Context
import android.net.Uri
import android.provider.OpenableColumns
import java.io.File

/** Analyse un APK reçu sous forme d'URI (sélecteur de fichiers, « Ouvrir avec », « Partager »). */
object UriScan {
    fun analyze(ctx: Context, uri: Uri): ApkVerdict {
        val name = displayName(ctx, uri) ?: "fichier.apk"
        val dir = File(ctx.cacheDir, "scan").apply { mkdirs() }
        dir.listFiles()?.forEach { it.delete() }
        val tmp = File(dir, "a_analyser.apk")
        return try {
            ctx.contentResolver.openInputStream(uri)?.use { input -> tmp.outputStream().use { input.copyTo(it) } }
            val v = ApkAnalyzer(ctx).analyze(tmp, name)
            // le chemin réel n'est pas connu : on ne propose pas de suppression automatique
            v.copy(path = "")
        } catch (e: Exception) {
            ApkVerdict(ApkVerdict.Level.INVALID, name, "", name, null, null, listOf("lecture impossible : ${e.message}"), 0)
        } finally {
            tmp.delete()
        }
    }

    private fun displayName(ctx: Context, uri: Uri): String? = runCatching {
        ctx.contentResolver.query(uri, arrayOf(OpenableColumns.DISPLAY_NAME), null, null, null)?.use { c ->
            if (c.moveToFirst()) c.getString(0) else null
        }
    }.getOrNull() ?: uri.lastPathSegment
}
