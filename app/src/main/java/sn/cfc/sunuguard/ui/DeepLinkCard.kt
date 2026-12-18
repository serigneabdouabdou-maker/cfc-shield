package sn.cfc.sunuguard.ui

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import sn.cfc.sunuguard.shield.DeepReport
import sn.cfc.sunuguard.shield.LinkVerdict

/** Résultat de l'analyse approfondie d'un lien (lecture sûre). */
@Composable
fun DeepReportCard(r: DeepReport) {
    val level = when (r.level) {
        LinkVerdict.Level.DANGER -> Level.DANGER
        LinkVerdict.Level.WARN -> Level.WARN
        LinkVerdict.Level.SAFE -> Level.SAFE
    }
    val chip = when (r.level) {
        LinkVerdict.Level.DANGER -> "Dangereux"
        LinkVerdict.Level.WARN -> "Suspect"
        LinkVerdict.Level.SAFE -> "Aucun signal"
    }
    val body = buildString {
        if (r.reasons.isEmpty()) append("Rien de suspect trouvé dans la page. Restez prudent : ne donnez jamais vos codes.")
        else append("• " + r.reasons.joinToString("\n• "))
    }
    Column(Modifier.fillMaxWidth(), verticalArrangement = Arrangement.spacedBy(8.dp)) {
        VerdictBox(level, chip, r.finalHost ?: "Lecture impossible", body)
        val facts = buildList {
            if (r.hops.size > 1) add("Chemin suivi : " + r.hops.joinToString(" → ") { hostOnly(it.url) })
            r.page?.title?.let { add("Titre de la page : $it") }
            r.cert?.let { add("Certificat : ${it.issuer ?: "inconnu"}, créé il y a ${it.ageDays} jour(s)") }
            r.page?.let { p ->
                if (p.formHosts.isNotEmpty()) add("Les formulaires envoient vers : " + p.formHosts.joinToString(", "))
                if (p.externalHosts.isNotEmpty()) add("Sites tiers appelés : " + p.externalHosts.take(5).joinToString(", "))
            }
            addAll(r.notes)
            r.error?.let { add("Résultat : $it") }
        }
        if (facts.isNotEmpty()) Text(facts.joinToString("\n"), style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant)
    }
}

private fun hostOnly(u: String) = runCatching { java.net.URL(u).host.removePrefix("www.") }.getOrDefault(u.take(40))
