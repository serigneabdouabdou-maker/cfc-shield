# SunuGuard Lab

Outil Android de sécurité **défensif**, développé en laboratoire par CFC Digital Tech.
Objectif : détecter et prévenir les attaques de type cheval de Troie bancaire sur mobile money
(comme l'attaque Wave analysée), en retournant chaque technique du malware en défense.

> ⚠️ Outil de laboratoire. Non destiné à la distribution publique en l'état.
> Il **observe et alerte**, il ne pilote aucune autre application.

## Ce que contient cette version (v0.1-lab)

- **Audit de sécurité** (`audit/SecurityAuditor.kt`) — lecture seule de l'état du téléphone :
  - services d'accessibilité actifs (la permission clé des malwares),
  - administrateurs de l'appareil,
  - appli SMS par défaut,
  - applications tierces suspectes (installée hors magasin + lit les SMS + overlay / icône cachée
    = signature d'un cheval de Troie bancaire).
- **Service d'accessibilité défensif** (`service/SunuAccessibilityService.kt`) — le cœur :
  alerte quand une appli d'argent (Wave, Orange Money…) s'ouvre **pendant qu'une autre
  application contrôle l'écran**. Ne lit pas le contenu des fenêtres, ne pilote rien.
- **Écran principal** (`MainActivity.kt`) — bouton « Analyser », score de sécurité, raccourcis réglages.

## Construire et tester

1. Ouvrir le dossier dans **Android Studio** (il télécharge Gradle et le SDK automatiquement).
2. Laisser la synchronisation Gradle se terminer.
3. Brancher un téléphone de test (débogage USB activé) → **Run ▶**.
4. Dans l'app : « Analyser le téléphone » pour l'audit.
5. Pour le service défensif : Réglages → Accessibilité → activer **SunuGuard**, puis ouvrir Wave
   pendant qu'un autre service d'accessibilité est actif : une alerte doit apparaître.

## Ajouté en v0.2

- **Filtre d'appels** (`service/CallFilterService.kt`) — bloque les numéros d'arnaque connus
  (décision locale et instantanée). Activer via le bouton « Activer le filtre d'appels »
  (rôle Call Screening, Android 10+).
- **Base de menaces** (`data/ScamDatabase.kt`) — numéros, domaines, empreintes d'APK, serveurs C2 ;
  démarre avec les menaces de l'affaire Wave, persistée hors connexion.
- **Client en ligne** (`net/ThreatIntel.kt`) — met à jour la base et **signale** les menaces au
  serveur. `BASE_URL` est à renseigner quand le backend existera ; sans lui, l'app marche en local.
- **Alerte plein écran** (`AlertActivity.kt`) — interrompt l'utilisateur quand le service défensif
  détecte une appli d'argent ouverte sous contrôle tiers : **bloque (alerte) + signale** en même temps.

## Prochaines étapes (feuille de route)

- Anti-phishing des liens + alerte « .apk téléchargé ».
- Pare-feu réseau (VpnService local) + blocage des serveurs C2 connus.
- Backend : API de la base de menaces + signalement communautaire.
- Vérification d'empreinte des APK installés contre la base.

## Namespace

`sn.cfc.sunuguard` — modifiable dans `app/build.gradle.kts` (`applicationId`).
