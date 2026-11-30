# Système de mise à jour CFC-Shield (sans Play Store)

## Le circuit

1. Le code est modifié (par Claude ou par vous) et envoyé sur GitHub.
2. GitHub Actions fabrique l'APK, le signe avec la clé CFC et publie une **version de test** :
   onglet *Releases* du dépôt, version `v<numéro>` marquée « Pre-release ».
3. Les téléphones en **mode testeur** (À propos → Mises à jour) la reçoivent tout de suite.
4. Quand la version de test est validée sur le téléphone de labo, vous la distribuez à tous les clients :
   Supabase → projet **cfc-shield** → Table Editor → **app_config** → ligne `stable_build` → mettre le numéro.
5. Chaque CFC-Shield vérifie toutes les 6 heures (et à l'ouverture) : notification, puis « Mettre à jour ».

## La télécommande (table app_config dans Supabase)

| Clé | Effet |
|---|---|
| `stable_build` | Numéro de la version proposée à tous les clients. `0` = aucune. |
| `min_build` | Les versions plus anciennes affichent « Mise à jour obligatoire ». À utiliser pour une faille grave. |
| `update_notes` | Texte des nouveautés montré aux clients. |
| `announcement` | Message CFC affiché sur l'accueil de toutes les applis (vide = rien). |

Revenir en arrière : remettre l'ancien numéro dans `stable_build` n'installe pas l'ancienne version
(Android refuse de rétrograder) ; publiez plutôt une nouvelle version corrigée.

## Sécurité

- La clé de signature est chiffrée dans `signing/cfc-shield-release.jks.enc`. Son mot de passe est uniquement
  dans le secret GitHub `CFC_SIGNING_PASSWORD` et dans la sauvegarde hors ligne de Fallou.
- Sans ce secret, GitHub fabrique un APK « NON SIGNÉ » : les applis installées le refusent.
- L'appli vérifie l'empreinte SHA-256 et que la nouvelle version est signée par la même clé avant d'installer.
- Activez la double authentification sur GitHub et sur Supabase.
