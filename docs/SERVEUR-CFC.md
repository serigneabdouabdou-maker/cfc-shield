# Serveur CFC Sécurité (Supabase)

Compte Supabase séparé « CFC Sécurité ». Aucune donnée de Jokko.

## Tables

| Table | Rôle |
|---|---|
| `app_config` | Télécommande : versions, annonce, seuil « suspect ». |
| `threats` | Liste des menaces envoyée à tous les téléphones. Numéros uniquement en empreinte SHA-256, affichés masqués. |
| `reports` | Signalements des utilisateurs (texte, vocal, pseudo ou anonyme). |
| `alerts` | Alertes officielles CFC (publiées quand `published = true`). |
| `disputes` | Contestations : droit de réponse d'une personne signalée à tort. |
| `members` | Comptes anonymes de l'appli (aucun numéro, aucun e-mail). `banned = true` bloque un abuseur. |
| `moderation_queue` | Vue : signalements en attente de validation. |

## Règles automatiques

- Un numéro, lien, appli ou expéditeur signalé par **3 personnes différentes** (réglable : `suspect_threshold`) devient **suspect** :
  les téléphones affichent un avertissement à l'appel et bloquent les liens.
- Un même membre ne peut signaler la même chose qu'une fois par semaine, et 20 fois par jour au maximum.
- Rien n'apparaît dans le fil public avant validation par CFC.

## Modérer (tableau de bord Supabase → Table Editor)

1. `moderation_queue` : lire les signalements en attente (le vocal est dans Storage → `voices`).
2. Dans `reports`, passer `status` à `publie` (visible dans le fil) ou `rejete` (faux signalement).
3. Dans `threats`, passer `status` à `confirme` (bloqué sur tous les téléphones) ou `rejete` / `conteste` (retiré partout).
4. `disputes` : traiter les contestations, puis mettre `status` à `accepte` ou `refuse`.
5. `alerts` : écrire une alerte, mettre `published` à `true`.

## Tableau d'administration

Page web : `docs/admin/index.html`, publiée par GitHub Pages à l'adresse
`https://serigneabdouabdou-maker.github.io/cfc-shield/admin/`.

- Connexion par e-mail et mot de passe d'un compte administrateur (créé dans Supabase → Authentication → Users).
- Un compte ne devient administrateur que si `members.is_moderator = true` (fait par CFC dans Supabase).
- Onglets : tableau de bord, signalements à modérer (numéro en clair, message, vocal), menaces, contestations,
  alertes CFC, télécommande (version distribuée, message d'accueil, version minimale, seuil « suspect »).
- Toutes les actions passent par les fonctions `admin_*` du serveur, qui refusent tout compte non administrateur.

## Protection collective (détections automatiques)

- Chaque téléphone envoie automatiquement, sans donnée personnelle, les menaces qu'il détecte :
  nom d'appli dangereuse, empreinte SHA-256 d'un APK piégé, domaine d'un lien piégé (`report_detections`).
- Quand le même indicateur est détecté sur `auto_suspect_devices` téléphones différents (3 par défaut),
  il passe « suspect » (`threats.source = auto`) et tous les téléphones le reçoivent : liens bloqués, APK refusés,
  et alerte immédiate si l'appli est installée sur un téléphone.
- `allowlist` : sites et applis officiels jamais bloqués automatiquement (Wave, Orange Money, WhatsApp, Google, gouv.sn…).
  Le bouton « Fausse alerte » du tableau y ajoute une entrée et retire la menace partout.
- Les numéros de téléphone ne sont jamais acceptés en automatique : seulement par signalement des membres.
