# MISSION 01 — Correction de la protection collective : rapport avant / après

Branche : `mission-01-protection-collective` · Base : CFC-Shield 0.8.117 · **Rien n'est déployé** (ni base de production, ni APK, ni `stable_build`).

## 1. Méthode

- Production : **non touchée** (seulement lue dans les sessions précédentes pour copier les migrations).
- Environnement isolé : PostgreSQL 16 local jetable (`supabase/tests/local/run.sh`), avec un faux schéma `auth` et les rôles `anon` / `authenticated`.
  Deux bases identiques sont construites à partir des 7 migrations existantes + des données « empoisonnées » (faux suspects sur `orange.com`, `github.io`, `com.sn`…) :
  **AVANT** = état actuel, **APRÈS** = état actuel + `20261205120000_cfc_collective_hardening.sql`.
  Les mêmes 20 scénarios tournent sur les deux.
- Android : tests JUnit purs (`TrustPolicyTest`, 17 tests). **Exécutés ici : 17/17 réussis.** La suite Gradle complète (anciens tests + `TrustPolicyTest`, avec compilation de toute l'appli) a ensuite tourné sur GitHub (workflow `tests-branches.yml`, sans clé ni publication) : **BUILD SUCCESSFUL** (un premier essai a échoué sur un incident réseau de résolution de plugin, avant tout test ; relancé, il passe).

## 2. Ce qui a été examiné, élément par élément

| Élément | Constat (état avant) | Correction |
|---|---|---|
| `device_ping()` | Une empreinte pouvait être reprise par n'importe quel compte (`user_id = auth.uid()` écrasé à chaque appel). Un compte pouvait créer autant d'empreintes qu'il voulait (64 hexadécimaux libres). | Un compte = un téléphone (changement : 1 fois / 30 jours). Reprise d'une empreinte seulement lors d'une réinstallation : refusée dans l'heure, 10 fois max, et la **confiance repart à zéro**. Le compte bloqué est refusé. |
| `report_detections()` | Vérifiait que l'empreinte existe, **pas qu'elle appartient à l'appelant**. Le niveau « danger » venait du téléphone et décidait du comptage. | Refus si l'empreinte n'est pas liée au compte appelant. Le niveau annoncé est conservé (`claimed_level`) mais **n'est plus jamais utilisé**. Seuls comptent les téléphones « de confiance ». |
| `reports_before_insert()` | Aucun contrôle de liste blanche : 3 comptes pouvaient faire passer `orange.com` en « suspect ». | Refus des sites/applis officiels ; refus des noms trop génériques (via `cfc_normalize`). |
| `cfc_recount()` | Comptait des comptes distincts, même créés à l'instant. | Compte les **comptes de confiance** (ancienneté, téléphone lié et actif) ; ne promeut jamais une valeur officielle ou générique ; ne passe jamais à « confirmé ». |
| `CommunityThreats.kt` | Parcourait les domaines parents jusqu'à l'extension : une entrée `com.sn` bloquait tous les `*.com.sn`. Acceptait toute entrée du serveur. | Plus de parcours dans ce fichier (voir `TrustPolicy.domainVerdict`). Les entrées officielles / génériques venues du serveur sont **refusées** à la synchronisation et au rechargement. |
| `ScamDatabase.kt` | `isScamDomain` bloquait aussi les « suspect » et les domaines **ajoutés automatiquement par l'analyse locale** (`addAutoDomain`). Aucune liste blanche. | « suspect » → avertissement (`domainWarning`), jamais blocage. `addAutoDomain` supprimé : l'analyse locale ne bloque plus seule. Liste blanche et noms génériques appliqués à toutes les sources (communauté, flux publics). Les indicateurs intégrés et les listes de l'utilisateur bloquent toujours. |
| `FirewallVpnService.kt` | Appelle `isScamDomain` : héritait des défauts ci-dessus. | **Aucun changement de logique** (la décision est corrigée en amont) ; un commentaire documente la politique. |
| Boucle d'auto-confirmation (trouvée pendant l'examen) | Un « suspect » du serveur ajoutait +7 au score d'un APK, le faisant passer « danger », puis le téléphone le **renvoyait** au serveur comme nouvelle détection. | « suspect » ne pèse plus que +3 (avertissement). Seule l'analyse **locale** (`localScore`) peut être renvoyée au serveur. |

## 3. Résultats des scénarios d'abus (même script, deux états)

`réussie` = l'attaque a fonctionné (mauvais). Détail brut : `resultats-avant.txt`, `resultats-apres.txt`.

| # | Scénario | AVANT | APRÈS |
|---|---|---|---|
| A01 | Un 2ᵉ compte prend l'empreinte d'un téléphone juste après son propriétaire | **réussie** | bloquée |
| A02 | Un compte fabrique 5 empreintes | **réussie** (5) | bloquée (1) |
| A03 | Détections envoyées sous l'empreinte d'un autre | **réussie** | bloquée |
| A04 | 3 faux comptes neufs annoncent « danger » → site banal « suspect » pour tous | **réussie** | bloquée (reste `en_attente`) |
| A06 | Détections contre sites officiels (orange.com, t.me, apple.com, telegram.org, orangemoney.sn) | **réussie** (5 enregistrés) | bloquée (aucun) |
| A07 | 3 membres anciens signalent un site officiel | **réussie** (suspect) | bloquée |
| A08 | `com.sn`, `co.uk`, `pages.dev`, `vercel.app` passent suspects | **réussie** (4/4) | bloquée (0/4) |
| A09 | 3 comptes créés à l'instant signalent un site banal | **réussie** (suspect) | bloquée |
| A10 | Un modérateur (ou un compte volé) confirme `wave.com` / `github.io` | **réussie** | bloquée |
| A11 | Un membre ordinaire appelle l'API de modération | bloquée | bloquée |
| A17 | Un membre appelle les fonctions internes de confiance | — | bloquée |
| C | 4 menaces empoisonnées déjà en base (`orange.com`, `github.io`, `com.sn`, suspect auto sans preuve) | toutes « suspect » | toutes rejetées / remises en attente ; la vraie menace confirmée reste confirmée |

Usages normaux (doivent rester vrais) : ping d'un téléphone normal et 2 détections acceptées ✔ · 3 vrais téléphones anciens détectent le même faux lien → « suspect » (avertissement) ✔ · un modérateur peut confirmer une vraie menace (la validation est tracée : `confirmed_by`, `confirmed_at`) ✔ · réinstallation (nouveau compte, même téléphone) acceptée ✔ · liste blanche qui rejette une menace déjà présente ✔ · `lookup` public ✔.

## 4. Comportement cible obtenu

- Empreinte liée à son identité : oui (1 compte ↔ 1 téléphone, reprise encadrée). Voir limite n°2 ci-dessous.
- Le serveur vérifie chaque signalement : oui (propriété de l'empreinte, compte bloqué, liste blanche, noms génériques).
- Détections clientes = observations non fiables : oui (niveau ignoré, téléphones de confiance seulement, jamais de retour d'un avis du réseau).
- « suspect » = avertissement : oui, côté téléphone (`TrustPolicy.verdictFor`, testé). Seul « confirmé » bloque, et seul un modérateur peut le poser.
- Domaines officiels / protégés exclus : oui, même liste des deux côtés (un test compare le SQL et le Kotlin).
- Suffixes publics / domaines trop génériques rejetés : oui (`cfc_normalize`, `generic_suffixes`, règle « 2ᵉ niveau générique + pays »).
- Mêmes règles local / serveur : oui (`TrustPolicy.kt` ↔ migration, test de parité).
- Fonctions communautaires conservées : signalements, vocaux, détections, suspects visibles, liste synchronisée — rien supprimé.

## 5. Risques restants (honnêtes)

1. **Identités anciennes en nombre.** Avec 3 comptes et 3 « téléphones » entretenus plus de 3 jours chacun (2 jours d'activité), on obtient encore un « suspect » (A05). Conséquence : **un avertissement, jamais un blocage**. Un captcha ou une limite sur la création de comptes anonymes (réglage Supabase Auth) réduirait cela : **non modifié**, c'est un réglage de production.
2. **L'empreinte reste un simple identifiant** (ANDROID_ID haché) : un attaquant expert qui falsifie son téléphone peut en fabriquer d'autres. La liaison empêche de **prendre celle d'un autre** et limite à 1 par compte, mais ne prouve pas qu'il s'agit d'un vrai téléphone (il faudrait l'attestation Play Integrity, indisponible sans Google Play).
3. **Reprise d'empreinte après 1 h** (réinstallation légitime) : l'attaquant devrait connaître l'empreinte, qui n'est jamais publiée ; en cas de reprise la confiance repart à zéro.
4. **Démarrage lent des suspects collectifs.** Un téléphone ne compte qu'après 3 jours et 2 jours d'activité : avec peu de téléphones installés, très peu de « suspects automatiques » apparaîtront au début. C'est voulu ; les seuils sont réglables (`trust_min_days`, `trust_min_active_days`, `auto_suspect_devices`).
5. **Anciens APK (≤ 0.8.117)** traitent encore « suspect » comme un blocage. Aucun client n'a reçu de mise à jour automatique (`stable_build = 0`) ; seuls vos téléphones d'essai installés par USB sont concernés. **Ordre sûr : SQL d'abord, puis nouvelle version, puis seulement `stable_build`.** Le SQL est compatible avec les anciens clients (mêmes signatures d'appel).
6. **Flux publics (URLhaus, hameçonnage)** bloquent toujours, sauf domaines officiels / génériques (ils ont ce filtre désormais). Leur durcissement complet (listes signées, agrégats) est hors mission (constat F-04).
7. **Page admin** : la carte « Bloqués par la protection collective » compte des « suspects » ; l'intitulé devrait devenir « Suspects (avertissement) ». Non modifié (autre module).
8. Constat F-03 (faux positif `orange.ci`) non traité ici : l'heuristique ne bloque plus, donc l'impact est réduit à un avertissement.
9. Non testé sur un vrai téléphone ; non testé sur le vrai Supabase (volontairement).

## 6. Plan de déploiement proposé (après VOTRE validation)

1. Relire la migration `supabase/migrations/20261205120000_cfc_collective_hardening.sql` (et idéalement la faire relire par un second regard).
2. Sauvegarde / point de contrôle de la base de production (export des tables `threats`, `devices`, `detections`, `allowlist`, `reports`).
3. Appliquer la migration (le nettoyage rejette les menaces officielles/génériques non confirmées et recompte les suspects).
4. Vérifier avec les conseillers Supabase (sécurité) et lire `threats` : aucune menace confirmée n'a été touchée.
5. Fusionner la branche → compilation CI signée (les tests tournent d'abord) → v119 en pré-version → installation USB sur vos téléphones d'essai.
6. Seulement ensuite, envisager `stable_build`.
Retour arrière : `supabase/rollback/20261205120000_rollback.sql` (testé : la migration puis le rollback s'appliquent et le système répond).

## 7. Décisions qui vous reviennent

- Valider ou ajuster les seuils (3 jours d'ancienneté, 2 jours d'activité, 3 téléphones).
- Activer (ou non) la protection anti-création massive de comptes dans Supabase Auth.
- Autoriser le déploiement de la migration (et quand).
