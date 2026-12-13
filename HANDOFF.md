# CFC-Shield — fiche de passation (à lire en premier)

**Dépôt :** https://github.com/serigneabdouabdou-maker/cfc-shield (compte GitHub `serigneabdouabdou-maker`, dépôt PUBLIC, lisible sans invitation).
**Branche de travail actuelle :** `mission-01-protection-collective` (la branche par défaut `master` ne contient pas encore la mission 01).
Le compte `loufatecno` appartient aussi à Fallou Cissé ; l'ancien projet SunuGuard y vivait. Le code actuel est ICI, pas là-bas.

## Quoi
Appli Android anti-arnaque / anti-malware pour le Sénégal (`sn.cfc.sunuguard`), vendue et installée en privé (pas de Play Store).
Serveur : Supabase, projet `wdegjktpyhygoaadomdu` (organisation « CFC Sécurité », eu-west-1).

## Où lire
- `docs/mission-01/RAPPORT-AVANT-APRES.md` — dernier travail (protection collective), résultats, risques, plan de déploiement.
- `docs/LICENCE-SECURITE.md` — ce qui est protégé ou non (code public).
- `docs/SERVEUR-CFC.md` — serveur et page admin.
- `supabase/migrations/` — toutes les migrations ; la n° `20261205120000` (mission 01) est **NON DÉPLOYÉE**.
- `supabase/tests/local/run.sh` — banc d'essai SQL isolé (PostgreSQL local), rejoue 20 scénarios d'abus avant/après.
- `app/src/main/java/sn/cfc/sunuguard/data/TrustPolicy.kt` — règles de confiance communes téléphone/serveur.

## État (13 déc. 2026)
- Production : version 0.8.117 publiée en pré-version ; `app_config.stable_build = 0` (aucune mise à jour automatique poussée).
- Mission 01 prête sur la branche, tests CI verts, **en attente de validation de Fallou avant tout déploiement**.
- Décisions en attente : seuils de confiance (3 j / 2 j / 3 téléphones), limite de comptes anonymes dans Supabase Auth, passage du dépôt en privé (plan : dépôt public séparé `cfc-shield-versions` pour les APK + R8).
- Autres constats d'audit non traités : F-03 (heuristiques), F-04 (flux signés), F-07 (signature/CI), F-08 (MFA admin).

## Règles de travail
- Ne rien déployer (SQL, APK, `stable_build`) sans accord explicite de Fallou.
- Un push sur `master` déclenche une compilation signée ET la publication d'une pré-version : travailler sur des branches. Les branches lancent seulement les tests (`.github/workflows/tests-branches.yml`).
- Secrets : jamais dans le dépôt ni en conversation. La clé de signature est chiffrée (`signing/*.enc`) ; son mot de passe est le secret GitHub `CFC_SIGNING_PASSWORD`.
