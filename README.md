# CFC-Shield (laboratoire)

Application Android anti-intrusion et anti-arnaque, conçue après l'analyse d'un vol réel sur Wave
(cheval de Troie bancaire utilisant l'accessibilité et un écran noir).

## Modules
- **Anti-intrusion** (service d'accessibilité défensif) : alerte plein écran si une appli d'argent est ouverte
  pendant qu'une autre appli contrôle ou recouvre l'écran.
- **Surveillance temps réel** : analyse chaque appli installée, détecte tout nouvel accès accessibilité,
  lecteur de notifications ou administrateur de l'appareil.
- **Analyse complète** : accessibilité, SMS par défaut, notifications (OTP), administrateurs, applis déguisées,
  noms aléatoires, empreintes et paquets malveillants connus, verrouillage, débogage USB, correctifs.
- **Filtre d'appels** : liste d'arnaques + liste noire personnelle, numéros masqués, appels internationaux.
- **Pare-feu réseau** : VPN local de filtrage DNS (rien ne sort du téléphone).

## Compilation
Chaque `push` sur `master` compile l'APK dans GitHub Actions et le publie dans les Releases.

Outil de laboratoire : il observe et alerte, il ne pilote jamais d'autres applications.
