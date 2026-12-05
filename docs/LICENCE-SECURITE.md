# Licence CFC-Shield : ce qui est protégé, ce qui ne peut pas l'être

## Protégé dans l'application (depuis 0.8.117)

- **Recul de l'horloge** : l'appli retient la plus grande heure jamais vue (téléphone ou serveur CFC).
  Remettre la date en arrière ne rallonge ni l'essai ni la licence. L'heure du serveur corrige aussi
  un téléphone réglé dans le futur.
- **Essai hors ligne** : tant que le serveur n'a jamais confirmé l'essai, il est limité à 3 jours.
  Dès la première connexion, la fin d'essai vient du serveur, qui reconnaît le téléphone même après
  une réinstallation ou un effacement des données.
- **Licence** : un code ne peut pas servir sur plus de téléphones que prévu (contrôle serveur), ni
  être deviné (10 essais par heure et par téléphone).

## Ce qu'aucune application ne peut empêcher

Le code de CFC-Shield est public sur GitHub. Une personne qui sait programmer peut recompiler une
version modifiée qui débloque tout. Cette copie :

- ne reçoit **jamais** les mises à jour CFC (signature différente : l'appli officielle refuse) ;
- n'est pas la vôtre : vous ne la vendez pas, vous ne l'installez pas, vous ne la garantissez pas.

Ce risque concerne une petite minorité technique, pas vos clients en boutique.

## Où se trouve la vraie valeur payante

Ce que vend CFC, c'est d'abord un **service** :

1. l'installation et le réglage en boutique (installateur USB, accès débloqués) ;
2. les mises à jour signées CFC ;
3. la liste des arnaques confirmées par CFC et les alertes ;
4. l'assistance et l'analyse d'un téléphone suspect.

## Option possible plus tard

Rendre le dépôt du code **privé** et publier les APK dans un second dépôt public dédié aux versions.
Cela demande de modifier le système de mise à jour (dépôt des versions) et de déplacer la page
d'administration (GitHub Pages n'est pas gratuit sur un dépôt privé). À décider par CFC.
