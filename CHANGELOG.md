# Journal des versions

## 5.0.0 · Pro

- Rapport mensuel HTML (imprimable en PDF) : disponibilité, trafic, appareils, audit et recommandations, incidents, journal des actions.
- Marque blanche (`brand`) sur le menu, le tableau de bord et les rapports.
- Journal d'audit des actions d'administration (`history`, `--json`).
- Mesure de disponibilité minute par minute, journal des incidents, sauvegarde quotidienne automatique.
- Import d'appareils en masse depuis un CSV, export de tous les profils avec QR codes PNG.
- Sorties machine : `metrics` (Prometheus, aussi exposé par le tableau de bord), `list --json`.
- Test de débit fiable : `speedtest-cli` (upload inclus), repli sur des fichiers de test publics.
- Sécurité : blocage des métadonnées de l'hébergeur depuis le VPN, reprise wg-easy limitée aux fichiers de confiance, migration reconstruite champ par champ, partage de profil sans suivi de lien symbolique, contrôle `Host` et jeton en temps constant sur le tableau de bord, `PATH` et `umask` imposés, journal nettoyé des caractères de contrôle, confirmation des mises à jour.
- Qualité : suite de tests (dont tests de sécurité), analyse Bandit, intégration continue Python 3.10 à 3.13.

## 4.0.0

- Agent systemd chaque minute : relance automatique, statistiques, quotas, accès temporaires.
- Alertes ntfy et Discord, statistiques de consommation, quotas mensuels, isolation entre appareils.
- Tableau de bord web local via tunnel SSH, migration vers un autre serveur, outil MTU.

## 3.0.0

- Interface façon Kali (bannière, invite, panneau serveur), radar en direct, audit de sécurité noté, bouclier SSH, accès temporaires, renommage, changement d'adresse, journal.

## 2.0.0

- Installation en une ligne, mode express, menu guidé, reprise de wg-easy, partage de profils, pause, diagnostic avec réparation, restauration, mise à jour, désinstallation.

## 1.0.0

- Première version : installation, ajout, liste, QR code, révocation, diagnostic, sauvegarde.
