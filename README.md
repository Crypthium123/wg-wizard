# wg-wizard Pro

[![tests](https://github.com/Crypthium123/wg-wizard/actions/workflows/tests.yml/badge.svg)](https://github.com/Crypthium123/wg-wizard/actions/workflows/tests.yml)
![Python](https://img.shields.io/badge/python-3.10%20%E2%86%92%203.13-blue)
![Dépendances](https://img.shields.io/badge/d%C3%A9pendances-aucune-brightgreen)
![Licence](https://img.shields.io/badge/licence-MIT-lightgrey)

**Déployer, superviser et documenter un VPN WireGuard d'entreprise en une commande.**

wg-wizard installe et administre un serveur VPN WireGuard sur un VPS Debian ou Ubuntu : installation guidée, gestion des appareils, supervision en continu, alertes, quotas, audit de sécurité noté, journal d'audit et rapport mensuel prêt à remettre à un client. Un seul fichier Python, aucune dépendance externe, aucun conteneur.

![Terminal : menu, radar, statistiques, audit](docs/apercu.png)

## Installation

Sur le serveur, en SSH :

```bash
curl -fsSL https://raw.githubusercontent.com/Crypthium123/wg-wizard/main/install.sh | sudo bash
```

Choisissez **Express** : logiciels, routage, pare-feu, clés, service, protection SSH et agent de supervision sont configurés automatiquement. Ensuite :

```bash
sudo wg-wizard
```

Installation sans aucune question (provisioning, scripts) : `... | sudo bash -s -- install --auto`

> Pour relire le code avant exécution : `git clone https://github.com/Crypthium123/wg-wizard.git && cd wg-wizard && sudo python3 wg_wizard.py`

## Fonctionnalités

### Exploitation

| | |
|---|---|
| **Appareils** | Ajout unitaire ou en masse (CSV), QR code, profil en copier-coller ou en fichier, pause / reprise, renommage, suppression, accès temporaires (`--expire 24h`) |
| **Sans coupure** | Les modifications sont appliquées avec `wg syncconf` : les autres utilisateurs restent connectés |
| **Quotas** | Limite mensuelle par appareil ; mise en pause automatique au-delà, réactivation le 1er du mois |
| **Isolation** | Les appareils accèdent à Internet et au serveur sans se voir entre eux (invités, prestataires) |
| **Migration** | `export` puis `install --from-backup` : changement de serveur en conservant clés, quotas, alertes et historique |
| **Reprise de wg-easy** | Détection automatique et reprise des appareils existants, sans reconfigurer les postes |

### Supervision

| | |
|---|---|
| **Agent** | Toutes les minutes : relance du VPN en cas d'arrêt, mesure de disponibilité, statistiques, quotas, expirations, sauvegarde quotidienne |
| **Alertes** | Téléphone (ntfy) ou Discord : connexion / déconnexion d'un appareil, relance du service, panne, quota atteint, accès expiré |
| **Radar** | `top` : débit par appareil, activité, ping, IP de connexion, charge du serveur, en temps réel |
| **Tableau de bord web** | Lecture seule, écoute sur `127.0.0.1` uniquement, accès par tunnel SSH et jeton aléatoire |
| **Statistiques** | Consommation par appareil et par jour, 90 jours d'historique |
| **Intégrations** | `metrics` (format Prometheus, aussi exposé par le tableau de bord), `list --json`, `history --json` |

![Tableau de bord web](docs/web.png)

### Sécurité et conformité

| | |
|---|---|
| **Audit noté /100** | 10 contrôles (SSH, pare-feu, Fail2ban, mises à jour, ports exposés, droits des clés...) avec les corrections à appliquer |
| **Bouclier** | Tentatives d'intrusion SSH sur 24 h, classées par IP, IP bannies, déblocage |
| **Durcissement** | Fail2ban (backend systemd, compatible Debian 12/13) et mises à jour de sécurité automatiques |
| **Journal d'audit** | Chaque action d'administration est tracée (date, administrateur, action, détail) dans un journal en ajout seul |
| **Sauvegardes** | Avant chaque modification + quotidienne, restauration en une commande |

### Rapport mensuel client

`sudo wg-wizard report` génère un rapport HTML autonome, imprimable en PDF, à vos couleurs (`brand "Votre société"`) : disponibilité, trafic quotidien, état des appareils, audit de sécurité et recommandations, incidents et journal des actions.

![Rapport mensuel](docs/report.png)

## Commandes

```text
sudo wg-wizard                              menu guidé
sudo wg-wizard install [--auto]             installation (--from-backup ARCHIVE, --import-wg-easy FICHIER)

Appareils
  add NOM [NOM...] [--expire 24h] [--split]  ajouter
  import-csv equipe.csv                      ajout en masse (nom;quota_go;durée)
  share NOM [--qr|--text|--file]             distribuer un profil
  export-profiles                            archive de tous les profils + QR codes PNG
  list [--json] | top                        état / radar en direct
  pause | resume | toggle | rename | remove  cycle de vie
  quota NOM 50                               quota mensuel en Go (0 = illimité)

Supervision
  stats [--days 30] | web [--port 8088]      statistiques / tableau de bord
  notify [ntfy|discord|events|test|off]      alertes
  metrics                                    métriques Prometheus
  report [--month AAAA-MM]                   rapport mensuel HTML
  history [-n 50] [--json]                   journal d'audit

Sécurité
  audit | shield | unban IP | harden | isolate on|off

Système
  doctor [--fix] | speedtest | logs | info | mtu
  backup | restore | export | endpoint ADRESSE | brand NOM | update | uninstall

wg-wizard --dry-run <commande>              simulation : affiche tout sans rien modifier
```

### Format CSV

```csv
nom;quota;duree
Jean Dupont;50;
stagiaire;10;30j
compta;;
```

Séparateur `;` ou `,`, en-tête facultatif, quota en Go, durée facultative (`30m`, `2h`, `30j`, `2sem`). Le fichier est entièrement validé avant toute création.

## Fichiers créés sur le serveur

```text
/etc/wireguard/wg0.conf                 configuration du serveur et des appareils (600)
/etc/wireguard/wg-wizard.env            paramètres (adresse, port, DNS, marque, alertes)
/etc/wireguard/wg-wizard-state.json     statistiques, disponibilité, incidents (600)
/etc/wireguard/clients/<nom>.conf       profils (600, contiennent une clé privée)
/etc/wireguard/backups/                 30 dernières sauvegardes (.tar.gz)
/var/log/wg-wizard/audit.log            journal d'audit, JSON Lines (600)
/etc/systemd/system/wg-wizard-agent.*   agent de supervision (chaque minute)
/etc/sysctl.d/99-wg-wizard.conf         routage IPv4
/etc/fail2ban/jail.d/wg-wizard.local    protection SSH
/usr/local/sbin/wg-wizard               la commande
```

## Choix de conception

- **Aucune dépendance** : bibliothèque standard Python et outils système (`wireguard-tools`, `iptables`, `ufw`, `qrencode`). Le code tient dans un seul fichier lisible et auditable.
- **Rien n'est exposé en plus** : seul le port UDP de WireGuard est ouvert ; le tableau de bord écoute en local et s'utilise par tunnel SSH. Pas de serveur de téléchargement de profils.
- **Pas de verrouillage** : le port SSH est détecté et autorisé avant l'activation du pare-feu. La connexion par mot de passe n'est jamais désactivée automatiquement : l'audit la signale.
- **Entrées validées** : noms, interfaces, ports, DNS, durées, quotas, URL d'alerte, archives restaurées (protection contre les chemins piégés).
- **Fichiers sensibles en 600** dès leur création (`umask 077`), sans fenêtre de lecture intermédiaire.
- **Défense en profondeur** : métadonnées de l'hébergeur bloquées depuis le VPN, archives reconstruites champ par champ, aucune écriture à travers un lien symbolique, `PATH` système imposé. Détail complet et limites assumées dans [SECURITY.md](SECURITY.md).
- **Tunnel complet** : `AllowedIPs = 0.0.0.0/0, ::/0`. Le serveur ne route pas l'IPv6 : il est abandonné dans le tunnel, ce qui empêche toute fuite de l'adresse IPv6 réelle.
- **Statistiques robustes** : indexées par clé publique (un renommage ne casse pas l'historique), tolérantes aux redémarrages.

## Données personnelles (RGPD)

Si vous administrez le VPN pour le compte de tiers, vous êtes responsable du traitement de ces données :

| Donnée | Où | Conservation |
|---|---|---|
| Volumes échangés par appareil et par jour | `wg-wizard-state.json` | 90 jours |
| Adresse IP publique de connexion d'un appareil | uniquement dans les alertes de connexion, si activées | selon le service d'alerte (ntfy, Discord) |
| Actions des administrateurs | `audit.log` | illimitée (à purger selon votre politique) |
| IP des tentatives d'intrusion SSH | journal système, Fail2ban | selon la configuration du système |

wg-wizard n'enregistre ni l'historique de navigation, ni les sites visités. Les alertes de connexion peuvent être coupées (`notify events`) si vous ne souhaitez pas transmettre d'adresses IP à un service tiers.

## Qualité

```bash
bash tests/run_all.sh
```

La suite de tests simule entièrement le système (aucun droit root, rien n'est modifié) : installation, appareils, expiration, quotas et changement de mois, agent, alertes, isolation, migration, reprise wg-easy, import CSV, journal d'audit, rapport, métriques et tableau de bord web.

`tests/test_securite.py` vérifie chaque protection : archive de migration piégée, fichier wg-easy non fiable, lien symbolique, DNS rebinding et jeton du tableau de bord, injection dans le journal, validation des entrées, droits des fichiers, blocage des métadonnées. L'analyse statique [Bandit](https://bandit.readthedocs.io/) complète les tests. Tout tourne automatiquement sur GitHub Actions pour Python 3.10 à 3.13.

## Limites

- IPv4 uniquement côté serveur ; une interface (`wg0`) et un sous-réseau (`10.8.0.0/24`, 253 appareils).
- Distributions basées sur `apt`.
- Un seul serveur par installation (pas de console multi-serveurs).
- Reprise wg-easy : versions 14 et antérieures (`wg0.json`).

## Dépannage

1. `sudo wg-wizard doctor --fix` corrige les problèmes courants.
2. Un appareil ne se connecte jamais : ouvrez le port UDP dans le **pare-feu du panneau de l'hébergeur**.
3. Depuis un appareil connecté : `curl -4 ifconfig.me` doit afficher l'IP du serveur ; `curl -6 ifconfig.me` doit échouer.
4. Alertes ntfy absentes sur iPhone alors que les messages arrivent dans l'appli : problème connu de l'appli iOS ; supprimez puis recréez l'abonnement, ou utilisez Discord.

## Licence

[MIT](LICENSE). Logiciel fourni « tel quel », sans garantie. Voir aussi [SECURITY.md](SECURITY.md) et [CHANGELOG.md](CHANGELOG.md).
