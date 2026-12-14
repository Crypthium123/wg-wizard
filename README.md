# wg-wizard

**Ton propre VPN WireGuard en une commande, sans rien connaître à Linux.**

wg-wizard installe et administre un serveur VPN WireGuard sur un VPS Debian ou Ubuntu. Tout passe par un menu guidé en français : pas de fichier de configuration à éditer, pas de commande à retenir.

L'outil est écrit en Python 3, n'utilise que la bibliothèque standard et pilote directement WireGuard (`wireguard-tools`), sans conteneur intermédiaire.

## Installation en 30 secondes

Connecte-toi à ton serveur en SSH, puis colle cette ligne :

```bash
curl -fsSL https://raw.githubusercontent.com/Crypthium123/wg-wizard/main/install.sh | sudo bash
```

Choisis **Express** et c'est fini. Ensuite, pour tout gérer :

```bash
sudo wg-wizard
```

![Aperçu de wg-wizard dans le terminal : menu, radar, statistiques et audit](docs/apercu.png)

![Tableau de bord web de wg-wizard](docs/web.png)

> Tu préfères lire le script avant de l'exécuter ? `git clone https://github.com/Crypthium123/wg-wizard.git && cd wg-wizard && sudo python3 wg_wizard.py`

## Les fonctions phares

| Fonction | Commande | Ce que ça fait |
|---|---|---|
| Agent automatique | (installé d'office) | Chaque minute : relance le VPN s'il tombe, coupe les accès expirés, enregistre la consommation, applique les quotas, envoie les alertes |
| Alertes sur téléphone | `notify` | Via l'appli gratuite ntfy (sans compte) ou un salon Discord : appareil connecté / déconnecté, VPN relancé, quota atteint, accès expiré |
| Tableau de bord web | `web` | Page privée, en lecture seule, qui écoute sur 127.0.0.1 uniquement : on l'ouvre via un tunnel SSH avec un lien secret qui change à chaque lancement |
| Statistiques | `stats [--days 30]` | Consommation par appareil et par jour (90 jours d'historique), total du mois, total du serveur |
| Quota mensuel | `quota NOM 50` | Au-delà de 50 Go dans le mois, l'appareil est mis en pause ; il est réactivé automatiquement le 1er |
| Isolation | `isolate on` | Les appareils accèdent à Internet et au serveur, mais ne se voient pas entre eux (idéal pour des invités) |
| Migration | `export` puis `install --from-backup` | Déménage le VPN sur un autre serveur en gardant toutes les clés, les quotas, les alertes et l'historique |
| MTU | `mtu` | Mesure la taille de paquet maximale du réseau du serveur et l'applique aux profils si nécessaire |
| Radar en direct | `top` | Débit montant et descendant de chaque appareil, mini-graphique d'activité, ping, IP réelle de connexion, charge CPU et RAM du serveur |
| Audit de sécurité | `audit` | 10 contrôles notés sur 100 (SSH, pare-feu, Fail2ban, mises à jour, ports exposés, droits des clés...) avec les corrections à appliquer |
| Bouclier | `shield` | Tentatives de connexion SSH des dernières 24 h, classées par IP, et IP bloquées par Fail2ban ; `unban IP` pour débloquer |
| Accès temporaires | `add invite --expire 2h` | L'appareil est mis en pause automatiquement à l'échéance (minuterie systemd toutes les 5 min) |
| Pause / reprise | `toggle NOM` | Couper un appareil sans perdre son profil |
| Renommer | `rename NOM NOUVEAU` | Sans reconnexion |
| Changer d'adresse | `endpoint ADRESSE` | Met à jour tous les profils si l'IP du serveur change |
| Test de débit | `speedtest` | Latence et débit de téléchargement du serveur, via les fichiers de test publics d'OVH ou de Hetzner |
| Fiche serveur | `info` | Système, noyau, uptime, charge, mémoire, disque, état du VPN et du bouclier |
| Journal | `logs` | Journal du service et état brut de `wg show` |

L'animation de démarrage se désactive avec `--no-anim` ou `WG_WIZARD_FAST=1`, les couleurs avec `NO_COLOR=1`.

## Brancher un appareil

| Appareil | Ce que tu fais |
|---|---|
| Téléphone, tablette | Menu « Ajouter un appareil », puis dans l'appli WireGuard : **+** > **Scanner un QR code** |
| PC Windows, Mac, Linux | Menu « Envoyer un appareil » > **Texte à copier-coller** (WireGuard > Ajouter un tunnel vide) ou **Fichier** (wg-wizard affiche la commande `scp` exacte et supprime la copie du serveur après le téléchargement) |

Chaque appareil doit avoir son propre profil : deux appareils qui utilisent le même fichier se déconnectent l'un l'autre en boucle.

## Ce qui est automatique

| Étape | Traitement |
|---|---|
| Détection | IPv4 publique, interface de sortie, port SSH en cours d'utilisation, ancienne installation wg-easy |
| Logiciels | `wireguard`, `wireguard-tools`, `iptables`, `qrencode`, `ufw` |
| Routage | `net.ipv4.ip_forward=1` permanent, NAT (`MASQUERADE`) dans `PostUp` / `PostDown` |
| Pare-feu | SSH autorisé **avant** l'activation d'UFW, port UDP du VPN ouvert, règle `ufw route` pour le transit |
| Cryptographie | Paire de clés Curve25519 et clé pré-partagée par appareil |
| Adressage | Prochaine adresse libre dans `10.8.0.0/24` (les adresses libérées sont réutilisées) |
| Changements | `wg syncconf` : ajouter, mettre en pause ou supprimer un appareil ne coupe pas les autres |
| Sécurité (option, activée en Express) | Fail2ban sur SSH (5 essais ratés = 1 h de blocage) et mises à jour de sécurité automatiques |
| Sauvegardes | Archive automatique avant chaque modification (30 dernières gardées) |

## Toutes les commandes

```text
sudo wg-wizard                          menu guidé
sudo wg-wizard install                  installation (Express ou Personnalisé)
sudo wg-wizard install --auto           installation sans aucune question
sudo wg-wizard add tel pc tablette      ajouter plusieurs appareils d'un coup (--split : réseau VPN seulement)
sudo wg-wizard add invite --expire 24h  accès temporaire (30m, 2h, 3j, 2sem)
sudo wg-wizard share pc [--qr|--text|--file]
sudo wg-wizard list                     appareils, état, expiration, volumes échangés
sudo wg-wizard top                      radar en direct
sudo wg-wizard pause | resume | toggle pc
sudo wg-wizard rename pc pc-bureau      renommer
sudo wg-wizard remove pc                supprimer un appareil
sudo wg-wizard audit                    audit de sécurité noté sur 100
sudo wg-wizard shield                   attaques SSH des dernières 24 h
sudo wg-wizard unban 1.2.3.4            débloquer une IP
sudo wg-wizard speedtest                débit du serveur
sudo wg-wizard info | logs              fiche du serveur / journal du VPN
sudo wg-wizard endpoint vpn.exemple.fr  changer l'adresse publique des profils
sudo wg-wizard stats --days 30          consommation jour par jour
sudo wg-wizard quota pc 50              quota mensuel en Go (0 = illimité)
sudo wg-wizard notify [ntfy|discord|events|test|off]
sudo wg-wizard web [--port 8088]        tableau de bord web (via tunnel SSH)
sudo wg-wizard isolate on|off           isolation entre appareils
sudo wg-wizard mtu                      taille de paquet idéale
sudo wg-wizard export                   archive pour déménager le VPN
sudo wg-wizard install --from-backup /root/wg-wizard-migration-....tar.gz
sudo wg-wizard doctor [--fix]           diagnostic + réparation automatique
sudo wg-wizard harden                   activer la protection renforcée après coup
sudo wg-wizard backup | restore         sauvegarder / revenir en arrière
sudo wg-wizard update                   mettre à jour wg-wizard
sudo wg-wizard uninstall                désinstaller proprement (archive de sécurité dans /root)
wg-wizard --dry-run <commande>          simulation sur n'importe quelle machine, sans root
```

Le programme se relance tout seul avec `sudo` si tu oublies de le taper. Les noms d'appareils sont nettoyés automatiquement : « Téléphone de Paul » devient `Telephone-de-Paul`.

## Venir de wg-easy (Docker) sans rien reconfigurer

Si wg-easy (v14 ou antérieure) tourne sur le serveur, l'installation le détecte et propose de **reprendre ses appareils** : clé du serveur, clés des clients, adresses, appareils désactivés et port sont conservés. Les téléphones et PC déjà configurés se reconnectent tout seuls, sans scanner de nouveau QR code.

wg-wizard arrête le conteneur (après confirmation) pour libérer le port ; le dossier de wg-easy n'est jamais supprimé, donc un retour en arrière reste possible. Chemin manuel :

```bash
sudo wg-wizard install --import-wg-easy /chemin/vers/wg-easy/config/wg0.json
```

## Mode Personnalisé

- **Port** : `51820` par défaut. Si un réseau (école, entreprise, hôtel) bloque le VPN, choisis `443`.
- **DNS des appareils** : Cloudflare (rapide), Quad9 (bloque les sites malveillants) ou AdGuard (bloque publicités et pisteurs).
- **Adresse du serveur** : IPv4 ou nom de domaine (utile avec une IP dynamique).

## Fichiers créés sur le serveur

```text
/etc/wireguard/wg0.conf               configuration du serveur et des appareils (600)
/etc/wireguard/wg-wizard.env          paramètres mémorisés (adresse, port, DNS, clé publique)
/etc/wireguard/clients/<nom>.conf     profils des appareils (600, contiennent une clé privée)
/etc/wireguard/backups/               archives .tar.gz horodatées
/etc/sysctl.d/99-wg-wizard.conf       routage IPv4 permanent
/etc/fail2ban/jail.d/wg-wizard.local  protection SSH (si activée)
/usr/local/sbin/wg-wizard             la commande elle-même
/etc/wireguard/wg-wizard-state.json   statistiques de consommation et état de l'agent (600)
/etc/systemd/system/wg-wizard-agent.*   agent lancé chaque minute
```

## Choix de conception

- **Tunnel complet par défaut** : `AllowedIPs = 0.0.0.0/0, ::/0`. Le serveur ne route pas l'IPv6 : le trafic IPv6 entre dans le tunnel et y est abandonné, ce qui empêche toute fuite de l'adresse IPv6 réelle ; les applications basculent en IPv4.
- **Tableau de bord web sans exposition** : il écoute sur `127.0.0.1`, on y accède par `ssh -L`, l'URL contient un jeton aléatoire, la page est en lecture seule et envoie des en-têtes de sécurité stricts (CSP, anti-iframe, pas de cache).
- **Alertes** : rien n'est envoyé tant que tu ne les actives pas. Avec ntfy, le nom du sujet est généré au hasard et sert de mot de passe.
- **Statistiques fiables** : l'agent stocke les compteurs par clé publique (un renommage ne casse pas l'historique) et gère la remise à zéro des compteurs au redémarrage.
- **Accès temporaires** : l'échéance est notée dans le bloc de l'appareil (`# EXPIRE <horodatage>`). À l'expiration, l'appareil est mis en pause, pas supprimé ; le réactiver retire l'échéance.
- **Pause sans suppression** : les lignes de l'appareil sont commentées dans `wg0.conf` (`#~`), donc ignorées par WireGuard, mais gardées pour une réactivation instantanée.
- **Entrées contrôlées** : interface réseau, noms d'appareils, ports, DNS et fichiers de sauvegarde restaurés sont validés avant usage.
- **Droits des fichiers** : créés directement en `600` (dossiers `700`), sans fenêtre de lecture intermédiaire.
- **Pas de verrouillage SSH** : le port SSH est détecté (`SSH_CONNECTION`, `sshd -T`, puis `ss`) et autorisé avant l'activation d'UFW. La connexion par mot de passe n'est jamais désactivée automatiquement : `doctor` le conseille seulement.
- **Pas de serveur de téléchargement** : un profil contient une clé privée. Il passe par QR code, par la session SSH (copier-coller) ou par `scp`, jamais par un lien HTTP.
- **Mises à jour vérifiées** : `update` et `install.sh` refusent un fichier téléchargé qui n'est pas du Python valide.

## Limites actuelles

- IPv4 uniquement côté serveur.
- Une seule interface (`wg0`) et un seul sous-réseau (`10.8.0.0/24`, soit 253 appareils).
- Distributions basées sur `apt` uniquement.
- Reprise wg-easy : versions 14 et antérieures (fichier `wg0.json`). La v15 stocke ses données dans une base SQLite, non lue.

## Dépannage express

1. `sudo wg-wizard doctor --fix` corrige seul les problèmes courants (service arrêté, routage, pare-feu, conflit avec wg-easy).
2. Un appareil ne se connecte jamais ? Ouvre le port UDP dans le **pare-feu du panneau de ton hébergeur** (OVH, Oracle Cloud, AWS...).
3. Depuis un appareil connecté : `curl -4 ifconfig.me` doit afficher l'IP du serveur, `curl -6 ifconfig.me` doit échouer.

## Licence

MIT
