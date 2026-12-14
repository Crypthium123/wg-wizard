# Sécurité

## Signaler une vulnérabilité

Merci de **ne pas ouvrir d'issue publique** pour une faille. Utilisez le signalement privé de GitHub : onglet **Security** du dépôt > **Report a vulnerability**. Décrivez la version, la commande concernée et un moyen de reproduire. Une réponse est visée sous 7 jours.

## Ce que wg-wizard protège

| Menace | Mesure |
|---|---|
| Accès non autorisé au VPN | Une paire de clés Curve25519 et une clé pré-partagée par appareil ; le port UDP ne répond à aucun paquet non authentifié |
| Vol de clés sur le serveur | Fichiers de clés, profils, sauvegardes, état et journal créés directement en `600` (dossiers `700`), `umask 077` |
| Injection de commandes | Aucune commande lancée via un shell avec une donnée saisie ; noms, interface, port, DNS, durées, quotas, URL et marque validés par liste blanche |
| Archive de restauration ou de migration piégée | Seuls les fichiers attendus sont lus (pas de chemin `..`, pas de lien) ; les appareils sont reconstruits champ par champ, aucune ligne de l'archive n'est recopiée dans `wg0.conf` |
| Fichier wg-easy déposé par un autre utilisateur | Reprise acceptée uniquement si le fichier et ses dossiers appartiennent à root et ne sont modifiables par personne d'autre ; jamais automatique en mode `--auto` |
| Lien symbolique piégé lors du partage d'un profil | Écriture avec `O_EXCL | O_NOFOLLOW`, propriétaire fixé sur le descripteur |
| Accès aux métadonnées de l'hébergeur depuis le VPN | Trafic des appareils vers `169.254.0.0/16` bloqué |
| Exposition du tableau de bord | Écoute sur `127.0.0.1` uniquement, accès par tunnel SSH, jeton aléatoire comparé en temps constant, en-tête `Host` vérifié (anti DNS rebinding), lecture seule, CSP stricte, anti-iframe, pas de cache |
| Verrouillage de l'administrateur | Port SSH détecté et autorisé avant l'activation du pare-feu |
| Détournement du `PATH` | `PATH` système imposé au démarrage |
| Injection dans le terminal via le journal | Caractères de contrôle retirés des entrées du journal d'audit |
| Traçabilité | Journal d'audit en ajout seul : date, administrateur, action, détail |

Ces protections sont couvertes par `tests/test_securite.py`, exécuté à chaque modification avec l'analyse statique Bandit.

## Limites connues (à assumer ou compenser)

- **Aucun logiciel n'est garanti sans faille.** Avant un déploiement chez un client, faites relire le code par une seconde personne et testez sur un serveur de préproduction.
- **Root** : l'outil s'exécute en root, comme tout gestionnaire de VPN. Quiconque est root sur le serveur peut lire les clés.
- **SSH** : la connexion par mot de passe n'est pas désactivée automatiquement (risque de verrouillage). L'audit le signale : passez aux clés SSH.
- **Mises à jour** : `update` et `install.sh` téléchargent le code depuis GitHub en HTTPS et vérifient qu'il s'agit de Python valide, mais n'en vérifient pas la signature. La sécurité repose sur celle du compte GitHub du projet (activez la double authentification). Pour un parc client, épinglez une version relue plutôt que de suivre `main`.
- **Alertes** : le contenu des alertes (nom d'appareil, IP de connexion) transite par le service choisi (ntfy, Discord). Un sujet ntfy est un secret : quiconque le connaît peut lire les alertes.
- **Archives** : les sauvegardes, exports de migration et exports de profils contiennent des clés privées. Transférez-les par `scp` et supprimez-les ensuite.
- **IPv6** : non routé par le serveur (abandonné dans le tunnel, donc sans fuite).
