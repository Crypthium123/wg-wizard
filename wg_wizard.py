#!/usr/bin/env python3
"""
wg-wizard 2 : ton VPN WireGuard en une commande, sans rien connaître à Linux.

Cible : serveur Debian / Ubuntu (apt). Aucune dépendance Python externe.

Installation en une ligne :
    curl -fsSL https://raw.githubusercontent.com/Crypthium123/wg-wizard/main/install.sh | sudo bash

Ensuite, tout se fait avec :
    sudo wg-wizard                       menu guidé (recommandé)

Commandes directes :
    wg-wizard install [--auto]           installer le VPN (--auto : zéro question)
    wg-wizard add NOM [NOM...]           ajouter un ou plusieurs appareils (--split)
    wg-wizard share NOM                  envoyer un profil (QR, copier-coller, fichier)
    wg-wizard list [--live]              voir les appareils (--live : en direct)
    wg-wizard pause NOM / resume NOM     couper / rétablir un appareil sans le supprimer
    wg-wizard remove NOM                 supprimer un appareil
    wg-wizard doctor [--fix]             diagnostic et réparation automatique
    wg-wizard harden                     protection renforcée (Fail2ban, mises à jour auto)
    wg-wizard backup / restore           sauvegarder / restaurer
    wg-wizard update                     mettre à jour wg-wizard
    wg-wizard uninstall                  tout désinstaller proprement
    wg-wizard --dry-run COMMANDE         simulation : affiche tout sans rien modifier
"""

from __future__ import annotations

import argparse
import ipaddress
import json
import os
import pwd
import re
import shutil
import subprocess
import sys
import tarfile
import time
import unicodedata
import urllib.request
from datetime import datetime
from pathlib import Path

VERSION = "2.0.0"

# --------------------------------------------------------------------------
# Constantes
# --------------------------------------------------------------------------

REPO = "Crypthium123/wg-wizard"
RAW_URL = f"https://raw.githubusercontent.com/{REPO}/main/wg_wizard.py"
INSTALL_PATH = Path("/usr/local/sbin/wg-wizard")

WG_DIR = Path("/etc/wireguard")
IFACE = "wg0"
SERVICE = f"wg-quick@{IFACE}"
CONF = WG_DIR / f"{IFACE}.conf"
CLIENTS_DIR = WG_DIR / "clients"
BACKUP_DIR = WG_DIR / "backups"
META_FILE = WG_DIR / "wg-wizard.env"
SYSCTL_FILE = Path("/etc/sysctl.d/99-wg-wizard.conf")
FAIL2BAN_JAIL = Path("/etc/fail2ban/jail.d/wg-wizard.local")
AUTO_UPGRADES = Path("/etc/apt/apt.conf.d/20auto-upgrades")

SUBNET = ipaddress.ip_network("10.8.0.0/24")
SERVER_IP = "10.8.0.1"
DEFAULT_PORT = 51820
MAX_BACKUPS = 30
ONLINE_DELAY = 180  # secondes depuis la dernière poignée de main pour être « en ligne »

DNS_CHOICES = [
    ("Cloudflare : le plus rapide (recommandé)", "1.1.1.1, 1.0.0.1"),
    ("Quad9 : bloque les sites malveillants", "9.9.9.9, 149.112.112.112"),
    ("AdGuard : bloque les publicités et les pisteurs", "94.140.14.14, 94.140.15.15"),
]
DEFAULT_DNS = DNS_CHOICES[0][1]

NAME_RE = re.compile(r"^[A-Za-z0-9_-]{1,32}$")
IFACE_RE = re.compile(r"^[A-Za-z0-9_.:@-]{1,15}$")
HOST_RE = re.compile(r"^(?=.{1,253}$)([A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,}$")
KEY_RE = re.compile(r"^[A-Za-z0-9+/]{43}=$")
DNS_RE = re.compile(r"^[0-9a-fA-F.:, ]{1,100}$")
PEER_RE = re.compile(
    r"# BEGIN client (?P<name>[A-Za-z0-9_-]+)\n(?P<body>.*?)# END client (?P=name)\n",
    re.S,
)
OFF = "#~ "  # préfixe des lignes d'un appareil en pause (ignorées par WireGuard)

DRY_RUN = False


class WizardError(Exception):
    """Erreur attendue, affichée sans trace d'exécution."""


# --------------------------------------------------------------------------
# Affichage et saisie
# --------------------------------------------------------------------------

_COLOR = sys.stdout.isatty() and os.environ.get("NO_COLOR") is None


def _c(code: str, text: str) -> str:
    return f"\033[{code}m{text}\033[0m" if _COLOR else text


def info(msg: str = "") -> None:
    print(f"  {msg}")


def step(msg: str) -> None:
    print(_c("1;36", f"\n==> {msg}"))


def ok(msg: str) -> None:
    print(_c("32", f"  [OK] {msg}"))


def warn(msg: str) -> None:
    print(_c("33", f"  [!]  {msg}"))


def ko(msg: str) -> None:
    print(_c("31", f"  [KO] {msg}"))


def box(title: str, lines: list[str]) -> None:
    width = max([len(title) + 4] + [len(line) + 4 for line in lines])
    print()
    print(_c("1;32", "  ┌─ " + title + " " + "─" * (width - len(title) - 3) + "┐"))
    for line in lines:
        print(_c("1;32", "  │ ") + line.ljust(width - 1) + _c("1;32", "│"))
    print(_c("1;32", "  └" + "─" * width + "┘"))


def interactive() -> bool:
    return sys.stdin.isatty()


def ask(prompt: str, default: str | None = None) -> str:
    suffix = f" [{default}]" if default else ""
    try:
        value = input(f"  {prompt}{suffix} : ").strip()
    except EOFError:
        value = ""
    return value or (default or "")


def confirm(prompt: str, default: bool = True) -> bool:
    hint = "O/n" if default else "o/N"
    answer = ask(f"{prompt} ({hint})").lower()
    if not answer:
        return default
    return answer in ("o", "oui", "y", "yes")


def choose(prompt: str, options: list[str], default: int = 0) -> int:
    """Affiche une liste numérotée et retourne l'index choisi (0 = premier)."""
    print()
    info(_c("1", prompt))
    for i, label in enumerate(options, 1):
        info(f"  {i}. {label}")
    for _ in range(3):
        raw = ask("Ton choix", str(default + 1))
        if raw.isdigit() and 1 <= int(raw) <= len(options):
            return int(raw) - 1
        warn(f"Tape un nombre entre 1 et {len(options)}.")
    raise WizardError("Choix invalide.")


def pause() -> None:
    if interactive():
        try:
            input(_c("2", "\n  Appuie sur Entrée pour revenir au menu..."))
        except EOFError:
            pass


# --------------------------------------------------------------------------
# Accès système (toutes les modifications passent par ces fonctions)
# --------------------------------------------------------------------------


def run(cmd, input_data=None, mutating=True, check=True, env=None) -> str:
    """Exécute une commande. En simulation, les commandes qui modifient le
    système sont seulement affichées."""
    shown = " ".join(cmd)
    if DRY_RUN and mutating:
        print(_c("2", f"  [simulation] $ {shown}"))
        return ""
    try:
        res = subprocess.run(
            cmd, input=input_data, text=True, capture_output=True,
            check=check, env=env,
        )
    except FileNotFoundError:
        if not check:
            return ""
        raise WizardError(f"Commande introuvable : {cmd[0]}")
    except subprocess.CalledProcessError as exc:
        detail = (exc.stderr or exc.stdout or "").strip()
        raise WizardError(f"La commande a échoué : {shown}\n  {detail}")
    return res.stdout.strip()


def write_file(path: Path, content: str, mode: int = 0o600) -> None:
    if DRY_RUN:
        print(_c("2", f"  [simulation] écriture de {path} (droits {oct(mode)})"))
        return
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, mode)
    with os.fdopen(fd, "w") as handle:
        os.fchmod(handle.fileno(), mode)  # couvre aussi un fichier déjà existant
        handle.write(content)


def remove_path(path: Path) -> None:
    if DRY_RUN:
        print(_c("2", f"  [simulation] suppression de {path}"))
        return
    if path.is_dir():
        shutil.rmtree(path)
    elif path.exists():
        path.unlink()


def require_root() -> None:
    if not DRY_RUN and os.geteuid() != 0:
        raise WizardError("Cette action nécessite les droits root. Relance avec : sudo wg-wizard")


def elevate_if_needed() -> None:
    """Relance automatiquement le programme avec sudo si besoin."""
    if DRY_RUN or os.geteuid() == 0:
        return
    if not shutil.which("sudo"):
        raise WizardError("Lance ce programme en tant que root (sudo introuvable).")
    print(_c("2", "  Droits administrateur nécessaires : demande via sudo..."))
    script = str(Path(sys.argv[0]).resolve())
    os.execvp("sudo", ["sudo", sys.executable, script] + sys.argv[1:])


# --------------------------------------------------------------------------
# Détection de l'environnement
# --------------------------------------------------------------------------


def detect_public_ip() -> str | None:
    for url in ("https://api.ipify.org", "https://ipv4.icanhazip.com", "https://ifconfig.me/ip"):
        try:
            with urllib.request.urlopen(url, timeout=5) as resp:
                candidate = resp.read().decode().strip()
            ipaddress.IPv4Address(candidate)
            return candidate
        except Exception:
            continue
    return None


def detect_wan_interface() -> str | None:
    out = run(["ip", "-4", "route", "get", "1.1.1.1"], mutating=False, check=False)
    match = re.search(r"\bdev (\S+)", out)
    return match.group(1) if match else None


def udp_listeners(port: int) -> list[str]:
    out = run(["ss", "-ulnpH"], mutating=False, check=False)
    return [line for line in out.splitlines() if re.search(rf"[:\]]{port}\s", line)]


def port_in_use(port: int) -> str | None:
    """Nom du processus qui écoute déjà en UDP sur ce port, sinon None."""
    for line in udp_listeners(port):
        match = re.search(r'users:\(\("([^"]+)"', line)
        return match.group(1) if match else "un processus inconnu"
    return None


def detect_ssh_port() -> int:
    """Port SSH actuellement utilisé, pour ne jamais s'enfermer dehors."""
    conn = os.environ.get("SSH_CONNECTION", "").split()
    if len(conn) == 4 and conn[3].isdigit():
        return int(conn[3])
    out = run(["sshd", "-T"], mutating=False, check=False)
    match = re.search(r"^port (\d+)$", out, re.M)
    if match:
        return int(match.group(1))
    out = run(["ss", "-tlnpH"], mutating=False, check=False)
    for line in out.splitlines():
        if "sshd" in line:
            match = re.search(r"[:\]](\d+)\s", line)
            if match:
                return int(match.group(1))
    return 22


def validate_endpoint(endpoint: str) -> None:
    try:
        ipaddress.IPv4Address(endpoint)
    except ValueError:
        if not HOST_RE.match(endpoint):
            raise WizardError("Adresse invalide : saisis une IPv4 ou un nom de domaine (ex. vpn.exemple.fr).")


def validate_port(raw) -> int:
    raw = str(raw)
    if not raw.isdigit() or not 1 <= int(raw) <= 65535:
        raise WizardError("Port invalide (nombre entre 1 et 65535).")
    return int(raw)


def slugify(raw: str) -> str:
    """« Téléphone de Paul » -> « Telephone-de-Paul »."""
    text = unicodedata.normalize("NFKD", raw).encode("ascii", "ignore").decode()
    text = re.sub(r"[^A-Za-z0-9_-]+", "-", text).strip("-_")
    return text[:32].strip("-_")


def unique_name(name: str, taken: set[str]) -> str:
    base, n = name, 2
    while name in taken:
        suffix = f"-{n}"
        name = base[: 32 - len(suffix)] + suffix
        n += 1
    return name


# --------------------------------------------------------------------------
# wg-easy (Docker) : détection et reprise des appareils existants
# --------------------------------------------------------------------------


def wg_easy_running() -> bool:
    if not shutil.which("docker"):
        return False
    out = run(["docker", "ps", "--filter", "name=^wg-easy$", "--format", "{{.Names}}"],
              mutating=False, check=False)
    return out.strip() == "wg-easy"


def wg_easy_env() -> dict:
    if not shutil.which("docker"):
        return {}
    out = run(["docker", "inspect", "wg-easy", "--format", "{{range .Config.Env}}{{println .}}{{end}}"],
              mutating=False, check=False)
    env = {}
    for line in out.splitlines():
        if "=" in line:
            key, value = line.split("=", 1)
            env[key] = value
    return env


def find_wg_easy_json() -> Path | None:
    candidates = []
    if shutil.which("docker"):
        src = run(["docker", "inspect", "wg-easy", "--format",
                   '{{range .Mounts}}{{if eq .Destination "/etc/wireguard"}}{{.Source}}{{end}}{{end}}'],
                  mutating=False, check=False)
        if src:
            candidates.append(Path(src) / "wg0.json")
    for pattern in ("/root/*/config/wg0.json", "/home/*/*/config/wg0.json",
                    "/root/.wg-easy/wg0.json", "/home/*/.wg-easy/wg0.json"):
        candidates += sorted(Path("/").glob(pattern.lstrip("/")))
    for path in candidates:
        if path.is_file():
            return path
    return None


def load_wg_easy(path: Path) -> dict:
    """Lit le wg0.json de wg-easy (v14 et antérieures) et le valide."""
    try:
        data = json.loads(path.read_text())
    except (OSError, ValueError) as exc:
        raise WizardError(f"Impossible de lire {path} : {exc}")
    server = data.get("server") or {}
    private = server.get("privateKey", "")
    if not KEY_RE.match(private):
        raise WizardError(f"{path} ne ressemble pas à un fichier wg-easy (clé du serveur absente).")
    if server.get("address", SERVER_IP) != SERVER_IP:
        raise WizardError(f"wg-easy utilise le réseau {server.get('address')} : seul 10.8.0.x est pris en charge.")

    clients, names, ips = [], set(), set()
    for raw in (data.get("clients") or {}).values():
        label = raw.get("name") or "appareil"
        ip, pub = raw.get("address", ""), raw.get("publicKey", "")
        try:
            ip_ok = ipaddress.ip_address(ip) in SUBNET and ip != SERVER_IP and ip not in ips
        except ValueError:
            ip_ok = False
        if not ip_ok or not KEY_RE.match(pub):
            warn(f"Appareil wg-easy « {label} » ignoré (adresse ou clé invalide).")
            continue
        name = unique_name(slugify(label) or "appareil", names)
        names.add(name)
        ips.add(ip)
        priv = raw.get("privateKey", "")
        psk = raw.get("preSharedKey", "")
        clients.append({
            "name": name, "ip": ip, "pubkey": pub,
            "private": priv if KEY_RE.match(priv or "") else None,
            "psk": psk if KEY_RE.match(psk or "") else None,
            "enabled": raw.get("enabled", True) is not False,
        })
    return {"server_private": private, "clients": clients}


# --------------------------------------------------------------------------
# Métadonnées, configuration et appareils
# --------------------------------------------------------------------------


def is_installed() -> bool:
    return CONF.exists() and META_FILE.exists()


def save_meta(meta: dict) -> None:
    write_file(META_FILE, "".join(f"{k}={v}\n" for k, v in meta.items()))


def load_meta() -> dict:
    if not META_FILE.exists():
        if DRY_RUN:
            return {"ENDPOINT": "203.0.113.10", "PORT": str(DEFAULT_PORT), "DNS": DEFAULT_DNS,
                    "WAN": "eth0", "SSH_PORT": "22", "SERVER_PUBKEY": "<CLE_PUBLIQUE_SERVEUR>"}
        raise WizardError("Le VPN n'est pas encore installé. Lance : sudo wg-wizard install")
    meta = {}
    for line in META_FILE.read_text().splitlines():
        if "=" in line:
            key, value = line.split("=", 1)
            meta[key.strip()] = value.strip()
    return meta


def read_conf() -> str:
    if CONF.exists():
        return CONF.read_text()
    if DRY_RUN:
        return ""
    raise WizardError(f"{CONF} introuvable. Lance d'abord : sudo wg-wizard install")


def parse_peers(conf: str) -> list[dict]:
    peers = []
    for m in PEER_RE.finditer(conf):
        lines = m.group("body").splitlines()
        enabled = not any(line.startswith(OFF) for line in lines)
        body = "\n".join(line[len(OFF):] if line.startswith(OFF) else line for line in lines)
        pub = re.search(r"PublicKey = (\S+)", body)
        addr = re.search(r"AllowedIPs = ([\d.]+)/32", body)
        peers.append({
            "name": m.group("name"),
            "pubkey": pub.group(1) if pub else "",
            "ip": addr.group(1) if addr else "",
            "enabled": enabled,
        })
    return peers


def peer_block(name: str, pub: str, psk: str | None, ip: str, enabled: bool = True) -> str:
    lines = ["[Peer]", f"PublicKey = {pub}"]
    if psk:
        lines.append(f"PresharedKey = {psk}")
    lines.append(f"AllowedIPs = {ip}/32")
    if not enabled:
        lines = [OFF + line for line in lines]
    return f"# BEGIN client {name}\n" + "\n".join(lines) + f"\n# END client {name}\n\n"


def _block_re(name: str) -> re.Pattern:
    return re.compile(
        rf"# BEGIN client {re.escape(name)}\n(.*?)# END client {re.escape(name)}\n\n?", re.S)


def remove_block(conf: str, name: str) -> str:
    return _block_re(name).sub("", conf, count=1)


def set_enabled(conf: str, name: str, enabled: bool) -> str:
    def repl(m):
        lines = m.group(1).splitlines()
        if enabled:
            lines = [line[len(OFF):] if line.startswith(OFF) else line for line in lines]
        else:
            lines = [line if line.startswith(OFF) else OFF + line for line in lines]
        return f"# BEGIN client {name}\n" + "\n".join(lines) + f"\n# END client {name}\n\n"
    return _block_re(name).sub(repl, conf, count=1)


def next_free_ip(used: list[str]) -> str:
    reserved = {ipaddress.ip_address(SERVER_IP)} | {ipaddress.ip_address(i) for i in used if i}
    for host in SUBNET.hosts():
        if host not in reserved:
            return str(host)
    raise WizardError("Plus aucune adresse libre dans 10.8.0.0/24 (253 appareils maximum).")


def render_server_conf(private_key: str, port: int, wan: str) -> str:
    up = (
        f"iptables -I FORWARD 1 -i {IFACE} -j ACCEPT; "
        f"iptables -I FORWARD 1 -o {IFACE} -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT; "
        f"iptables -t nat -A POSTROUTING -s {SUBNET} -o {wan} -j MASQUERADE"
    )
    down = (
        f"iptables -D FORWARD -i {IFACE} -j ACCEPT; "
        f"iptables -D FORWARD -o {IFACE} -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT; "
        f"iptables -t nat -D POSTROUTING -s {SUBNET} -o {wan} -j MASQUERADE"
    )
    return (
        "# Fichier géré par wg-wizard : utilise « sudo wg-wizard » plutôt que de le modifier à la main.\n"
        "[Interface]\n"
        f"Address = {SERVER_IP}/{SUBNET.prefixlen}\n"
        f"ListenPort = {port}\n"
        f"PrivateKey = {private_key}\n"
        f"PostUp = {up}\n"
        f"PostDown = {down}\n\n"
    )


def render_client_conf(meta: dict, private: str, ip: str, psk: str | None, full_tunnel: bool) -> str:
    return (
        "[Interface]\n"
        f"PrivateKey = {private}\n"
        f"Address = {ip}/32\n"
        + (f"DNS = {meta.get('DNS', DEFAULT_DNS)}\n" if full_tunnel else "")
        + "\n[Peer]\n"
        f"PublicKey = {meta['SERVER_PUBKEY']}\n"
        + (f"PresharedKey = {psk}\n" if psk else "")
        + f"Endpoint = {meta['ENDPOINT']}:{meta['PORT']}\n"
        + ("AllowedIPs = 0.0.0.0/0, ::/0\n" if full_tunnel else f"AllowedIPs = {SUBNET}\n")
        + "PersistentKeepalive = 25\n"
    )


def apply_config() -> None:
    """Applique la configuration sans couper les connexions existantes."""
    if DRY_RUN:
        print(_c("2", f"  [simulation] $ wg syncconf {IFACE} <(wg-quick strip {IFACE})"))
        return
    active = run(["systemctl", "is-active", SERVICE], mutating=False, check=False)
    if active == "active":
        run(["bash", "-c", f"wg syncconf {IFACE} <(wg-quick strip {IFACE})"])
    else:
        run(["systemctl", "restart", SERVICE])


# --------------------------------------------------------------------------
# Sauvegardes
# --------------------------------------------------------------------------


def backup_all(reason: str = "auto", quiet: bool = False) -> Path | None:
    """Archive wg0.conf, les paramètres et les profils clients."""
    if not CONF.exists():
        return None
    stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
    target = BACKUP_DIR / f"{IFACE}-{stamp}-{reason}.tar.gz"
    n = 2
    while target.exists():
        target = BACKUP_DIR / f"{IFACE}-{stamp}-{reason}-{n}.tar.gz"
        n += 1
    if DRY_RUN:
        print(_c("2", f"  [simulation] sauvegarde vers {target}"))
        return target
    BACKUP_DIR.mkdir(parents=True, exist_ok=True, mode=0o700)
    fd = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "wb") as raw, tarfile.open(fileobj=raw, mode="w:gz") as tar:
        for path in (CONF, META_FILE, CLIENTS_DIR):
            if path.exists():
                tar.add(path, arcname=path.relative_to(WG_DIR).as_posix())
    for old in list_backups()[MAX_BACKUPS:]:
        old.unlink()
    if not quiet:
        ok(f"Sauvegarde créée : {target}")
    return target


def list_backups() -> list[Path]:
    """Sauvegardes, de la plus récente à la plus ancienne (anciens formats inclus)."""
    if not BACKUP_DIR.exists():
        return []
    files = [p for p in BACKUP_DIR.iterdir() if p.is_file()
             and (p.name.endswith(".tar.gz") or p.name.startswith(f"{IFACE}.conf."))]
    return sorted(files, key=lambda p: p.stat().st_mtime_ns, reverse=True)


# --------------------------------------------------------------------------
# Cryptographie
# --------------------------------------------------------------------------


def generate_keypair() -> tuple[str, str]:
    if DRY_RUN:
        return "<CLE_PRIVEE>", "<CLE_PUBLIQUE>"
    private = run(["wg", "genkey"], mutating=False)
    return private, public_key(private)


def public_key(private: str) -> str:
    if DRY_RUN:
        return "<CLE_PUBLIQUE>"
    return run(["wg", "pubkey"], input_data=private, mutating=False)


def generate_psk() -> str:
    return "<CLE_PARTAGEE>" if DRY_RUN else run(["wg", "genpsk"], mutating=False)


# --------------------------------------------------------------------------
# Installation
# --------------------------------------------------------------------------


def setup_security(ssh_port: int) -> None:
    """Fail2ban (anti brute-force SSH) + mises à jour de sécurité automatiques."""
    env = dict(os.environ, DEBIAN_FRONTEND="noninteractive")
    try:
        run(["apt-get", "install", "-y", "fail2ban", "python3-systemd", "unattended-upgrades"], env=env)
        write_file(FAIL2BAN_JAIL,
                   "# Généré par wg-wizard\n[sshd]\nenabled = true\n"
                   f"port = {ssh_port}\nbackend = systemd\nmaxretry = 5\nbantime = 1h\n", mode=0o644)
        write_file(AUTO_UPGRADES,
                   'APT::Periodic::Update-Package-Lists "1";\nAPT::Periodic::Unattended-Upgrade "1";\n',
                   mode=0o644)
        run(["systemctl", "enable", "fail2ban"])
        run(["systemctl", "restart", "fail2ban"])
        ok("Fail2ban actif : une IP qui rate 5 connexions SSH est bloquée 1 h")
        ok("Mises à jour de sécurité installées automatiquement chaque jour")
    except WizardError as exc:
        warn(f"Protection renforcée non appliquée (le VPN fonctionne quand même) : {exc}")


def install_self() -> None:
    """Installe la commande « wg-wizard » pour tout le système."""
    src = Path(sys.argv[0]).resolve()
    if src == INSTALL_PATH:
        return
    if DRY_RUN:
        print(_c("2", f"  [simulation] copie de {src.name} vers {INSTALL_PATH}"))
        return
    try:
        INSTALL_PATH.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(src, INSTALL_PATH)
        INSTALL_PATH.chmod(0o755)
        ok("Commande « wg-wizard » disponible partout")
    except OSError as exc:
        warn(f"Commande globale non installée : {exc}")


def cmd_install(auto: bool = False, endpoint: str | None = None, port: int | None = None,
                dns: str | None = None, import_path: str | None = None,
                security: bool | None = None) -> None:
    require_root()
    if is_installed() and not DRY_RUN:
        raise WizardError("Le VPN est déjà installé. Lance « sudo wg-wizard » pour le gérer, "
                          "ou « sudo wg-wizard uninstall » pour repartir de zéro.")
    if not DRY_RUN and not shutil.which("apt-get"):
        raise WizardError("Seules les distributions basées sur apt (Debian, Ubuntu) sont prises en charge.")

    step("1/6 · Analyse du serveur")
    imported, easy_env = None, {}
    if import_path is None and not DRY_RUN:
        found = find_wg_easy_json()
        if found:
            info(f"Une installation wg-easy a été trouvée : {found}")
            if auto or confirm("Reprendre ses appareils ? Ils continueront de marcher sans rien reconfigurer"):
                import_path = str(found)
    if import_path:
        imported = load_wg_easy(Path(import_path))
        easy_env = wg_easy_env()
        ok(f"{len(imported['clients'])} appareil(s) wg-easy prêts à être repris")

    custom = False
    if not auto:
        custom = choose("Quel mode d'installation ?", [
            "Express : tout est automatique (recommandé)",
            "Personnalisé : je choisis le port, le DNS, etc.",
        ]) == 1

    endpoint = endpoint or easy_env.get("WG_HOST") or detect_public_ip()
    if custom or not endpoint:
        if not endpoint and (auto or not interactive()):
            raise WizardError("Adresse publique introuvable. Relance avec : --endpoint <ip-ou-domaine>")
        endpoint = ask("Adresse publique du serveur (IPv4 ou nom de domaine)", endpoint)
    validate_endpoint(endpoint)

    wan = detect_wan_interface() or "eth0"
    if custom:
        wan = ask("Interface réseau principale", wan)
    if not IFACE_RE.match(wan):
        raise WizardError("Nom d'interface invalide.")

    port = port or easy_env.get("WG_PORT") or DEFAULT_PORT
    if custom:
        info(_c("2", "Astuce : si ton réseau (école, entreprise, hôtel) bloque les VPN, choisis 443."))
        port = ask("Port UDP du VPN", str(port))
    port = validate_port(port)

    dns = dns or easy_env.get("WG_DEFAULT_DNS") or DEFAULT_DNS
    if custom:
        dns = DNS_CHOICES[choose("Quel filtre DNS pour tes appareils ?", [c[0] for c in DNS_CHOICES])][1]
    if not DNS_RE.match(dns):
        raise WizardError("Serveur DNS invalide.")

    if security is None:
        security = confirm("Activer la protection renforcée (anti-piratage SSH + mises à jour auto) ?") \
            if custom else True

    if not DRY_RUN:
        owner = port_in_use(port)
        if owner and wg_easy_running():
            warn(f"Le port {port}/udp est occupé par le conteneur Docker wg-easy.")
            if auto or confirm("Arrêter wg-easy pour laisser la place ? (son dossier est conservé)"):
                run(["docker", "stop", "wg-easy"])
                run(["docker", "update", "--restart=no", "wg-easy"], check=False)
                time.sleep(1)
                owner = port_in_use(port)
        if owner:
            raise WizardError(f"Le port {port}/udp est déjà utilisé par « {owner} ». "
                              "Arrête ce service ou choisis un autre port. Rien n'a été modifié.")
    ssh_port = detect_ssh_port()

    step("Récapitulatif")
    info(f"Adresse publique   : {endpoint}")
    info(f"Port du VPN        : {port}/udp")
    info(f"Port SSH préservé  : {ssh_port}/tcp (tu ne perdras pas l'accès)")
    info(f"DNS des appareils  : {dns}")
    info(f"Protection renforcée : {'oui' if security else 'non'}")
    if imported:
        info(f"Appareils repris   : {len(imported['clients'])} (depuis wg-easy)")
    if not auto and not confirm("C'est parti ?"):
        info("Installation annulée. Rien n'a été modifié.")
        return

    step("2/6 · Installation des logiciels (1 à 2 minutes)")
    env = dict(os.environ, DEBIAN_FRONTEND="noninteractive")
    run(["apt-get", "update"], env=env)
    run(["apt-get", "install", "-y", "wireguard", "wireguard-tools", "iptables", "qrencode", "ufw"], env=env)
    ok("Logiciels installés")

    step("3/6 · Activation du routage")
    write_file(SYSCTL_FILE, "net.ipv4.ip_forward=1\n", mode=0o644)
    run(["sysctl", "-p", str(SYSCTL_FILE)])
    ok("Le serveur peut maintenant relayer le trafic des appareils")

    step("4/6 · Création des clés et de la configuration")
    if imported:
        private = imported["server_private"]
        public = public_key(private)
    else:
        private, public = generate_keypair()
    meta = {"ENDPOINT": endpoint, "PORT": port, "DNS": dns, "WAN": wan,
            "SSH_PORT": ssh_port, "SERVER_PUBKEY": public, "VERSION": VERSION}
    conf = render_server_conf(private, port, wan)
    if imported:
        for c in imported["clients"]:
            conf += peer_block(c["name"], c["pubkey"], c["psk"], c["ip"], c["enabled"])
            if c["private"]:
                write_file(CLIENTS_DIR / f"{c['name']}.conf",
                           render_client_conf(meta, c["private"], c["ip"], c["psk"], True))
    write_file(CONF, conf)
    save_meta(meta)
    ok("Configuration prête")

    step("5/6 · Pare-feu")
    run(["ufw", "allow", f"{ssh_port}/tcp"])  # toujours avant 'enable'
    run(["ufw", "allow", f"{port}/udp"])
    run(["ufw", "route", "allow", "in", "on", IFACE, "out", "on", wan])
    run(["ufw", "--force", "enable"])
    ok(f"Pare-feu actif : seuls SSH ({ssh_port}/tcp) et le VPN ({port}/udp) sont ouverts")

    step("6/6 · Démarrage du VPN")
    try:
        run(["systemctl", "enable", "--now", SERVICE])
    except WizardError as exc:
        journal = run(["journalctl", "-u", SERVICE, "-n", "8", "--no-pager"], mutating=False, check=False)
        raise WizardError(f"{exc}\n\n  Derniers messages du journal :\n{journal}\n\n"
                          "  La configuration est écrite. Lance « sudo wg-wizard doctor --fix ».")
    ok("VPN démarré (et relancé automatiquement à chaque redémarrage)")

    if security:
        step("Bonus · Protection renforcée")
        setup_security(ssh_port)
    install_self()

    box("C'est prêt !", [
        f"Ton VPN tourne sur {endpoint}:{port}/udp",
        "Pour tout gérer, tape simplement :  sudo wg-wizard",
        "",
        "Hébergeur avec pare-feu externe (OVH, Oracle...) ?",
        f"Ouvre aussi {port}/udp dans son panneau web.",
    ])
    if imported:
        ok("Tes anciens appareils wg-easy se reconnectent tout seuls, sans rien changer.")
    elif not auto and interactive() and confirm("Ajouter ton premier appareil maintenant ?"):
        cmd_add()


# --------------------------------------------------------------------------
# Gestion des appareils
# --------------------------------------------------------------------------


def show_qr(conf_text: str) -> None:
    if DRY_RUN:
        print(_c("2", "  [simulation] le QR code serait affiché ici"))
        return
    if not shutil.which("qrencode"):
        warn("qrencode n'est pas installé : QR code indisponible.")
        return
    print(run(["qrencode", "-t", "ansiutf8"], input_data=conf_text, mutating=False))


def choose_client(name: str | None, action: str, only=None) -> str:
    peers = parse_peers(read_conf())
    if only:
        peers = [p for p in peers if only(p)]
    if not peers:
        raise WizardError("Aucun appareil concerné.")
    if name:
        if name not in [p["name"] for p in peers]:
            raise WizardError(f"Appareil introuvable : {name}")
        return name
    labels = [f"{p['name']} ({p['ip']}){'  [en pause]' if not p['enabled'] else ''}" for p in peers]
    return peers[choose(f"Quel appareil {action} ?", labels)]["name"]


def cmd_add(names: list[str] | None = None, full_tunnel: bool | None = None) -> None:
    require_root()
    meta = load_meta()
    conf = read_conf()
    peers = parse_peers(conf)
    taken = {p["name"] for p in peers}

    if not names:
        names = [ask("Nom de l'appareil (ex. telephone, pc-portable)", f"appareil-{len(peers) + 1}")]
    clean = []
    for raw in names:
        name = slugify(raw)
        if not name or not NAME_RE.match(name):
            raise WizardError(f"Nom invalide : « {raw} ».")
        if name in taken:
            raise WizardError(f"Un appareil nommé « {name} » existe déjà.")
        if name != raw:
            info(f"« {raw} » sera enregistré sous le nom « {name} »")
        taken.add(name)
        clean.append(name)

    if full_tunnel is None:
        full_tunnel = choose("Que doit faire cet appareil ?", [
            "Tout passer par le VPN : Wi-Fi public, confidentialité (recommandé)",
            "Seulement accéder au serveur (réseau privé du VPN)",
        ]) == 0

    backup_all("ajout", quiet=True)
    used = [p["ip"] for p in peers]
    created = []
    for name in clean:
        ip = next_free_ip(used)
        used.append(ip)
        private, public = generate_keypair()
        psk = generate_psk()
        client_conf = render_client_conf(meta, private, ip, psk, full_tunnel)
        write_file(CLIENTS_DIR / f"{name}.conf", client_conf)
        conf += peer_block(name, public, psk, ip)
        created.append((name, ip, client_conf))
    write_file(CONF, conf)
    apply_config()

    for name, ip, client_conf in created:
        ok(f"Appareil « {name} » créé ({ip})")
        step(f"Téléphone : appli WireGuard > + > Scanner un QR code  [{name}]")
        show_qr(client_conf)
    info(f"Ordinateur : lance « sudo wg-wizard share {created[0][0]} » "
         "(fichier à télécharger ou copier-coller).")


def cmd_share(name: str | None = None, how: str | None = None) -> None:
    require_root()
    meta = load_meta()
    name = choose_client(name, "envoyer")
    client_file = CLIENTS_DIR / f"{name}.conf"
    if client_file.exists():
        text = client_file.read_text()
    elif DRY_RUN:
        text = "<contenu du profil>"
    else:
        raise WizardError(f"Profil introuvable ({client_file}). Supprime puis recrée cet appareil.")

    if how is None:
        how = ("qr", "text", "file")[choose(f"Comment envoyer « {name} » ?", [
            "QR code : pour un téléphone ou une tablette",
            "Texte à copier-coller : pour un PC (WireGuard > Ajouter un tunnel vide)",
            "Fichier à télécharger depuis ton PC (scp)",
        ])]

    if how == "qr":
        step("Appli WireGuard > + > Scanner un QR code")
        show_qr(text)
    elif how == "text":
        warn("Ce texte contient une clé privée : colle-le uniquement dans l'appli WireGuard.")
        print(_c("2", "  ---------- début ----------"))
        print(text.rstrip())
        print(_c("2", "  ----------- fin -----------"))
    else:
        share_file(name, text, meta)


def share_file(name: str, text: str, meta: dict) -> None:
    user = os.environ.get("SUDO_USER", "")
    if not user or user == "root":
        homes = sorted(p.name for p in Path("/home").iterdir() if p.is_dir()) if Path("/home").exists() else []
        user = ask("Ton nom d'utilisateur SSH", homes[0] if homes else "debian")
    try:
        account = pwd.getpwnam(user)
    except KeyError:
        raise WizardError(f"Utilisateur inconnu : {user}")
    target = Path(account.pw_dir) / f"{name}.conf"
    write_file(target, text)
    if not DRY_RUN:
        os.chown(target, account.pw_uid, account.pw_gid)
    ssh_port = meta.get("SSH_PORT", "22")
    port_opt = f"-P {ssh_port} " if ssh_port != "22" else ""
    step("Sur ton PC (PowerShell, Terminal...), tape :")
    print(_c("1", f"\n    scp {port_opt}{user}@{meta['ENDPOINT']}:{name}.conf .\n"))
    info("Puis dans l'appli WireGuard : Importer un tunnel depuis un fichier.")
    if interactive():
        ask("Appuie sur Entrée une fois le fichier téléchargé (je supprimerai la copie du serveur)")
        remove_path(target)
        ok("Copie supprimée du serveur. Pense aussi à supprimer celle de ton PC après l'import.")
    else:
        warn(f"Supprime la copie une fois téléchargée : rm {target}")


def collect_stats() -> tuple[dict, dict]:
    handshakes, transfer = {}, {}
    if DRY_RUN:
        return handshakes, transfer
    out = run(["wg", "show", IFACE, "latest-handshakes"], mutating=False, check=False)
    for line in out.splitlines():
        parts = line.split()
        if len(parts) == 2 and parts[1].isdigit():
            handshakes[parts[0]] = int(parts[1])
    out = run(["wg", "show", IFACE, "transfer"], mutating=False, check=False)
    for line in out.splitlines():
        parts = line.split()
        if len(parts) == 3 and parts[1].isdigit() and parts[2].isdigit():
            transfer[parts[0]] = (int(parts[1]), int(parts[2]))
    return handshakes, transfer


def human_bytes(n: int) -> str:
    value = float(n)
    for unit in ("o", "Kio", "Mio", "Gio"):
        if value < 1024:
            return f"{value:.0f} {unit}" if unit == "o" else f"{value:.1f} {unit}"
        value /= 1024
    return f"{value:.1f} Tio"


def human_ago(delta: int) -> str:
    if delta < 120:
        return f"il y a {delta} s"
    if delta < 7200:
        return f"il y a {delta // 60} min"
    if delta < 172800:
        return f"il y a {delta // 3600} h"
    return f"il y a {delta // 86400} j"


def print_table(peers: list[dict]) -> int:
    handshakes, transfer = collect_stats()
    now = int(time.time())
    online = 0
    info(_c("1", f"{'APPAREIL':<20}{'ÉTAT':<14}{'ADRESSE':<12}{'DERNIER CONTACT':<17}{'REÇU':<11}ENVOYÉ"))
    for p in peers:
        ts = handshakes.get(p["pubkey"], 0)
        if not p["enabled"]:
            state, color = "en pause", "33"
        elif ts and now - ts < ONLINE_DELAY:
            state, color = "en ligne", "32"
            online += 1
        else:
            state, color = "hors ligne", "2"
        last = "jamais" if not ts else human_ago(now - ts)
        rx, tx = transfer.get(p["pubkey"], (0, 0))
        info(f"{p['name']:<20}" + _c(color, f"{state:<14}") +
             f"{p['ip']:<12}{last:<17}{human_bytes(rx):<11}{human_bytes(tx)}")
    return online


def cmd_list(live: bool = False) -> None:
    require_root()
    if not live:
        peers = parse_peers(read_conf())
        if not peers:
            info("Aucun appareil pour l'instant. Ajoute-en un avec : sudo wg-wizard add")
            return
        print()
        online = print_table(peers)
        info(f"\n  {len(peers)} appareil(s), {online} en ligne.")
        return
    try:
        while True:
            peers = parse_peers(read_conf())
            print("\033[2J\033[H", end="")
            print(_c("1;36", f"  wg-wizard · appareils en direct · {datetime.now():%H:%M:%S}\n"))
            online = print_table(peers) if peers else 0
            info(f"\n  {len(peers)} appareil(s), {online} en ligne.   " + _c("2", "Ctrl+C pour quitter"))
            if DRY_RUN:
                return
            time.sleep(2)
    except KeyboardInterrupt:
        print()


def _toggle(name: str | None, enabled: bool) -> None:
    require_root()
    verb = "réactiver" if enabled else "mettre en pause"
    name = choose_client(name, f"{verb}", only=lambda p: p["enabled"] != enabled)
    backup_all("pause" if not enabled else "reprise", quiet=True)
    write_file(CONF, set_enabled(read_conf(), name, enabled))
    apply_config()
    if enabled:
        ok(f"« {name} » peut de nouveau se connecter.")
    else:
        ok(f"« {name} » est en pause : il ne peut plus se connecter, mais son profil est gardé.")


def cmd_pause(name: str | None = None) -> None:
    _toggle(name, False)


def cmd_resume(name: str | None = None) -> None:
    _toggle(name, True)


def cmd_remove(name: str | None = None) -> None:
    require_root()
    name = choose_client(name, "supprimer")
    if not confirm(f"Supprimer définitivement « {name} » ?", default=False):
        info("Annulé.")
        return
    backup_all("suppression", quiet=True)
    write_file(CONF, remove_block(read_conf(), name))
    remove_path(CLIENTS_DIR / f"{name}.conf")
    apply_config()
    ok(f"« {name} » supprimé : sa clé n'ouvre plus le tunnel. (Récupérable avec « restore ».)")


# --------------------------------------------------------------------------
# Diagnostic et réparation
# --------------------------------------------------------------------------


def cmd_doctor(fix: bool | None = None) -> None:
    require_root()
    meta = load_meta()
    port, wan = meta.get("PORT", str(DEFAULT_PORT)), meta.get("WAN", "eth0")
    step("Diagnostic de l'installation")
    problems: list[tuple[str, callable]] = []

    def check(passed: bool, good: str, bad: str, fixer=None) -> None:
        if passed:
            ok(good)
        else:
            ko(bad)
            problems.append((bad, fixer))

    def fix_forward():
        write_file(SYSCTL_FILE, "net.ipv4.ip_forward=1\n", mode=0o644)
        run(["sysctl", "-p", str(SYSCTL_FILE)])

    fwd = run(["sysctl", "-n", "net.ipv4.ip_forward"], mutating=False, check=False)
    check(fwd == "1", "Routage IPv4 activé", "Routage IPv4 désactivé", fix_forward)

    ufw = run(["ufw", "status", "verbose"], mutating=False, check=False)
    if "inactive" in ufw.lower() or not ufw:
        warn("Pare-feu UFW inactif : aucun filtrage entrant (le VPN marche quand même).")
    else:
        check(bool(re.search(rf"\b{port}/udp\s+ALLOW IN", ufw)),
              f"Pare-feu : port {port}/udp ouvert", f"Pare-feu : port {port}/udp fermé",
              lambda: run(["ufw", "allow", f"{port}/udp"]))
        check("ALLOW FWD" in ufw, "Pare-feu : relais du trafic VPN autorisé",
              "Pare-feu : le relais du trafic VPN est bloqué",
              lambda: run(["ufw", "route", "allow", "in", "on", IFACE, "out", "on", wan]))

    if wg_easy_running():
        check(False, "", "Le conteneur wg-easy tourne encore et peut bloquer le port",
              lambda: (run(["docker", "stop", "wg-easy"]),
                       run(["docker", "update", "--restart=no", "wg-easy"], check=False)))

    state = run(["systemctl", "is-active", SERVICE], mutating=False, check=False)
    check(state == "active", "Service VPN en marche", "Service VPN arrêté",
          lambda: run(["systemctl", "restart", SERVICE]))
    check(bool(udp_listeners(int(port))), f"Le VPN écoute bien sur {port}/udp",
          f"Rien n'écoute sur {port}/udp", lambda: run(["systemctl", "restart", SERVICE]))

    endpoint = meta.get("ENDPOINT", "")
    try:
        ipaddress.IPv4Address(endpoint)
        current = detect_public_ip()
        if current and current != endpoint:
            warn(f"L'IP publique du serveur a changé ({endpoint} -> {current}) : "
                 "les profils existants pointent vers l'ancienne. Recrée-les ou utilise un nom de domaine.")
        elif current:
            ok(f"Adresse publique inchangée ({current})")
    except ValueError:
        ok(f"Adresse publique : nom de domaine {endpoint}")

    sshd = run(["sshd", "-T"], mutating=False, check=False)
    if re.search(r"^passwordauthentication yes$", sshd, re.M):
        warn("Conseil : SSH accepte les mots de passe. Passe aux clés SSH puis mets "
             "« PasswordAuthentication no » dans /etc/ssh/sshd_config.")
    if run(["systemctl", "is-active", "fail2ban"], mutating=False, check=False) != "active":
        warn("Conseil : active la protection anti-piratage SSH avec « sudo wg-wizard harden ».")

    handshakes, _ = collect_stats()
    recent = [ts for ts in handshakes.values() if ts and time.time() - ts < ONLINE_DELAY]
    if recent:
        ok(f"{len(recent)} appareil(s) connecté(s) en ce moment")
    else:
        warn("Aucun appareil connecté en ce moment. Si un appareil n'y arrive pas, vérifie le "
             f"pare-feu du panneau de ton hébergeur (port {port}/udp).")

    print()
    if not problems:
        ok("Tout va bien !")
    else:
        ko(f"{len(problems)} problème(s) détecté(s).")
        if fix is None:
            fix = interactive() and confirm("Réparer automatiquement ?")
        if fix:
            step("Réparation")
            for label, fixer in problems:
                if fixer:
                    try:
                        fixer()
                        ok(f"Corrigé : {label}")
                    except WizardError as exc:
                        ko(f"Échec : {label}\n  {exc}")
            info("Relance « sudo wg-wizard doctor » pour vérifier.")
        else:
            info("Pour réparer : sudo wg-wizard doctor --fix")

    step("Vérifier depuis un appareil connecté au VPN")
    info(f"curl -4 ifconfig.me    -> doit afficher {endpoint}")
    info("nslookup google.com   -> serveur DNS du VPN")
    info("curl -6 ifconfig.me    -> doit échouer (pas de fuite IPv6)")
    info(_c("2", "(Windows : remplace curl par curl.exe)"))


def cmd_harden() -> None:
    require_root()
    step("Protection renforcée du serveur")
    setup_security(int(load_meta().get("SSH_PORT") or detect_ssh_port()))


# --------------------------------------------------------------------------
# Sauvegarde, restauration, mise à jour, désinstallation
# --------------------------------------------------------------------------


def cmd_backup() -> None:
    require_root()
    if not backup_all("manuelle"):
        warn("Rien à sauvegarder : le VPN n'est pas installé.")


def _safe_member(name: str) -> bool:
    parts = Path(name).parts
    return (name in (CONF.name, META_FILE.name)
            or (len(parts) == 2 and parts[0] == CLIENTS_DIR.name and NAME_RE.match(parts[1][:-5] or "")
                and parts[1].endswith(".conf")))


def cmd_restore() -> None:
    require_root()
    backups = list_backups()[:10]
    if not backups:
        raise WizardError("Aucune sauvegarde disponible.")
    labels = [f"{datetime.fromtimestamp(p.stat().st_mtime):%d/%m/%Y %H:%M:%S}  ({p.name})" for p in backups]
    chosen = backups[choose("Quelle sauvegarde restaurer ? (la plus récente en premier)", labels)]
    if not confirm("Restaurer cette sauvegarde ? (l'état actuel est sauvegardé avant)", default=False):
        info("Annulé.")
        return
    backup_all("avant-restauration", quiet=True)

    if not chosen.name.endswith(".tar.gz"):  # ancien format : wg0.conf seul
        write_file(CONF, chosen.read_text())
    else:
        files = {}
        with tarfile.open(chosen, "r:gz") as tar:
            for member in tar.getmembers():
                if member.isfile() and _safe_member(member.name):
                    files[member.name] = tar.extractfile(member).read().decode()
        if CONF.name not in files:
            raise WizardError("Sauvegarde invalide (wg0.conf absent).")
        if any(n.startswith(f"{CLIENTS_DIR.name}/") for n in files):
            for old in (CLIENTS_DIR.glob("*.conf") if CLIENTS_DIR.exists() else []):
                remove_path(old)
        for rel, content in files.items():
            write_file(WG_DIR / rel, content)
    apply_config()
    ok("Configuration restaurée et appliquée.")


def cmd_update() -> None:
    require_root()
    step("Recherche d'une mise à jour")
    try:
        with urllib.request.urlopen(RAW_URL, timeout=15) as resp:
            code = resp.read().decode()
    except Exception as exc:
        raise WizardError(f"Téléchargement impossible : {exc}")
    match = re.search(r'^VERSION = "([^"]+)"', code, re.M)
    try:
        compile(code, "wg_wizard.py", "exec")
    except SyntaxError:
        match = None
    if not match:
        raise WizardError("Le fichier téléchargé n'est pas valide. Rien n'a été modifié.")
    if match.group(1) == VERSION:
        ok(f"Tu as déjà la dernière version ({VERSION}).")
        return
    write_file(INSTALL_PATH, code, mode=0o755)
    ok(f"wg-wizard mis à jour : {VERSION} -> {match.group(1)}")


def cmd_uninstall() -> None:
    require_root()
    meta = load_meta()
    warn("Le VPN va être arrêté et tous les appareils déconnectés.")
    if ask("Pour confirmer, tape SUPPRIMER").strip().upper() != "SUPPRIMER":
        info("Annulé. Rien n'a été modifié.")
        return
    stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
    archive = Path(f"/root/wg-wizard-sauvegarde-{stamp}.tar.gz")
    if DRY_RUN:
        print(_c("2", f"  [simulation] archive complète vers {archive}"))
    else:
        fd = os.open(archive, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "wb") as raw, tarfile.open(fileobj=raw, mode="w:gz") as tar:
            for path in (CONF, META_FILE, CLIENTS_DIR, BACKUP_DIR):
                if path.exists():
                    tar.add(path, arcname=path.relative_to(WG_DIR).as_posix())
        ok(f"Archive de sécurité : {archive}")

    run(["systemctl", "disable", "--now", SERVICE], check=False)
    run(["ufw", "delete", "allow", f"{meta.get('PORT', DEFAULT_PORT)}/udp"], check=False)
    run(["ufw", "route", "delete", "allow", "in", "on", IFACE, "out", "on", meta.get("WAN", "eth0")],
        check=False)
    for path in (CONF, META_FILE, CLIENTS_DIR, BACKUP_DIR, SYSCTL_FILE):
        remove_path(path)
    ok("VPN désinstallé (SSH, Fail2ban et les mises à jour auto restent en place).")
    if INSTALL_PATH.exists() and confirm("Supprimer aussi la commande wg-wizard ?", default=False):
        remove_path(INSTALL_PATH)


# --------------------------------------------------------------------------
# Menu et point d'entrée
# --------------------------------------------------------------------------


def status_line() -> str:
    if not is_installed():
        return _c("33", "○ Le VPN n'est pas encore installé")
    active = run(["systemctl", "is-active", SERVICE], mutating=False, check=False) == "active"
    peers = parse_peers(read_conf())
    handshakes, _ = collect_stats()
    now = time.time()
    online = sum(1 for p in peers if p["enabled"] and now - handshakes.get(p["pubkey"], 0) < ONLINE_DELAY)
    state = _c("32", "● VPN en marche") if active else _c("31", "● VPN arrêté (choisis « Réparer »)")
    return f"{state}  ·  {len(peers)} appareil(s)  ·  {online} connecté(s)"


def run_action(action) -> None:
    try:
        action()
    except WizardError as exc:
        ko(str(exc))
    except KeyboardInterrupt:
        print("\n  Annulé.")
    pause()


def more_menu() -> None:
    options = [
        ("Sauvegarder maintenant", cmd_backup),
        ("Restaurer une sauvegarde", cmd_restore),
        ("Protection renforcée (anti-piratage SSH, mises à jour auto)", cmd_harden),
        ("Mettre à jour wg-wizard", cmd_update),
        ("Désinstaller le VPN", cmd_uninstall),
        ("Retour", None),
    ]
    idx = choose("Plus d'options", [label for label, _ in options], default=len(options) - 1)
    if options[idx][1]:
        run_action(options[idx][1])


def interactive_menu() -> None:
    while True:
        print(_c("1;36", "\n  ╔═════════════════════════════════════════╗"))
        print(_c("1;36", "  ║" + f"  wg-wizard {VERSION} · ton VPN WireGuard".ljust(41) + "║"))
        print(_c("1;36", "  ╚═════════════════════════════════════════╝"))
        if DRY_RUN:
            warn("Mode simulation : rien ne sera modifié.")
        try:
            info(status_line())
        except WizardError:
            pass
        if is_installed() or DRY_RUN:
            options = [
                ("Ajouter un appareil (téléphone, PC, tablette...)", cmd_add),
                ("Envoyer un appareil (QR code, fichier, copier-coller)", cmd_share),
                ("Voir les appareils en direct", lambda: cmd_list(live=True)),
                ("Mettre un appareil en pause", cmd_pause),
                ("Réactiver un appareil en pause", cmd_resume),
                ("Supprimer un appareil", cmd_remove),
                ("Diagnostic et réparation automatique", cmd_doctor),
                ("Plus d'options...", more_menu),
            ]
            if DRY_RUN:
                options.insert(0, ("Installer le VPN (simulation)", cmd_install))
        else:
            options = [("Installer le VPN (environ 2 minutes, tout est automatique)", cmd_install)]
        print()
        for i, (label, _) in enumerate(options, 1):
            info(f"{i}. {label}")
        info("0. Quitter")
        choice = ask("Ton choix")
        if choice == "":
            if not interactive():
                return
            if not is_installed():
                choice = "1"
        if choice in ("0", "q", "Q"):
            return
        if choice.isdigit() and 1 <= int(choice) <= len(options):
            action = options[int(choice) - 1][1]
            if action is more_menu:
                try:
                    more_menu()
                except WizardError as exc:
                    ko(str(exc))
            else:
                run_action(action)
        else:
            warn("Choix invalide.")


def main() -> int:
    global DRY_RUN
    parser = argparse.ArgumentParser(
        prog="wg-wizard",
        description="Ton VPN WireGuard en une commande. Sans argument : menu guidé.")
    parser.add_argument("--dry-run", action="store_true", help="simuler sans rien modifier")
    parser.add_argument("--version", action="version", version=f"wg-wizard {VERSION}")
    sub = parser.add_subparsers(dest="command")

    p = sub.add_parser("install", help="installer le VPN")
    p.add_argument("--auto", action="store_true", help="aucune question, tout par défaut")
    p.add_argument("--endpoint", help="IPv4 publique ou nom de domaine du serveur")
    p.add_argument("--port", type=int, help=f"port UDP (défaut : {DEFAULT_PORT})")
    p.add_argument("--dns", help=f"DNS des appareils (défaut : {DEFAULT_DNS})")
    p.add_argument("--import-wg-easy", metavar="WG0_JSON", help="reprendre les appareils d'un wg-easy")
    p.add_argument("--no-security", action="store_true", help="ne pas installer Fail2ban ni les mises à jour auto")

    p = sub.add_parser("add", help="ajouter un ou plusieurs appareils")
    p.add_argument("names", nargs="*", metavar="NOM")
    p.add_argument("--split", action="store_true", help="accès au réseau VPN uniquement")
    p.add_argument("--full", action="store_true", help="tout le trafic par le VPN (défaut)")

    for cmd, helptext in (("share", "envoyer un profil"), ("qr", "afficher le QR code"),
                          ("pause", "mettre en pause"), ("resume", "réactiver"),
                          ("remove", "supprimer un appareil")):
        p = sub.add_parser(cmd, help=helptext)
        p.add_argument("name", nargs="?", metavar="NOM")
        if cmd == "share":
            p.add_argument("--qr", dest="how", action="store_const", const="qr")
            p.add_argument("--text", dest="how", action="store_const", const="text")
            p.add_argument("--file", dest="how", action="store_const", const="file")

    p = sub.add_parser("list", help="voir les appareils")
    p.add_argument("--live", action="store_true", help="rafraîchissement en direct")
    p = sub.add_parser("doctor", help="diagnostic")
    p.add_argument("--fix", action="store_true", default=None, help="réparer automatiquement")
    for cmd, helptext in (("harden", "protection renforcée"), ("backup", "sauvegarder"),
                          ("restore", "restaurer"), ("update", "mettre à jour"),
                          ("uninstall", "désinstaller")):
        sub.add_parser(cmd, help=helptext)

    args = parser.parse_args()
    DRY_RUN = args.dry_run

    actions = {
        "install": lambda: cmd_install(
            auto=args.auto, endpoint=args.endpoint, port=args.port, dns=args.dns,
            import_path=args.import_wg_easy, security=False if args.no_security else None),
        "add": lambda: cmd_add(args.names, False if args.split else (True if args.full else None)),
        "share": lambda: cmd_share(args.name, args.how),
        "qr": lambda: cmd_share(args.name, "qr"),
        "pause": lambda: cmd_pause(args.name),
        "resume": lambda: cmd_resume(args.name),
        "remove": lambda: cmd_remove(args.name),
        "list": lambda: cmd_list(args.live),
        "doctor": lambda: cmd_doctor(args.fix),
        "harden": cmd_harden, "backup": cmd_backup, "restore": cmd_restore,
        "update": cmd_update, "uninstall": cmd_uninstall,
    }
    try:
        elevate_if_needed()
        if args.command:
            actions[args.command]()
        else:
            interactive_menu()
    except WizardError as exc:
        ko(str(exc))
        return 1
    except KeyboardInterrupt:
        print("\n  Interrompu.")
        return 130
    return 0


if __name__ == "__main__":
    sys.exit(main())
