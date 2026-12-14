#!/usr/bin/env python3
"""
wg-wizard 5 Pro : ton VPN WireGuard en une commande, sans rien connaître à Linux.

Cible : serveur Debian / Ubuntu (apt). Aucune dépendance Python externe.

Installation en une ligne :
    curl -fsSL https://raw.githubusercontent.com/Crypthium123/wg-wizard/main/install.sh | sudo bash

Ensuite, tout se fait avec :
    sudo wg-wizard                       menu guidé (recommandé)

Commandes directes :
    wg-wizard install [--auto]           installer le VPN (--auto : zéro question)
    wg-wizard add NOM [NOM...]           ajouter un ou plusieurs appareils (--split)
    wg-wizard share NOM                  envoyer un profil (QR, copier-coller, fichier)
    wg-wizard add NOM --expire 2h        accès temporaire, coupé automatiquement
    wg-wizard list / top                 voir les appareils / radar en direct
    wg-wizard pause NOM / resume NOM     couper / rétablir un appareil sans le supprimer
    wg-wizard rename NOM NOUVEAU         renommer un appareil
    wg-wizard remove NOM                 supprimer un appareil
    wg-wizard audit                      audit de sécurité noté sur 100
    wg-wizard shield / unban IP          attaques SSH bloquées, débannir une IP
    wg-wizard speedtest                  débit du serveur
    wg-wizard info / logs                fiche du serveur / journal du VPN
    wg-wizard endpoint ADRESSE           changer l'adresse publique des profils
    wg-wizard stats / quota NOM 50       consommation jour par jour / quota mensuel (Go)
    wg-wizard notify                     alertes sur ton téléphone (ntfy) ou Discord
    wg-wizard web                        tableau de bord web privé (via tunnel SSH)
    wg-wizard isolate on|off             empêcher les appareils de se voir entre eux
    wg-wizard export                     déménager le VPN sur un autre serveur
    wg-wizard mtu                        trouver la taille de paquet idéale
    wg-wizard report [--month AAAA-MM]   rapport mensuel HTML (disponibilité, trafic, sécurité)
    wg-wizard history                    journal d'audit des actions d'administration
    wg-wizard import-csv FICHIER         créer des appareils en masse
    wg-wizard export-profiles            archive de tous les profils + QR codes PNG
    wg-wizard brand "Société"            marque blanche
    wg-wizard metrics / list --json      sorties machine (Prometheus, JSON)
    wg-wizard doctor [--fix]             diagnostic et réparation automatique
    wg-wizard harden                     protection renforcée (Fail2ban, mises à jour auto)
    wg-wizard backup / restore           sauvegarder / restaurer
    wg-wizard update                     mettre à jour wg-wizard
    wg-wizard uninstall                  tout désinstaller proprement
    wg-wizard --dry-run COMMANDE         simulation : affiche tout sans rien modifier
"""

from __future__ import annotations

import argparse
import csv
import html as html_lib
import io
import http.server
import secrets
import random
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
import urllib.error
import urllib.request
from collections import Counter, deque
from datetime import datetime
from pathlib import Path

VERSION = "5.0.0"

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
SYSTEMD_DIR = Path("/etc/systemd/system")
EXPIRE_UNIT = "wg-wizard-expire"   # ancienne minuterie (v3), remplacée par l'agent
AGENT_UNIT = "wg-wizard-agent"
STATE_FILE = WG_DIR / "wg-wizard-state.json"
AUDIT_LOG = Path("/var/log/wg-wizard/audit.log")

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
EXPIRE_RE = re.compile(r"^# EXPIRE (\d+)$", re.M)
QUOTA_RE = re.compile(r"^# QUOTA (\d+)$", re.M)

DRY_RUN = False


class WizardError(Exception):
    """Erreur attendue, affichée sans trace d'exécution."""


# --------------------------------------------------------------------------
# Affichage et saisie
# --------------------------------------------------------------------------

_COLOR = sys.stdout.isatty() and os.environ.get("NO_COLOR") is None
_TRUECOLOR = os.environ.get("COLORTERM", "") in ("truecolor", "24bit")
NO_ANIM = os.environ.get("WG_WIZARD_FAST") is not None
ANSI_RE = re.compile(r"\033\[[0-9;]*m")

BANNER = [
    "██╗    ██╗ ██████╗       ██╗    ██╗██╗███████╗ █████╗ ██████╗ ██████╗ ",
    "██║    ██║██╔════╝       ██║    ██║██║╚══███╔╝██╔══██╗██╔══██╗██╔══██╗",
    "██║ █╗ ██║██║  ███╗█████╗██║ █╗ ██║██║  ███╔╝ ███████║██████╔╝██║  ██║",
    "██║███╗██║██║   ██║╚════╝██║███╗██║██║ ███╔╝  ██╔══██║██╔══██╗██║  ██║",
    "╚███╔███╔╝╚██████╔╝      ╚███╔███╔╝██║███████╗██║  ██║██║  ██║██████╔╝",
    " ╚══╝╚══╝  ╚═════╝        ╚══╝╚══╝ ╚═╝╚══════╝╚═╝  ╚═╝╚═╝  ╚═╝╚═════╝ ",
]
# Dégradé bleu Kali -> cyan -> violet
GRADIENT = [(54, 123, 240), (38, 150, 250), (30, 190, 245), (80, 160, 250), (130, 110, 245), (175, 80, 235)]
TAGLINES = [
    "Ton tunnel chiffré, prêt en deux minutes.",
    "Curve25519 · ChaCha20-Poly1305 · zéro fichier à éditer.",
    "Un port UDP qui ne répond qu'à la bonne clé.",
    "Le Wi-Fi public n'a plus rien à voir.",
    "Un appareil, une clé. Toujours.",
    "Ton trafic, ton serveur, tes règles.",
]
SPARK = " ▁▂▃▄▅▆▇█"


def _c(code: str, text: str) -> str:
    return f"\033[{code}m{text}\033[0m" if _COLOR else text


def _rgb(rgb: tuple[int, int, int], text: str, bold: bool = False) -> str:
    if not _COLOR:
        return text
    r, g, b = rgb
    if _TRUECOLOR:
        seq = f"38;2;{r};{g};{b}"
    else:
        seq = f"38;5;{16 + 36 * round(r / 51) + 6 * round(g / 51) + round(b / 51)}"
    return f"\033[{'1;' if bold else ''}{seq}m{text}\033[0m"


def vlen(text: str) -> int:
    """Longueur visible (sans les codes couleur)."""
    return len(ANSI_RE.sub("", text))


def vpad(text: str, width: int) -> str:
    return text + " " * max(0, width - vlen(text))


def term_width() -> int:
    return shutil.get_terminal_size((80, 24)).columns


def info(msg: str = "") -> None:
    print(f"  {msg}")


def step(msg: str) -> None:
    print("\n" + _c("1;94", "[*] ") + _c("1", msg))


def ok(msg: str) -> None:
    print(_c("1;32", "  [+] ") + msg)


def warn(msg: str) -> None:
    print(_c("1;33", "  [!] ") + msg)


def ko(msg: str) -> None:
    print(_c("1;31", "  [-] ") + msg)


def box(title: str, lines: list[str], color: str = "1;94") -> None:
    width = max([vlen(title) + 6] + [vlen(line) + 2 for line in lines])
    print()
    print("  " + _c(color, "╭─[ ") + _c("1;37", title) + _c(color, " ]" + "─" * (width - vlen(title) - 5) + "╮"))
    for line in lines:
        print("  " + _c(color, "│ ") + vpad(line, width - 1) + _c(color, "│"))
    print("  " + _c(color, "╰" + "─" * width + "╯"))


def bar(pct: float, width: int = 14) -> str:
    pct = max(0.0, min(100.0, pct))
    filled = round(pct / 100 * width)
    color = "32" if pct < 60 else "33" if pct < 85 else "31"
    return _c(color, "█" * filled) + _c("2", "░" * (width - filled))


def sparkline(values) -> str:
    values = list(values)
    top = max(values) if values else 0
    if not top:
        return _c("2", "▁" * len(values))
    return _c("36", "".join(SPARK[min(8, int(v / top * 8 + 0.999))] if v else SPARK[1] for v in values))


def human_rate(bytes_per_s: float) -> str:
    bits = bytes_per_s * 8
    for unit in ("b/s", "kb/s", "Mb/s", "Gb/s"):
        if bits < 1000:
            return f"{bits:.0f} {unit}" if unit == "b/s" else f"{bits:.1f} {unit}"
        bits /= 1000
    return f"{bits:.1f} Tb/s"


def print_banner() -> None:
    print()
    if term_width() >= 76:
        for line, rgb in zip(BANNER, GRADIENT):
            print("  " + _rgb(rgb, line, bold=True))
    else:
        print("  " + _rgb(GRADIENT[0], "▌ W G - W I Z A R D ▐", bold=True))
    brand = get_brand()
    credit = f"v{VERSION} Pro · " + (f"géré par {brand} · " if brand else "by Crypthium · ")
    print("  " + _c("2", credit) + _c("3;36", random.choice(TAGLINES)))


def boot_sequence() -> None:
    """Petite séquence de démarrage façon terminal (désactivable : WG_WIZARD_FAST=1)."""
    if NO_ANIM or not _COLOR or not interactive():
        return
    for msg in ("Chargement du module WireGuard", "Lecture de la configuration", "Analyse des appareils"):
        sys.stdout.write(_c("1;94", "  [*] ") + _c("2", msg))
        sys.stdout.flush()
        for _ in range(3):
            time.sleep(0.04)
            sys.stdout.write(_c("2", "."))
            sys.stdout.flush()
        print(_c("1;32", " ok"))


def kali_prompt(context: str = "wg-wizard") -> str:
    """Invite façon Kali : ┌──(root㉿hôte)-[contexte] / └─# """
    is_root = os.geteuid() == 0
    try:
        user = pwd.getpwuid(os.geteuid()).pw_name
    except KeyError:
        user = "root" if is_root else "user"
    host = os.uname().nodename.split(".")[0]
    frame = "1;94"
    print("\n" + _c(frame, "┌──(") + _c("1;31" if is_root else "1;94", f"{user}㉿{host}")
          + _c(frame, ")-[") + _c("1;37", context) + _c(frame, "]"))
    try:
        return input(_c(frame, "└─") + _c("1;31" if is_root else "1;94", "#" if is_root else "$") + " ").strip()
    except EOFError:
        return ""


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
        if path.is_file() and trusted_root_file(path):
            return path
    return None


def trusted_root_file(path: Path) -> bool:
    """Vrai si le fichier et tous ses dossiers parents appartiennent à root et ne sont modifiables par
    personne d'autre (un dossier « sticky » comme /tmp est toléré en parent). Un utilisateur local ne peut
    donc pas y glisser ou remplacer un fichier piégé."""
    try:
        current = path.resolve(strict=True)
    except OSError:
        return False
    for item in [current] + list(current.parents):
        try:
            st = item.lstat()
        except OSError:
            return False
        if st.st_uid != 0:
            return False
        if st.st_mode & 0o022 and not (item != current and st.st_mode & 0o1000):
            return False
    return True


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
        exp = EXPIRE_RE.search(body)
        quota = QUOTA_RE.search(body)
        peers.append({
            "name": m.group("name"),
            "pubkey": pub.group(1) if pub else "",
            "ip": addr.group(1) if addr else "",
            "enabled": enabled,
            "expire": int(exp.group(1)) if exp else None,
            "quota": int(quota.group(1)) if quota else None,
        })
    return peers


def peer_block(name: str, pub: str, psk: str | None, ip: str, enabled: bool = True,
               expire: int | None = None) -> str:
    lines = ([f"# EXPIRE {expire}"] if expire else []) + ["[Peer]", f"PublicKey = {pub}"]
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


def set_tag(conf: str, name: str, tag: str, value: int | None) -> str:
    """Ajoute / remplace / retire une étiquette « # TAG valeur » dans le bloc d'un appareil."""
    def repl(m):
        lines = [line for line in m.group(1).splitlines()
                 if not re.match(rf"^({re.escape(OFF)})?# {tag} \d+$", line)]
        if value is not None:
            lines.insert(0, f"# {tag} {value}")
        return f"# BEGIN client {name}\n" + "\n".join(lines) + f"\n# END client {name}\n\n"
    return _block_re(name).sub(repl, conf, count=1)


def clear_expire(conf: str, name: str) -> str:
    return set_tag(conf, name, "EXPIRE", None)


def rename_block(conf: str, old: str, new: str) -> str:
    return _block_re(old).sub(
        lambda m: f"# BEGIN client {new}\n{m.group(1)}# END client {new}\n\n", conf, count=1)


def parse_duration(raw: str) -> int:
    """« 30m », « 2h », « 3j », « 1d », « 2sem » -> secondes."""
    match = re.fullmatch(r"\s*(\d+)\s*(m|min|h|j|d|sem|w)\s*", raw.lower())
    if not match or int(match.group(1)) == 0:
        raise WizardError("Durée invalide. Exemples : 30m, 2h, 3j, 2sem.")
    unit = {"m": 60, "min": 60, "h": 3600, "j": 86400, "d": 86400, "sem": 604800, "w": 604800}
    return int(match.group(1)) * unit[match.group(2)]


def human_left(ts: int) -> str:
    left = ts - int(time.time())
    if left <= 0:
        return "expiré"
    if left < 3600:
        return f"{left // 60 + 1} min"
    if left < 172800:
        return f"{left // 3600} h"
    return f"{left // 86400} j"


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


def render_server_conf(private_key: str, port: int, wan: str, isolate: bool = False) -> str:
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
    # Les appareils ne doivent jamais joindre le service de métadonnées de l'hébergeur (169.254.169.254)
    up += f"; iptables -I FORWARD 1 -i {IFACE} -d 169.254.0.0/16 -j DROP"
    down += f"; iptables -D FORWARD -i {IFACE} -d 169.254.0.0/16 -j DROP"
    if isolate:  # insérée en dernier donc placée en tête : appareil -> appareil bloqué
        up += f"; iptables -I FORWARD 1 -i {IFACE} -o {IFACE} -j DROP"
        down += f"; iptables -D FORWARD -i {IFACE} -o {IFACE} -j DROP"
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
                security: bool | None = None, from_backup: str | None = None) -> None:
    require_root()
    if is_installed() and not DRY_RUN:
        raise WizardError("Le VPN est déjà installé. Lance « sudo wg-wizard » pour le gérer, "
                          "ou « sudo wg-wizard uninstall » pour repartir de zéro.")
    if not DRY_RUN and not shutil.which("apt-get"):
        raise WizardError("Seules les distributions basées sur apt (Debian, Ubuntu) sont prises en charge.")

    step("1/6 · Analyse du serveur")
    imported, easy_env, migrated = None, {}, None
    if from_backup:
        migrated = load_migration(Path(from_backup))
        old = migrated["meta"]
        easy_env = {"WG_PORT": old.get("PORT"), "WG_DEFAULT_DNS": old.get("DNS")}
        if old.get("ENDPOINT") and HOST_RE.match(old["ENDPOINT"]):
            easy_env["WG_HOST"] = old["ENDPOINT"]  # nom de domaine : on le garde
        ok(f"Migration : {len(parse_peers(migrated['peers']))} appareil(s) et la clé du serveur récupérés")
        import_path = ""
    if import_path is None and not DRY_RUN:
        found = find_wg_easy_json()
        if found:
            info(f"Une installation wg-easy a été trouvée : {found}")
            if not auto and confirm("Reprendre ses appareils ? Ils continueront de marcher sans rien reconfigurer"):
                import_path = str(found)
            elif auto:
                info("Mode --auto : reprise non effectuée (ajoute --import-wg-easy pour la demander).")
    if import_path and not migrated:
        if not DRY_RUN and not trusted_root_file(Path(import_path)):
            raise WizardError(f"{import_path} (ou un de ses dossiers) est modifiable par un autre utilisateur que "
                              "root : reprise refusée par sécurité. Copie-le dans /root puis relance.")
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
    if imported or migrated:
        private = (imported or {}).get("server_private") or migrated["private"]
        public = public_key(private)
    else:
        private, public = generate_keypair()
    meta = {"ENDPOINT": endpoint, "PORT": port, "DNS": dns, "WAN": wan,
            "SSH_PORT": ssh_port, "SERVER_PUBKEY": public, "VERSION": VERSION}
    if migrated:
        for key in ("NOTIFY_URL", "NOTIFY_CONNECT", "ISOLATE"):
            if migrated["meta"].get(key):
                meta[key] = migrated["meta"][key]
    conf = render_server_conf(private, port, wan, meta.get("ISOLATE") == "1")
    if migrated:
        conf += migrated["peers"]
        for fname, text in migrated["clients"].items():
            text = re.sub(r"^Endpoint = .*$", f"Endpoint = {endpoint}:{port}", text, flags=re.M)
            write_file(CLIENTS_DIR / fname, text)
        if migrated["state"]:
            try:
                st = json.loads(migrated["state"])
                st.pop("last", None)
                st.pop("online", None)
                save_state(st)
            except ValueError:
                pass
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
    ensure_agent()
    ok("Agent actif : surveillance du VPN, statistiques et quotas chaque minute")
    audit_log("installation", f"{endpoint}:{port}" + (" (migration)" if migrated else " (reprise wg-easy)" if imported else ""))

    box("C'est prêt !", [
        f"Ton VPN tourne sur {endpoint}:{port}/udp",
        "Pour tout gérer, tape simplement :  sudo wg-wizard",
        "",
        "Hébergeur avec pare-feu externe (OVH, Oracle...) ?",
        f"Ouvre aussi {port}/udp dans son panneau web.",
    ])
    if imported:
        ok("Tes anciens appareils wg-easy se reconnectent tout seuls, sans rien changer.")
    elif migrated:
        if migrated["meta"].get("ENDPOINT") == endpoint:
            ok("Migration terminée : tes appareils se reconnectent tout seuls (même adresse).")
        else:
            warn(f"Nouvelle adresse ({endpoint}) : renvoie les profils aux appareils (menu « Envoyer »).")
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


def cmd_add(names: list[str] | None = None, full_tunnel: bool | None = None,
            expire: str | None = None, with_qr: bool = True) -> None:
    require_root()
    meta = load_meta()
    conf = read_conf()
    peers = parse_peers(conf)
    taken = {p["name"] for p in peers}

    guided = not names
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

    if expire is None and guided:
        durations = [None, "1h", "24h", "7j"]
        idx = choose("Durée de l'accès ?", [
            "Permanent", "1 heure (invité de passage)", "24 heures", "7 jours", "Autre durée...",
        ])
        expire = durations[idx] if idx < 4 else ask("Durée (ex. 30m, 2h, 3j, 2sem)")
    expire_ts = None
    if expire:
        expire_ts = int(time.time()) + parse_duration(expire)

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
        conf += peer_block(name, public, psk, ip, expire=expire_ts)
        created.append((name, ip, client_conf))
    write_file(CONF, conf)
    apply_config()
    if expire_ts:
        ensure_expire_timer()
        ok(f"Accès temporaire : coupé automatiquement le "
           f"{datetime.fromtimestamp(expire_ts):%d/%m à %H:%M} ({human_left(expire_ts)})")

    audit_log("ajout", ", ".join(clean) + (f" (expire {expire})" if expire else "")
              + ("" if full_tunnel else " (réseau VPN seul)"))
    for name, ip, client_conf in created:
        ok(f"Appareil « {name} » créé ({ip})")
        if with_qr:
            step(f"Téléphone : appli WireGuard > + > Scanner un QR code  [{name}]")
            show_qr(client_conf)
    if with_qr:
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

    audit_log("envoi profil", f"{name} ({how})")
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
    if DRY_RUN:
        print(_c("2", f"  [simulation] écriture de {target} (droits 0o600)"))
    else:
        if target.is_symlink() or target.exists():
            if target.is_symlink() or not target.is_file():
                raise WizardError(f"{target} existe déjà et n'est pas un fichier normal : supprime-le puis relance.")
            target.unlink()
        try:  # O_EXCL + O_NOFOLLOW : jamais d'écriture à travers un lien symbolique, même en cas de course
            fd = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        except OSError as exc:
            raise WizardError(f"Écriture impossible dans {target} : {exc}")
        with os.fdopen(fd, "w") as handle:
            os.fchown(handle.fileno(), account.pw_uid, account.pw_gid)
            handle.write(text)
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
    info(_c("1", f"{'APPAREIL':<20}{'ÉTAT':<12}{'EXPIRE':<9}{'ADRESSE':<12}{'DERNIER CONTACT':<17}"
               f"{'REÇU':<11}ENVOYÉ"))
    for p in peers:
        ts = handshakes.get(p["pubkey"], 0)
        exp = human_left(p["expire"]) if p.get("expire") else "-"
        if not p["enabled"] and p.get("expire") and p["expire"] <= now:
            state, color = "expiré", "31"
        elif not p["enabled"]:
            state, color = "en pause", "33"
        elif ts and now - ts < ONLINE_DELAY:
            state, color = "en ligne", "32"
            online += 1
        else:
            state, color = "hors ligne", "2"
        last = "jamais" if not ts else human_ago(now - ts)
        rx, tx = transfer.get(p["pubkey"], (0, 0))
        info(f"{p['name']:<20}" + _c(color, f"{state:<12}") + f"{exp:<9}"
             f"{p['ip']:<12}{last:<17}{human_bytes(rx):<11}{human_bytes(tx)}")
    return online


def cmd_list(live: bool = False, as_json: bool = False) -> None:
    require_root()
    if as_json:
        print(json.dumps(peer_status_list(), ensure_ascii=False, indent=2))
        return
    if not live:
        peers = parse_peers(read_conf())
        if not peers:
            info("Aucun appareil pour l'instant. Ajoute-en un avec : sudo wg-wizard add")
            return
        print()
        online = print_table(peers)
        info(f"\n  {len(peers)} appareil(s), {online} en ligne.")
        return
    cmd_top()


def _toggle(name: str | None, enabled: bool) -> None:
    require_root()
    verb = "réactiver" if enabled else "mettre en pause"
    name = choose_client(name, f"{verb}", only=lambda p: p["enabled"] != enabled)
    backup_all("pause" if not enabled else "reprise", quiet=True)
    conf = set_enabled(read_conf(), name, enabled)
    if enabled:
        conf = clear_expire(conf, name)  # sinon il serait recoupé aussitôt
    write_file(CONF, conf)
    apply_config()
    audit_log("reprise" if enabled else "pause", name)
    if enabled:
        ok(f"« {name} » peut de nouveau se connecter.")
    else:
        ok(f"« {name} » est en pause : il ne peut plus se connecter, mais son profil est gardé.")


def cmd_pause(name: str | None = None) -> None:
    _toggle(name, False)


def cmd_resume(name: str | None = None) -> None:
    _toggle(name, True)


def cmd_toggle(name: str | None = None) -> None:
    require_root()
    name = choose_client(name, "mettre en pause / réactiver")
    peer = next(p for p in parse_peers(read_conf()) if p["name"] == name)
    _toggle(name, not peer["enabled"])


def cmd_rename(old: str | None = None, new: str | None = None) -> None:
    require_root()
    old = choose_client(old, "renommer")
    raw = new or ask("Nouveau nom")
    new = slugify(raw)
    if not new or not NAME_RE.match(new):
        raise WizardError(f"Nom invalide : « {raw} ».")
    conf = read_conf()
    if new in {p["name"] for p in parse_peers(conf)}:
        raise WizardError(f"Un appareil nommé « {new} » existe déjà.")
    backup_all("renommage", quiet=True)
    write_file(CONF, rename_block(conf, old, new))
    src, dst = CLIENTS_DIR / f"{old}.conf", CLIENTS_DIR / f"{new}.conf"
    if DRY_RUN:
        print(_c("2", f"  [simulation] {src} -> {dst}"))
    elif src.exists():
        src.rename(dst)
    ok(f"« {old} » s'appelle maintenant « {new} » (aucune reconnexion nécessaire).")
    audit_log("renommage", f"{old} -> {new}")


def cmd_endpoint(address: str | None = None) -> None:
    """Change l'adresse publique inscrite dans tous les profils (IP qui a changé, nouveau domaine)."""
    require_root()
    meta = load_meta()
    address = address or ask("Nouvelle adresse publique (IPv4 ou domaine)",
                             detect_public_ip() or meta.get("ENDPOINT"))
    validate_endpoint(address)
    backup_all("adresse", quiet=True)
    meta["ENDPOINT"] = address
    save_meta(meta)
    count = 0
    for path in (sorted(CLIENTS_DIR.glob("*.conf")) if CLIENTS_DIR.exists() else []):
        text = re.sub(r"^Endpoint = .*$", f"Endpoint = {address}:{meta['PORT']}", path.read_text(), flags=re.M)
        write_file(path, text)
        count += 1
    ok(f"Adresse mise à jour dans {count} profil(s) : {address}:{meta['PORT']}")
    audit_log("adresse publique", address)
    warn("Les appareils gardent l'ancienne adresse : renvoie-leur le profil (menu « Envoyer »).")


# --------------------------------------------------------------------------
# Accès temporaires (minuterie systemd)
# --------------------------------------------------------------------------


def ensure_agent() -> None:
    """Installe l'agent wg-wizard : une minuterie systemd lancée chaque minute."""
    service = SYSTEMD_DIR / f"{AGENT_UNIT}.service"
    timer = SYSTEMD_DIR / f"{AGENT_UNIT}.timer"
    if timer.exists() and not DRY_RUN:
        return
    install_self()
    legacy = SYSTEMD_DIR / f"{EXPIRE_UNIT}.timer"
    if legacy.exists():
        run(["systemctl", "disable", "--now", f"{EXPIRE_UNIT}.timer"], check=False)
        remove_path(legacy)
        remove_path(SYSTEMD_DIR / f"{EXPIRE_UNIT}.service")
    write_file(service, (
        "[Unit]\nDescription=wg-wizard agent : surveillance, accès temporaires, quotas, statistiques\n\n"
        f"[Service]\nType=oneshot\nExecStart=/usr/bin/env python3 {INSTALL_PATH} agent\n"
    ), mode=0o644)
    write_file(timer, (
        "[Unit]\nDescription=wg-wizard agent (chaque minute)\n\n"
        "[Timer]\nOnBootSec=1min\nOnUnitActiveSec=1min\nAccuracySec=10s\n\n"
        "[Install]\nWantedBy=timers.target\n"
    ), mode=0o644)
    run(["systemctl", "daemon-reload"], check=False)
    run(["systemctl", "enable", "--now", f"{AGENT_UNIT}.timer"], check=False)


ensure_expire_timer = ensure_agent  # compatibilité


def cmd_expire_check() -> None:
    """Appelé par la minuterie : met en pause les appareils dont l'accès a expiré."""
    require_root()
    if not CONF.exists():
        return
    conf = read_conf()
    now = int(time.time())
    expired = [p["name"] for p in parse_peers(conf) if p["enabled"] and p["expire"] and p["expire"] <= now]
    if not expired:
        return
    backup_all("expiration", quiet=True)
    for name in expired:
        conf = set_enabled(conf, name, False)
    write_file(CONF, conf)
    apply_config()
    for name in expired:
        ok(f"Accès temporaire expiré : « {name} » mis en pause")
        audit_log("expiration", name, admin="agent")
        send_alert(f"⏱ Accès expiré : {name}", f"L'accès temporaire de « {name} » est terminé : appareil mis en pause.")


# --------------------------------------------------------------------------
# Radar en direct
# --------------------------------------------------------------------------


def collect_endpoints() -> dict:
    out = run(["wg", "show", IFACE, "endpoints"], mutating=False, check=False)
    eps = {}
    for line in out.splitlines():
        parts = line.split()
        if len(parts) == 2 and parts[1] != "(none)":
            eps[parts[0]] = parts[1].rsplit(":", 1)[0].strip("[]")
    return eps


def ping_many(ips: list[str]) -> dict:
    """Ping de tous les appareils en parallèle (1 s maximum)."""
    if not ips or not shutil.which("ping"):
        return {}
    procs = {ip: subprocess.Popen(["ping", "-c1", "-W1", ip], stdout=subprocess.PIPE,
                                  stderr=subprocess.DEVNULL, text=True) for ip in ips}
    result = {}
    for ip, proc in procs.items():
        out, _ = proc.communicate()
        match = re.search(r"time=([\d.]+) ms", out or "")
        result[ip] = float(match.group(1)) if match else None
    return result


def read_sys() -> dict:
    data = {}
    try:
        data["load"] = os.getloadavg()
    except OSError:
        data["load"] = (0.0, 0.0, 0.0)
    try:
        mem = dict(re.findall(r"^(\w+):\s+(\d+)", Path("/proc/meminfo").read_text(), re.M))
        total, avail = int(mem["MemTotal"]), int(mem["MemAvailable"])
        data["mem"] = (total - avail, total)
    except (OSError, KeyError, ValueError):
        data["mem"] = (0, 0)
    try:
        data["uptime"] = int(float(Path("/proc/uptime").read_text().split()[0]))
    except (OSError, ValueError, IndexError):
        data["uptime"] = 0
    usage = shutil.disk_usage("/")
    data["disk"] = (usage.used, usage.total)
    data["cpus"] = os.cpu_count() or 1
    return data


def cmd_top() -> None:
    """Radar : débit en direct, mini-graphiques, ping et IP réelle de chaque appareil."""
    require_root()
    history: dict[str, deque] = {}
    previous, prev_time = {}, time.time()
    tick = 0
    pings: dict = {}
    try:
        while True:
            peers = parse_peers(read_conf())
            handshakes, transfer = collect_stats()
            endpoints = collect_endpoints() if not DRY_RUN else {}
            now = time.time()
            elapsed = max(now - prev_time, 0.1)
            online_ips = [p["ip"] for p in peers if p["enabled"]
                          and now - handshakes.get(p["pubkey"], 0) < ONLINE_DELAY]
            if tick % 2 == 0 and not DRY_RUN:
                pings = ping_many(online_ips)
            sysd = read_sys()

            print("\033[2J\033[H", end="")
            print("  " + _rgb(GRADIENT[0], "▌WG-WIZARD▐", bold=True) + _c("1;37", " RADAR ")
                  + _c("2", f"· {datetime.now():%H:%M:%S} · Ctrl+C pour quitter"))
            used, total = sysd["mem"]
            print("  " + _c("2", "cpu ") + bar(sysd["load"][0] / sysd["cpus"] * 100, 10)
                  + _c("2", f" {sysd['load'][0]:.2f}   ram ") + bar(used / total * 100 if total else 0, 10)
                  + _c("2", f" {used // 1024} / {total // 1024} Mo"))
            print()
            print("  " + _c("1;94", f"{'APPAREIL':<18}{'ÉTAT':<11}{'IP VPN':<11}{'IP RÉELLE':<17}"
                                    f"{'↓ DÉBIT':<12}{'↑ DÉBIT':<12}{'ACTIVITÉ':<26}PING"))
            total_down = total_up = 0.0
            for p in peers:
                pub = p["pubkey"]
                rx, tx = transfer.get(pub, (0, 0))
                prx, ptx = previous.get(pub, (rx, tx))
                up = max(rx - prx, 0) / elapsed    # reçu par le serveur = envoyé par l'appareil
                down = max(tx - ptx, 0) / elapsed  # envoyé par le serveur = téléchargé par l'appareil
                previous[pub] = (rx, tx)
                total_down += down
                total_up += up
                hist = history.setdefault(pub, deque([0] * 24, maxlen=24))
                hist.append(down + up)
                ts = handshakes.get(pub, 0)
                if not p["enabled"]:
                    state, color = ("expiré", "31") if p["expire"] and p["expire"] <= now else ("pause", "33")
                elif ts and now - ts < ONLINE_DELAY:
                    state, color = "● en ligne", "1;32"
                else:
                    state, color = "○ absent", "2"
                ping = pings.get(p["ip"])
                ping_txt = _c("2", "-") if ping is None else _c("32" if ping < 60 else "33", f"{ping:.0f} ms")
                print("  " + f"{p['name'][:17]:<18}" + _c(color, f"{state:<11}") + f"{p['ip']:<11}"
                      + f"{endpoints.get(pub, '-')[:16]:<17}" + _c("36", f"{human_rate(down):<12}")
                      + _c("35", f"{human_rate(up):<12}") + vpad(sparkline(hist), 26) + ping_txt)
            if not peers:
                info(_c("2", "Aucun appareil. Ajoute-en un depuis le menu."))
            print()
            print("  " + _c("1", "TOTAL ") + _c("36", f"↓ {human_rate(total_down)}") + "   "
                  + _c("35", f"↑ {human_rate(total_up)}") + _c("2", f"   ·  {len(online_ips)} en ligne"
                                                                     f" / {len(peers)} appareil(s)"))
            if DRY_RUN:
                return
            prev_time = now
            tick += 1
            time.sleep(2)
    except KeyboardInterrupt:
        print()


# --------------------------------------------------------------------------
# Sécurité : audit, bouclier, débit, journal, fiche serveur
# --------------------------------------------------------------------------


def exposed_ports() -> list[tuple[str, str, str]]:
    """Services qui écoutent sur Internet : (protocole, port, programme)."""
    out = run(["ss", "-tulnpH"], mutating=False, check=False)
    found = set()
    for line in out.splitlines():
        cols = line.split()
        if len(cols) < 5:
            continue
        proto, local = cols[0], cols[4]
        addr, _, port = local.rpartition(":")
        addr = addr.split("%")[0].strip("[]")
        if addr.startswith("127.") or addr in ("::1", "localhost") or not port.isdigit():
            continue
        prog = re.search(r'users:\(\("([^"]+)"', line)
        found.add((proto, port, prog.group(1) if prog else "?"))
    return sorted(found, key=lambda x: (int(x[1]), x[0]))


def audit_grade(score: int) -> tuple[str, str, str]:
    return (("A", "Forteresse", "1;32") if score >= 90 else ("B", "Solide", "32") if score >= 75
            else ("C", "Correct", "33") if score >= 50 else ("D", "À renforcer", "31"))


def compute_audit() -> tuple[int, list]:
    """Contrôles de sécurité : (score /100, [(points, réussi, libellé ok, libellé ko, conseil)])."""
    meta = load_meta() if (is_installed() or DRY_RUN) else {}
    sshd = run(["sshd", "-T"], mutating=False, check=False)
    ssh_port = meta.get("SSH_PORT") or str(detect_ssh_port())
    wg_port = meta.get("PORT", str(DEFAULT_PORT))

    pw = re.search(r"^passwordauthentication (\w+)", sshd, re.M)
    root = re.search(r"^permitrootlogin (\S+)", sshd, re.M)
    ufw = run(["ufw", "status"], mutating=False, check=False).lower()
    f2b = run(["systemctl", "is-active", "fail2ban"], mutating=False, check=False) == "active"
    auto = AUTO_UPGRADES.exists() and 'Unattended-Upgrade "1"' in AUTO_UPGRADES.read_text()
    pending = run(["apt", "list", "--upgradable"], mutating=False, check=False)
    sec_updates = [line for line in pending.splitlines() if "-security" in line]
    reboot = Path("/var/run/reboot-required").exists()
    secret_files = [f for f in [CONF, META_FILE] + (list(CLIENTS_DIR.glob("*.conf")) if CLIENTS_DIR.exists() else [])
                    if f.exists()]
    perms_ok = all(f.stat().st_mode & 0o077 == 0 for f in secret_files)
    extra = [e for e in exposed_ports() if e[1] not in (ssh_port, wg_port)]

    checks = [
        (20, bool(pw) and pw.group(1) == "no", "SSH : connexion par mot de passe désactivée",
         "SSH accepte les mots de passe (cible n°1 des robots)",
         "Ajoute ta clé SSH (ssh-copy-id), puis « PasswordAuthentication no » dans /etc/ssh/sshd_config"),
        (15, "status: active" in ufw, "Pare-feu UFW actif", "Pare-feu UFW inactif",
         "sudo ufw enable (wg-wizard a déjà autorisé SSH et le VPN)"),
        (15, f2b, "Fail2ban surveille SSH", "Fail2ban absent ou arrêté", "sudo wg-wizard harden"),
        (10, bool(root) and root.group(1) != "yes", "SSH : root ne peut pas se connecter par mot de passe",
         "SSH : root peut se connecter avec un mot de passe", "« PermitRootLogin prohibit-password » dans sshd_config"),
        (10, auto, "Mises à jour de sécurité automatiques", "Pas de mises à jour automatiques",
         "sudo wg-wizard harden"),
        (10, not sec_updates, "Aucune mise à jour de sécurité en attente",
         f"{len(sec_updates)} mise(s) à jour de sécurité en attente", "sudo apt update && sudo apt upgrade"),
        (5, not reboot, "Aucun redémarrage en attente", "Un redémarrage est nécessaire (noyau mis à jour)",
         "sudo reboot (le VPN redémarre tout seul)"),
        (5, perms_ok, "Clés WireGuard lisibles par root uniquement", "Des fichiers de clés sont trop ouverts",
         "sudo chmod 600 /etc/wireguard/*.conf /etc/wireguard/clients/*.conf"),
        (5, not extra, "Aucun service inattendu exposé sur Internet",
         "Services exposés : " + ", ".join(f"{p}/{proto} ({prog})" for proto, p, prog in extra[:5]),
         "Vérifie que ces services doivent vraiment être publics, sinon ferme-les"),
        (5, ssh_port != "22", f"SSH sur un port non standard ({ssh_port})", "SSH sur le port 22 (très scanné)",
         "Optionnel : changer de port réduit le bruit des robots (pense à l'autoriser dans UFW avant)"),
    ]
    # Recommandations rédigées pour un rapport client (vouvoiement, sans commande technique)
    formal = [
        "Désactiver la connexion SSH par mot de passe au profit des clés SSH.",
        "Activer le pare-feu du serveur.",
        "Activer la protection anti-intrusion Fail2ban sur SSH.",
        "Interdire la connexion directe du compte root par mot de passe.",
        "Activer l'installation automatique des mises à jour de sécurité.",
        "Appliquer les mises à jour de sécurité en attente.",
        "Redémarrer le serveur pour charger le noyau mis à jour (coupure de quelques secondes).",
        "Restreindre les droits des fichiers de clés WireGuard.",
        "Vérifier la nécessité des services exposés sur Internet et fermer ceux qui ne le sont pas.",
        "Optionnel : déplacer SSH sur un port non standard pour réduire le trafic des robots.",
    ]
    checks = [c + (f,) for c, f in zip(checks, formal)]
    return sum(c[0] for c in checks if c[1]), checks


def cmd_audit() -> None:
    require_root()
    step("Audit de sécurité du serveur")
    score, checks = compute_audit()
    advice = []
    for points, passed, good, bad, tip, _formal in checks:
        if passed:
            ok(f"{good} " + _c("2", f"+{points}"))
        else:
            ko(f"{bad} " + _c("2", f"0/{points}"))
            advice.append(tip)
    grade = audit_grade(score)
    print()
    print("  " + _c("1", "SCORE ") + bar(score, 30) + " " + _c(grade[2], f"{score}/100 · {grade[0]} · {grade[1]}"))
    if advice:
        step("Pour gagner des points")
        for i, tip in enumerate(advice, 1):
            info(f"{i}. {tip}")


def cmd_shield() -> None:
    """Tentatives de connexion SSH des dernières 24 h et IP bloquées par Fail2ban."""
    require_root()
    step("Bouclier · attaques SSH des dernières 24 h")
    status = run(["fail2ban-client", "status", "sshd"], mutating=False, check=False)
    banned = set()
    if status:
        current = re.search(r"Currently banned:\s+(\d+)", status)
        total = re.search(r"Total banned:\s+(\d+)", status)
        ips = re.search(r"Banned IP list:\s*(.*)", status)
        banned = set((ips.group(1) if ips else "").split())
        ok(f"Fail2ban actif · {current.group(1) if current else 0} IP bloquée(s) en ce moment · "
           f"{total.group(1) if total else 0} au total")
    else:
        warn("Fail2ban n'est pas actif : les robots peuvent essayer sans limite. Lance : sudo wg-wizard harden")

    journal = run(["journalctl", "-u", "ssh", "-u", "sshd", "--since", "24 hours ago", "--no-pager", "-o", "cat"],
                  mutating=False, check=False)
    attempts = Counter()
    for line in journal.splitlines():
        if re.search(r"Failed password|Invalid user|authentication failure|Connection closed by invalid user",
                     line):
            match = re.search(r"from ([0-9a-fA-F.:]+) port", line) or re.search(r"rhost=([0-9a-fA-F.:]+)", line)
            if match:
                attempts[match.group(1)] += 1
    if not attempts:
        ok("Aucune tentative de connexion ratée sur 24 h.")
    else:
        warn(f"{sum(attempts.values())} tentative(s) ratée(s) depuis {len(attempts)} adresse(s) IP")
        top = attempts.most_common(10)
        peak = top[0][1]
        print()
        info(_c("1;94", f"{'ADRESSE IP':<40}{'ESSAIS':<8}{'':<22}STATUT"))
        for ip, count in top:
            status_txt = _c("1;32", "bloquée") if ip in banned else _c("33", "surveillée")
            length = max(1, round(count / peak * 20))
            info(f"{ip:<40}{count:<8}" + _c("31", "▇" * length) + " " * (22 - length) + status_txt)
    if banned:
        info(_c("2", "\n  Débloquer une IP (ex. la tienne) : sudo wg-wizard unban <ip>"))
    info(_c("2", "Rappel : avec des clés SSH et les mots de passe désactivés, ces essais sont sans danger."))


def cmd_unban(ip: str | None = None) -> None:
    require_root()
    ip = ip or ask("Adresse IP à débloquer")
    try:
        ipaddress.ip_address(ip)
    except ValueError:
        raise WizardError("Adresse IP invalide.")
    run(["fail2ban-client", "set", "sshd", "unbanip", ip])
    ok(f"{ip} débloquée.")
    audit_log("déblocage IP", ip)


# Fichiers publiés par les hébergeurs précisément pour tester son débit (secours)
SPEED_SERVERS = [
    ("OVH (France)", "https://proof.ovh.net/files/100Mb.dat"),
    ("OVH (France)", "http://proof.ovh.net/files/100Mb.dat"),
    ("Hetzner (Allemagne)", "https://fsn1-speed.hetzner.com/100MB.bin"),
    ("Leaseweb (Pays-Bas)", "https://mirror.nl.leaseweb.net/speedtest/100mb.bin"),
]


def _short(exc: Exception) -> str:
    if isinstance(exc, urllib.error.HTTPError):
        return f"refusé ({exc.code})"
    return str(getattr(exc, "reason", exc))[:90]


def _speedtest_cli() -> dict | None:
    """Mesure complète via speedtest-cli (paquet Debian/Ubuntu, serveurs publics Speedtest.net)."""
    if not shutil.which("speedtest-cli"):
        info("Installation de l'outil de mesure speedtest-cli (une seule fois)...")
        try:
            run(["apt-get", "install", "-y", "speedtest-cli"],
                env=dict(os.environ, DEBIAN_FRONTEND="noninteractive"))
        except WizardError as exc:
            warn(f"speedtest-cli indisponible : {str(exc).splitlines()[0]}")
            return None
    info("Mesure en cours via Speedtest.net (environ 30 secondes)...")
    try:
        res = subprocess.run(["speedtest-cli", "--secure", "--json"], capture_output=True, text=True, timeout=120)
    except (OSError, subprocess.TimeoutExpired) as exc:
        warn(f"speedtest-cli : {exc}")
        return None
    if res.returncode != 0:
        warn("speedtest-cli : " + ((res.stderr or res.stdout).strip().splitlines() or ["erreur inconnue"])[-1][:120])
        return None
    try:
        data = json.loads(res.stdout)
        server = data.get("server", {})
        return {"down": data["download"] / 8, "up": data["upload"] / 8, "ping": data["ping"],
                "via": f"Speedtest.net · {server.get('sponsor', '?')} ({server.get('name', '?')})"}
    except (ValueError, KeyError, TypeError):
        warn("speedtest-cli : réponse illisible")
        return None


def _speedtest_builtin() -> dict | None:
    """Repli : téléchargement d'un fichier de test public (pas de mesure d'envoi)."""
    limit = 25_000_000
    for name, url in SPEED_SERVERS:
        try:
            req = urllib.request.Request(url, headers={"User-Agent": f"wg-wizard/{VERSION}"})
            start = time.time()
            with urllib.request.urlopen(req, timeout=10) as resp:
                first = resp.read(1)
                ping = (time.time() - start) * 1000
                got, start = len(first), time.time()
                while got < limit:
                    chunk = resp.read(min(262144, limit - got))
                    if not chunk:
                        break
                    got += len(chunk)
                    rate = got / max(time.time() - start, 0.001)
                    sys.stdout.write(f"\r  [*] Téléchargement {bar(got / limit * 100, 24)} {human_rate(rate):>12}")
                    sys.stdout.flush()
            print()
            if got < 1_000_000:
                raise WizardError(f"réponse trop courte ({got} octets)")
            return {"down": got / max(time.time() - start, 0.001), "up": None, "ping": ping, "via": name}
        except Exception as exc:
            warn(f"{name} ({url.split('://')[0]}) : {_short(exc)}")
    return None


def cmd_speedtest() -> None:
    """Mesure le débit Internet du serveur (le maximum que le VPN peut offrir)."""
    require_root()
    step("Test de débit du serveur")
    if DRY_RUN:
        print(_c("2", "  [simulation] speedtest-cli --secure --json, sinon fichier de test public"))
        return
    result = _speedtest_cli() or _speedtest_builtin()
    if not result:
        raise WizardError("Aucune mesure possible. Envoie les lignes [!] ci-dessus au support, et vérifie : "
                          "curl -I https://proof.ovh.net")
    ok(f"Mesuré via      : {result['via']}")
    ok(f"Latence         : {result['ping']:.0f} ms")
    ok(f"Téléchargement  : {human_rate(result['down'])}")
    if result["up"] is not None:
        ok(f"Envoi           : {human_rate(result['up'])}")
    else:
        info(_c("2", "Envoi non mesuré (seul speedtest-cli sait le faire)."))
    info(_c("2", "Ton VPN ne pourra pas aller plus vite que ça (moins ~5 % de chiffrement)."))


def cmd_logs() -> None:
    require_root()
    step("Journal du service VPN (40 dernières lignes)")
    print(run(["journalctl", "-u", SERVICE, "-n", "40", "--no-pager", "-o", "short-iso"],
              mutating=False, check=False) or "  (vide)")
    step("État brut de WireGuard (wg show)")
    print(run(["wg", "show", IFACE], mutating=False, check=False) or "  (interface inactive)")


def os_name() -> str:
    try:
        text = Path("/etc/os-release").read_text()
        match = re.search(r'^PRETTY_NAME="?([^"\n]+)"?', text, re.M)
        return match.group(1) if match else "Linux"
    except OSError:
        return "Linux"


def human_uptime(sec: int) -> str:
    d, h, m = sec // 86400, sec % 86400 // 3600, sec % 3600 // 60
    return f"{d} j {h} h" if d else f"{h} h {m} min"


def server_panel() -> list[str]:
    """Fiche du serveur façon neofetch."""
    sysd = read_sys()
    used, total = sysd["mem"]
    dused, dtotal = sysd["disk"]
    key = lambda k: _c("1;94", f"{k:<10}")  # noqa: E731
    lines = [
        key("hôte") + f"{os.uname().nodename} · {os_name()}",
        key("noyau") + f"{os.uname().release} · actif depuis {human_uptime(sysd['uptime'])}",
        key("charge") + bar(sysd["load"][0] / sysd["cpus"] * 100, 12)
        + f" {sysd['load'][0]:.2f} ({sysd['cpus']} cœur{'s' if sysd['cpus'] > 1 else ''})",
        key("mémoire") + bar(used / total * 100 if total else 0, 12) + f" {used // 1024} / {total // 1024} Mo",
        key("disque") + bar(dused / dtotal * 100 if dtotal else 0, 12)
        + f" {dused / 1e9:.1f} / {dtotal / 1e9:.1f} Go",
    ]
    if is_installed():
        meta = load_meta()
        active = run(["systemctl", "is-active", SERVICE], mutating=False, check=False) == "active"
        peers = parse_peers(read_conf())
        handshakes, _ = collect_stats()
        now = time.time()
        online = sum(1 for p in peers if p["enabled"] and now - handshakes.get(p["pubkey"], 0) < ONLINE_DELAY)
        paused = sum(1 for p in peers if not p["enabled"])
        lines.append(key("vpn") + (_c("1;32", "● actif") if active else _c("1;31", "● arrêté"))
                     + f" · {meta.get('ENDPOINT')}:{meta.get('PORT')}/udp")
        lines.append(key("appareils") + f"{len(peers)} · " + _c("32", f"{online} en ligne")
                     + (f" · {paused} en pause" if paused else ""))
    else:
        lines.append(key("vpn") + _c("33", "○ pas encore installé"))
    f2b = run(["fail2ban-client", "status", "sshd"], mutating=False, check=False)
    banned = re.search(r"Currently banned:\s+(\d+)", f2b)
    lines.append(key("bouclier") + (_c("1;32", "● fail2ban") + f" · {banned.group(1)} IP bloquée(s)"
                                    if banned else _c("33", "○ inactif (menu Sécurité)")))
    if is_installed():
        meta = load_meta()
        url = meta.get("NOTIFY_URL", "")
        agent = (SYSTEMD_DIR / f"{AGENT_UNIT}.timer").exists()
        lines.append(key("agent") + (_c("1;32", "● actif") if agent else _c("33", "○ inactif"))
                     + " · alertes " + (_c("1;32", "Discord") if "discord" in url else
                                        _c("1;32", "ntfy") if url else _c("2", "off"))
                     + (" · " + _c("1;35", "isolation") if meta.get("ISOLATE") == "1" else ""))
    return lines


def cmd_info() -> None:
    print_banner()
    box("SERVEUR", server_panel())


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
    audit_log("suppression", name)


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

    def fix_header():
        backup_all("securite", quiet=True)
        run(["systemctl", "stop", SERVICE], check=False)
        write_file(CONF, rebuild_server_header(read_conf(), meta))
        run(["systemctl", "start", SERVICE])

    check("-d 169.254.0.0/16 -j DROP" in read_conf(), "Métadonnées de l'hébergeur inaccessibles depuis le VPN",
          "Les appareils peuvent joindre le service de métadonnées de l'hébergeur", fix_header)
    check((SYSTEMD_DIR / f"{AGENT_UNIT}.timer").exists(), "Agent de surveillance installé",
          "Agent de surveillance absent (pas de relance auto, ni stats, ni quotas)", ensure_agent)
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
    return (name in (CONF.name, META_FILE.name, STATE_FILE.name)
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
    audit_log("restauration", chosen.name)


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
    info(f"Nouvelle version disponible : {match.group(1)} (installée : {VERSION}), source : {RAW_URL}")
    if not confirm("Installer cette mise à jour ?", default=False):
        info("Mise à jour annulée.")
        return
    write_file(INSTALL_PATH, code, mode=0o755)
    audit_log("mise à jour", f"{VERSION} -> {match.group(1)}")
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
            for path in (CONF, META_FILE, STATE_FILE, CLIENTS_DIR, BACKUP_DIR):
                if path.exists():
                    tar.add(path, arcname=path.relative_to(WG_DIR).as_posix())
        ok(f"Archive de sécurité : {archive}")

    run(["systemctl", "disable", "--now", SERVICE], check=False)
    for unit_name in (EXPIRE_UNIT, AGENT_UNIT):
        run(["systemctl", "disable", "--now", f"{unit_name}.timer"], check=False)
    for unit in (SYSTEMD_DIR / f"{EXPIRE_UNIT}.service", SYSTEMD_DIR / f"{EXPIRE_UNIT}.timer",
                 SYSTEMD_DIR / f"{AGENT_UNIT}.service", SYSTEMD_DIR / f"{AGENT_UNIT}.timer"):
        if unit.exists() or DRY_RUN:
            remove_path(unit)
    run(["systemctl", "daemon-reload"], check=False)
    run(["ufw", "delete", "allow", f"{meta.get('PORT', DEFAULT_PORT)}/udp"], check=False)
    run(["ufw", "route", "delete", "allow", "in", "on", IFACE, "out", "on", meta.get("WAN", "eth0")],
        check=False)
    for path in (CONF, META_FILE, STATE_FILE, CLIENTS_DIR, BACKUP_DIR, SYSCTL_FILE):
        if path.exists() or DRY_RUN:
            remove_path(path)
    ok("VPN désinstallé (SSH, Fail2ban et les mises à jour auto restent en place).")
    audit_log("désinstallation", str(archive))
    if INSTALL_PATH.exists() and confirm("Supprimer aussi la commande wg-wizard ?", default=False):
        remove_path(INSTALL_PATH)


# --------------------------------------------------------------------------
# Notifications (ntfy / Discord)
# --------------------------------------------------------------------------


LAST_ALERT_ERROR = ""


def send_alert(title: str, message: str, url: str | None = None) -> bool:
    """Envoie une alerte si les notifications sont configurées. Ne lève jamais d'erreur."""
    global LAST_ALERT_ERROR
    LAST_ALERT_ERROR = ""
    if DRY_RUN:
        return False
    if url is None:
        try:
            url = load_meta().get("NOTIFY_URL") if META_FILE.exists() else None
        except (OSError, WizardError):
            url = None
    if not url or not url.startswith("https://"):
        return False
    try:
        if re.match(r"^https://(discord|discordapp)\.com/api/webhooks/", url):
            body = json.dumps({"username": "wg-wizard", "content": f"**{title}**\n{message}"}).encode()
            req = urllib.request.Request(url, data=body, headers={
                "Content-Type": "application/json", "User-Agent": f"wg-wizard/{VERSION}"})
        else:  # ntfy : publication JSON sur la racine du serveur (titre et emojis en UTF-8 sans souci)
            base, _, topic = url.rstrip("/").rpartition("/")
            body = json.dumps({"topic": topic, "title": title, "message": message, "tags": ["shield"]}).encode()
            req = urllib.request.Request(base + "/", data=body, headers={
                "Content-Type": "application/json", "User-Agent": f"wg-wizard/{VERSION}"})
        with urllib.request.urlopen(req, timeout=8) as resp:
            return 200 <= resp.status < 300
    except urllib.error.HTTPError as exc:
        LAST_ALERT_ERROR = f"le serveur a répondu {exc.code} {exc.reason}"
    except Exception as exc:
        LAST_ALERT_ERROR = str(exc)
    return False


def cmd_notify(action: str | None = None, value: str | None = None) -> None:
    require_root()
    meta = load_meta()
    current = meta.get("NOTIFY_URL", "")
    kind = "Discord" if "discord" in current else "ntfy" if current else "désactivées"
    info(f"Alertes actuelles : {kind}")
    actions = ["ntfy", "discord", "events", "test", "off"]
    if action is None:
        action = actions[choose("Que veux-tu faire ?", [
            "Recevoir les alertes sur mon téléphone avec ntfy (gratuit, sans compte, recommandé)",
            "Recevoir les alertes sur un salon Discord (webhook)",
            "Activer / couper les alertes de connexion des appareils",
            "Envoyer une alerte de test",
            "Désactiver les alertes",
        ])]
    if action == "ntfy":
        topic = value or f"wgw-{secrets.token_urlsafe(12)}"
        if not re.fullmatch(r"[A-Za-z0-9_-]{6,64}", topic):
            raise WizardError("Nom de sujet ntfy invalide.")
        meta["NOTIFY_URL"] = f"https://ntfy.sh/{topic}"
        save_meta(meta)
        ensure_agent()
        step("Sur ton téléphone")
        info("1. Installe l'appli « ntfy » (Android / iPhone, gratuite)")
        info(f"2. Appuie sur + et abonne-toi au sujet : {_c('1;37', topic)}")
        info(_c("2", "   Ce nom est secret : quiconque le connaît peut lire tes alertes."))
        show_qr(meta["NOTIFY_URL"])
        send_alert("✅ wg-wizard connecté", "Tu recevras ici les alertes de ton VPN.", meta["NOTIFY_URL"])
        ok("Alertes ntfy activées.")
    elif action == "discord":
        url = value or ask("Colle l'URL du webhook Discord (Salon > Paramètres > Intégrations > Webhooks)")
        if not re.match(r"^https://(discord|discordapp)\.com/api/webhooks/\d+/[\w-]+$", url):
            raise WizardError("URL de webhook Discord invalide.")
        meta["NOTIFY_URL"] = url
        save_meta(meta)
        ensure_agent()
        ok("Alertes Discord activées." if send_alert("✅ wg-wizard connecté", "Les alertes du VPN arriveront ici.", url)
           else "Webhook enregistré (le message de test n'est pas passé : vérifie l'URL).")
    elif action == "events":
        on = meta.get("NOTIFY_CONNECT", "1") != "1"
        meta["NOTIFY_CONNECT"] = "1" if on else "0"
        save_meta(meta)
        ok("Alertes de connexion / déconnexion " + ("activées." if on else "coupées (les alertes importantes restent)."))
    elif action == "test":
        if not current:
            raise WizardError("Aucune alerte configurée.")
        if "discord" not in current:
            info(f"Sujet ntfy : {_c('1;37', current.rpartition('/')[2])}  (majuscules comprises)")
        if send_alert("🔔 Test wg-wizard", f"Tout fonctionne · {datetime.now():%d/%m %H:%M}"):
            ok("Alerte acceptée par le service.")
            if "discord" not in current:
                info(f"Rien sur le téléphone ? Ouvre {current} dans un navigateur :")
                info("si le message y est, le souci vient de l'abonnement ou des réglages de l'iPhone.")
        else:
            ko(f"Échec de l'envoi : {LAST_ALERT_ERROR or 'raison inconnue'}")
            info("Vérifie l'accès Internet du serveur : curl -I https://ntfy.sh")
    elif action == "off":
        meta.pop("NOTIFY_URL", None)
        save_meta(meta)
        ok("Alertes désactivées.")
    else:
        raise WizardError(f"Action inconnue : {action}")
    if action != "test":
        audit_log("alertes", action)


# --------------------------------------------------------------------------
# Agent : surveillance, quotas, statistiques (lancé chaque minute par systemd)
# --------------------------------------------------------------------------


def load_state() -> dict:
    try:
        return json.loads(STATE_FILE.read_text())
    except (OSError, ValueError):
        return {}


def save_state(state: dict) -> None:
    write_file(STATE_FILE, json.dumps(state, separators=(",", ":")))


def month_usage(state: dict, pubkey: str, month: str) -> int:
    return sum(sum(day.get(pubkey, [0, 0])) for date, day in state.get("daily", {}).items()
               if date.startswith(month))


def cmd_agent() -> None:
    require_root()
    if not is_installed():
        return
    meta = load_meta()
    state = load_state()
    now = int(time.time())

    day = datetime.now().strftime("%Y-%m-%d")
    incidents = state.setdefault("incidents", [])

    # 1. Chien de garde : le VPN doit tourner
    was_up = run(["systemctl", "is-active", SERVICE], mutating=False, check=False) == "active"
    up_now = was_up
    if not was_up:
        run(["systemctl", "restart", SERVICE], check=False)
        time.sleep(1)
        up_now = run(["systemctl", "is-active", SERVICE], mutating=False, check=False) == "active"
        stamp = datetime.now().isoformat(timespec="seconds")
        if up_now:
            incidents.append({"ts": stamp, "type": "restart", "detail": "Service arrêté, relancé automatiquement"})
            audit_log("relance auto", SERVICE, admin="agent")
            send_alert("🛠 VPN relancé", "Le service était arrêté : wg-wizard l'a redémarré automatiquement.")
        else:
            if state.get("down_alert", 0) < now - 3600:
                incidents.append({"ts": stamp, "type": "down", "detail": "Service en panne, relance impossible"})
                send_alert("🚨 VPN en panne", "Impossible de relancer le VPN. Lance « sudo wg-wizard doctor --fix ».")
                state["down_alert"] = now
    del incidents[:-200]

    # Disponibilité : minutes en service / minutes mesurées, par jour
    uptime = state.setdefault("uptime", {})
    cur = uptime.get(day, [0, 0])
    uptime[day] = [cur[0] + (1 if was_up else 0), cur[1] + 1]
    for old in sorted(uptime)[:-400]:
        del uptime[old]

    # Sauvegarde quotidienne automatique
    if state.get("last_backup") != day:
        backup_all("quotidienne", quiet=True)
        state["last_backup"] = day

    # 2. Accès temporaires
    cmd_expire_check()

    # 3. Statistiques de consommation (par clé publique, robuste aux renommages)
    handshakes, transfer = collect_stats()
    last = state.setdefault("last", {})
    daily = state.setdefault("daily", {})
    today = daily.setdefault(datetime.now().strftime("%Y-%m-%d"), {})
    for pub, (rx, tx) in transfer.items():
        prx, ptx = last.get(pub, (rx, tx))
        drx = rx - prx if rx >= prx else rx  # compteur remis à zéro (redémarrage)
        dtx = tx - ptx if tx >= ptx else tx
        cur = today.get(pub, [0, 0])
        today[pub] = [cur[0] + drx, cur[1] + dtx]
        last[pub] = [rx, tx]
    for old in sorted(daily)[:-90]:
        del daily[old]

    # 4. Quotas mensuels
    month = datetime.now().strftime("%Y-%m")
    conf = read_conf()
    peers = parse_peers(conf)
    names = {p["name"] for p in peers}
    paused = state.setdefault("quota_paused", {})
    changed = False
    for p in peers:
        if p["quota"] and p["enabled"] and month_usage(state, p["pubkey"], month) >= p["quota"] * 10**9:
            conf = set_enabled(conf, p["name"], False)
            paused[p["name"]] = month
            changed = True
            audit_log("quota atteint", p["name"], admin="agent")
            send_alert(f"📊 Quota atteint : {p['name']}",
                       f"{p['quota']} Go consommés ce mois-ci : appareil en pause jusqu'au 1er du mois.")
    for name, m in list(paused.items()):
        if name not in names:
            del paused[name]
        elif m != month:
            conf = set_enabled(conf, name, True)
            del paused[name]
            changed = True
            send_alert(f"📊 Nouveau mois : {name}", "Quota remis à zéro, l'appareil peut se reconnecter.")
    if changed:
        backup_all("quota", quiet=True)
        write_file(CONF, conf)
        apply_config()

    # 5. Alertes de connexion / déconnexion
    online = state.setdefault("online", {})
    if meta.get("NOTIFY_URL") and meta.get("NOTIFY_CONNECT", "1") == "1":
        endpoints = collect_endpoints()
        for p in peers:
            ts = handshakes.get(p["pubkey"], 0)
            is_on = bool(ts) and now - ts < ONLINE_DELAY
            was = online.get(p["pubkey"], is_on)
            if is_on and not was:
                send_alert(f"🟢 {p['name']} connecté",
                           f"Depuis {endpoints.get(p['pubkey'], 'adresse inconnue')} · IP VPN {p['ip']}")
            elif was and not is_on:
                send_alert(f"⚪ {p['name']} déconnecté", f"Dernier contact il y a {human_ago(now - ts) if ts else '?'}")
            online[p["pubkey"]] = is_on
    save_state(state)


def cmd_stats(days: int = 7) -> None:
    require_root()
    state = load_state()
    daily = state.get("daily", {})
    peers = parse_peers(read_conf())
    if not daily:
        warn("Pas encore de statistiques : l'agent les enregistre chaque minute à partir de maintenant.")
        ensure_agent()
        return
    dates = [(datetime.now().date().toordinal() - i) for i in range(days - 1, -1, -1)]
    dates = [datetime.fromordinal(d).strftime("%Y-%m-%d") for d in dates]
    month = datetime.now().strftime("%Y-%m")
    step(f"Consommation des {days} derniers jours")
    info(_c("1;94", f"{'APPAREIL':<20}{'TOTAL':<12}{'PAR JOUR':<{days + 3}}{'CE MOIS':<12}QUOTA"))
    for p in peers:
        per_day = [sum(daily.get(d, {}).get(p["pubkey"], [0, 0])) for d in dates]
        used = month_usage(state, p["pubkey"], month)
        if p["quota"]:
            pct = used / (p["quota"] * 10**9) * 100
            quota_txt = bar(pct, 10) + f" {pct:.0f} % de {p['quota']} Go"
        else:
            quota_txt = _c("2", "illimité")
        info(f"{p['name'][:19]:<20}{human_bytes(sum(per_day)):<12}" + vpad(sparkline(per_day), days + 3)
             + f"{human_bytes(used):<12}" + quota_txt)
    step("Total du serveur par jour")
    totals = [sum(sum(v) for v in daily.get(d, {}).values()) for d in dates]
    peak = max(totals) or 1
    jours = ["lun", "mar", "mer", "jeu", "ven", "sam", "dim"]
    for d, total in zip(dates, totals):
        dt = datetime.strptime(d, "%Y-%m-%d")
        length = round(total / peak * 30)
        info(f"{jours[dt.weekday()]} {dt:%d/%m}  " + _c("36", "█" * length) + _c("2", "░" * (30 - length))
             + f"  {human_bytes(total)}")


def cmd_quota(name: str | None = None, value: str | None = None) -> None:
    require_root()
    name = choose_client(name, "limiter")
    raw = (value or ask("Quota mensuel en Go (0 = illimité)", "50")).lower().rstrip("go ").strip()
    if raw in ("0", "off", "non", ""):
        gb = None
    elif raw.isdigit() and 0 < int(raw) <= 100000:
        gb = int(raw)
    else:
        raise WizardError("Quota invalide : donne un nombre de Go (ex. 50) ou 0 pour illimité.")
    write_file(CONF, set_tag(read_conf(), name, "QUOTA", gb))
    ensure_agent()
    audit_log("quota", f"{name} = {str(gb) + ' Go' if gb else 'illimité'}")
    ok(f"« {name} » : " + (f"limité à {gb} Go par mois (mis en pause au-delà, réactivé le 1er)."
                           if gb else "aucune limite."))


# --------------------------------------------------------------------------
# Réseau : isolation, MTU
# --------------------------------------------------------------------------


def rebuild_server_header(conf: str, meta: dict) -> str:
    idx = conf.find("# BEGIN client")
    head, rest = (conf, "") if idx < 0 else (conf[:idx], conf[idx:])
    priv = re.search(r"^PrivateKey = (\S+)", head, re.M)
    if not priv:
        raise WizardError("Clé privée du serveur introuvable dans wg0.conf.")
    return render_server_conf(priv.group(1), int(meta["PORT"]), meta.get("WAN", "eth0"),
                              meta.get("ISOLATE") == "1") + rest


def cmd_isolate(mode: str | None = None) -> None:
    require_root()
    meta = load_meta()
    current = meta.get("ISOLATE") == "1"
    info("Isolation actuelle : " + (_c("1;32", "activée") if current else _c("33", "désactivée")))
    info(_c("2", "Activée : les appareils accèdent à Internet et au serveur, mais ne se voient pas entre eux "
                 "(idéal pour des invités)."))
    if mode is None:
        target = choose("Isolation entre appareils ?", ["Activer", "Désactiver"], 0 if not current else 1) == 0
    elif mode in ("on", "oui", "1"):
        target = True
    elif mode in ("off", "non", "0"):
        target = False
    else:
        raise WizardError("Utilise : isolate on | off")
    if target == current:
        ok("Rien à changer.")
        return
    backup_all("isolation", quiet=True)
    meta["ISOLATE"] = "1" if target else "0"
    run(["systemctl", "stop", SERVICE], check=False)  # retire les règles avec l'ancienne configuration
    save_meta(meta)
    write_file(CONF, rebuild_server_header(read_conf(), meta))
    run(["systemctl", "start", SERVICE])
    ok("Isolation " + ("activée." if target else "désactivée.") + " (coupure d'environ une seconde)")
    audit_log("isolation", "on" if target else "off")


def cmd_mtu() -> None:
    require_root()
    step("Recherche de la taille de paquet idéale (MTU) côté serveur")
    if DRY_RUN:
        print(_c("2", "  [simulation] ping -M do -s <taille> 1.1.1.1 par dichotomie"))
        return
    if not shutil.which("ping"):
        raise WizardError("ping introuvable.")

    def fits(size: int) -> bool:
        res = subprocess.run(["ping", "-M", "do", "-c", "1", "-W", "1", "-s", str(size), "1.1.1.1"],
                             capture_output=True)
        return res.returncode == 0

    if not fits(1200):
        raise WizardError("Mesure impossible (ping bloqué par le réseau de l'hébergeur ?).")
    lo, hi = 1200, 1472
    while lo < hi:
        mid = (lo + hi + 1) // 2
        lo, hi = (mid, hi) if fits(mid) else (lo, mid - 1)
    path_mtu = lo + 28
    recommended = path_mtu - 80
    ok(f"MTU du chemin Internet : {path_mtu}")
    ok(f"MTU conseillée pour le tunnel : {recommended}")
    if recommended >= 1420:
        ok("La valeur par défaut de WireGuard (1420) convient parfaitement : rien à changer.")
        return
    warn("Le réseau du serveur réduit la taille des paquets : certains sites peuvent charger à moitié.")
    if confirm(f"Écrire « MTU = {recommended} » dans tous les profils d'appareils ?"):
        count = 0
        for path in sorted(CLIENTS_DIR.glob("*.conf")):
            text = re.sub(r"^MTU = \d+\n", "", path.read_text(), flags=re.M)
            text = re.sub(r"^(Address = .*\n)", rf"\1MTU = {recommended}\n", text, count=1, flags=re.M)
            write_file(path, text)
            count += 1
        ok(f"{count} profil(s) mis à jour. Renvoie-les aux appareils (menu « Envoyer »).")


# --------------------------------------------------------------------------
# Migration vers un autre serveur
# --------------------------------------------------------------------------


def cmd_export() -> None:
    require_root()
    if not is_installed() and not DRY_RUN:
        raise WizardError("Rien à exporter : le VPN n'est pas installé.")
    meta = load_meta()
    stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
    archive = Path(f"/root/wg-wizard-migration-{stamp}.tar.gz")
    if DRY_RUN:
        print(_c("2", f"  [simulation] archive de migration vers {archive}"))
    else:
        fd = os.open(archive, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "wb") as raw, tarfile.open(fileobj=raw, mode="w:gz") as tar:
            for path in (CONF, META_FILE, STATE_FILE, CLIENTS_DIR):
                if path.exists():
                    tar.add(path, arcname=path.relative_to(WG_DIR).as_posix())
    ok(f"Archive de migration : {archive}")
    audit_log("export migration", str(archive))
    warn("Elle contient toutes les clés privées : ne la transfère que par scp et supprime-la ensuite.")
    step("Pour déménager sur un nouveau serveur")
    info(f"1. Copie l'archive : scp root@{meta.get('ENDPOINT')}:{archive} root@NOUVEAU_SERVEUR:/root/")
    info("2. Sur le nouveau serveur, installe wg-wizard puis lance :")
    info(_c("1", f"   sudo wg-wizard install --from-backup {archive}"))
    info("3. Tes appareils gardent leurs clés. Avec un nom de domaine, mets juste à jour le DNS ;")
    info("   avec une IP, renvoie les profils (menu « Envoyer »).")


def load_migration(path: Path) -> dict:
    files = {}
    try:
        with tarfile.open(path, "r:gz") as tar:
            for member in tar.getmembers():
                if member.isfile() and _safe_member(member.name):
                    files[member.name] = tar.extractfile(member).read().decode()
    except (OSError, tarfile.TarError) as exc:
        raise WizardError(f"Archive illisible : {exc}")
    conf = files.get(CONF.name)
    if not conf:
        raise WizardError("Archive invalide : wg0.conf absent.")
    priv = re.search(r"^PrivateKey = (\S+)", conf, re.M)
    if not priv or not KEY_RE.match(priv.group(1)):
        raise WizardError("Archive invalide : clé du serveur absente.")
    meta = {}
    for line in files.get(META_FILE.name, "").splitlines():
        if "=" in line:
            k, v = line.split("=", 1)
            meta[k.strip()] = v.strip()
    peers_text = ""
    for p in parse_peers(conf):
        block = re.search(rf"# BEGIN client {re.escape(p['name'])}\n(.*?)# END client", conf, re.S).group(1)
        clean = "\n".join(line[len(OFF):] if line.startswith(OFF) else line for line in block.splitlines())
        psk = re.search(r"^PresharedKey = (\S+)$", clean, re.M)
        if not KEY_RE.match(p["pubkey"]) or not p["ip"] or ipaddress.ip_address(p["ip"]) not in SUBNET \
                or (psk and not KEY_RE.match(psk.group(1))):
            raise WizardError(f"Archive invalide : appareil « {p['name']} » incohérent.")
        peers_text += peer_block(p["name"], p["pubkey"], psk.group(1) if psk else None, p["ip"], p["enabled"],
                                 p["expire"])
        if p["quota"]:
            peers_text = set_tag(peers_text, p["name"], "QUOTA", p["quota"])
    if meta.get("NOTIFY_URL") and not re.match(r"^https://[A-Za-z0-9.-]+(:\d+)?/[\w/-]+$", meta["NOTIFY_URL"]):
        meta.pop("NOTIFY_URL")
    for flag in ("NOTIFY_CONNECT", "ISOLATE"):
        if meta.get(flag) not in (None, "0", "1"):
            meta.pop(flag)
    return {
        "private": priv.group(1),
        "peers": peers_text,
        "meta": meta,
        "clients": {Path(n).name: t for n, t in files.items()
                    if n.startswith(f"{CLIENTS_DIR.name}/") and Path(n).stem in {p["name"] for p in parse_peers(conf)}},
        "state": files.get(STATE_FILE.name),
    }


# --------------------------------------------------------------------------
# Tableau de bord web (local, accessible par tunnel SSH)
# --------------------------------------------------------------------------

WEB_PAGE = r"""<!doctype html><html lang="fr"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1"><title>wg-wizard</title>
<style>
:root{--bg:#0b0f1a;--card:#121828;--line:#243049;--txt:#d8dee9;--dim:#7d8aa5;--blue:#367bf0;--cyan:#1ec8e8;--vio:#a855f7;--ok:#22c55e;--warn:#eab308;--bad:#ef4444}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--txt);font:14px/1.45 ui-monospace,'DejaVu Sans Mono',Menlo,monospace;padding:24px}
h1{display:inline-block;margin:0;font-size:30px;letter-spacing:4px;background:linear-gradient(90deg,var(--blue),var(--cyan),var(--vio));-webkit-background-clip:text;background-clip:text;color:transparent}
.sub{color:var(--dim);margin:4px 0 20px}.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(140px,1fr));gap:12px;margin-bottom:18px}
.card{background:var(--card);border:1px solid var(--line);border-radius:10px;padding:12px 14px}.k{color:var(--dim);font-size:12px;text-transform:uppercase;letter-spacing:1px}
.v{font-size:18px;margin-top:4px;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}.bar{height:6px;background:#1d2538;border-radius:3px;margin-top:8px;overflow:hidden}.bar i{display:block;height:100%;background:var(--ok)}
table{width:100%;border-collapse:collapse;background:var(--card);border:1px solid var(--line);border-radius:10px;overflow:hidden}
th{color:var(--blue);text-align:left;font-weight:600;padding:10px;border-bottom:1px solid var(--line);font-size:12px;letter-spacing:1px}
td{padding:9px 10px;border-bottom:1px solid #1a2133}tr:last-child td{border:0}.on{color:var(--ok)}.off{color:var(--dim)}.pause{color:var(--warn)}.exp{color:var(--bad)}
.down{color:var(--cyan)}.up{color:var(--vio)}canvas{display:block}footer{color:var(--dim);margin-top:14px;font-size:12px}
</style></head><body>
<h1>WG-WIZARD</h1><div class="sub" id="sub">connexion…</div>
<div class="grid" id="cards"></div>
<table><thead><tr><th>APPAREIL</th><th>ÉTAT</th><th>IP VPN</th><th>IP RÉELLE</th><th>↓ DÉBIT</th><th>↑ DÉBIT</th><th>ACTIVITÉ</th><th>7 JOURS</th><th>CE MOIS</th></tr></thead><tbody id="rows"></tbody></table>
<footer>Tableau de bord en lecture seule · rafraîchi toutes les 2 s · accessible uniquement via ton tunnel SSH</footer>
<script>
const hist={};
const rate=b=>{let v=b*8,u=['b/s','kb/s','Mb/s','Gb/s'],i=0;while(v>=1000&&i<3){v/=1000;i++}return (i?v.toFixed(1):v.toFixed(0))+' '+u[i]};
const size=b=>{let v=b,u=['o','Kio','Mio','Gio','Tio'],i=0;while(v>=1024&&i<4){v/=1024;i++}return (i?v.toFixed(1):v.toFixed(0))+' '+u[i]};
function el(t,c,txt){const e=document.createElement(t);if(c)e.className=c;if(txt!==undefined)e.textContent=txt;return e}
function spark(vals,color,w,h){const c=el('canvas');c.width=w;c.height=h;const x=c.getContext('2d'),m=Math.max(...vals,1),bw=w/vals.length;
 x.fillStyle=color;vals.forEach((v,i)=>{const bh=Math.max(1,v/m*(h-2));x.fillRect(i*bw,h-bh,bw-1,bh)});return c}
function card(k,v,pct,cls){const c=el('div','card');c.append(el('div','k',k),el('div','v '+(cls||''),v));if(pct!==undefined){const b=el('div','bar'),i=el('i');
 i.style.width=Math.min(100,pct)+'%';i.style.background=pct<60?'var(--ok)':pct<85?'var(--warn)':'var(--bad)';b.append(i);c.append(b)}return c}
async function tick(){try{const r=await fetch('api',{cache:'no-store'});const d=await r.json();
 if(d.brand){document.title=d.brand+' · VPN';document.querySelector('h1').textContent=d.brand.toUpperCase()}
 document.getElementById('sub').textContent=d.host+' · '+d.endpoint+' · v'+d.version+' · '+new Date().toLocaleTimeString('fr-FR');
 const cards=document.getElementById('cards');cards.replaceChildren(
  card('VPN',d.active?'● actif':'● arrêté',undefined,d.active?'on':'exp'),card('En ligne',d.online+' / '+d.peers.length),
  card('↓ Total',rate(d.total_down)),card('↑ Total',rate(d.total_up)),
  card('CPU',d.load.toFixed(2),d.cpu_pct),card('Mémoire',d.mem_used+'/'+d.mem_total+' Mo',d.mem_pct),
  card('Disque',d.disk_pct.toFixed(0)+' %',d.disk_pct),card('IP bloquées',String(d.banned)));
 const rows=document.getElementById('rows');rows.replaceChildren();
 d.peers.forEach(p=>{(hist[p.pub]=hist[p.pub]||Array(30).fill(0)).push(p.down+p.up);hist[p.pub]=hist[p.pub].slice(-30);
  const tr=el('tr');const st={online:['● en ligne','on'],offline:['○ absent','off'],paused:['pause','pause'],expired:['expiré','exp']}[p.state];
  const a=el('td');a.append(spark(hist[p.pub],'#1ec8e8',120,22));const b=el('td');b.append(spark(p.week,'#367bf0',70,22));
  tr.append(el('td','',p.name),el('td',st[1],st[0]),el('td','',p.ip),el('td','',p.endpoint||'-'),el('td','down',rate(p.down)),
   el('td','up',rate(p.up)),a,b,el('td','',size(p.month)+(p.quota?' / '+p.quota+' Go':'')));rows.append(tr)});
}catch(e){document.getElementById('sub').textContent='connexion perdue… (le serveur web est-il toujours lancé ?)'}}
tick();setInterval(tick,2000);
</script></body></html>"""


def web_snapshot(previous: dict) -> dict:
    peers = parse_peers(read_conf()) if CONF.exists() else []
    handshakes, transfer = collect_stats()
    endpoints = collect_endpoints() if not DRY_RUN else {}
    meta = load_meta()
    state = load_state()
    now = time.time()
    elapsed = max(now - previous.get("t", now - 2), 0.5)
    dates = [datetime.fromordinal(datetime.now().date().toordinal() - i).strftime("%Y-%m-%d") for i in range(6, -1, -1)]
    month = datetime.now().strftime("%Y-%m")
    out, total_down, total_up, online = [], 0.0, 0.0, 0
    for p in peers:
        rx, tx = transfer.get(p["pubkey"], (0, 0))
        prx, ptx = previous.get("tr", {}).get(p["pubkey"], (rx, tx))
        up, down = max(rx - prx, 0) / elapsed, max(tx - ptx, 0) / elapsed
        total_down += down
        total_up += up
        ts = handshakes.get(p["pubkey"], 0)
        if not p["enabled"]:
            st = "expired" if p["expire"] and p["expire"] <= now else "paused"
        elif ts and now - ts < ONLINE_DELAY:
            st = "online"
            online += 1
        else:
            st = "offline"
        out.append({"name": p["name"], "pub": p["pubkey"][:8], "ip": p["ip"], "state": st,
                    "endpoint": endpoints.get(p["pubkey"], ""), "down": down, "up": up,
                    "week": [sum(state.get("daily", {}).get(d, {}).get(p["pubkey"], [0, 0])) for d in dates],
                    "month": month_usage(state, p["pubkey"], month), "quota": p["quota"]})
    previous["t"], previous["tr"] = now, transfer
    sysd = read_sys()
    used, total = sysd["mem"]
    dused, dtotal = sysd["disk"]
    f2b = run(["fail2ban-client", "status", "sshd"], mutating=False, check=False)
    banned = re.search(r"Currently banned:\s+(\d+)", f2b)
    return {
        "version": VERSION, "host": os.uname().nodename, "brand": meta.get("BRAND", ""),
        "endpoint": f"{meta.get('ENDPOINT')}:{meta.get('PORT')}",
        "active": run(["systemctl", "is-active", SERVICE], mutating=False, check=False) == "active",
        "peers": out, "online": online, "total_down": total_down, "total_up": total_up,
        "load": sysd["load"][0], "cpu_pct": sysd["load"][0] / sysd["cpus"] * 100,
        "mem_used": used // 1024, "mem_total": total // 1024, "mem_pct": used / total * 100 if total else 0,
        "disk_pct": dused / dtotal * 100 if dtotal else 0, "banned": int(banned.group(1)) if banned else 0,
    }


def make_web_handler(token: str):
    previous: dict = {}

    class Handler(http.server.BaseHTTPRequestHandler):
        server_version = "wg-wizard"
        sys_version = ""

        def log_message(self, *args):  # silencieux
            pass

        def _send(self, code: int, body: bytes, ctype: str) -> None:
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("X-Frame-Options", "DENY")
            self.send_header("Referrer-Policy", "no-referrer")
            self.send_header("Content-Security-Policy",
                             "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; "
                             "connect-src 'self'; img-src 'self'")
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self):
            host = (self.headers.get("Host") or "").rsplit(":", 1)[0].strip("[]").lower()
            if host not in ("localhost", "127.0.0.1", "::1"):
                self._send(403, b"interdit", "text/plain; charset=utf-8")
                return
            parts = self.path.split("?")[0].split("/")
            given = parts[1] if len(parts) > 1 else ""
            if not secrets.compare_digest(given.encode(), token.encode()):
                self._send(404, b"introuvable", "text/plain; charset=utf-8")
                return
            path = self.path.split("?")[0]
            if path == f"/{token}":
                self.send_response(301)
                self.send_header("Location", f"/{token}/")
                self.end_headers()
            elif path == f"/{token}/":
                self._send(200, WEB_PAGE.encode(), "text/html; charset=utf-8")
            elif path == f"/{token}/metrics":
                try:
                    self._send(200, metrics_text().encode(), "text/plain; version=0.0.4; charset=utf-8")
                except Exception:
                    self._send(500, b"", "text/plain")
            elif path == f"/{token}/api":
                try:
                    body = json.dumps(web_snapshot(previous)).encode()
                    self._send(200, body, "application/json")
                except Exception:
                    self._send(500, b"{}", "application/json")
            else:
                self._send(404, b"introuvable", "text/plain; charset=utf-8")

    return Handler


def cmd_web(port: int = 8088) -> None:
    require_root()
    meta = load_meta()
    token = secrets.token_urlsafe(18)
    user = os.environ.get("SUDO_USER") or "root"
    ssh_port = meta.get("SSH_PORT", "22")
    port_opt = f"-p {ssh_port} " if ssh_port != "22" else ""
    box("TABLEAU DE BORD WEB", [
        "Il écoute uniquement sur ce serveur (127.0.0.1) : invisible depuis Internet.",
        "",
        _c("1", "1. Sur ton PC, ouvre un terminal et tape :"),
        f"   ssh {port_opt}-L {port}:127.0.0.1:{port} {user}@{meta.get('ENDPOINT')}",
        _c("1", "2. Puis ouvre dans ton navigateur :"),
        f"   http://localhost:{port}/{token}/",
        "",
        _c("2", "Ctrl+C ici pour l'arrêter. Le lien change à chaque lancement."),
    ])
    if DRY_RUN:
        return
    try:
        server = http.server.ThreadingHTTPServer(("127.0.0.1", port), make_web_handler(token))
    except OSError as exc:
        raise WizardError(f"Port {port} indisponible : {exc}. Essaie : sudo wg-wizard web --port 8099")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print()
    finally:
        server.server_close()
        ok("Tableau de bord arrêté.")


# --------------------------------------------------------------------------
# Pro : journal d'audit, marque blanche, rapport, import CSV, export, métriques
# --------------------------------------------------------------------------


def audit_log(action: str, detail: str = "", admin: str | None = None) -> None:
    """Trace chaque action d'administration (qui, quoi, quand) dans un journal en ajout seul."""
    if DRY_RUN:
        return
    if admin is None:
        admin = os.environ.get("SUDO_USER") or "root"
    clean = lambda v: re.sub(r"[\x00-\x1f\x7f-\x9f]", "?", str(v))[:300]  # noqa: E731
    entry = {"ts": datetime.now().isoformat(timespec="seconds"), "admin": clean(admin),
             "action": clean(action), "detail": clean(detail)}
    try:
        AUDIT_LOG.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        fd = os.open(AUDIT_LOG, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
        with os.fdopen(fd, "a") as handle:
            handle.write(json.dumps(entry, ensure_ascii=False) + "\n")
    except OSError:
        pass


def read_audit_log() -> list[dict]:
    entries = []
    try:
        for line in AUDIT_LOG.read_text().splitlines():
            try:
                entries.append(json.loads(line))
            except ValueError:
                continue
    except OSError:
        pass
    return entries


def cmd_history(count: int = 30, as_json: bool = False) -> None:
    require_root()
    entries = read_audit_log()[-count:]
    if as_json:
        print(json.dumps(entries, ensure_ascii=False, indent=2))
        return
    step(f"Historique des actions ({len(entries)} dernière(s))")
    if not entries:
        info("Aucune action enregistrée pour l'instant.")
        return
    info(_c("1;94", f"{'DATE':<21}{'ADMIN':<12}{'ACTION':<20}DÉTAIL"))
    for e in entries:
        when = e.get("ts", "").replace("T", " ")
        color = "1;35" if e.get("admin") == "agent" else "1;37"
        info(f"{when:<21}" + _c(color, f"{e.get('admin', '?')[:11]:<12}") + f"{e.get('action', '')[:19]:<20}"
             + _c("2", str(e.get("detail", ""))[:60]))
    info(_c("2", f"\n  Journal complet : {AUDIT_LOG}"))


def get_brand() -> str:
    try:
        return load_meta().get("BRAND", "") if META_FILE.exists() else ""
    except (OSError, WizardError):
        return ""


def cmd_brand(name: str | None = None) -> None:
    """Marque blanche : ton nom (ou celui de ta société) sur le menu, le tableau de bord et les rapports."""
    require_root()
    meta = load_meta()
    raw = name if name is not None else ask("Nom affiché (société, prestataire) — vide pour retirer", meta.get("BRAND"))
    raw = raw.strip()
    if raw.lower() in ("", "off", "aucun"):
        meta.pop("BRAND", None)
        save_meta(meta)
        ok("Marque retirée.")
        audit_log("marque", "retirée")
        return
    if not re.fullmatch(r"[\w .&'@()+-]{1,40}", raw):
        raise WizardError("Nom invalide : 40 caractères maximum (lettres, chiffres, espaces, . & ' @ ( ) + -).")
    meta["BRAND"] = raw
    save_meta(meta)
    ok(f"Marque « {raw} » appliquée au menu, au tableau de bord web et aux rapports.")
    audit_log("marque", raw)


def peer_status_list() -> list[dict]:
    """État complet des appareils, pour les sorties machine (JSON, métriques)."""
    peers = parse_peers(read_conf())
    handshakes, transfer = collect_stats()
    state = load_state()
    month = datetime.now().strftime("%Y-%m")
    now = int(time.time())
    out = []
    for p in peers:
        ts = handshakes.get(p["pubkey"], 0)
        rx, tx = transfer.get(p["pubkey"], (0, 0))
        if not p["enabled"]:
            st = "expired" if p["expire"] and p["expire"] <= now else "paused"
        else:
            st = "online" if ts and now - ts < ONLINE_DELAY else "offline"
        out.append({"name": p["name"], "ip": p["ip"], "public_key": p["pubkey"], "state": st,
                    "enabled": p["enabled"], "last_handshake": ts or None, "rx_bytes": rx, "tx_bytes": tx,
                    "month_bytes": month_usage(state, p["pubkey"], month), "quota_gb": p["quota"],
                    "expire": p["expire"]})
    return out


def metrics_text() -> str:
    """Métriques au format Prometheus / OpenMetrics."""
    def esc(v: str) -> str:
        return v.replace("\\", "\\\\").replace('"', '\\"')
    peers = peer_status_list()
    active = run(["systemctl", "is-active", SERVICE], mutating=False, check=False) == "active"
    f2b = run(["fail2ban-client", "status", "sshd"], mutating=False, check=False)
    banned = re.search(r"Currently banned:\s+(\d+)", f2b)
    lines = [
        "# HELP wgwizard_up Service WireGuard actif (1) ou non (0).", "# TYPE wgwizard_up gauge",
        f"wgwizard_up {int(active)}",
        "# HELP wgwizard_peers Nombre d'appareils par état.", "# TYPE wgwizard_peers gauge",
    ]
    for st in ("online", "offline", "paused", "expired"):
        lines.append(f'wgwizard_peers{{state="{st}"}} {sum(1 for p in peers if p["state"] == st)}')
    lines += ["# HELP wgwizard_fail2ban_banned IP bannies par Fail2ban (SSH).", "# TYPE wgwizard_fail2ban_banned gauge",
              f"wgwizard_fail2ban_banned {int(banned.group(1)) if banned else 0}"]
    for metric, key, kind, helptext in (
            ("wgwizard_peer_receive_bytes_total", "rx_bytes", "counter", "Octets reçus de l'appareil."),
            ("wgwizard_peer_transmit_bytes_total", "tx_bytes", "counter", "Octets envoyés à l'appareil."),
            ("wgwizard_peer_month_bytes", "month_bytes", "gauge", "Consommation du mois en cours."),
            ("wgwizard_peer_last_handshake_seconds", "last_handshake", "gauge", "Dernière poignée de main (epoch)."),
            ("wgwizard_peer_enabled", "enabled", "gauge", "Appareil autorisé (1) ou en pause (0).")):
        lines += [f"# HELP {metric} {helptext}", f"# TYPE {metric} {kind}"]
        for p in peers:
            lines.append(f'{metric}{{name="{esc(p["name"])}",ip="{p["ip"]}"}} {int(p[key] or 0)}')
    return "\n".join(lines) + "\n"


def cmd_metrics() -> None:
    require_root()
    print(metrics_text(), end="")


def cmd_import_csv(path: str | None = None) -> None:
    """Crée des appareils en masse depuis un CSV : nom[,quota_go][,durée]."""
    require_root()
    path = path or ask("Chemin du fichier CSV (colonnes : nom, quota en Go, durée)")
    try:
        text = Path(path).read_text(encoding="utf-8-sig")
    except OSError as exc:
        raise WizardError(f"Lecture impossible : {exc}")
    delimiter = ";" if text.count(";") > text.count(",") else ","
    taken = {p["name"] for p in parse_peers(read_conf())}
    rows = []
    for n, row in enumerate(csv.reader(text.splitlines(), delimiter=delimiter), 1):
        row = [c.strip() for c in row]
        if not row or not row[0] or row[0].startswith("#") or (n == 1 and row[0].lower() in ("nom", "name")):
            continue
        name = slugify(row[0])
        if not name or not NAME_RE.match(name):
            raise WizardError(f"Ligne {n} : nom invalide « {row[0]} ».")
        if name in taken:
            raise WizardError(f"Ligne {n} : « {name} » existe déjà.")
        quota = row[1] if len(row) > 1 and row[1] else None
        if quota is not None and not (quota.isdigit() and 0 <= int(quota) <= 100000):
            raise WizardError(f"Ligne {n} : quota invalide « {quota} » (nombre de Go).")
        expire = row[2] if len(row) > 2 and row[2] else None
        if expire:
            parse_duration(expire)
        taken.add(name)
        rows.append((name, int(quota) if quota and int(quota) else None, expire))
    if not rows:
        raise WizardError("Aucun appareil trouvé dans le fichier.")
    info(f"{len(rows)} appareil(s) à créer : " + ", ".join(r[0] for r in rows[:8]) + ("..." if len(rows) > 8 else ""))
    if interactive() and not confirm("Continuer ?"):
        info("Annulé.")
        return
    for name, quota, expire in rows:
        cmd_add([name], True, expire, with_qr=False)
        if quota:
            write_file(CONF, set_tag(read_conf(), name, "QUOTA", quota))
    if any(q for _, q, _ in rows):
        ensure_agent()
    ok(f"{len(rows)} appareil(s) créé(s).")
    audit_log("import CSV", f"{len(rows)} appareils depuis {Path(path).name}")
    info("Pour distribuer les profils : sudo wg-wizard export-profiles")


def cmd_export_profiles() -> None:
    """Archive de tous les profils (.conf + QR code PNG) pour les distribuer."""
    require_root()
    files = sorted(CLIENTS_DIR.glob("*.conf")) if CLIENTS_DIR.exists() else []
    if not files and not DRY_RUN:
        raise WizardError("Aucun profil à exporter.")
    stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
    archive = Path(f"/root/wg-wizard-profils-{stamp}.tar.gz")
    if DRY_RUN:
        print(_c("2", f"  [simulation] archive des profils vers {archive}"))
        return
    has_qr = bool(shutil.which("qrencode"))
    fd = os.open(archive, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "wb") as raw, tarfile.open(fileobj=raw, mode="w:gz") as tar:
        for f in files:
            tar.add(f, arcname=f"profils/{f.name}")
            if has_qr:
                png = subprocess.run(["qrencode", "-t", "PNG", "-s", "8", "-o", "-"], input=f.read_bytes(),
                                     capture_output=True).stdout
                if png:
                    item = tarfile.TarInfo(f"qr/{f.stem}.png")
                    item.size, item.mode = len(png), 0o600
                    tar.addfile(item, io.BytesIO(png))
    ok(f"{len(files)} profil(s) exporté(s) : {archive}" + ("" if has_qr else " (sans QR : qrencode absent)"))
    warn("L'archive contient des clés privées : transfère-la par scp, puis supprime-la (rm).")
    audit_log("export profils", f"{len(files)} profils")


# --------------------------------------------------------------------------
# Rapport mensuel (HTML autonome, imprimable en PDF)
# --------------------------------------------------------------------------


def _month_days(month: str) -> list[str]:
    year, mon = map(int, month.split("-"))
    day = datetime(year, mon, 1)
    today = datetime.now()
    days = []
    while day.month == mon and day.date() <= today.date():
        days.append(day.strftime("%Y-%m-%d"))
        day = datetime.fromordinal(day.toordinal() + 1)
    return days


def build_report(month: str) -> str:
    esc = html_lib.escape
    meta = load_meta()
    state = load_state()
    brand = meta.get("BRAND") or "wg-wizard"
    days = _month_days(month)
    up = sum(state.get("uptime", {}).get(d, [0, 0])[0] for d in days)
    total = sum(state.get("uptime", {}).get(d, [0, 0])[1] for d in days)
    uptime = f"{up / total * 100:.2f} %" if total else "n/d"
    peers = peer_status_list()
    daily = state.get("daily", {})
    per_day = [sum(sum(v) for v in daily.get(d, {}).values()) for d in days]
    month_total = sum(per_day)
    score, checks = compute_audit()
    grade = audit_grade(score)
    incidents = [i for i in state.get("incidents", []) if str(i.get("ts", "")).startswith(month)]
    actions = sorted((e for e in read_audit_log() if str(e.get("ts", "")).startswith(month)),
                     key=lambda e: str(e.get("ts", "")))
    labels = {"online": "en ligne", "offline": "hors ligne", "paused": "en pause", "expired": "expiré"}
    noms_mois = ["janvier", "février", "mars", "avril", "mai", "juin", "juillet", "août", "septembre",
                 "octobre", "novembre", "décembre"]
    year, mon = month.split("-")
    title = f"Rapport VPN · {noms_mois[int(mon) - 1]} {year}"

    peak = max(per_day) if per_day and max(per_day) else 1
    width = 920
    slot = width / max(len(days), 1)
    bars = "".join(
        f'<rect x="{i * slot + slot * 0.15:.1f}" y="{150 - v / peak * 140:.1f}" width="{slot * 0.7:.1f}" '
        f'height="{max(v / peak * 140, 1):.1f}" rx="2"><title>{esc(d)} : {esc(human_bytes(v))}</title></rect>'
        f'<text x="{i * slot + slot / 2:.1f}" y="166" text-anchor="middle">{int(d[-2:])}</text>'
        for i, (d, v) in enumerate(zip(days, per_day)))
    rows = "".join(
        f"<tr><td>{esc(p['name'])}</td><td><span class='st {p['state']}'>{labels[p['state']]}</span></td>"
        f"<td>{esc(p['ip'])}</td><td>{esc(human_bytes(p['month_bytes']))}</td>"
        f"<td>{esc(str(p['quota_gb']) + ' Go') if p['quota_gb'] else 'illimité'}</td>"
        f"<td>{esc(datetime.fromtimestamp(p['last_handshake']).strftime('%d/%m %H:%M')) if p['last_handshake'] else 'jamais'}</td></tr>"
        for p in peers) or "<tr><td colspan=6>Aucun appareil</td></tr>"
    check_rows = "".join(
        f"<tr><td class='{'ok' if c[1] else 'ko'}'>{'✔' if c[1] else '✘'}</td><td>{esc(c[2] if c[1] else c[3])}</td>"
        f"<td class='pts'>{c[0] if c[1] else 0}/{c[0]}</td></tr>" for c in checks)
    advice = "".join(f"<li>{esc(c[5])}</li>" for c in checks if not c[1])
    inc_rows = "".join(f"<tr><td>{esc(str(i.get('ts', '')).replace('T', ' '))}</td><td>{esc(str(i.get('detail', '')))}</td></tr>"
                       for i in incidents[-20:]) or "<tr><td colspan=2>Aucun incident ce mois-ci 🎉</td></tr>"
    act_rows = "".join(f"<tr><td>{esc(str(e.get('ts', '')).replace('T', ' '))}</td><td>{esc(str(e.get('admin', '')))}</td>"
                       f"<td>{esc(str(e.get('action', '')))}</td><td>{esc(str(e.get('detail', '')))}</td></tr>"
                       for e in actions[-30:]) or "<tr><td colspan=4>Aucune action ce mois-ci</td></tr>"
    online = sum(1 for p in peers if p["state"] == "online")
    return f"""<!doctype html><html lang="fr"><head><meta charset="utf-8"><title>{esc(title)} · {esc(brand)}</title>
<style>
body{{font:14px/1.5 -apple-system,'Segoe UI',Roboto,sans-serif;color:#1b2333;margin:0;background:#f4f6fb}}
.page{{max-width:980px;margin:0 auto;background:#fff;padding:40px 48px}}
header{{display:flex;justify-content:space-between;align-items:flex-end;border-bottom:3px solid #367bf0;padding-bottom:14px}}
h1{{margin:0;font-size:26px}}.brand{{font-weight:700;color:#367bf0;letter-spacing:1px}}.muted{{color:#6b7790}}
h2{{font-size:17px;margin:30px 0 10px;color:#22304a}}
.cards{{display:grid;grid-template-columns:repeat(5,1fr);gap:12px;margin-top:22px}}
.card{{border:1px solid #e3e8f2;border-radius:10px;padding:12px 14px}}.k{{font-size:11px;text-transform:uppercase;color:#6b7790;letter-spacing:.6px}}
.v{{font-size:21px;font-weight:700;margin-top:4px}}
table{{width:100%;border-collapse:collapse}}th{{text-align:left;font-size:12px;color:#6b7790;border-bottom:2px solid #e3e8f2;padding:7px 8px}}
td{{padding:7px 8px;border-bottom:1px solid #eef1f7}}.st{{padding:2px 8px;border-radius:10px;font-size:12px}}
.online{{background:#dcfce7;color:#166534}}.offline{{background:#eef1f7;color:#4b5563}}.paused{{background:#fef9c3;color:#854d0e}}.expired{{background:#fee2e2;color:#991b1b}}
.ok{{color:#16a34a;font-weight:700}}.ko{{color:#dc2626;font-weight:700}}.pts{{text-align:right;color:#6b7790}}
svg rect{{fill:#367bf0}}svg text{{font-size:9px;fill:#6b7790}}
.grade{{display:inline-block;font-size:30px;font-weight:800;color:#fff;background:#367bf0;border-radius:10px;padding:2px 14px;margin-right:12px}}
footer{{margin-top:36px;color:#9aa3b5;font-size:12px;border-top:1px solid #eef1f7;padding-top:10px}}
@media print{{body{{background:#fff}}.page{{padding:0}}h2{{break-after:avoid}}table{{break-inside:auto}}tr{{break-inside:avoid}}}}
</style></head><body><div class="page">
<header><div><div class="brand">{esc(brand.upper())}</div><h1>{esc(title)}</h1>
<div class="muted">Serveur {esc(os.uname().nodename)} · {esc(str(meta.get('ENDPOINT')))}:{esc(str(meta.get('PORT')))}/udp</div></div>
<div class="muted">Généré le {datetime.now():%d/%m/%Y à %H:%M}</div></header>
<div class="cards">
<div class="card"><div class="k">Disponibilité</div><div class="v">{esc(uptime)}</div></div>
<div class="card"><div class="k">Appareils</div><div class="v">{len(peers)}</div><div class="muted">{online} en ligne</div></div>
<div class="card"><div class="k">Données du mois</div><div class="v">{esc(human_bytes(month_total))}</div></div>
<div class="card"><div class="k">Sécurité</div><div class="v">{score}/100</div><div class="muted">note {grade[0]} · {esc(grade[1])}</div></div>
<div class="card"><div class="k">Incidents</div><div class="v">{len(incidents)}</div></div>
</div>
<h2>Trafic quotidien</h2>
<svg viewBox="0 0 {width} 170" style="width:100%;height:auto">{bars}</svg>
<h2>Appareils</h2>
<table><thead><tr><th>Appareil</th><th>État</th><th>IP VPN</th><th>Ce mois</th><th>Quota</th><th>Dernière connexion</th></tr></thead><tbody>{rows}</tbody></table>
<h2>Audit de sécurité</h2>
<p><span class="grade">{grade[0]}</span><b>{score}/100</b> · {esc(grade[1])}</p>
<table><tbody>{check_rows}</tbody></table>
{'<h2>Recommandations</h2><ol>' + advice + '</ol>' if advice else ''}
<h2>Incidents</h2>
<table><thead><tr><th>Date</th><th>Détail</th></tr></thead><tbody>{inc_rows}</tbody></table>
<h2>Journal des actions d'administration</h2>
<table><thead><tr><th>Date</th><th>Admin</th><th>Action</th><th>Détail</th></tr></thead><tbody>{act_rows}</tbody></table>
<footer>Rapport généré automatiquement par wg-wizard {VERSION}{' pour ' + esc(brand) if meta.get('BRAND') else ''}.
Disponibilité mesurée chaque minute par l'agent de surveillance. Pour un PDF : Fichier &gt; Imprimer &gt; Enregistrer en PDF.</footer>
</div></body></html>"""


def cmd_report(month: str | None = None) -> None:
    require_root()
    month = month or datetime.now().strftime("%Y-%m")
    if not re.fullmatch(r"20\d\d-(0[1-9]|1[0-2])", month):
        raise WizardError("Mois invalide : format AAAA-MM (ex. 2026-12).")
    step(f"Rapport du mois {month}")
    content = build_report(month)
    target = Path(f"/root/wg-wizard-rapport-{month}.html")
    write_file(target, content)
    ok(f"Rapport prêt : {target}")
    meta = load_meta()
    info(f"Récupère-le depuis ton PC : scp root@{meta.get('ENDPOINT')}:{target} .")
    info(_c("2", "Ouvre-le dans un navigateur ; Fichier > Imprimer > PDF pour l'envoyer à un client."))
    audit_log("rapport", month)


# --------------------------------------------------------------------------
# Menu et point d'entrée
# --------------------------------------------------------------------------


def run_action(action) -> None:
    try:
        action()
    except WizardError as exc:
        ko(str(exc))
    except KeyboardInterrupt:
        print("\n  Annulé.")
    pause()


def menu_sections() -> list[tuple[str, list[tuple[str, callable]]]]:
    install = ("DÉMARRAGE", [
        ("Installer le VPN (≈ 2 min, automatique)", cmd_install),
        ("Tester le débit du serveur", cmd_speedtest),
        ("Audit de sécurité du serveur", cmd_audit),
    ])
    if not is_installed() and not DRY_RUN:
        return [install]
    sections = [
        ("APPAREILS", [
            ("Ajouter un appareil", cmd_add),
            ("Envoyer (QR / fichier / texte)", cmd_share),
            ("Radar en direct", cmd_top),
            ("Liste détaillée", cmd_list),
            ("Pause / réactiver", cmd_toggle),
            ("Renommer", cmd_rename),
            ("Supprimer", cmd_remove),
        ]),
        ("SUPERVISION", [
            ("Tableau de bord web", cmd_web),
            ("Statistiques de consommation", cmd_stats),
            ("Alertes téléphone / Discord", cmd_notify),
            ("Quota mensuel par appareil", cmd_quota),
        ]),
        ("PRO", [
            ("Rapport mensuel (HTML / PDF)", cmd_report),
            ("Journal d'audit des actions", cmd_history),
            ("Import d'appareils (CSV)", cmd_import_csv),
            ("Export de tous les profils", cmd_export_profiles),
            ("Marque blanche", cmd_brand),
            ("Métriques Prometheus", cmd_metrics),
        ]),
        ("SÉCURITÉ", [
            ("Audit de sécurité /100", cmd_audit),
            ("Bouclier : attaques SSH", cmd_shield),
            ("Protection renforcée", cmd_harden),
            ("Débloquer une IP", cmd_unban),
            ("Isolation entre appareils", cmd_isolate),
        ]),
        ("SYSTÈME", [
            ("Diagnostic et réparation", cmd_doctor),
            ("Test de débit", cmd_speedtest),
            ("Journal du VPN", cmd_logs),
            ("Sauvegarder", cmd_backup),
            ("Restaurer une sauvegarde", cmd_restore),
            ("Changer l'adresse publique", cmd_endpoint),
            ("Optimiser la MTU", cmd_mtu),
            ("Exporter pour migrer", cmd_export),
            ("Mettre à jour wg-wizard", cmd_update),
            ("Désinstaller", cmd_uninstall),
        ]),
    ]
    return ([("SIMULATION", install[1][:1])] if DRY_RUN else []) + sections


def print_menu(sections) -> list:
    actions = []
    two_cols = term_width() >= 92
    for title, items in sections:
        print("\n  " + _c("1;94", "─[ ") + _c("1;37", title) + _c("1;94", " ]" + "─" * (40 - len(title))))
        cells = []
        for label, action in items:
            actions.append(action)
            cells.append(_c("1;94", "[") + _c("1;31", f"{len(actions):>2}") + _c("1;94", "] ") + label)
        if two_cols:
            for i in range(0, len(cells), 2):
                print("  " + vpad(cells[i], 44) + (cells[i + 1] if i + 1 < len(cells) else ""))
        else:
            for cell in cells:
                print("  " + cell)
    print("\n  " + _c("1;94", "[") + _c("1;31", " 0") + _c("1;94", "] ") + "Quitter")
    return actions


def interactive_menu() -> None:
    boot_sequence()
    first = True
    while True:
        if interactive() and _COLOR and not first:
            print("\033[2J\033[H", end="")
        first = False
        print_banner()
        if DRY_RUN:
            warn("Mode simulation : rien ne sera modifié.")
        try:
            box("SERVEUR", server_panel())
        except WizardError as exc:
            warn(str(exc))
        actions = print_menu(menu_sections())
        choice = kali_prompt()
        if choice == "":
            if not interactive():
                return
            if not is_installed() and not DRY_RUN:
                choice = "1"
            else:
                continue
        if choice.lower() in ("0", "q", "quit", "exit"):
            print(_c("2", "  À plus. Ton tunnel continue de tourner."))
            return
        if choice.isdigit() and 1 <= int(choice) <= len(actions):
            run_action(actions[int(choice) - 1])
        else:
            warn("Choix invalide.")
            pause()


def main() -> int:
    global DRY_RUN, NO_ANIM
    parser = argparse.ArgumentParser(
        prog="wg-wizard",
        description="Ton VPN WireGuard en une commande. Sans argument : menu guidé.")
    parser.add_argument("--dry-run", action="store_true", help="simuler sans rien modifier")
    parser.add_argument("--no-anim", action="store_true", help="pas d'animation au démarrage")
    parser.add_argument("--version", action="version", version=f"wg-wizard {VERSION}")
    sub = parser.add_subparsers(dest="command", metavar="COMMANDE")

    p = sub.add_parser("install", help="installer le VPN")
    p.add_argument("--auto", action="store_true", help="aucune question, tout par défaut")
    p.add_argument("--endpoint", help="IPv4 publique ou nom de domaine du serveur")
    p.add_argument("--port", type=int, help=f"port UDP (défaut : {DEFAULT_PORT})")
    p.add_argument("--dns", help=f"DNS des appareils (défaut : {DEFAULT_DNS})")
    p.add_argument("--import-wg-easy", metavar="WG0_JSON", help="reprendre les appareils d'un wg-easy")
    p.add_argument("--no-security", action="store_true", help="ne pas installer Fail2ban ni les mises à jour auto")
    p.add_argument("--from-backup", metavar="ARCHIVE", help="reprendre un VPN exporté avec « export »")

    p = sub.add_parser("add", help="ajouter un ou plusieurs appareils")
    p.add_argument("names", nargs="*", metavar="NOM")
    p.add_argument("--split", action="store_true", help="accès au réseau VPN uniquement")
    p.add_argument("--full", action="store_true", help="tout le trafic par le VPN (défaut)")
    p.add_argument("--expire", metavar="DURÉE", help="accès temporaire : 30m, 2h, 3j, 2sem")

    for cmd, helptext in (("share", "envoyer un profil"), ("qr", "afficher le QR code"),
                          ("pause", "mettre en pause"), ("resume", "réactiver"),
                          ("toggle", "basculer pause / actif"), ("remove", "supprimer un appareil")):
        p = sub.add_parser(cmd, help=helptext)
        p.add_argument("name", nargs="?", metavar="NOM")
        if cmd == "share":
            p.add_argument("--qr", dest="how", action="store_const", const="qr")
            p.add_argument("--text", dest="how", action="store_const", const="text")
            p.add_argument("--file", dest="how", action="store_const", const="file")

    p = sub.add_parser("rename", help="renommer un appareil")
    p.add_argument("old", nargs="?", metavar="NOM")
    p.add_argument("new", nargs="?", metavar="NOUVEAU")
    p = sub.add_parser("endpoint", help="changer l'adresse publique des profils")
    p.add_argument("address", nargs="?", metavar="ADRESSE")
    p = sub.add_parser("stats", help="consommation jour par jour")
    p.add_argument("--days", type=int, default=7, choices=range(1, 91), metavar="N", help="période (1-90 jours)")
    p = sub.add_parser("quota", help="quota mensuel d'un appareil (Go)")
    p.add_argument("name", nargs="?", metavar="NOM")
    p.add_argument("value", nargs="?", metavar="GO", help="ex. 50, ou 0 pour illimité")
    p = sub.add_parser("notify", help="alertes ntfy / Discord")
    p.add_argument("action", nargs="?", choices=["ntfy", "discord", "events", "test", "off"])
    p.add_argument("value", nargs="?", metavar="VALEUR", help="sujet ntfy ou URL du webhook Discord")
    p = sub.add_parser("isolate", help="isoler les appareils entre eux")
    p.add_argument("mode", nargs="?", choices=["on", "off"])
    p = sub.add_parser("web", help="tableau de bord web (via tunnel SSH)")
    p.add_argument("--port", type=int, default=8088)
    p = sub.add_parser("unban", help="débloquer une IP bannie par Fail2ban")
    p.add_argument("ip", nargs="?", metavar="IP")
    p = sub.add_parser("list", help="voir les appareils")
    p.add_argument("--live", action="store_true", help="radar en direct")
    p.add_argument("--json", action="store_true", help="sortie JSON (scripts, supervision)")
    p = sub.add_parser("report", help="rapport mensuel HTML")
    p.add_argument("--month", metavar="AAAA-MM")
    p = sub.add_parser("history", help="journal d'audit des actions")
    p.add_argument("-n", type=int, default=30, metavar="N")
    p.add_argument("--json", action="store_true")
    p = sub.add_parser("brand", help="marque blanche")
    p.add_argument("name", nargs="?", metavar="NOM")
    p = sub.add_parser("import-csv", help="créer des appareils depuis un CSV")
    p.add_argument("path", nargs="?", metavar="FICHIER")
    p = sub.add_parser("doctor", help="diagnostic")
    p.add_argument("--fix", action="store_true", default=None, help="réparer automatiquement")
    for cmd, helptext in (("top", "radar en direct"), ("audit", "audit de sécurité /100"),
                          ("shield", "attaques SSH et IP bloquées"), ("speedtest", "débit du serveur"),
                          ("logs", "journal du VPN"), ("info", "fiche du serveur"),
                          ("harden", "protection renforcée"), ("backup", "sauvegarder"),
                          ("restore", "restaurer"), ("update", "mettre à jour"),
                          ("uninstall", "désinstaller"), ("export", "archive pour migrer"),
                          ("mtu", "taille de paquet idéale"), ("export-profiles", "archive de tous les profils"),
                          ("metrics", "métriques Prometheus"), ("agent", "usage interne (minuterie)"),
                          ("expire-check", "usage interne")):
        sub.add_parser(cmd, help=helptext)

    args = parser.parse_args()
    DRY_RUN = args.dry_run
    if not DRY_RUN:
        # Défense en profondeur : commandes système uniquement depuis les dossiers système,
        # et tout fichier créé est privé par défaut (les droits voulus sont ensuite posés explicitement).
        os.environ["PATH"] = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
        os.umask(0o077)
    NO_ANIM = NO_ANIM or args.no_anim

    actions = {
        "install": lambda: cmd_install(
            auto=args.auto, endpoint=args.endpoint, port=args.port, dns=args.dns,
            import_path=args.import_wg_easy, security=False if args.no_security else None,
            from_backup=args.from_backup),
        "add": lambda: cmd_add(args.names, False if args.split else (True if args.full else None),
                               args.expire),
        "share": lambda: cmd_share(args.name, args.how),
        "qr": lambda: cmd_share(args.name, "qr"),
        "pause": lambda: cmd_pause(args.name),
        "resume": lambda: cmd_resume(args.name),
        "toggle": lambda: cmd_toggle(args.name),
        "remove": lambda: cmd_remove(args.name),
        "rename": lambda: cmd_rename(args.old, args.new),
        "endpoint": lambda: cmd_endpoint(args.address),
        "unban": lambda: cmd_unban(args.ip),
        "list": lambda: cmd_list(args.live, args.json),
        "report": lambda: cmd_report(args.month), "history": lambda: cmd_history(args.n, args.json),
        "brand": lambda: cmd_brand(args.name), "import-csv": lambda: cmd_import_csv(args.path),
        "export-profiles": cmd_export_profiles, "metrics": cmd_metrics,
        "doctor": lambda: cmd_doctor(args.fix),
        "top": cmd_top, "audit": cmd_audit, "shield": cmd_shield, "speedtest": cmd_speedtest,
        "logs": cmd_logs, "info": cmd_info, "expire-check": cmd_expire_check,
        "stats": lambda: cmd_stats(args.days), "quota": lambda: cmd_quota(args.name, args.value),
        "notify": lambda: cmd_notify(args.action, args.value), "isolate": lambda: cmd_isolate(args.mode),
        "web": lambda: cmd_web(args.port), "export": cmd_export, "mtu": cmd_mtu, "agent": cmd_agent,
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
