#!/usr/bin/env python3
"""
wg-wizard 3 : ton VPN WireGuard en une commande, sans rien connaître à Linux.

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
    wg-wizard doctor [--fix]             diagnostic et réparation automatique
    wg-wizard harden                     protection renforcée (Fail2ban, mises à jour auto)
    wg-wizard backup / restore           sauvegarder / restaurer
    wg-wizard update                     mettre à jour wg-wizard
    wg-wizard uninstall                  tout désinstaller proprement
    wg-wizard --dry-run COMMANDE         simulation : affiche tout sans rien modifier
"""

from __future__ import annotations

import argparse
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
import urllib.request
from collections import Counter, deque
from datetime import datetime
from pathlib import Path

VERSION = "3.0.0"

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
EXPIRE_UNIT = "wg-wizard-expire"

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
    print("  " + _c("2", f"v{VERSION} · by Crypthium · ") + _c("3;36", random.choice(TAGLINES)))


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
        exp = EXPIRE_RE.search(body)
        peers.append({
            "name": m.group("name"),
            "pubkey": pub.group(1) if pub else "",
            "ip": addr.group(1) if addr else "",
            "enabled": enabled,
            "expire": int(exp.group(1)) if exp else None,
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


def clear_expire(conf: str, name: str) -> str:
    def repl(m):
        lines = [line for line in m.group(1).splitlines()
                 if not re.match(rf"^({re.escape(OFF)})?# EXPIRE \d+$", line)]
        return f"# BEGIN client {name}\n" + "\n".join(lines) + f"\n# END client {name}\n\n"
    return _block_re(name).sub(repl, conf, count=1)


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


def cmd_add(names: list[str] | None = None, full_tunnel: bool | None = None,
            expire: str | None = None) -> None:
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
    warn("Les appareils gardent l'ancienne adresse : renvoie-leur le profil (menu « Envoyer »).")


# --------------------------------------------------------------------------
# Accès temporaires (minuterie systemd)
# --------------------------------------------------------------------------


def ensure_expire_timer() -> None:
    """Installe une minuterie systemd qui coupe les accès expirés toutes les 5 minutes."""
    service = SYSTEMD_DIR / f"{EXPIRE_UNIT}.service"
    timer = SYSTEMD_DIR / f"{EXPIRE_UNIT}.timer"
    if timer.exists() and not DRY_RUN:
        return
    install_self()
    write_file(service, (
        "[Unit]\nDescription=wg-wizard : coupe les accès VPN temporaires expirés\n\n"
        f"[Service]\nType=oneshot\nExecStart=/usr/bin/env python3 {INSTALL_PATH} expire-check\n"
    ), mode=0o644)
    write_file(timer, (
        "[Unit]\nDescription=wg-wizard : vérification des accès temporaires\n\n"
        "[Timer]\nOnBootSec=1min\nOnUnitActiveSec=5min\nAccuracySec=30s\n\n"
        "[Install]\nWantedBy=timers.target\n"
    ), mode=0o644)
    run(["systemctl", "daemon-reload"], check=False)
    run(["systemctl", "enable", "--now", f"{EXPIRE_UNIT}.timer"], check=False)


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


def cmd_audit() -> None:
    require_root()
    step("Audit de sécurité du serveur")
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
    score = 0
    advice = []
    for points, passed, good, bad, tip in checks:
        if passed:
            score += points
            ok(f"{good} " + _c("2", f"+{points}"))
        else:
            ko(f"{bad} " + _c("2", f"0/{points}"))
            advice.append(tip)
    grade = ("A", "Forteresse", "1;32") if score >= 90 else ("B", "Solide", "32") if score >= 75 \
        else ("C", "Correct", "33") if score >= 50 else ("D", "À renforcer", "31")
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


def cmd_speedtest() -> None:
    """Mesure le débit Internet du serveur (le maximum que le VPN peut offrir)."""
    step("Test de débit du serveur (via Cloudflare)")
    if DRY_RUN:
        print(_c("2", "  [simulation] téléchargement de 25 Mo et envoi de 10 Mo"))
        return
    base = "https://speed.cloudflare.com"
    try:
        pings = []
        for _ in range(4):
            start = time.time()
            with urllib.request.urlopen(f"{base}/__down?bytes=0", timeout=5) as resp:
                resp.read()
            pings.append((time.time() - start) * 1000)
        ok(f"Latence : {min(pings):.0f} ms")

        size, got = 25_000_000, 0
        start = time.time()
        with urllib.request.urlopen(f"{base}/__down?bytes={size}", timeout=30) as resp:
            while True:
                chunk = resp.read(262144)
                if not chunk:
                    break
                got += len(chunk)
                rate = got / max(time.time() - start, 0.001)
                sys.stdout.write(f"\r  [*] Téléchargement {bar(got / size * 100, 24)} {human_rate(rate):>12}")
                sys.stdout.flush()
        print()
        ok(f"Téléchargement : {human_rate(got / (time.time() - start))}")

        payload = os.urandom(10_000_000)
        start = time.time()
        req = urllib.request.Request(f"{base}/__up", data=payload, method="POST",
                                     headers={"Content-Type": "application/octet-stream"})
        with urllib.request.urlopen(req, timeout=60) as resp:
            resp.read()
        ok(f"Envoi          : {human_rate(len(payload) / (time.time() - start))}")
    except Exception as exc:
        raise WizardError(f"Test impossible : {exc}")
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
    run(["systemctl", "disable", "--now", f"{EXPIRE_UNIT}.timer"], check=False)
    for unit in (SYSTEMD_DIR / f"{EXPIRE_UNIT}.service", SYSTEMD_DIR / f"{EXPIRE_UNIT}.timer"):
        if unit.exists() or DRY_RUN:
            remove_path(unit)
    run(["systemctl", "daemon-reload"], check=False)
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
        ("SÉCURITÉ", [
            ("Audit de sécurité /100", cmd_audit),
            ("Bouclier : attaques SSH", cmd_shield),
            ("Protection renforcée", cmd_harden),
            ("Débloquer une IP", cmd_unban),
        ]),
        ("SYSTÈME", [
            ("Diagnostic et réparation", cmd_doctor),
            ("Test de débit", cmd_speedtest),
            ("Journal du VPN", cmd_logs),
            ("Sauvegarder", cmd_backup),
            ("Restaurer une sauvegarde", cmd_restore),
            ("Changer l'adresse publique", cmd_endpoint),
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
    p = sub.add_parser("unban", help="débloquer une IP bannie par Fail2ban")
    p.add_argument("ip", nargs="?", metavar="IP")
    p = sub.add_parser("list", help="voir les appareils")
    p.add_argument("--live", action="store_true", help="radar en direct")
    p = sub.add_parser("doctor", help="diagnostic")
    p.add_argument("--fix", action="store_true", default=None, help="réparer automatiquement")
    for cmd, helptext in (("top", "radar en direct"), ("audit", "audit de sécurité /100"),
                          ("shield", "attaques SSH et IP bloquées"), ("speedtest", "débit du serveur"),
                          ("logs", "journal du VPN"), ("info", "fiche du serveur"),
                          ("harden", "protection renforcée"), ("backup", "sauvegarder"),
                          ("restore", "restaurer"), ("update", "mettre à jour"),
                          ("uninstall", "désinstaller"), ("expire-check", "usage interne (minuterie)")):
        sub.add_parser(cmd, help=helptext)

    args = parser.parse_args()
    DRY_RUN = args.dry_run
    NO_ANIM = NO_ANIM or args.no_anim

    actions = {
        "install": lambda: cmd_install(
            auto=args.auto, endpoint=args.endpoint, port=args.port, dns=args.dns,
            import_path=args.import_wg_easy, security=False if args.no_security else None),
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
        "list": lambda: cmd_list(args.live),
        "doctor": lambda: cmd_doctor(args.fix),
        "top": cmd_top, "audit": cmd_audit, "shield": cmd_shield, "speedtest": cmd_speedtest,
        "logs": cmd_logs, "info": cmd_info, "expire-check": cmd_expire_check,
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
