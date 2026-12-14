#!/usr/bin/env bash
# Installe wg-wizard en une seule commande, puis lance l'assistant :
#
#   curl -fsSL https://raw.githubusercontent.com/Crypthium123/wg-wizard/main/install.sh | sudo bash
#
# Options transmises à l'assistant (exemple : installation sans aucune question) :
#   curl -fsSL https://raw.githubusercontent.com/Crypthium123/wg-wizard/main/install.sh | sudo bash -s -- install --auto
set -euo pipefail

URL="https://raw.githubusercontent.com/Crypthium123/wg-wizard/main/wg_wizard.py"
DEST="/usr/local/sbin/wg-wizard"

if [ "$(id -u)" -ne 0 ]; then
  echo "Relance avec sudo :  curl -fsSL https://raw.githubusercontent.com/Crypthium123/wg-wizard/main/install.sh | sudo bash"
  exit 1
fi
if ! command -v apt-get >/dev/null 2>&1; then
  echo "wg-wizard fonctionne uniquement sur Debian et Ubuntu."
  exit 1
fi
if ! command -v python3 >/dev/null 2>&1; then
  echo "Installation de Python 3..."
  apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq python3 >/dev/null
fi

tmp="$(mktemp)"
trap 'rm -f "$tmp"' EXIT
echo "Téléchargement de wg-wizard..."
curl -fsSL "$URL" -o "$tmp"
python3 -c 'import ast, sys; ast.parse(open(sys.argv[1]).read())' "$tmp" \
  || { echo "Fichier téléchargé invalide, installation annulée."; exit 1; }
install -m 755 "$tmp" "$DEST"
echo "wg-wizard installé. Pour le relancer plus tard : sudo wg-wizard"
echo

# Le script arrive par un tube (curl | bash) : on rebranche le clavier pour l'assistant.
if (exec < /dev/tty) 2>/dev/null; then
  exec "$DEST" "$@" < /dev/tty
else
  exec "$DEST" "$@"
fi
