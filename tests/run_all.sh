#!/usr/bin/env bash
# Lance toute la suite de tests (aucun droit root nécessaire, rien n'est modifié sur la machine).
set -euo pipefail
cd "$(dirname "$0")/.."
python3 -m pyflakes wg_wizard.py
bash -n install.sh
for t in tests/test_*.py; do
  echo "--> $t"
  python3 "$t" wg_wizard.py | tail -1
done
echo "Tous les tests sont passés."
