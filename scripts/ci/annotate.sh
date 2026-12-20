#!/usr/bin/env bash
# Reprend les erreurs d'un journal cargo (--message-format=short) dans une annotation GitHub :
# les annotations se lisent par l'API publique sans jeton, pas les journaux des jobs.
# Usage : scripts/ci/annotate.sh <journal>
set -euo pipefail

log="${1:?usage: annotate.sh <log>}"
# Lignes d'erreur (une par diagnostic en format court), sinon la fin du journal (script de build,
# édition de liens).
# Codes de couleur ANSI retirés (au cas où la couleur serait forcée).
plain="$(sed -E $'s/\x1b\\[[0-9;]*m//g' "$log")"
lines="$(grep -E '(^|: )error(\[|:)' <<<"$plain" | head -n 60 || true)"
if [[ -z "$lines" ]]; then
  lines="$(tail -n 60 <<<"$plain")"
fi
# Une seule annotation (au plus 10 par étape) : retours à la ligne encodés.
body="${lines//'%'/'%25'}"
body="${body//$'\r'/}"
body="${body//$'\n'/'%0A'}"
echo "::error title=cargo::${body}"
