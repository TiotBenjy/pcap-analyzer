#!/usr/bin/env bash
# Reprend les erreurs d'un journal cargo (--message-format=short) dans une annotation GitHub :
# les annotations se lisent par l'API publique sans jeton, pas les journaux des jobs.
# Usage : scripts/ci/annotate.sh <journal>
set -euo pipefail

log="${1:?usage: annotate.sh <log>}"
# Lignes d'erreur (une par diagnostic en format court), sinon la fin du journal (script de build,
# édition de liens).
lines="$(grep -E '(^|: )error(\[|:)' "$log" | head -n 60 || true)"
if [[ -z "$lines" ]]; then
  lines="$(tail -n 60 "$log")"
fi
# Une seule annotation (au plus 10 par étape) : retours à la ligne encodés.
body="${lines//'%'/'%25'}"
body="${body//$'\r'/}"
body="${body//$'\n'/'%0A'}"
echo "::error title=cargo::${body}"
