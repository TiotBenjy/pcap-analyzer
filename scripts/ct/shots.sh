#!/usr/bin/env bash
# Exécuté DANS le conteneur par `./x.sh shots [vue] [langue]` (hors CI depuis le 2026-12-06 : à lancer en local avant de pousser main).
# Démarre l'API en lecture seule, construit l'UI, la sert avec `vite preview` (dont le proxy
# ajoute le jeton), puis Playwright capture chaque vue en 375/768/1280/1920, clair et sombre,
# et applique les assertions anti-débordement et anti-chevauchement de docs/UI_GUIDELINES.md.
# Langue : `en`, `fr` ou `all` (défaut) ; les captures françaises (thème clair) vont dans
# `.artifacts/screens/fr/`, après un changement de langue à chaud depuis Paramètres.
# `./x.sh shots fr` (une langue seule) capture toutes les vues dans cette langue.
# Termine par le test de fumée desktop (WebKit + Chromium, globals de Tauri). `desktop` comme
# vue ne lance que ce test.
set -euo pipefail
VIEW="${1:-all}"
LANGS="${2:-all}"
# Une langue en premier argument, sans vue : toutes les vues dans cette langue.
if [ $# -eq 1 ] && { [ "$1" = "en" ] || [ "$1" = "fr" ]; }; then VIEW="all"; LANGS="$1"; fi
case "$LANGS" in en|fr|all) ;; *) echo "Langue inconnue : $LANGS (en, fr, all)" >&2; exit 2 ;; esac
API_PORT="${NETSIFT_API_PORT:-7988}"
DATA_DIR=".artifacts/shots-data"
OUT=".artifacts/screens"
mkdir -p "$OUT/fr" "$DATA_DIR"
# Nom de vue vérifié d'abord (quelques secondes), avant les builds de l'API et de l'UI (minutes).
# Une vue = un fichier de captures (tests/visual/views/<vue>.spec.ts, aides dans tests/visual/support/) ;
# une capture nommée est cherchée dans tous les fichiers : un nom qu'aucun ne déclare est refusé,
# avec la liste des noms connus. La liste charge tous les fichiers : un fichier qui ne compile pas
# la fait échouer (Playwright aussi échoue quand aucun test n'est sélectionné, d'où `all`), et son
# erreur est affichée telle quelle plutôt que prise pour une vue inconnue ; de même pour ce que
# Playwright affiche en plus des tests quand la vue manque à une liste réussie.
if [ ! -d ui/node_modules ]; then (cd ui && npm ci); fi
if [ "$VIEW" != "desktop" ] && [ "$VIEW" != "all" ]; then
  if ! LISTING="$(cd ui && SHOT_VIEW=all SHOT_LANG=en npx playwright test --list --project=chromium tests/visual/views/ 2>&1)"; then
    echo "Les fichiers de captures (ui/tests/visual/views/) n'ont pas pu être chargés :" >&2
    printf '%s\n' "$LISTING" >&2
    exit 1
  fi
  KNOWN="$(printf '%s\n' "$LISTING" | sed -n 's/.* \([a-z0-9-]*\) 375px light$/\1/p' | sort -u)"
  if [ -z "$KNOWN" ]; then
    echo "Aucune capture listée par Playwright ; sa sortie :" >&2
    printf '%s\n' "$LISTING" >&2
    exit 1
  fi
  if ! grep -qx -- "$VIEW" <<<"$KNOWN"; then
    OTHER="$(printf '%s\n' "$LISTING" | grep -v -e '›' -e '^Listing tests:' -e '^Total: ' -e '^[[:space:]]*$' || true)"
    if [ -n "$OTHER" ]; then
      echo "Sortie de Playwright (hors liste des tests) :" >&2
      printf '%s\n' "$OTHER" >&2
    fi
    echo "Vue inconnue : $VIEW ; connues : $(tr '\n' ' ' <<<"$KNOWN")" >&2
    exit 2
  fi
fi

# Seules les captures de la vue et des langues demandées sont effacées. Noms :
# `<vue>-<largeur>-<thème>.png` ; le motif exige la largeur juste après le nom de la vue, pour que
# `shots connections` n'efface pas `connections-flows-*` (ni `overview` `overview-export-*`).
PATTERN="$VIEW-[0-9]*.png"; [ "$VIEW" = "all" ] && PATTERN="*.png"
if [ "$VIEW" != "desktop" ]; then
  # shellcheck disable=SC2086 # $PATTERN is a glob, expanded on purpose
  if [ "$LANGS" != "fr" ]; then rm -f "$OUT"/$PATTERN; fi
  # shellcheck disable=SC2086
  if [ "$LANGS" != "en" ]; then rm -f "$OUT/fr"/$PATTERN; fi
fi

TOKEN_FILE="$(mktemp)"
head -c 32 /dev/urandom | base64 | tr -d '/+=' > "$TOKEN_FILE"
cleanup() { kill "${API_PID:-}" 2>/dev/null || true; rm -f "$TOKEN_FILE"; }
trap cleanup EXIT INT TERM

echo ">> Compilation de l'API (feature demo)…"
cargo build -q -p netsift-cli --features demo
NETSIFT_BIN="${CARGO_TARGET_DIR:-target}/debug/netsift"

# Données de démonstration : ~50 chunks dumpcap synthétiques (un fichier manquant, un trou
# temporel) et un fichier seul, importés en deux sessions `ready`, recréées à chaque run.
echo ">> Sessions de démonstration…"
"$NETSIFT_BIN" demo-session --data-dir "$DATA_DIR" --force

echo ">> API de prévisualisation (port $API_PORT, lecture seule)…"
"$NETSIFT_BIN" serve --bind "127.0.0.1:${API_PORT}" --token-file "$TOKEN_FILE" \
  --data-dir "$DATA_DIR" --read-only &
API_PID=$!
for _ in $(seq 1 30); do
  curl -fsS "http://127.0.0.1:${API_PORT}/api/v1/health" >/dev/null 2>&1 && break
  kill -0 "$API_PID" 2>/dev/null || { echo "L'API s'est arrêtée au démarrage." >&2; exit 1; }
  sleep 0.5
done
curl -fsS "http://127.0.0.1:${API_PORT}/api/v1/health" >/dev/null || { echo "API injoignable." >&2; exit 1; }

echo ">> Build de l'UI…"
cd ui
npm run -s build

export NETSIFT_API_URL="http://127.0.0.1:${API_PORT}"
NETSIFT_API_TOKEN="$(cat "$TOKEN_FILE")"
export NETSIFT_API_TOKEN

if [ "$VIEW" != "desktop" ]; then
  echo ">> Captures et vérifications visuelles (vue : $VIEW, langue : $LANGS)…"
  SHOT_VIEW="$VIEW" SHOT_LANG="$LANGS" npx playwright test --project=chromium tests/visual/views/
fi

# Test de fumée desktop (ui/tests/desktop) : WebKit et Chromium avec les globals de Tauri
# (Object.prototype gelé, faux pont IPC). Lancé quelle que soit la vue demandée, car il couvre les
# chemins propres au desktop (pont Tauri, dialogue natif, chunk des graphiques) ; seul avec
# `./x.sh shots desktop`.
# shellcheck source=scripts/ct/webkit.sh
source ../scripts/ct/webkit.sh
echo ">> Test de fumée desktop (WebKit, Chromium)…"
npx playwright test --project=desktop-webkit --project=desktop-chromium

echo ">> Captures dans $OUT"
