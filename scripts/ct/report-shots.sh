#!/usr/bin/env bash
# Exécuté DANS le conteneur par `./x.sh report-shots` : rend les rapports de la session de démonstration
# pour les relire en images (P7.10, docs/specs/reports.md, « Relecture visuelle »).
#
#   .artifacts/reports/<synthese|technique>-<en|fr>.<html|pdf>   rapports de la démo (netsift report)
#   .artifacts/reports/stress-<en|fr>.<html|pdf>                 graphiques aux libellés longs et non latins
#   .artifacts/reports/png/<rapport>-<largeur>.png               HTML en 375, 768, 1280 et 1920 px (Playwright)
#   .artifacts/reports/png/<rapport>-print-<n>.png               HTML imprimé en A4 (Chromium), page par page
#   .artifacts/reports/png/<rapport>-pdf-<n>.png                 PDF page par page (pdftoppm, poppler-utils)
#   .artifacts/reports/png/<rapport>-pdf-gray-<n>.png            les mêmes en niveaux de gris (impression N&B)
#
# L'image n'a que les polices Liberation : la police par défaut de fontconfig (`sans-serif`, et
# `system-ui` de Chromium) y est Liberation Mono. Pour que le HTML se lise comme chez un lecteur, le
# Chromium de Playwright reçoit une configuration qui la remplace par Liberation Sans.
#
# Playwright vérifie aussi, pour chaque HTML et chaque largeur, l'absence de débordement horizontal de la
# page et de graphique plus large que sa figure (ui/tests/reports/).
set -euo pipefail
OUT=".artifacts/reports"
DATA_DIR=".artifacts/reports-data"
rm -rf "$OUT" "$DATA_DIR"
mkdir -p "$OUT/png" "$DATA_DIR"

echo ">> Compilation de la CLI (feature demo)…"
cargo build -q -p netsift-cli --features demo
NETSIFT_BIN="${CARGO_TARGET_DIR:-target}/debug/netsift"

echo ">> Session de démonstration…"
DEMO_LOG="$("$NETSIFT_BIN" demo-session --data-dir "$DATA_DIR" --force)"
SESSION="$(sed -n 's/^session \([^ ]*\) (Demo chunked capture).*/\1/p' <<<"$DEMO_LOG")"
[ -n "$SESSION" ] || { echo "Session de démonstration introuvable :" >&2; printf '%s\n' "$DEMO_LOG" >&2; exit 1; }

echo ">> Rapports (synthèse et technique, en et fr, HTML et PDF)…"
for kind in summary technical; do
  for lang in en fr; do
    for format in html pdf; do
      "$NETSIFT_BIN" report --data-dir "$DATA_DIR" --session "$SESSION" --kind "$kind" --lang "$lang" \
        --format "$format" -o "$OUT/$kind-$lang.$format"
    done
  done
done

echo ">> Graphiques aux libellés longs et non latins…"
NETSIFT_REPORT_RENDER_DIR="$PWD/$OUT" cargo nextest run -p netsift-report --no-fail-fast \
  -E 'test(stress_charts_render_in_both_formats)' >/dev/null

if [ ! -d ui/node_modules ]; then (cd ui && npm ci); fi
FONTS_CONF="$PWD/$DATA_DIR/fonts.conf"
cat >"$FONTS_CONF" <<'XML'
<?xml version="1.0"?>
<!DOCTYPE fontconfig SYSTEM "fonts.dtd">
<fontconfig>
  <include ignore_missing="yes">/etc/fonts/fonts.conf</include>
  <match target="pattern">
    <test name="family" qual="any" compare="eq"><string>sans-serif</string></test>
    <edit name="family" mode="prepend" binding="strong"><string>Liberation Sans</string></edit>
  </match>
  <match target="pattern">
    <test name="family" qual="any" compare="eq"><string>system-ui</string></test>
    <edit name="family" mode="prepend" binding="strong"><string>Liberation Sans</string></edit>
  </match>
  <match target="pattern">
    <test name="family" qual="any" compare="eq"><string>sans</string></test>
    <edit name="family" mode="prepend" binding="strong"><string>Liberation Sans</string></edit>
  </match>
</fontconfig>
XML
echo ">> HTML en images et impression A4 (Playwright)…"
(cd ui && FONTCONFIG_FILE="$FONTS_CONF" NETSIFT_REPORTS_DIR="$PWD/../$OUT" npx playwright test --project=reports)

if command -v pdftoppm >/dev/null 2>&1; then
  echo ">> PDF en images (pdftoppm)…"
  for pdf in "$OUT"/*.pdf "$OUT"/png/*-print.pdf; do
    [ -e "$pdf" ] || continue
    name="$(basename "$pdf" .pdf)"
    case "$name" in *-print) prefix="$OUT/png/$name" ;; *) prefix="$OUT/png/$name-pdf" ;; esac
    pdftoppm -r 90 -png "$pdf" "$prefix"
    case "$name" in *-print) ;; *) pdftoppm -r 90 -gray -png "$pdf" "$OUT/png/$name-pdf-gray" ;; esac
  done
  rm -f "$OUT"/png/*-print.pdf
else
  echo "!! pdftoppm absent (poppler-utils) : reconstruire l'image (./x.sh image) pour les PDF en images." >&2
fi
# Session kept for a quick rerun of `netsift report` (removed by the next run).
echo ">> Rendus dans $OUT"
