#!/usr/bin/env bash
# Mesures de docs/PERFORMANCE.md, dans le conteneur : `./x.sh bench [all|gen|ingest|queries|append|ui]`.
#
#   gen      génère le jeu de chunks synthétiques (netsift-fixtures big) s'il manque
#   ingest   importe le jeu sur 4 cœurs (taskset, 2 shards = cœurs - 2), puis sur tous les cœurs
#   queries  chronomètre chaque endpoint de vue sur la session importée sur 4 cœurs
#   append   ajoute un petit chunk postérieur (même réseau, BENCH_APPEND_SIZE, défaut 20M) à une copie
#            de la session importée sur 4 cœurs et chronomètre l'ajout ; la copie est supprimée
#   ui       mesure l'affichage de l'Overview dans Chromium (Playwright) sur cette session
#   all      gen, ingest, queries puis ui (défaut)
#
# Variables : BENCH_SIZE (défaut 5G), BENCH_CHUNK (500M), BENCH_HOURS (168), BENCH_CPUS (0-3),
# BENCH_SHARDS (2), BENCH_REPEAT (9), BENCH_ONLY (filtre de queries), BENCH_FULL=0 (saute
# l'import sur tous les cœurs), BENCH_APPEND_SIZE (20M).
# Données : captures/bench/mix-<taille>/ (chunks), .artifacts/bench/ (sessions et rapports),
# ignorés par git. Un seul jeu est gardé : changer BENCH_SIZE remplace l'ancien.
set -euo pipefail

STEP="${1:-all}"
SIZE="${BENCH_SIZE:-5G}"
CHUNK="${BENCH_CHUNK:-500M}"
HOURS="${BENCH_HOURS:-168}"
CPUS="${BENCH_CPUS:-0-3}"
SHARDS="${BENCH_SHARDS:-2}"
REPEAT="${BENCH_REPEAT:-9}"
SRC="captures/bench/mix-$SIZE"
OUT=".artifacts/bench"
BIN="$CARGO_TARGET_DIR/release"

build() {
  echo ">> Build release (netsift-fixtures, netsift --features bench)"
  cargo build -q --release -p netsift-fixtures -p netsift-cli --features netsift-cli/bench
}

gen() {
  if [[ -f "$SRC/.complete" ]]; then
    echo ">> Jeu présent : $SRC"
    return
  fi
  # Un seul jeu à la fois (plusieurs Go chacun).
  rm -rf captures/bench/mix-*
  echo ">> Génération de $SIZE de trafic mixte sur ${HOURS} h dans $SRC"
  local t0=$SECONDS
  "$BIN/netsift-fixtures" big --out "$SRC" --size "$SIZE" --chunk "$CHUNK" --hours "$HOURS"
  touch "$SRC/.complete"
  echo ">> Généré en $((SECONDS - t0)) s"
}

ingest() {
  mkdir -p "$OUT"
  rm -rf "$OUT/data-4cpu" "$OUT/data-all"
  echo ">> Import sur les cœurs $CPUS, $SHARDS shards"
  taskset -c "$CPUS" "$BIN/netsift" bench ingest "$SRC" --out "$OUT/data-4cpu" --shards "$SHARDS" \
    | tee "$OUT/ingest-4cpu.md"
  if [[ "${BENCH_FULL:-1}" == 1 ]]; then
    echo ">> Import sur tous les cœurs ($(nproc))"
    "$BIN/netsift" bench ingest "$SRC" --out "$OUT/data-all" | tee "$OUT/ingest-all.md"
    rm -rf "$OUT/data-all"
  fi
}

queries() {
  [[ -d "$OUT/data-4cpu" ]] || { echo "bench: pas de session, lancer d'abord ./x.sh bench ingest" >&2; exit 1; }
  echo ">> Requêtes de vue ($REPEAT appels chronométrés chacune)"
  local only=()
  [[ -n "${BENCH_ONLY:-}" ]] && only=(--only "$BENCH_ONLY")
  "$BIN/netsift" bench queries --data-dir "$OUT/data-4cpu" --repeat "$REPEAT" "${only[@]}" \
    | tee "$OUT/queries.md"
}

append() {
  [[ -d "$OUT/data-4cpu" ]] || { echo "bench: pas de session, lancer d'abord ./x.sh bench ingest" >&2; exit 1; }
  local size="${BENCH_APPEND_SIZE:-20M}" later="captures/bench/append-${BENCH_APPEND_SIZE:-20M}"
  if [[ ! -f "$later/.complete" ]]; then
    rm -rf captures/bench/append-*
    echo ">> Génération de $size de trafic, une heure après la fin du jeu, dans $later"
    "$BIN/netsift-fixtures" big --out "$later" --size "$size" --chunk "$size" --hours 1 \
      --start-hours "$((HOURS + 1))" --prefix later
    touch "$later/.complete"
  fi
  # Une copie : l'ajout modifie la session (seule la copie est jetée).
  rm -rf "$OUT/data-append"
  cp -a "$OUT/data-4cpu" "$OUT/data-append"
  # shellcheck disable=SC2064 # valeur figée à la pose du piège
  trap "rm -rf '$OUT/data-append'" EXIT
  echo ">> Ajout de $size sur les cœurs $CPUS, $SHARDS shards"
  taskset -c "$CPUS" "$BIN/netsift" bench append "$later" --data-dir "$OUT/data-append" \
    --shards "$SHARDS" | tee "$OUT/append.md"
}

ui() {
  [[ -d "$OUT/data-4cpu" ]] || { echo "bench: pas de session, lancer d'abord ./x.sh bench ingest" >&2; exit 1; }
  local port="${NETSIFT_API_PORT:-7999}" token_file
  token_file="$(mktemp)"
  head -c 32 /dev/urandom | base64 | tr -d '/+=' > "$token_file"
  echo ">> Affichage de l'Overview (Chromium, API release sur le port $port)"
  "$BIN/netsift" serve --bind "127.0.0.1:$port" --token-file "$token_file" \
    --data-dir "$OUT/data-4cpu" --read-only &
  local api=$!
  # shellcheck disable=SC2064 # valeurs figées à la pose du piège
  trap "kill $api 2>/dev/null || true; rm -f '$token_file'" EXIT
  for _ in $(seq 1 60); do
    curl -fsS "http://127.0.0.1:$port/api/v1/health" >/dev/null 2>&1 && break
    sleep 0.5
  done
  (
    cd ui
    [[ -d node_modules ]] || npm ci
    npm run -s build
    NETSIFT_API_URL="http://127.0.0.1:$port" NETSIFT_API_TOKEN="$(cat "$token_file")" \
      npx playwright test --project=perf
  )
}

case "$STEP" in
  gen) build; gen ;;
  ingest) build; gen; ingest ;;
  queries) build; queries ;;
  append) build; append ;;
  ui) build; ui ;;
  all) build; gen; ingest; queries; ui ;;
  *) echo "bench: étape inconnue : $STEP (all, gen, ingest, queries, append, ui)" >&2; exit 2 ;;
esac
echo ">> Rapports dans $OUT/"
