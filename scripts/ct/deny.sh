#!/usr/bin/env bash
# `cargo deny check` (advisories, bans, licenses, sources ; deny.toml), the same everywhere: run in
# the container by the gate (scripts/ct/check.sh) and by `./x.sh deny`, and on the runner by the CI
# job `deny`. Arguments are passed to `cargo deny check` (`./x.sh deny advisories`). Without
# arguments, the lockfiles outside the workspace are checked too: `fuzz/Cargo.lock` (advisories,
# yanked crates) and `ui/package-lock.json` (`npm audit`, high and critical), as Dependabot does.
#
# The cached crates.io index entries are refreshed first (`cargo update --dry-run`, which writes no
# lockfile): cargo-deny reads the yanked flags from that cache without revalidating it, and
# `cargo deny fetch index` does not refresh it either. Without this step, a crate yanked since the
# last refresh passes the local gate while the CI, which starts from an empty cache, fails
# (serde 1.0.229, 2026-12-10). The advisory database is fetched by `cargo deny check` itself.
#
# Offline, the gate fails with an explanation rather than passing on stale data: a green gate must
# mean that the CI job passes. NETSIFT_DENY_OFFLINE=1 checks against the local caches instead
# (advisory database and index as last fetched), with a warning: an explicit, visible choice.
set -euo pipefail

advisory_db_date() {
  local d dates=""
  for d in "${CARGO_HOME:-$HOME/.cargo}"/advisory-dbs/*/; do
    [ -d "$d/.git" ] || continue
    dates="$dates $(git -C "$d" log -1 --format=%cs 2>/dev/null || true)"
  done
  echo "${dates# }"
}

if [ "${NETSIFT_DENY_OFFLINE:-0}" = "1" ]; then
  db_date="$(advisory_db_date)"
  echo "ATTENTION : NETSIFT_DENY_OFFLINE=1, cargo deny hors ligne : base d'avis du ${db_date:-(date inconnue)}" \
    "et index local ; un avis publié ou une crate retirée depuis ne sont pas vus. Ce n'est pas la" \
    "vérification de la CI : relancer en ligne avant de fusionner." >&2
  exec cargo deny --offline check "$@"
fi

log="$(mktemp)"
trap 'rm -f "$log"' EXIT
if ! cargo update --dry-run --quiet 2>"$log"; then
  cat "$log" >&2
  echo "ERREUR : index crates.io injoignable (hors ligne ?) : impossible de voir les crates retirées." >&2
  echo "  Hors ligne, en connaissance de cause : NETSIFT_DENY_OFFLINE=1 (caches locaux, avertissement)." >&2
  exit 1
fi

if ! cargo deny check "$@"; then
  echo "ERREUR : cargo deny check a échoué, comme le ferait le job deny de la CI." >&2
  echo "  Avis ou crate retirée : mettre à jour (cargo update -p <crate>), sinon ignore justifié" >&2
  echo "  dans deny.toml ; licence : voir [licenses] de deny.toml. Base d'avis injoignable (hors" >&2
  echo "  ligne ?) : NETSIFT_DENY_OFFLINE=1 vérifie sur les caches locaux, avec un avertissement." >&2
  exit 1
fi

# Full check only (no argument): the lockfiles outside the workspace, which Dependabot reads too.
[ "$#" -eq 0 ] || exit 0

# fuzz/ has its own Cargo.lock (outside the workspace): advisories and yanked crates
# (serde 1.0.229 and serde_json advisories stayed there unseen, 2026-12-19).
if ! cargo deny --manifest-path fuzz/Cargo.toml check advisories; then
  echo "ERREUR : avis ou crate retirée dans fuzz/Cargo.lock : ./x.sh cargo update" \
    "--manifest-path fuzz/Cargo.toml -p <crate> --precise <version du Cargo.lock racine>." >&2
  exit 1
fi

# npm packages of ui/ (dev dependencies included: Vite runs the dev server), from the lockfile
# alone. High and critical advisories only (Vite GHSA-p4f5-76q4-ffq7, 2026-12-19).
if ! (cd ui && npm audit --package-lock-only --audit-level=high); then
  echo "ERREUR : avis npm de gravité haute ou critique dans ui/package-lock.json :" \
    "./x.sh npm i -D --save-exact <paquet>@<version corrigée>." >&2
  exit 1
fi
