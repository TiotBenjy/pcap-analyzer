#!/usr/bin/env bash
# Local gate, run in the container by `./x.sh check` and `./x.ps1 check` (one source for both):
# the checks of the CI (.github/workflows/ci.yml), stopping at the first error. Captures (`shots`)
# are not part of it, nor of the CI (docs/GIT_WORKFLOW.md).
#
# One command per line: under `set -e`, a failure in the middle of an `a && b` list does not stop
# the script (only the last command of the list counts), hence no `&&` between steps.
#
# Variables: NETSIFT_DENY_OFFLINE=1 (cargo deny on the local caches, scripts/ct/deny.sh),
#            NETSIFT_UI_TIMEOUT (limit of each UI step in seconds, default 600).
set -euo pipefail

# Every UI step is bounded: a Vitest run once hung under heavy load (wave 2.A, 2026-11-08) and kept
# the gate waiting forever. The suite takes about 10 s on an idle machine; the limit only catches a
# hang. `timeout` signals its whole process group (npm and the Vitest workers).
UI_TIMEOUT="${NETSIFT_UI_TIMEOUT:-600}"
ui_step() { # <label> <command...>, run in ui/
  local label="$1" rc=0
  shift
  (cd ui && timeout --kill-after=30 "$UI_TIMEOUT" "$@") || rc=$?
  if [ "$rc" -eq 124 ] || [ "$rc" -eq 137 ]; then
    echo "ERREUR : $label dépasse ${UI_TIMEOUT} s, arrêté (blocage probable : relancer ; une machine très" \
      "chargée peut demander NETSIFT_UI_TIMEOUT=<secondes>)." >&2
  fi
  return "$rc"
}

echo "== version =="
bash scripts/check-version.sh >/dev/null
bash scripts/tests/check-version.sh
bash scripts/tests/release.sh
bash scripts/tests/cache.sh
bash scripts/tests/geoip.sh
echo "== rustfmt =="
cargo fmt --all --check
echo "== clippy =="
cargo clippy --workspace --all-targets --all-features -- -D warnings
# Same checks as the CI job `deny`, blocking (advisories, yanked crates, licenses, bans, sources).
echo "== cargo-deny =="
bash scripts/ct/deny.sh
echo "== tests Rust =="
cargo nextest run --workspace
# fuzz/ is outside the workspace (nightly to fuzz): format, typing of every target and tests of its
# library on the stable toolchain, so that a change of the crates' APIs does not break it silently.
echo "== fuzz/ =="
cargo fmt --manifest-path fuzz/Cargo.toml --check
cargo check -q --locked --manifest-path fuzz/Cargo.toml --all-targets
cargo test -q --locked --manifest-path fuzz/Cargo.toml --lib
echo "== bindings TS =="
cargo test -q --workspace --lib export_bindings >/dev/null
# Worktree: its .git points outside the mount, no diff possible there.
if git rev-parse --git-dir >/dev/null 2>&1 && ! git diff --quiet -- ui/src/api/types; then
  echo "ATTENTION : bindings TS regeneres, a committer (ui/src/api/types)"
fi
if [ -d ui ] && [ -f ui/package.json ]; then
  echo "== UI : install =="
  ui_step "npm ci" bash -c 'npm ci || npm install'
  echo "== UI : typecheck/lint =="
  ui_step "eslint" npm run -s lint
  ui_step "tsc" npm run -s typecheck
  echo "== UI : tests unitaires =="
  ui_step "Vitest" npm run -s test -- --run
  echo "== licences tierces =="
  bash scripts/ct/licenses.sh --check
fi
echo "OK"
