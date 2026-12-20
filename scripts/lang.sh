#!/bin/bash
# lang.sh — language-specific SAST, dispatched by manifest/lockfile detection.
# Dedicated scanners run where they exist (gosec for Go, Bandit for Python);
# other detected languages are recorded in $OUT_DIR/lang.coverage.json with
# the scanner that covers them (semgrep via the `semgrep` step, deps via
# OSV-Scanner over lockfiles) so coverage is explicit, not silent. The
# coverage file is always written, so "no languages detected" is
# distinguishable from a scanner that ran and failed.
set -euo pipefail
. "$(dirname "$0")/common.sh"

# Run a command, echo only its last 3 lines of output, return its exit code.
run_tail3() {
  local out rc=0
  out="$( "$@" 2>&1 )" || rc=$?
  printf '%s\n' "$out" | tail -n 3
  return "$rc"
}

has() { find "$TARGET_REPO" -maxdepth 3 \( -name "$1" \) -print -quit | grep -q .; }
has_py() { find "$TARGET_REPO" -maxdepth 4 -name '*.py' -not -path '*/node_modules/*' \
  -not -path '*/.venv/*' -not -path '*/target/*' -print -quit | grep -q .; }

declare -A DETECTED=()
if has go.mod; then DETECTED[go]=gosec; fi
if has Cargo.toml; then DETECTED[rust]="semgrep+osv"; fi
if has requirements.txt || has pyproject.toml || has_py; then DETECTED[python]=bandit; fi
if has package.json; then DETECTED[javascript]="semgrep+osv"; fi
if has pom.xml || has build.gradle || has build.gradle.kts; then DETECTED[java]="semgrep+osv"; fi
if has Gemfile; then DETECTED[ruby]=semgrep; fi
if has composer.json; then DETECTED[php]=semgrep; fi
if has Package.swift; then DETECTED[swift]=semgrep; fi

GO=0; PY=0
if [ -n "${DETECTED[go]:-}" ]; then
  GO=1
  echo "--- gosec (Go) ---"
  rc=0
  run_tail3 podman run --rm --name leucothea-gosec \
    -v "$TARGET_REPO:/src:ro" -v "$OUT_DIR:/out:rw" \
    docker.io/securego/gosec:latest \
    -fmt=sarif -out=/out/gosec.sarif -no-fail -tests=false /src/... || rc=$?
  if [ "$rc" -ne 0 ]; then echo "gosec failed (exit $rc)" >&2; exit "$rc"; fi
  [ -s "$OUT_DIR/gosec.sarif" ] || { echo "gosec.sarif not produced" >&2; exit 1; }
else echo "(no Go detected, skipping gosec)"; fi
if [ -n "${DETECTED[python]:-}" ]; then
  PY=1
  echo "--- bandit (Python) ---"
  rc=0
  run_tail3 podman run --rm --name leucothea-bandit \
    -v "$TARGET_REPO:/src:ro" -v "$OUT_DIR:/out:rw" \
    docker.io/library/python:3-slim \
    sh -c "pip install -q bandit && python -m bandit -r /src -f json -o /out/bandit.json -q" || rc=$?
  if [ "$rc" -gt 1 ]; then echo "bandit failed (exit $rc)" >&2; exit "$rc"; fi
  [ -s "$OUT_DIR/bandit.json" ] || { echo "bandit.json not produced (bandit exit $rc)" >&2; exit 1; }
else echo "(no Python detected, skipping bandit)"; fi

# Coverage record: one entry per detected language (scanner that covers
# it), plus the legacy go/python booleans other tooling may read.
{
  printf '{'
  first=1
  for lang in "${!DETECTED[@]}"; do
    [ "$first" = 1 ] && first=0 || printf ', '
    printf '"%s": {"detected": true, "scanner": "%s"}' "$lang" "${DETECTED[$lang]}"
  done
  # Legacy boolean keys only when the language was not already recorded
  # as an object above (avoid duplicate JSON keys).
  if [ -z "${DETECTED[go]:-}" ]; then
    [ "$first" = 1 ] || printf ', '
    printf '"go": false'
  fi
  if [ -z "${DETECTED[python]:-}" ]; then
    [ "$first" = 1 ] || printf ', '
    printf '"python": false'
  fi
  printf '}\n'
} > "$OUT_DIR/lang.coverage.json"
