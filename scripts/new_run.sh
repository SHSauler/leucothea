#!/bin/bash
# new_run.sh — create reports/<name>/<run-id>/ + run metadata (repo path, git ref).
set -euo pipefail
HERE="$(dirname "${BASH_SOURCE[0]}")"
cd "$HERE/.." && ROOT="$PWD"
CFG="${SCAN_JOB_CONFIG:-$ROOT/config.env}"
if [ -f "$CFG" ]; then set -a; . "$CFG"; set +a; fi
: "${RUN_NAME:=target}"
: "${TARGET_REPO:?set TARGET_REPO first}"
REF="$(git -C "$TARGET_REPO" rev-parse HEAD 2>/dev/null || echo unknown)"
if [ "$REF" != "unknown" ] && [ "${ALLOW_DIRTY:-0}" != "1" ] \
  && [ -n "$(git -C "$TARGET_REPO" status --porcelain 2>/dev/null)" ]; then
  echo "dirty tree at $TARGET_REPO (set ALLOW_DIRTY=1 to override)" >&2; exit 1
fi
RID="$(date +%Y%m%d-%H%M%S)"
OUT="$ROOT/reports/$RUN_NAME/$RID"
mkdir -p "$OUT" && chmod 777 "$OUT"
printf '{"repo":"%s","ref":"%s","date":"%s"}\n' "$TARGET_REPO" "$REF" "$RID" > "$OUT/meta.json"
# Broker-owned per-job configs are not mutated; the caller sets OUT_DIR.
if [ -z "${SCAN_JOB_CONFIG:-}" ]; then
  if grep -q '^OUT_DIR=' "$ROOT/config.env" 2>/dev/null; then
    sed -i "s|^OUT_DIR=.*|OUT_DIR=$OUT|" "$ROOT/config.env"
  else
    echo "OUT_DIR=$OUT" >> "$ROOT/config.env"
  fi
fi
echo "OUT_DIR=$OUT ref=$REF"
