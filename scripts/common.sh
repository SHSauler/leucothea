#!/bin/bash
# common.sh — validates TARGET_REPO, OUT_DIR; exports R/O mount flags.
set -u
HERE="$(dirname "${BASH_SOURCE[0]}")"
cd "$HERE/.." && ROOT="$PWD"
if [ -f "$ROOT/config.env" ]; then set -a; . "$ROOT/config.env"; set +a; fi
: "${TARGET_REPO:?set TARGET_REPO in config.env}"
: "${OUT_DIR:?run 'make new-run' first}"
[ -d "$TARGET_REPO" ] || { echo "not a dir: $TARGET_REPO" >&2; exit 1; }
mkdir -p "$OUT_DIR"
command -v podman >/dev/null || { echo "podman required" >&2; exit 1; }
echo "target: $TARGET_REPO  out: $OUT_DIR"
