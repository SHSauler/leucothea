#!/bin/bash
# lang.sh — language-specific SAST, auto-detected. Best effort: skips absent languages.
set -u
. "$(dirname "$0")/common.sh"
if [ -n "$(find "$TARGET_REPO" -maxdepth 4 \( -name go.mod -o -name '*.go' \) | head -1)" ]; then
  echo "--- gosec (Go) ---"
  podman run --rm --name leucothea-gosec \
    -v "$TARGET_REPO:/src:ro" -v "$OUT_DIR:/out:rw" \
    docker.io/securego/gosec:latest \
    -fmt=sarif -out=/out/gosec.sarif -no-fail -tests=false /src/... 2>&1 | tail -n 3
else echo "(no Go detected, skipping gosec)"; fi
if [ -n "$(find "$TARGET_REPO" -maxdepth 4 -name '*.py' -not -path '*/node_modules/*' -not -path '*/.venv/*' -not -path '*/target/*' | head -1)" ]; then
  echo "--- bandit (Python) ---"
  podman run --rm --name leucothea-bandit \
    -v "$TARGET_REPO:/src:ro" -v "$OUT_DIR:/out:rw" \
    docker.io/python:3-slim \
    sh -c "pip install -q bandit && python -m bandit -r /src -f json -o /out/bandit.json -q" 2>&1 | tail -n 3
else echo "(no Python detected, skipping bandit)"; fi
