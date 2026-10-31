#!/bin/bash
# iac.sh — Checkov over Dockerfiles, K8s, compose, CI workflows (SARIF out).
set -u
. "$(dirname "$0")/common.sh"
podman run --rm --name leucothea-checkov \
  -v "$TARGET_REPO:/src:ro" -v "$OUT_DIR:/out:rw" \
  docker.io/bridgecrew/checkov:latest \
  -d /src --framework dockerfile kubernetes github_actions ${CHECKOV_EXTRA:-} \
  -o sarif --output-file-path /out/checkov.sarif --quiet || true
# checkov writes results_sarif.sarif inside a directory named as above; flatten it
f="$(find "$OUT_DIR/checkov.sarif" -type f -name '*.sarif' 2>/dev/null | head -1)"
if [ -n "$f" ] && [ "$f" != "$OUT_DIR/checkov.sarif" ]; then mv "$f" "$OUT_DIR/checkov.sarif.tmp" && rm -rf "$OUT_DIR/checkov.sarif" && mv "$OUT_DIR/checkov.sarif.tmp" "$OUT_DIR/checkov.sarif"; fi
true
