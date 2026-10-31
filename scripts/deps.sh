#!/bin/bash
# deps.sh — OSV-Scanner over lockfiles/manifests (recursive, JSON out).
set -u
. "$(dirname "$0")/common.sh"
podman run --rm --name leucothea-osv \
  -v "$TARGET_REPO:/src:ro" -v "$OUT_DIR:/out:rw" \
  ghcr.io/google/osv-scanner:latest \
  -r /src --format json --output /out/osv.json || true
