#!/bin/bash
# deps.sh — OSV-Scanner over lockfiles/manifests (recursive, JSON out).
# Exit 1 = vulnerabilities found (not a failure); any other non-zero fails.
# Fails if osv.json is not produced: a missing artifact must never look clean.
set -euo pipefail
. "$(dirname "$0")/common.sh"
podman run --rm --name leucothea-osv \
  -v "$TARGET_REPO:/src:ro" -v "$OUT_DIR:/out:rw" \
  ghcr.io/google/osv-scanner:latest \
  -r /src --format json --output /out/osv.json || rc=$?
rc="${rc:-0}"
if [ "$rc" -gt 1 ]; then exit "$rc"; fi
[ -s "$OUT_DIR/osv.json" ] || { echo "osv.json not produced (osv-scanner exit $rc)" >&2; exit 1; }
