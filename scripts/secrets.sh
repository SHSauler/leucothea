#!/bin/bash
# secrets.sh — Gitleaks over tree + git history. OUTPUT MAY CONTAIN LIVE SECRETS.
# Exit 1 = leaks found (not a failure); any other non-zero fails.
# Ensures gitleaks.json exists (empty array on a clean scan) so the report
# can distinguish "scanned, clean" from "scanner did not run".
set -euo pipefail
. "$(dirname "$0")/common.sh"
echo "WARNING: $OUT_DIR/gitleaks.json may contain live secrets. It stays local." >&2
podman run --rm --name leucothea-gitleaks \
  -v "$TARGET_REPO:/src:ro" -v "$OUT_DIR:/out:rw" \
  docker.io/zricethezav/gitleaks:latest \
  detect --source /src -v --report-format json --report-path /out/gitleaks.json || rc=$?
rc="${rc:-0}"
if [ "$rc" -gt 1 ]; then exit "$rc"; fi
if [ ! -f "$OUT_DIR/gitleaks.json" ]; then printf '[]\n' > "$OUT_DIR/gitleaks.json"; fi
