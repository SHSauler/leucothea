#!/bin/bash
# secrets.sh — Gitleaks over tree + git history. OUTPUT MAY CONTAIN LIVE SECRETS.
set -u
. "$(dirname "$0")/common.sh"
echo "WARNING: $OUT_DIR/gitleaks.json may contain live secrets. It stays local." >&2
podman run --rm --name leucothea-gitleaks \
  -v "$TARGET_REPO:/src:ro" -v "$OUT_DIR:/out:rw" \
  docker.io/zricethezav/gitleaks:latest \
  detect --source /src -v --report-format json --report-path /out/gitleaks.json \
  || [ $? -eq 1 ]  # exit 1 = leaks found, not a failure
echo "gitleaks done (exit 1 means findings, see report)"
