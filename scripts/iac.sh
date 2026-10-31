#!/bin/bash
# iac.sh — Checkov over Dockerfiles, K8s, compose, CI workflows (SARIF out).
set -u
. "$(dirname "$0")/common.sh"
podman run --rm --name leucothea-checkov \
  -v "$TARGET_REPO:/src:ro" -v "$OUT_DIR:/out:rw" \
  docker.io/bridgecrew/checkov:latest \
  -d /src --framework dockerfile kubernetes github_actions ${CHECKOV_EXTRA:-} \
  -o sarif --output-file-path /out/checkov.sarif --quiet || true
