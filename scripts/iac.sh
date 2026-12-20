#!/bin/bash
# iac.sh — Checkov over Dockerfiles, K8s, compose, CI workflows, Terraform, Helm (SARIF out).
# Exit 1 = failed checks found (not a failure); any other non-zero fails.
# Fails if checkov.sarif is not produced as a regular file.
set -euo pipefail
. "$(dirname "$0")/common.sh"
podman run --rm --name leucothea-checkov \
  -v "$TARGET_REPO:/src:ro" -v "$OUT_DIR:/out:rw" \
  docker.io/bridgecrew/checkov:latest \
  -d /src --framework dockerfile kubernetes github_actions terraform helm docker_compose ${CHECKOV_EXTRA:-} \
  -o sarif --output-file-path /out/checkov.sarif --quiet || rc=$?
rc="${rc:-0}"
if [ "$rc" -gt 1 ]; then exit "$rc"; fi
# checkov writes results_sarif.sarif inside a directory named as above; flatten it
f="$(find "$OUT_DIR/checkov.sarif" -type f -name '*.sarif' 2>/dev/null | head -1 || true)"
if [ -n "$f" ] && [ "$f" != "$OUT_DIR/checkov.sarif" ]; then mv "$f" "$OUT_DIR/checkov.sarif.tmp" && rm -rf "$OUT_DIR/checkov.sarif" && mv "$OUT_DIR/checkov.sarif.tmp" "$OUT_DIR/checkov.sarif"; fi
[ -s "$OUT_DIR/checkov.sarif" ] && [ -f "$OUT_DIR/checkov.sarif" ] \
  || { echo "checkov.sarif not produced (checkov exit $rc)" >&2; exit 1; }
