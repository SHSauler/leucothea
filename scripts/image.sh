#!/bin/bash
# image.sh — Trivy vulnerability + secret scan of a built image ref. Needs IMAGE_REF.
set -u
. "$(dirname "$0")/common.sh"
: "${IMAGE_REF:?set IMAGE_REF in config.env for 'make image'}"
podman run --rm --name leucothea-trivy \
  -v /run/podman/podman.sock:/run/podman/podman.sock:ro \
  -v "$OUT_DIR:/out:rw" \
  -e CONTAINER_HOST=unix:///run/podman/podman.sock \
  docker.io/aquasec/trivy:latest image --scanners vuln,secret \
  --format sarif --output /out/trivy.sarif "$IMAGE_REF" || true
podman run --rm --name leucothea-trivy-json \
  -v /run/podman/podman.sock:/run/podman/podman.sock:ro \
  -v "$OUT_DIR:/out:rw" \
  -e CONTAINER_HOST=unix:///run/podman/podman.sock \
  docker.io/aquasec/trivy:latest image --scanners vuln,secret \
  --format json --output /out/trivy.json "$IMAGE_REF" || true
