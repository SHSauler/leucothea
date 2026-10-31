#!/bin/bash
# image.sh — Trivy vulnerability + secret scan of a built image.
# Needs IMAGE_REF. Uses `podman save` + tarball input (no daemon socket needed).
set -u
. "$(dirname "$0")/common.sh"
: "${IMAGE_REF:?set IMAGE_REF in config.env for 'make image'}"
podman save "$IMAGE_REF" -o "$OUT_DIR/image.tar"
podman run --rm --name leucothea-trivy \
  -v "$OUT_DIR:/out:ro" -v "$OUT_DIR:/w:rw" \
  docker.io/aquasec/trivy:latest image --scanners vuln,secret \
  --format sarif --output /w/trivy.sarif --input /out/image.tar || true
podman run --rm --name leucothea-trivy-json \
  -v "$OUT_DIR:/out:ro" -v "$OUT_DIR:/w:rw" \
  docker.io/aquasec/trivy:latest image --scanners vuln,secret \
  --format json --output /w/trivy.json --input /out/image.tar || true
rm -f "$OUT_DIR/image.tar"
