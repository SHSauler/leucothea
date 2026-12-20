#!/bin/bash
# image.sh — Trivy vulnerability + secret scan of a built image.
# Needs IMAGE_REF. Uses `podman save` + tarball input (no daemon socket needed).
# Any non-zero scanner exit fails; fails if trivy.sarif/trivy.json are not produced.
set -euo pipefail
. "$(dirname "$0")/common.sh"
: "${IMAGE_REF:?set IMAGE_REF in config.env for 'make image'}"
podman save "$IMAGE_REF" -o "$OUT_DIR/image.tar"
trap 'rm -f "$OUT_DIR/image.tar"' EXIT
for fmt in sarif json; do
  podman run --rm --name "leucothea-trivy-$fmt" \
    -v "$OUT_DIR:/out:ro" -v "$OUT_DIR:/w:rw" \
    docker.io/aquasec/trivy:latest image --scanners vuln,secret \
    --format "$fmt" --output "/w/trivy.$fmt" --input /out/image.tar || rc=$?
  rc="${rc:-0}"
  if [ "$rc" -gt 1 ]; then exit "$rc"; fi
  [ -s "$OUT_DIR/trivy.$fmt" ] || { echo "trivy.$fmt not produced (trivy exit $rc)" >&2; exit 1; }
  unset rc
done
