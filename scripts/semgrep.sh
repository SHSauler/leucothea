#!/bin/bash
# semgrep.sh — multi-language SAST, SARIF + JSON out.
set -u
. "$(dirname "$0")/common.sh"
ARGS=()
for r in ${SEMGREP_RULES:-auto}; do ARGS+=(--config "$r"); done
podman run --rm --name leucothea-semgrep \
  -v "$TARGET_REPO:/src:ro" -v "$OUT_DIR:/out:rw" \
  docker.io/semgrep/semgrep:latest \
  semgrep scan "${ARGS[@]}" --sarif --output /out/semgrep.sarif --metrics off \
    --severity "${MIN_SEVERITY:-WARNING}" /src
  semgrep scan "${ARGS[@]}" --json --output /out/semgrep.json --metrics off \
    --severity "${MIN_SEVERITY:-WARNING}" /src
