#!/bin/bash
# semgrep.sh — multi-language SAST, SARIF + JSON out (two runs; the CLI
# forbids --sarif+--json together). NOTE: the `auto` ruleset phones home
# (registry + metrics); prefer explicit p/... rulesets for offline runs.
# Any non-zero exit fails (no `|| true`): a failed format must not leave the
# report with only one of the two artifacts.
set -euo pipefail
. "$(dirname "$0")/common.sh"
ARGS=()
for r in ${SEMGREP_RULES:-p/owasp-top-ten p/secrets}; do ARGS+=(--config "$r"); done
METRICS=(--metrics off)
for r in ${SEMGREP_RULES:-}; do
  [ "$r" = "auto" ] && METRICS=() && break
done
for fmt in sarif json; do
  podman run --rm --name "leucothea-semgrep-$fmt" \
    -v "$TARGET_REPO:/src:ro" -v "$OUT_DIR:/out:rw" \
    docker.io/semgrep/semgrep:latest \
    semgrep scan "${ARGS[@]}" "--$fmt" --output "/out/semgrep.$fmt" \
    "${METRICS[@]}" --severity "${MIN_SEVERITY:-WARNING}" /src
done
[ -s "$OUT_DIR/semgrep.sarif" ] && [ -s "$OUT_DIR/semgrep.json" ] \
  || { echo "semgrep did not produce both semgrep.sarif and semgrep.json" >&2; exit 1; }
