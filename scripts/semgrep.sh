#!/bin/bash
# semgrep.sh — multi-language SAST, SARIF + JSON out (two runs; the CLI
# forbids --sarif+--json together). NOTE: the `auto` ruleset phones home
# (registry + metrics); prefer explicit p/... rulesets for offline runs.
set -u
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
    "${METRICS[@]}" --severity "${MIN_SEVERITY:-WARNING}" /src || exit $?
done
