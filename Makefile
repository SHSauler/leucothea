ROOT := $(dir $(abspath $(lastword $(MAKEFILE_LIST))))
# Per-job config (broker) overrides the harness-local config.env.
CONFIG := $(if $(SCAN_JOB_CONFIG),$(SCAN_JOB_CONFIG),$(ROOT)config.env)
-include $(CONFIG)
export

.PHONY: help setup new-run semgrep secrets deps lang iac image report clean

help:
	@echo "setup | new-run | semgrep | secrets | deps | lang | iac | image | report"

setup:
	podman pull docker.io/semgrep/semgrep:latest
	podman pull docker.io/zricethezav/gitleaks:latest
	podman pull ghcr.io/google/osv-scanner:latest
	podman pull docker.io/bridgecrew/checkov:latest
	podman pull docker.io/securego/gosec:latest
	podman pull docker.io/aquasec/trivy:latest
	podman pull docker.io/python:3-slim

new-run:
	bash $(ROOT)scripts/new_run.sh

semgrep:
	bash $(ROOT)scripts/semgrep.sh

secrets:
	bash $(ROOT)scripts/secrets.sh

deps:
	bash $(ROOT)scripts/deps.sh

lang:
	bash $(ROOT)scripts/lang.sh

iac:
	bash $(ROOT)scripts/iac.sh

image:
	bash $(ROOT)scripts/image.sh

report:
	bash -c 'set -a; . $(CONFIG); set +a; python3 $(ROOT)scripts/report.py "$$OUT_DIR" $${BASELINE:+--baseline} $${BASELINE:-}'

triage:
	python3 $(ROOT)scripts/report.py "$(OUT_DIR)"

clean:
	rm -rf $(ROOT).venv
