# Leucothea

Static-analysis sibling of Averruncus: FOSS source-code scanners run from
Podman against a **read-only** repo mount. No host toolchains, no writes
into the target.

## Quickstart

```sh
cp config.env.example config.env   # set TARGET_REPO (and IMAGE_REF for Trivy)
source config.env
make setup        # pull scanner images (once)
make new-run      # reports/<name>/<run-id>/ + run metadata (repo, ref)
make semgrep      # multi-language SAST (auto + OWASP rulesets)
make secrets      # Gitleaks over tree + history (see warning below)
make deps         # OSV-Scanner over lockfiles (no NVD key needed)
make lang         # gosec (Go) + bandit (Python), manifest-dispatched;
                  # other languages recorded in lang.coverage.json
make iac          # Checkov over Dockerfiles, K8s, compose, CI, Terraform, Helm
make image        # Trivy on IMAGE_REF (container CVEs + layer secrets)
make report       # findings.json, findings.sarif, SUMMARY.md, dashboard.html
```

## Safety rules (enforced, not just advised)

- Target is mounted `:ro` into every scanner. Nothing can write into it.
- `new-run` records `git rev-parse HEAD`; refuses dirty trees unless `ALLOW_DIRTY=1`.
- Gitleaks output can contain **live secrets** — it stays in the gitignored
  `reports/` dir. Never paste it into issues, PRs, or chat. Test-fixture hits
  (e.g. `*_test.*`) are expected noise: triage with `make report`, then track
  decisions via `BASELINE=... make report` diffs.

## Layout

- `config.env.example` — target, rulesets, severity bar, optional image ref.
- `scripts/` — one script per scanner + `common.sh` + `report.py` (SARIF-first normalizer).
- `reports/` — per-run artifacts (gitignored).
