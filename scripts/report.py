#!/usr/bin/env python3
"""report.py — SARIF-first normalizer for Leucothea SAST outputs.

Reads (any subset may be missing):
  *.sarif                        (semgrep, checkov, gosec, trivy — generic SARIF)
  gitleaks.json                  (Gitleaks; secret values REDACTED, never copied)
  osv.json                       (OSV-Scanner)
  bandit.json                    (Bandit)
Writes: findings.json, findings.sarif, SUMMARY.md, dashboard.html
Usage: report.py OUT_DIR [--baseline PREV_FINDINGS_JSON]
Secret handling: gitleaks Secret/Match fields are dropped at parse time.
"""
import glob
import html
import json
import os
import sys

OUT = sys.argv[1]
BASE = sys.argv[2] if len(sys.argv) > 3 and sys.argv[2] == "--baseline" else None
SEV_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}


def norm(s):
    s = str(s or "").lower().split()[0].strip("[]()")
    m = {"err": "high", "error": "high", "warn": "medium", "warning": "medium",
         "note": "info", "info": "info", "informational": "info", "low": "low",
         "medium": "medium", "high": "high", "critical": "critical",
         "unknown": "info"}
    return m.get(s, "info")


def cvss(s):
    try:
        s = float(s)
    except (TypeError, ValueError):
        return "info"
    return "critical" if s >= 9 else "high" if s >= 7 else "medium" if s >= 4 else "low"


F = []


def add(tool, check, severity, conf, loc, detail=""):
    F.append({"tool": tool, "check": check, "severity": norm(severity),
              "confidence": str(conf or ""), "url": loc or "",
              "detail": (detail or "")[:400]})


def loc_of(loc):
    try:
        pl = loc["physicalLocation"]
        f = pl["artifactLocation"]["uri"]
        r = pl.get("region", {})
        ln = r.get("startLine", "")
        return f"{f}:{ln}" if ln else f
    except (KeyError, TypeError):
        return ""


# --- generic SARIF (checkov, gosec; semgrep/trivy prefer their JSON, see below) ---
for p in glob.glob(os.path.join(OUT, "*.sarif")):
    base = os.path.basename(p)
    if base in ("semgrep.sarif", "trivy.sarif", "findings.sarif") and (
            base == "findings.sarif" or os.path.exists(
                os.path.join(OUT, base.replace(".sarif", ".json")))):
        continue
    tag = os.path.basename(p).replace(".sarif", "")
    try:
        d = json.load(open(p))
    except Exception as e:
        print("skip", p, e)
        continue
    for run in d.get("runs", []):
        for r in run.get("results", []):
            locs = r.get("locations", []) or [{}]
            add(tag, r.get("ruleId", "?", ), r.get("level", "?"), "",
                loc_of(locs[0]), r.get("message", {}).get("text", ""))

# --- semgrep.json (authoritative severity; SARIF lacks levels) ---
sp = os.path.join(OUT, "semgrep.json")
if os.path.exists(sp):
    try:
        for r in json.load(open(sp)).get("results", []):
            sev = {"ERROR": "high", "WARNING": "medium", "INFO": "info"}.get(
                r.get("extra", {}).get("severity", ""), "info")
            add("semgrep", r.get("check_id", "?"), sev, "",
                f"{r.get('path','')}:{r.get('start',{}).get('line','')}",
                (r.get("extra", {}).get("message", "") or "")[:300])
    except Exception as e:
        print("skip semgrep.json", e)

# --- trivy.json (authoritative severity; SARIF levels are all note) ---
tp = os.path.join(OUT, "trivy.json")
if os.path.exists(tp):
    try:
        for res in json.load(open(tp)).get("Results", []):
            for v in res.get("Vulnerabilities", []) or []:
                add("trivy", v.get("VulnerabilityID", "?"), v.get("Severity", "?"), "",
                    f"{res.get('Target','')} :: {v.get('PkgName','')}@{v.get('InstalledVersion','')}",
                    v.get("Title", "") or v.get("PrimaryURL", ""))
            for m in res.get("Secrets", []) or []:
                add("trivy", f"secret:{m.get('RuleID','?')}", "high", "",
                    f"{res.get('Target','')}:{m.get('StartLine','')}", "redacted")
    except Exception as e:
        print("skip trivy.json", e)

# --- Gitleaks (REDACTED — Secret/Match never leave the raw file) ---
gp = os.path.join(OUT, "gitleaks.json")
if os.path.exists(gp):
    try:
        for f_ in json.load(open(gp)) or []:
            add("gitleaks", f_.get("RuleID", f_.get("Description", "?")), "high",
                "", f"{f_.get('File','')}:{f_.get('StartLine','')}",
                f_.get("Description", ""))
    except Exception as e:
        print("skip gitleaks.json", e)

# --- OSV-Scanner ---
op = os.path.join(OUT, "osv.json")
if os.path.exists(op):
    try:
        for res in json.load(open(op)).get("results", []):
            for pkg in res.get("packages", []):
                pv = pkg.get("package", {})
                for v in pkg.get("vulnerabilities", []):
                    sev = "info"
                    for s in v.get("severity", []):
                        if s.get("type", "").upper().startswith("CVSS"):
                            sev = cvss(s.get("score"))
                    db = v.get("database_specific", {}) or {}
                    add("osv", v.get("id", "?"), sev, "",
                        f"{res.get('source',{}).get('path','')} :: {pv.get('name','')}@{pv.get('version','')}",
                        v.get("summary", "") or db.get("cwe_ids", ""))
    except Exception as e:
        print("skip osv.json", e)

# --- Bandit ---
bp = os.path.join(OUT, "bandit.json")
if os.path.exists(bp):
    try:
        for r in json.load(open(bp)).get("results", []):
            add("bandit", r.get("test_name", "?"), r.get("issue_severity", "?"),
                r.get("issue_confidence", ""),
                f"{r.get('filename','')}:{r.get('line_number','')}",
                r.get("issue_text", ""))
    except Exception as e:
        print("skip bandit.json", e)

# --- diff vs baseline ---
prev_keys = set()
if BASE and os.path.exists(BASE):
    for f_ in json.load(open(BASE)):
        prev_keys.add((f_["tool"], f_["check"], f_.get("url", "")))
for f_ in F:
    f_["status"] = "new" if (f_["tool"], f_["check"], f_.get("url", "")) not in prev_keys else "persisting"
fixed = [k for k in prev_keys - {(f_["tool"], f_["check"], f_.get("url", "")) for f_ in F}] if BASE else []

json.dump(F, open(os.path.join(OUT, "findings.json"), "w"), indent=1)

# --- combined SARIF ---
rules, ridx, sres = [], {}, []
for f_ in F:
    k = (f_["tool"], f_["check"])
    if k not in ridx:
        ridx[k] = len(rules)
        rules.append({"id": f"{f_['tool']}/{f_['check']}", "name": f_["check"]})
    sres.append({"ruleId": f"{f_['tool']}/{f_['check']}",
                 "level": {"critical": "error", "high": "error", "medium": "warning",
                           "low": "note", "info": "note"}[f_["severity"]],
                 "message": {"text": f"{f_['check']} {f_['detail']}"[:1000]},
                 "locations": [{"physicalLocation": {"artifactLocation": {"uri": f_["url"] or "(no location)"}}}],
                 "properties": {"status": f_["status"]}})
json.dump({"version": "2.1.0", "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
           "runs": [{"tool": {"driver": {"name": "Leucothea", "rules": rules}}, "results": sres}]},
          open(os.path.join(OUT, "findings.sarif"), "w"), indent=1)

# --- SUMMARY.md + dashboard.html ---
from collections import Counter
counts = Counter((f_["tool"], f_["severity"]) for f_ in F)
tools = sorted({f_["tool"] for f_ in F})
sevs = ("critical", "high", "medium", "low", "info")
L = ["# Leucothea unified findings", "",
     "| tool | " + " | ".join(sevs) + " |", "|" + "---|" * (len(sevs) + 1)]
for t in tools:
    L.append("| " + t + " | " + " | ".join(str(counts.get((t, s), 0)) for s in sevs) + " |")
L += ["", f"Total normalized findings: {len(F)}",
      f"New vs baseline: {sum(1 for f in F if f['status']=='new')}" if BASE else "",
      f"Fixed vs baseline: {len(fixed)}" if BASE else "",
      "", "## Deduped list (tool / severity / check / location)", ""]
seen = set()
for f_ in sorted(F, key=lambda f: (SEV_ORDER[f_["severity"]], f_["tool"], f_["check"])):
    k = (f_["tool"], f_["check"], f_.get("url", ""))
    if k in seen:
        continue
    seen.add(k)
    L.append(f"- [{f_['severity']}] `{f_['tool']}` {f_['check']} — {f_['url'] or '(no location)'}"
             + (f" ({f_['status']})" if BASE else ""))
open(os.path.join(OUT, "SUMMARY.md"), "w").write("\n".join(l for l in L if l != "") + "\n")

rows = "\n".join(
    "<tr><td>{tool}</td><td><span class='sev-{sev}'>{sev}</span></td>"
    "<td>{check}</td><td class='url'>{url}</td><td>{conf}</td><td>{status}</td></tr>".format(
        tool=html.escape(f_["tool"]), sev=f_["severity"], check=html.escape(f_["check"]),
        url=html.escape(f_["url"]), conf=html.escape(f_["confidence"]), status=f_["status"])
    for f_ in sorted(F, key=lambda f: (SEV_ORDER[f_["severity"]], f_["tool"])))
cards = "".join(f"<div class='card {s}'><b>{sum(1 for f in F if f['severity']==s)}</b>{s}</div>" for s in sevs)
open(os.path.join(OUT, "dashboard.html"), "w").write(f"""<!doctype html><html><head><meta charset=utf-8><title>Leucothea dashboard</title>
<style>body{{font-family:system-ui,sans-serif;max-width:1100px;margin:2em auto;padding:0 1em}}
.cards{{display:flex;gap:.6em}}.card{{border:1px solid #ccc;border-radius:6px;padding:.6em 1em;text-align:center}}
.card b{{display:block;font-size:1.6em}}.critical{{background:#fdd}}.high{{background:#fee6d5}}
.medium{{background:#fff3cd}}.low{{background:#e2f0ff}}.info{{background:#eee}}
table{{border-collapse:collapse;width:100%;margin-top:1em}}td,th{{border:1px solid #ddd;padding:.35em .6em;font-size:.9em}}
.url{{word-break:break-all}}input,select{{margin:.4em .4em .4em 0;padding:.3em}}</style></head><body>
<h1>Leucothea findings ({len(F)})</h1><div class=cards>{cards}</div>
<input id=q placeholder="filter…"> <select id=sev><option value="">all severities</option>
<option>critical</option><option>high</option><option>medium</option><option>low</option><option>info</option></select>
<table><thead><tr><th>tool</th><th>severity</th><th>check</th><th>location</th><th>conf</th><th>status</th></tr></thead>
<tbody id=rows>{rows}</tbody></table>
<script>const q=document.getElementById('q'),s=document.getElementById('sev'),r=[...document.querySelectorAll('#rows tr')];
function f(){{r.forEach(t=>{{const okT=t.textContent.toLowerCase().includes(q.value.toLowerCase());const c=t.cells[1].textContent;const okS=!s.value||c===s.value;t.style.display=okT&&okS?'':''}})}};
q.oninput=f;s.onchange=f;</script></body></html>""")
print(f"findings={len(F)} tools={tools}")
print("counts:", dict(counts))
