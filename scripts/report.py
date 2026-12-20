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

Accuracy notes:
  * OSV severity is computed from CVSS *vectors* (3.0/3.1 base score), not
    by float()-ing the vector string; GHSA severity / affected[].cvss /
    groups[].max_severity are fallbacks. Aliases in the same OSV group
    (e.g. RUSTSEC-* and GHSA-* for one advisory) merge to one finding.
  * Findings are deduped on (tool, check, location) with a `count` field
    before findings.json / SARIF / SUMMARY / dashboard are written, so all
    counts agree.
  * SARIF locations carry a real artifactLocation URI plus a region
    (startLine/startColumn) instead of a "path:line" string.
"""
import glob
import html
import json
import math
import os
import re
import sys

OUT = sys.argv[1]
BASE = None
if "--baseline" in sys.argv:
    BASE = sys.argv[sys.argv.index("--baseline") + 1]
SEV_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}


def norm(s):
    s = str(s or "").lower().split()[0].strip("[]()")
    m = {"err": "high", "error": "high", "warn": "medium", "warning": "medium",
         "note": "info", "info": "info", "informational": "info", "low": "low",
         "medium": "medium", "high": "high", "critical": "critical",
         "unknown": "info"}
    return m.get(s, "info")


def sev_from_score(score):
    return "critical" if score >= 9 else "high" if score >= 7 else \
        "medium" if score >= 4 else "low" if score > 0 else "info"


def _round_up(x):
    return math.ceil(round(x * 10, 9)) / 10.0


def cvss31_score(vector):
    """CVSS 3.0/3.1 base score from a vector string, or None if not 3.x."""
    parts = vector.split("/")
    if not parts or parts[0] not in ("CVSS:3.0", "CVSS:3.1"):
        return None
    m = dict(p.split(":", 1) for p in parts[1:] if ":" in p)
    try:
        av = {"N": 0.85, "A": 0.62, "P": 0.34, "L": 0.55}[m["AV"]]
        ac = {"L": 0.77, "H": 0.44}[m["AC"]]
        ui = {"N": 0.85, "R": 0.62}[m["UI"]]
        scope = m.get("S", "U")
        pr_vals = {"N": 0.85, "L": 0.62, "H": 0.27} if scope == "U" \
            else {"N": 0.85, "L": 0.68, "H": 0.50}
        pr = pr_vals[m["PR"]]
        c = {"N": 0.0, "L": 0.22, "H": 0.56}[m["C"]]
        i = {"N": 0.0, "L": 0.22, "H": 0.56}[m["I"]]
        a = {"N": 0.0, "L": 0.22, "H": 0.56}[m["A"]]
    except KeyError:
        return None
    iss = 1 - ((1 - c) * (1 - i) * (1 - a))
    if iss <= 0:
        return 0.0
    impact = 6.42 * iss if scope == "U" else \
        7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15
    exploit = 8.22 * av * ac * pr * ui
    if impact <= 0 or exploit <= 0:
        return 0.0
    total = impact + exploit if scope == "U" else 1.08 * (impact + exploit)
    return _round_up(min(total, 10.0))


def cvss_score(value):
    """Numeric CVSS base score from a number or vector string; None if
    not computable (e.g. CVSS:4.0 vectors, which need their own algorithm)."""
    if isinstance(value, (int, float)):
        return float(value)
    if not isinstance(value, str):
        return None
    s = value.strip()
    try:
        return float(s)
    except ValueError:
        pass
    return cvss31_score(s)


_DB_SEV = {"critical": "critical", "high": "high", "moderate": "medium",
           "medium": "medium", "low": "low", "info": "info"}


def osv_severity(v, group_max_severity=""):
    scores = []
    for s in v.get("severity", []) or []:
        sc = cvss_score(s.get("score"))
        if sc is not None:
            scores.append(sc)
    for aff in v.get("affected", []) or []:
        sc = cvss_score((aff.get("database_specific") or {}).get("cvss"))
        if sc is not None:
            scores.append(sc)
    sc = cvss_score(group_max_severity)
    if sc is not None:
        scores.append(sc)
    if scores:
        return sev_from_score(max(scores))
    db = v.get("database_specific") or {}
    if isinstance(db.get("severity"), str) and db["severity"].lower() in _DB_SEV:
        return _DB_SEV[db["severity"].lower()]
    return "info"


F = []


def add(tool, check, severity, conf, loc, detail=""):
    F.append({"tool": tool, "check": check, "severity": norm(severity),
              "confidence": str(conf or ""), "url": loc or "",
              "detail": (detail or "")[:400], "count": 1})


def loc_of(loc):
    try:
        pl = loc["physicalLocation"]
        f = pl["artifactLocation"]["uri"]
        r = pl.get("region", {})
        ln = r.get("startLine", "")
        if not ln:
            return f
        return f"{f}:{ln}" + (f":{r['startColumn']}" if r.get("startColumn") else "")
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
        rules_by_id = {}
        for rule in (run.get("tool", {}).get("driver", {}).get("rules", []) or []):
            if rule.get("id"):
                rules_by_id[rule["id"]] = rule
        for r in run.get("results", []):
            locs = r.get("locations", []) or [{}]
            rule = rules_by_id.get(r.get("ruleId", ""), {})
            props = r.get("properties", {}) or {}
            sev = props.get("severity") or (rule.get("properties") or {}).get("severity") \
                or (rule.get("defaultConfiguration") or {}).get("level") or r.get("level", "?")
            conf = props.get("confidence") or (rule.get("properties") or {}).get("precision", "")
            add(tag, r.get("ruleId", "?"), sev, conf,
                loc_of(locs[0]), r.get("message", {}).get("text", ""))

# --- semgrep.json (authoritative severity; SARIF lacks levels) ---
sp = os.path.join(OUT, "semgrep.json")
if os.path.exists(sp):
    try:
        for r in json.load(open(sp)).get("results", []):
            sev = {"ERROR": "high", "WARNING": "medium", "INFO": "info"}.get(
                r.get("extra", {}).get("severity", ""), "info")
            start = r.get("start", {}) or {}
            loc = f"{r.get('path','')}:{start.get('line','')}"
            if start.get("col"):
                loc += f":{start['col']}"
            add("semgrep", r.get("check_id", "?"), sev, "",
                loc, (r.get("extra", {}).get("message", "") or "")[:300])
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
            for m in res.get("Misconfigurations", []) or []:
                add("trivy", m.get("RuleID", "?"), m.get("Severity", "?"), "",
                    f"{res.get('Target','')}:{m.get('StartLine','')}",
                    m.get("Title", "") or m.get("Description", ""))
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
                # One OSV group = one advisory cluster (ids + aliases). Map
                # each id in a group to a single canonical id so RUSTSEC-*
                # and GHSA-* for the same advisory merge into one finding.
                canonical, group_max = {}, {}
                for g in pkg.get("groups", []) or []:
                    canon = sorted(set(g.get("ids", []) + g.get("aliases", [])) or [None])[0]
                    for gid in g.get("ids", []) or []:
                        canonical[gid] = canon
                        group_max[gid] = g.get("max_severity", "")
                for v in pkg.get("vulnerabilities", []):
                    db = v.get("database_specific", {}) or {}
                    add("osv", canonical.get(v.get("id", "?"), v.get("id", "?")),
                        osv_severity(v, group_max.get(v.get("id", "?"), "")),
                        "", f"{res.get('source',{}).get('path','')} :: {pv.get('name','')}@{pv.get('version','')}",
                        v.get("summary", "") or ", ".join(db.get("cwe_ids", []) or []))
    except Exception as e:
        print("skip osv.json", e)

# --- Bandit ---
bp = os.path.join(OUT, "bandit.json")
if os.path.exists(bp):
    try:
        for r in json.load(open(bp)).get("results", []):
            loc = f"{r.get('filename','')}:{r.get('line_number','')}"
            if r.get("col_offset") not in (None, ""):
                loc += f":{r['col_offset']}"
            add("bandit", r.get("test_name", "?"), r.get("issue_severity", "?"),
                r.get("issue_confidence", ""), loc, r.get("issue_text", ""))
    except Exception as e:
        print("skip bandit.json", e)


def dedup(findings):
    """Merge exact (tool, check, location) duplicates, keeping the highest
    severity and summing multiplicity into `count`."""
    by_key, out = {}, []
    for f_ in findings:
        key = (f_["tool"], f_["check"], f_.get("url", ""))
        if key in by_key:
            prev = by_key[key]
            prev["count"] += f_.get("count", 1)
            if SEV_ORDER[f_["severity"]] < SEV_ORDER[prev["severity"]]:
                prev["severity"] = f_["severity"]
            if not prev.get("detail") and f_.get("detail"):
                prev["detail"] = f_["detail"]
        else:
            f_ = dict(f_)
            f_["count"] = f_.get("count", 1)
            by_key[key] = f_
            out.append(f_)
    return out


F = dedup(F)

# --- diff vs baseline ---
prev_keys = set()
if BASE and os.path.exists(BASE):
    for f_ in json.load(open(BASE)):
        prev_keys.add((f_["tool"], f_["check"], f_.get("url", "")))
for f_ in F:
    f_["status"] = "new" if (f_["tool"], f_["check"], f_.get("url", "")) not in prev_keys else "persisting"
fixed = [k for k in prev_keys - {(f_["tool"], f_["check"], f_.get("url", "")) for f_ in F}] if BASE else []

json.dump(F, open(os.path.join(OUT, "findings.json"), "w"), indent=1)


def slug_rule_id(tool, check):
    slug = re.sub(r"[^A-Za-z0-9._-]+", "-", str(check)).strip("-")
    return f"{tool}/{slug or 'finding'}"


def sarif_location(loc):
    if not loc:
        return {"artifactLocation": {"uri": "(no location)"}}
    if " :: " in loc:  # "<source> :: <pkg>@<ver>" — no file region
        return {"artifactLocation": {"uri": loc.split(" :: ", 1)[0]}}
    m = re.match(r"^(.*):(\d+):(\d+)$", loc)  # path:line:col (split from the right)
    if m:
        return {"artifactLocation": {"uri": m.group(1)},
                "region": {"startLine": int(m.group(2)), "startColumn": int(m.group(3))}}
    m = re.match(r"^(.*):(\d+)$", loc)  # path:line
    if m:
        return {"artifactLocation": {"uri": m.group(1)},
                "region": {"startLine": int(m.group(2))}}
    return {"artifactLocation": {"uri": loc}}


# --- combined SARIF ---
rules, ridx, sres = [], {}, []
level_for = {"critical": "error", "high": "error", "medium": "warning",
             "low": "note", "info": "note"}
for f_ in F:
    k = (f_["tool"], f_["check"])
    if k not in ridx:
        rule_id = slug_rule_id(*k)
        while rule_id in {r["id"] for r in rules}:  # slug collisions
            rule_id += "-2"
        ridx[k] = len(rules)
        rules.append({"id": rule_id, "name": slug_rule_id(*k).split("/", 1)[1],
                      "shortDescription": {"text": f_["check"]},
                      "fullDescription": {"text": f_["detail"] or f_["check"]},
                      "defaultConfiguration": {"level": level_for[f_["severity"]]}})
    sres.append({"ruleId": rules[ridx[k]]["id"], "ruleIndex": ridx[k],
                 "level": level_for[f_["severity"]],
                 "message": {"text": f"{f_['check']} {f_['detail']}"[:1000]},
                 "locations": [{"physicalLocation": sarif_location(f_.get("url", ""))}],
                 "properties": {"status": f_["status"], "count": f_.get("count", 1)}})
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
for f_ in sorted(F, key=lambda f: (SEV_ORDER[f_["severity"]], f_["tool"], f_["check"])):
    L.append(f"- [{f_['severity']}] `{f_['tool']}` {f_['check']} — {f_['url'] or '(no location)'}"
             + (f" x{f_['count']}" if f_.get("count", 1) > 1 else "")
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
function f(){{r.forEach(t=>{{const okT=t.textContent.toLowerCase().includes(q.value.toLowerCase());const c=t.cells[1].textContent;const okS=!s.value||c===s.value;t.style.display=okT&&okS?'':'none'}})}};
q.oninput=f;s.onchange=f;</script></body></html>""")
print(f"findings={len(F)} tools={tools}")
print("counts:", dict(counts))
