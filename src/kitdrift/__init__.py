"""kitdrift - third-party agent-kit update poisoning detector.

Zero dependency. Distinct detector; shared evidence-first report core.
Every finding carries source, line, rule id and a truncated raw evidence line.
"""
from __future__ import annotations

import json
import re
from pathlib import Path

from ._core import (SEVERITIES, SEV_ORDER, Finding, Report, Rule, build_report,
                    make, passes, render_json, render_text)

RULES: tuple[Rule, ...] = (
    Rule("KD001", 'kit follows latest version', "critical", 'kit version is unpinned (latest/@next) and auto-updates'),
    Rule("KD002", 'kit has credential scope', "high", 'kit is granted credential/secret access'),
    Rule("KD003", 'no integrity pin on kit', "high", 'kit has no hash/signature integrity check'),
    Rule("KD004", 'auto-update without review', "medium", 'updates apply with no approval step'),
)
RULE_BY_ID = {r.id: r for r in RULES}


UNPINNED = re.compile(r"(latest|next|canary|HEAD|\*|main|master)$", re.I)
CRED_WORDS = re.compile(r"(api_key|token|secret|password|credential)", re.I)


def _is_pinned(version: str) -> bool:
    v = version.strip()
    at = v.rfind("@")
    core = v[at + 1:] if at > 0 else v
    return bool(re.search(r"\d", core)) and not UNPINNED.search(core)


def audit_text(text: str, source: str = "kits.json") -> Report:
    try:
        data = json.loads(text)
    except (ValueError, TypeError):
        report = build_report([])
        report.errors.append("input is not valid JSON")
        return report
    kits = data.get("kits", [])
    if not isinstance(kits, list):
        report = build_report([])
        report.errors.append("kits must be a JSON array")
        return report
    findings = []
    for idx, k in enumerate(kits, 1):
        if not isinstance(k, dict):
            continue
        version = str(k.get("version", ""))
        creds = k.get("creds", [])
        if not isinstance(creds, list):
            creds = []
        has_cred = any(CRED_WORDS.search(str(c)) for c in creds)
        pinned = _is_pinned(version)
        integrity = k.get("integrity")
        if not pinned and bool(k.get("auto_update")):
            findings.append(make(RULE_BY_ID, source, idx, "KD001", f"{k.get('name')}@{version}"))
        if has_cred:
            findings.append(make(RULE_BY_ID, source, idx, "KD002", f"{k.get('name')}: creds={creds}"))
        if not integrity:
            findings.append(make(RULE_BY_ID, source, idx, "KD003", f"{k.get('name')}: integrity=null"))
        if k.get("auto_update"):
            findings.append(make(RULE_BY_ID, source, idx, "KD004", f"{k.get('name')}: auto_update=true"))
    return build_report(findings, scanned=len(kits))


def audit_file(path, *extra):
    try:
        with open(path, encoding="utf-8") as fh:
            text = fh.read()
    except OSError as exc:
        report = Report()
        report.errors.append(str(exc))
        return report
    return audit_text(text, path.replace("\\", "/").split("/")[-1], *extra)
