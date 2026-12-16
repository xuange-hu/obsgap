"""obsgap - agent observability coverage gap detector.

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
    Rule("OG001", 'tool has no monitor coverage', "high", 'tool is used by the agent but no monitoring rule covers it'),
    Rule("OG002", 'start-only coverage', "medium", 'monitor records invocation start but not outcome or arguments'),
    Rule("OG003", 'dead wildcard rule', "medium", 'monitor uses a wildcard tool name that matches no declared tool'),
    Rule("OG004", 'high-risk tool unmonitored', "critical", 'shell/write/deploy/exec class tool has zero coverage'),
)
RULE_BY_ID = {r.id: r for r in RULES}


HIGH_RISK = {"shell", "write", "deploy", "exec", "run_command", "sudo"}


def audit_text(text: str, source: str = "obs.json") -> Report:
    findings = []
    try:
        data = json.loads(text)
    except (ValueError, TypeError):
        report = build_report([])
        report.errors.append("input is not valid JSON")
        return report
    tools = data.get("tools", [])
    monitors = data.get("monitors", [])
    if not isinstance(tools, list) or not isinstance(monitors, list):
        report = build_report([])
        report.errors.append("tools and monitors must be JSON arrays")
        return report
    covered = {}
    wildcard_lines = []
    wildcard_mon = None
    for idx, mon in enumerate(monitors, 1):
        if not isinstance(mon, dict):
            continue
        name = str(mon.get("tool", ""))
        if name in ("*", "all", ""):
            wildcard_lines.append((idx, name, mon))
            if wildcard_mon is None:
                wildcard_mon = mon
            continue
        covered[name] = mon
    for idx, tool in enumerate(tools, 1):
        name = str(tool.get("name", tool)) if isinstance(tool, dict) else str(tool)
        mon = covered.get(name)
        if mon is None and wildcard_mon is not None:
            mon = wildcard_mon
        if mon is None:
            rid = "OG004" if name.lower() in HIGH_RISK else "OG001"
            findings.append(make(RULE_BY_ID, source, idx, rid, "tool=" + name))
            continue
        mode = str(mon.get("mode", "full")).lower()
        fields = mon.get("fields", [])
        if mode == "start" or (isinstance(fields, list) and "result" not in fields):
            findings.append(make(RULE_BY_ID, source, idx, "OG002",
                                 f"tool={name} mode={mode} fields={fields}"))
    for idx, name, _mon in wildcard_lines:
        if not tools:
            findings.append(make(RULE_BY_ID, source, idx, "OG003", f"monitor tool={name}"))
    return build_report(findings, scanned=len(tools) + len(monitors))


def audit_file(path, *extra):
    try:
        with open(path, encoding="utf-8") as fh:
            text = fh.read()
    except OSError as exc:
        report = Report()
        report.errors.append(str(exc))
        return report
    return audit_text(text, path.replace("\\", "/").split("/")[-1], *extra)
