"""Reports of a scan: text for a terminal, JSON for scripts, SARIF 2.1.0 for GitHub code scanning and other
viewers, and Markdown for a pull request comment or a job summary. Also the rule catalogue."""

from __future__ import annotations

import json
from collections import Counter
from typing import Any

from iacaudit import __version__
from iacaudit.engine import Report
from iacaudit.model import SEVERITIES, Finding, Rule

FORMATS = ("text", "json", "sarif", "markdown")
REPO = "https://github.com/TexAlphaWolf/sec-cloud-misconfig-auditor"

# SARIF has three levels; GitHub ranks code scanning alerts by the security-severity number (CVSS-like bands)
SARIF_LEVEL = {"critical": "error", "high": "error", "medium": "warning", "low": "note"}
SECURITY_SEVERITY = {"critical": "9.5", "high": "8.0", "medium": "5.5", "low": "3.0"}


def _counts(findings: list[Finding]) -> dict[str, int]:
    found = Counter(f.rule.severity for f in findings)
    return {s: found.get(s, 0) for s in SEVERITIES}


def summary(report: Report) -> dict[str, Any]:
    p = report.project
    frameworks = Counter(p.files.values())
    return {
        "files": len(p.files),
        "files_by_framework": dict(sorted(frameworks.items())),
        "resources": len(p.resources),
        "errors": len(p.errors),
        "rules": len(report.rules),
        "findings": len(report.active),
        "suppressed": len(report.findings) - len(report.active),
        "by_severity": _counts(report.active),
    }


def _finding_dict(f: Finding) -> dict[str, Any]:
    out: dict[str, Any] = {
        "rule": f.rule.id,
        "severity": f.rule.severity,
        "title": f.rule.title,
        "file": f.file,
        "line": f.line,
        "resource": f.resource,
        "message": f.message,
    }
    if f.suppressed is not None:
        out["suppressed"] = f.suppressed
    return out


def rule_dict(r: Rule) -> dict[str, Any]:
    return {
        "id": r.id,
        "title": r.title,
        "severity": r.severity,
        "frameworks": list(r.frameworks),
        "why": r.why,
        "fix": r.fix,
        "checkov": list(r.checkov),
        "trivy": list(r.trivy),
    }


def to_json(report: Report) -> str:
    data = {
        "tool": "iacaudit",
        "version": __version__,
        "summary": summary(report),
        "findings": [_finding_dict(f) for f in report.findings],
        "errors": [{"file": e.file, "message": e.message} for e in report.project.errors],
    }
    return json.dumps(data, indent=2) + "\n"


def to_text(report: Report, *, show_suppressed: bool = False) -> str:
    lines = []
    for f in report.findings:
        if f.suppressed is not None and not show_suppressed:
            continue
        tag = f" (suppressed: {f.suppressed})" if f.suppressed is not None else ""
        lines.append(f"{f.file}:{f.line}: {f.rule.severity.upper()} {f.rule.id} {f.rule.title}{tag}")
        lines.append(f"    {f.resource}: {f.message}")
    for e in report.project.errors:
        lines.append(f"{e.file}: not loaded: {e.message}")
    s = summary(report)
    severity = ", ".join(f"{n} {name}" for name, n in s["by_severity"].items() if n) or "none"
    lines.append(
        f"{s['files']} files, {s['resources']} resources, {s['rules']} rules: {s['findings']} findings ({severity})"
        + (f", {s['suppressed']} suppressed" if s["suppressed"] else "")
        + (f", {s['errors']} files not loaded" if s["errors"] else "")
    )
    return "\n".join(lines) + "\n"


def _cell(text: str) -> str:
    return text.replace("|", "\\|").replace("\n", " ")


def to_markdown(report: Report) -> str:
    s = summary(report)
    out = ["## iacaudit", ""]
    severity = ", ".join(f"{n} {name}" for name, n in s["by_severity"].items() if n) or "none"
    out.append(
        f"{s['files']} files, {s['resources']} resources, {s['rules']} rules: **{s['findings']} findings** ({severity})."
    )
    if s["suppressed"]:
        out.append(f"{s['suppressed']} finding{'s' if s['suppressed'] != 1 else ''} suppressed by ignore comments.")
    out.append("")
    if report.active:
        out += ["| Severity | Rule | Location | Resource | Finding |", "|---|---|---|---|---|"]
        for f in report.active:
            out.append(
                f"| {f.rule.severity} | {f.rule.id} {_cell(f.rule.title)} | `{f.file}:{f.line}` | `{_cell(f.resource)}` | {_cell(f.message)} |"
            )
        out.append("")
    if report.project.errors:
        out.append("Files not loaded:")
        out.append("")
        out += [f"- `{e.file}`: {_cell(e.message)}" for e in report.project.errors]
        out.append("")
    return "\n".join(out)


def to_sarif(report: Report, prefix: str = "") -> str:
    """prefix: the scanned folder relative to the repository root ("infra/"), so the locations open the right
    file in a code scanning view."""
    rules = report.rules
    index = {r.id: i for i, r in enumerate(rules)}
    results = []
    for f in report.findings:
        result: dict[str, Any] = {
            "ruleId": f.rule.id,
            "ruleIndex": index[f.rule.id],
            "level": SARIF_LEVEL[f.rule.severity],
            "message": {"text": f"{f.resource}: {f.message}"},
            "locations": [
                {
                    "physicalLocation": {
                        "artifactLocation": {"uri": prefix + f.file},
                        "region": {"startLine": max(f.line, 1)},
                    },
                    "logicalLocations": [{"fullyQualifiedName": f.resource}],
                }
            ],
            # the same finding keeps its identity when lines move: rule, file and resource
            "partialFingerprints": {"iacaudit/v1": "/".join(f.key)},
        }
        if f.suppressed is not None:
            result["suppressions"] = [{"kind": "inSource", "justification": f.suppressed}]
        results.append(result)
    driver = {
        "name": "iacaudit",
        "version": __version__,
        "semanticVersion": __version__,
        "informationUri": REPO,
        "rules": [
            {
                "id": r.id,
                "name": "".join(word.capitalize() for word in r.title.replace("-", " ").split() if word.isalnum()),
                "shortDescription": {"text": r.title},
                "fullDescription": {"text": r.why},
                "help": {"text": f"{r.why}\n\nFix: {r.fix}", "markdown": f"{r.why}\n\n**Fix:** {r.fix}"},
                "helpUri": f"{REPO}/blob/main/docs/rules.md#{r.id.lower()}",
                "defaultConfiguration": {"level": SARIF_LEVEL[r.severity]},
                "properties": {
                    "tags": ["security", "iac", *r.frameworks],
                    "precision": "high",
                    "security-severity": SECURITY_SEVERITY[r.severity],
                },
            }
            for r in rules
        ],
    }
    sarif = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {"driver": driver},
                "results": results,
                "invocations": [
                    {
                        "executionSuccessful": True,
                        "toolExecutionNotifications": [
                            {
                                "level": "warning",
                                "message": {"text": e.message},
                                "locations": [{"physicalLocation": {"artifactLocation": {"uri": prefix + e.file}}}],
                            }
                            for e in report.project.errors
                        ],
                    }
                ],
            }
        ],
    }
    return json.dumps(sarif, indent=2) + "\n"


def render(report: Report, fmt: str, *, show_suppressed: bool = False, prefix: str = "") -> str:
    if fmt == "json":
        return to_json(report)
    if fmt == "sarif":
        return to_sarif(report, prefix)
    if fmt == "markdown":
        return to_markdown(report)
    return to_text(report, show_suppressed=show_suppressed)


def catalogue(rules: list[Rule], fmt: str = "text") -> str:
    if fmt == "json":
        return json.dumps([rule_dict(r) for r in rules], indent=2) + "\n"
    if fmt == "markdown":
        out = [
            "# Rules",
            "",
            "Generated by `iacaudit rules -f markdown` (a test checks this file is up to date).",
            "",
            "| Rule | Severity | Applies to | Title | Checkov | Trivy |",
            "|---|---|---|---|---|---|",
        ]
        for r in rules:
            out.append(
                f"| [{r.id}](#{r.id.lower()}) | {r.severity} | {', '.join(r.frameworks)} | {_cell(r.title)} | "
                f"{', '.join(r.checkov) or '-'} | {', '.join(r.trivy) or '-'} |"
            )
        for r in rules:
            out += [
                "",
                f"## {r.id}",
                "",
                f"**{r.title}** ({r.severity}; {', '.join(r.frameworks)})",
                "",
                r.why,
                "",
                f"Fix: {r.fix}",
            ]
        return "\n".join(out) + "\n"
    return "".join(f"{r.id}  {r.severity:<8}  {'/'.join(r.frameworks):<29}  {r.title}\n" for r in rules)
