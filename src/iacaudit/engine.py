"""Run the rules over a project, apply the ignore comments, and return the findings in a stable order.

An ignore comment names the rules it silences and why:

    # iacaudit:ignore AWS006 bastion host, SSH restricted by the NACL
    resource "aws_security_group" "bastion" { ... }

It applies to the finding's line, the line above it, the first line of the resource or the line above that, or
anywhere inside the resource: a Terraform block, a CloudFormation resource, a Kubernetes object. In a Dockerfile
(where the resource is the whole file) only the instruction's line and the line above it count. A finding silenced this way is still reported as suppressed, with its reason.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path

from iacaudit import discover
from iacaudit.model import SEVERITIES, Finding, Project, Rule
from iacaudit.rules import all_rules

IGNORE = re.compile(r"(?:#|//)\s*iacaudit:ignore[ =]\s*([A-Z0-9_]+(?:\s*,\s*[A-Z0-9_]+)*)(?:\s+(\S.*?))?\s*$")


@dataclass(slots=True)
class Report:
    project: Project
    findings: list[Finding] = field(default_factory=list)
    rules: list[Rule] = field(default_factory=list)

    @property
    def active(self) -> list[Finding]:
        return [f for f in self.findings if f.suppressed is None]


def _ignores(lines: list[str]) -> dict[int, tuple[set[str], str]]:
    found: dict[int, tuple[set[str], str]] = {}
    for number, line in enumerate(lines, 1):
        match = IGNORE.search(line)
        if match:
            ids = {i.strip() for i in match.group(1).replace(",", " ").split() if i.strip()}
            found[number] = (ids, (match.group(2) or "no reason given").strip())
    return found


def scan(
    target: Path, *, only: set[str] | None = None, skip: set[str] | None = None, min_severity: str = "low"
) -> Report:
    project = discover.load(target)
    return check(project, only=only, skip=skip, min_severity=min_severity)


def check(
    project: Project, *, only: set[str] | None = None, skip: set[str] | None = None, min_severity: str = "low"
) -> Report:
    floor = SEVERITIES.index(min_severity)
    report = Report(project)
    ignores = {rel: _ignores(lines) for rel, lines in project.texts.items()}
    seen: set[tuple[str, str, int, str, str]] = set()
    for rule, function in all_rules():
        if (only and rule.id not in only) or (skip and rule.id in skip) or SEVERITIES.index(rule.severity) > floor:
            continue
        report.rules.append(rule)
        for hit in function(project):
            r = hit.resource
            line = hit.line or r.line
            key = (rule.id, r.file, line, r.name, hit.message)
            if key in seen:
                continue
            seen.add(key)
            finding = Finding(rule, r.file, line, r.name, hit.message, None, r.line, max(r.end_line, r.line))
            table = ignores.get(r.file, {})
            candidates = {line, line - 1, r.line, r.line - 1}
            if r.framework != "dockerfile" and r.end_line > r.line:
                candidates.update(range(r.line, r.end_line + 1))
            for number in sorted(candidates):
                ids, reason = table.get(number, (set(), ""))
                if rule.id in ids or "ALL" in ids:
                    finding.suppressed = reason
                    break
            report.findings.append(finding)
    order = {s: i for i, s in enumerate(SEVERITIES)}
    report.findings.sort(key=lambda f: (f.file, f.line, order[f.rule.severity], f.rule.id))
    return report
