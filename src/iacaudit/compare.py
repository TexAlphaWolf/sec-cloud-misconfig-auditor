"""Compare iacaudit's findings with Checkov's and Trivy's on the same files.

Each iacaudit rule lists the Checkov and Trivy checks that test the same thing. Only those checks are compared
(Checkov and Trivy have hundreds more, for Azure, GCP and others, which iacaudit does not try to cover). A finding
of each tool is a location: a rule, a file, and the lines of the resource. Two findings agree when the rule is the
same and the resources overlap; several checks of one tool for the same resource (Checkov tests each of the four
public access block settings separately) count once.
"""

from __future__ import annotations

import json
import re
from collections import defaultdict
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from iacaudit.model import Finding, Resource, Rule


@dataclass(frozen=True, slots=True)
class ToolFinding:
    tool: str
    check: str
    file: str
    start: int
    end: int
    resource: str


def _rel(path: str, root: str | None = None) -> str:
    """A tool's path made relative to the scanned folder: Checkov writes /name/file.tf or /abs/path/name/file.tf,
    Trivy writes paths relative to the folder it was given."""
    text = "/" + path.replace("\\", "/").lstrip("/")
    if root:
        marker = "/" + root.replace("\\", "/").strip("/") + "/"
        at = text.find(marker)
        if at >= 0:
            text = text[at + len(marker) :]
    return text.lstrip("/").removeprefix("./")


def read_checkov(data: Any, root: str | None = None) -> list[ToolFinding]:
    blocks = data if isinstance(data, list) else [data]
    out = []
    for block in blocks:
        if not isinstance(block, dict):
            continue
        for f in (block.get("results") or {}).get("failed_checks") or []:
            lines = f.get("file_line_range") or [0, 0]
            out.append(
                ToolFinding(
                    "checkov",
                    f["check_id"],
                    _rel(f.get("file_path") or f.get("repo_file_path", ""), root),
                    int(lines[0]),
                    int(lines[-1]),
                    str(f.get("resource", "")),
                )
            )
    return out


_TRIVY_ID = re.compile(r"^(?:AVD-)?([A-Z]+)-?0*([0-9]+)$")


def trivy_id(raw: str) -> str:
    """One spelling for each Trivy check. Reports and versions differ: AVD-AWS-0088 and AWS-0088, KSV017 and
    AVD-KSV-0017, DS002 and AVD-DS-0002 are the same checks. They all become PREFIX-NNNN: AWS-0088, KSV-0017."""
    match = _TRIVY_ID.match(raw.strip().upper())
    if match is None:
        return raw
    return f"{match.group(1)}-{int(match.group(2)):04d}"


def read_trivy(data: Any, root: str | None = None) -> list[ToolFinding]:
    out = []
    for result in (data or {}).get("Results") or []:
        target = _rel(result.get("Target", ""), root)
        for m in result.get("Misconfigurations") or []:
            if m.get("Status", "FAIL") != "FAIL":
                continue
            cause = m.get("CauseMetadata") or {}
            out.append(
                ToolFinding(
                    "trivy",
                    trivy_id(m.get("AVDID") or m.get("ID") or ""),
                    target,
                    int(cause.get("StartLine") or 0),
                    int(cause.get("EndLine") or 0),
                    str(cause.get("Resource", "")),
                )
            )
    return out


def load(path: Path, tool: str, root: str | None = None) -> list[ToolFinding]:
    data = json.loads(path.read_text(encoding="utf-8-sig") or "null")
    return read_checkov(data, root) if tool == "checkov" else read_trivy(data, root)


def mapping(rules: list[Rule], tool: str) -> dict[str, list[str]]:
    """tool check id -> the iacaudit rules it corresponds to."""
    out: dict[str, list[str]] = defaultdict(list)
    for r in rules:
        for check in r.checkov if tool == "checkov" else r.trivy:
            out[check if tool == "checkov" else trivy_id(check)].append(r.id)
    return dict(out)


@dataclass(slots=True)
class RuleCount:
    both: int = 0
    only_ours: int = 0
    only_theirs: int = 0


@dataclass(slots=True)
class Comparison:
    tool: str
    per_rule: dict[str, RuleCount] = field(default_factory=dict)
    outside: int = 0  # the tool's findings for checks no iacaudit rule maps to
    disagreements: list[dict[str, Any]] = field(default_factory=list)

    @property
    def both(self) -> int:
        return sum(c.both for c in self.per_rule.values())

    @property
    def only_ours(self) -> int:
        return sum(c.only_ours for c in self.per_rule.values())

    @property
    def only_theirs(self) -> int:
        return sum(c.only_theirs for c in self.per_rule.values())


def _overlap(a: tuple[int, int], b: tuple[int, int]) -> bool:
    if a[0] == 0 or b[0] == 0:
        return True  # a tool that gives no line: the file is the location
    return a[0] <= b[1] and b[0] <= a[1]


def _per_line(frameworks: tuple[str, ...]) -> bool:
    """Dockerfile rules and credential rules are located by line; the others by resource."""
    return frameworks == ("dockerfile",) or len(frameworks) == 4


def compare(
    ours: list[Finding],
    theirs: list[ToolFinding],
    rules: list[Rule],
    tool: str,
    resources: list[Resource] | None = None,
) -> Comparison:
    """resources: the scanned resources. A tool finding inside one of them is located at the resource, so that a
    tool reporting each container (or each ingress rule) separately still counts once per resource, as iacaudit does."""
    table = mapping(rules, tool)
    kinds = {r.id: r.frameworks for r in rules}
    spans: dict[str, list[tuple[int, int]]] = defaultdict(list)
    for res in resources or []:
        if res.framework != "dockerfile":
            spans[res.file].append((res.line, max(res.end_line, res.line)))
    result = Comparison(tool)
    locations: dict[tuple[str, str, int], tuple[set[str], int, int, ToolFinding]] = {}
    for t in theirs:
        mapped = table.get(t.check)
        if not mapped:
            result.outside += 1
            continue
        start, end = t.start, t.end
        if not _per_line(kinds[mapped[0]]):
            inside = [s for s in spans.get(t.file, []) if s[0] <= t.start <= s[1]]
            if inside:
                start, end = min(inside, key=lambda s: s[1] - s[0])
        key = (mapped[0], t.file, start)
        entry = locations.get(key)
        if entry is None:
            locations[key] = (set(mapped), start, end, t)
        else:
            entry[0].update(mapped)
    used: set[tuple[str, str, int]] = set()
    mine: list[Finding] = []
    seen: set[tuple[str, str, int]] = set()
    for f in ours:
        if f.suppressed is not None or not (f.rule.checkov if tool == "checkov" else f.rule.trivy):
            continue
        place = (f.rule.id, f.file, f.resource_line)
        if _per_line(kinds[f.rule.id]):
            place = (f.rule.id, f.file, f.line)  # Dockerfile instructions and credentials: each line is a finding
        if place not in seen:  # one location per resource: two containers of one pod are one finding
            seen.add(place)
            mine.append(f)
    for f in mine:
        count = result.per_rule.setdefault(f.rule.id, RuleCount())
        span = (f.resource_line, f.resource_end)
        if _per_line(kinds[f.rule.id]):
            span = (f.line, f.line)
        match = next(
            (
                k
                for k, (ids, start, end, _) in locations.items()
                if k not in used and f.rule.id in ids and k[1] == f.file and _overlap(span, (start, end))
            ),
            None,
        )
        if match is None:
            count.only_ours += 1
            result.disagreements.append(
                {
                    "side": "iacaudit only",
                    "rule": f.rule.id,
                    "file": f.file,
                    "line": f.line,
                    "resource": f.resource,
                    "message": f.message,
                }
            )
        else:
            used.add(match)
            count.both += 1
    for key, (ids, start, _end, t) in locations.items():
        if key in used:
            continue
        rule_id = sorted(ids)[0]
        result.per_rule.setdefault(rule_id, RuleCount()).only_theirs += 1
        result.disagreements.append(
            {
                "side": f"{tool} only",
                "rule": rule_id,
                "check": t.check,
                "file": t.file,
                "line": start,
                "resource": t.resource,
            }
        )
    result.per_rule = dict(sorted(result.per_rule.items()))
    return result


def to_dict(c: Comparison) -> dict[str, Any]:
    return {
        "tool": c.tool,
        "both": c.both,
        "only_iacaudit": c.only_ours,
        "only_tool": c.only_theirs,
        "outside": c.outside,
        "per_rule": {
            rule: {"both": n.both, "only_iacaudit": n.only_ours, "only_tool": n.only_theirs}
            for rule, n in c.per_rule.items()
        },
        "disagreements": sorted(c.disagreements, key=lambda d: (d["rule"], d["file"], d["line"], d["side"])),
    }
