"""The measurement: iacaudit, Checkov and Trivy on the trap set and on pinned public repositories.

Inputs, as tools/run_real.ps1 leaves them:

    corpora/<name>/                 each repository of bench/corpora.json, checked out at its pinned commit
    results/trap/{checkov,trivy}.json
    results/<name>/{checkov,trivy}.json
    results/timings.json            {"<name>": {"iacaudit": s, "checkov": s, "trivy": s}} (wall time, in Docker)
    results/versions.json           {"checkov": "...", "trivy": "..."}

iacaudit itself is run here, in process, so that its findings carry the resource lines the comparison needs.

The trap set (bench/trap) has one case per file: a resource configured safely except for one planted mistake
(a positive case) or a near miss that must not be reported (a negative case). On it each tool is scored only on
the cases of rules it has a check for: a positive case is found when the tool reports one of its checks that
corresponds to the case's rule; a negative case is a false alarm when it does.

On the repositories there is no ground truth: what is measured is agreement (the same rule on the same resource)
and the disagreements, which are listed so they can be read one by one.
"""

from __future__ import annotations

import importlib
import json
import time
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any

from iacaudit import __version__, compare, engine
from iacaudit.model import FRAMEWORKS, SEVERITIES, Rule
from iacaudit.rules import all_rules

TOOLS = ("checkov", "trivy")


def _case_of(file: str, cases: dict[str, Any]) -> str | None:
    for case in cases:
        if file == case or file.startswith(case + "/"):
            return case
    return None


def _framework(case: str) -> str:
    return {
        "terraform": "terraform",
        "cloudformation": "cloudformation",
        "kubernetes": "kubernetes",
        "docker": "dockerfile",
    }[case.split("/")[0]]


def trap(trap_dir: Path, results: Path, rules: list[Rule]) -> dict[str, Any]:
    cases: dict[str, Any] = json.loads((trap_dir / "expected.json").read_text(encoding="utf-8"))["cases"]
    report = engine.scan(trap_dir)
    found: dict[str, dict[str, set[str]]] = {"iacaudit": defaultdict(set)}
    for f in report.active:
        case = _case_of(f.file, cases)
        if case is not None:
            found["iacaudit"][case].add(f.rule.id)
    covered: dict[str, set[str]] = {"iacaudit": {r.id for r in rules}}
    for tool in TOOLS:
        path = results / "trap" / f"{tool}.json"
        if not path.is_file():
            continue
        table = compare.mapping(rules, tool)
        covered[tool] = {r.id for r in rules if (r.checkov if tool == "checkov" else r.trivy)}
        found[tool] = defaultdict(set)
        for t in compare.load(path, tool, trap_dir.name):
            case = _case_of(t.file, cases)
            if case is not None:
                found[tool][case].update(table.get(t.check, []))
    out: dict[str, Any] = {
        "cases": len(cases),
        "positive": sum(1 for c in cases.values() if c["expected"]),
        "tools": {},
    }
    for tool, per_case in found.items():
        score: dict[str, Any] = {"by_framework": {}}
        totals: Counter[str] = Counter()
        missed, false_alarms = [], []
        for case, entry in sorted(cases.items()):
            framework = _framework(case)
            fw = score["by_framework"].setdefault(
                framework, {"positive": 0, "found": 0, "negative": 0, "false_alarms": 0}
            )
            expected = set(entry["expected"])
            target = expected or _target(case)
            if not target or not target <= covered[tool]:
                continue  # a rule this tool has no check for
            got = per_case.get(case, set())
            if expected:
                fw["positive"] += 1
                totals["positive"] += 1
                if expected & got:
                    fw["found"] += 1
                    totals["found"] += 1
                else:
                    missed.append({"case": case, "expected": sorted(expected), "note": entry["note"]})
            else:
                fw["negative"] += 1
                totals["negative"] += 1
                if target & got:
                    fw["false_alarms"] += 1
                    totals["false_alarms"] += 1
                    false_alarms.append({"case": case, "rule": sorted(target & got), "note": entry["note"]})
        score.update({k: totals[k] for k in ("positive", "found", "negative", "false_alarms")})
        score["recall"] = round(totals["found"] / totals["positive"], 4) if totals["positive"] else None
        score["missed"] = missed
        score["false_alarm_cases"] = false_alarms
        out["tools"][tool] = score
    return out


def _target(case: str) -> set[str]:
    """The rule a negative case is about, from its name: terraform/aws006-neg-https -> AWS006."""
    stem = case.split("/")[-1].removesuffix(".yaml")
    return {stem.split("-")[0].upper()}


def failed(timing: dict[str, Any], tool: str) -> bool:
    """Checkov exits 0 (nothing found) or 1 (findings); anything else is a crash, and its report is not a result.
    Trivy is run with --exit-code 0, so any other code is a failure too."""
    code = timing.get(f"{tool}_exit")
    return isinstance(code, int) and code not in ((0, 1) if tool == "checkov" else (0,))


def corpus(
    root: Path, results: Path, name: str, rules: list[Rule], timing: dict[str, Any] | None = None
) -> dict[str, Any]:
    timing = timing or {}
    started = time.perf_counter()
    report = engine.scan(root)
    elapsed = time.perf_counter() - started
    p = report.project
    by_rule = Counter(f.rule.id for f in report.active)
    out: dict[str, Any] = {
        "files": dict(sorted(Counter(p.files.values()).items())),
        "resources": len(p.resources),
        "load_errors": len(p.errors),
        "findings": len(report.active),
        "suppressed": len(report.findings) - len(report.active),
        "by_severity": {s: sum(1 for f in report.active if f.rule.severity == s) for s in SEVERITIES},
        "by_rule": dict(sorted(by_rule.items())),
        "scan_seconds": round(elapsed, 3),
        "comparison": {},
    }
    out["tool_failed"] = []
    for tool in TOOLS:
        path = results / name / f"{tool}.json"
        if failed(timing, tool):
            out["tool_failed"].append(tool)
            continue
        if not path.is_file():
            continue
        theirs = compare.load(path, tool, name)
        c = compare.compare(report.findings, theirs, rules, tool, p.resources)
        out["comparison"][tool] = compare.to_dict(c) | {"reported": len(theirs)}
    return out


def measure(listing_file: Path, corpora: Path, results: Path, trap_dir: Path | None) -> dict[str, Any]:
    rules = [r for r, _ in all_rules()]
    listing = json.loads(listing_file.read_text(encoding="utf-8"))
    timings = _json(results / "timings.json")
    data: dict[str, Any] = {
        "iacaudit": __version__,
        "versions": _json(results / "versions.json"),
        "rules": {
            "total": len(rules),
            "by_framework": {fw: sum(1 for r in rules if fw in r.frameworks) for fw in FRAMEWORKS},
        },
        "mapped": {tool: sum(1 for r in rules if (r.checkov if tool == "checkov" else r.trivy)) for tool in TOOLS},
        "corpora": [],
    }
    if trap_dir is not None and (trap_dir / "expected.json").is_file():
        data["trap"] = trap(trap_dir, results, rules)
    for entry in listing["corpora"]:
        root = corpora / entry["name"]
        if not root.is_dir():
            continue
        timing = timings.get(entry["name"], {})
        row = {**entry, **corpus(root, results, entry["name"], rules, timing)}
        row["wall_seconds"] = {k: v for k, v in timing.items() if not k.endswith("_exit")}
        data["corpora"].append(row)
    data["totals"] = _totals(data["corpora"])
    return data


def _json(path: Path) -> dict[str, Any]:
    if not path.is_file():
        return {}
    value = json.loads(path.read_text(encoding="utf-8-sig"))
    return value if isinstance(value, dict) else {}


def _totals(rows: list[dict[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {"resources": sum(r["resources"] for r in rows), "findings": sum(r["findings"] for r in rows)}
    for tool in TOOLS:
        both = sum(r["comparison"].get(tool, {}).get("both", 0) for r in rows)
        ours = sum(r["comparison"].get(tool, {}).get("only_iacaudit", 0) for r in rows)
        theirs = sum(r["comparison"].get(tool, {}).get("only_tool", 0) for r in rows)
        compared = sum(1 for r in rows if tool in r["comparison"])
        per_rule: dict[str, Counter[str]] = defaultdict(Counter)
        for r in rows:
            for rule_id, n in r["comparison"].get(tool, {}).get("per_rule", {}).items():
                per_rule[rule_id].update(n)
        out[tool] = {
            "corpora": compared,
            "both": both,
            "only_iacaudit": ours,
            "only_tool": theirs,
            "agreement": round(both / (both + ours + theirs), 4) if both + ours + theirs else None,
            "per_rule": {k: dict(v) for k, v in sorted(per_rule.items())},
        }
    return out


def _pct(value: float | None) -> str:
    return "-" if value is None else f"{100 * value:.1f}%"


def headline(data: dict[str, Any]) -> str:
    parts = [
        f"{len(data['corpora'])} repositories, {data['totals']['resources']:,} resources, {data['totals']['findings']:,} findings"
    ]
    for tool in TOOLS:
        t = data["totals"].get(tool, {})
        if t.get("corpora"):
            parts.append(f"agreement with {tool} {_pct(t['agreement'])}")
    trap_data = data.get("trap")
    if trap_data:
        parts.append(
            "trap recall " + ", ".join(f"{tool} {_pct(s['recall'])}" for tool, s in trap_data["tools"].items())
        )
    return "; ".join(parts)


def to_markdown(data: dict[str, Any]) -> str:
    v = data.get("versions", {})
    out = [
        "# Measurement",
        "",
        f"iacaudit {data['iacaudit']}, Checkov {v.get('checkov', '?')}, Trivy {v.get('trivy', '?')}. "
        f"{data['rules']['total']} rules; {data['mapped']['checkov']} have a Checkov counterpart, {data['mapped']['trivy']} a Trivy one.",
        "",
    ]
    trap_data = data.get("trap")
    if trap_data:
        out += [
            "## Trap set",
            "",
            f"{trap_data['cases']} cases, {trap_data['positive']} with a planted mistake. Each tool is scored on the cases of the rules it has a check for.",
            "",
            "| Tool | Positive cases | Found | Recall | Negative cases | False alarms |",
            "|---|---:|---:|---:|---:|---:|",
        ]
        for tool, s in trap_data["tools"].items():
            out.append(
                f"| {tool} | {s.get('positive', 0)} | {s.get('found', 0)} | {_pct(s['recall'])} | {s.get('negative', 0)} | {s.get('false_alarms', 0)} |"
            )
        out.append("")
        out += ["| Tool | " + " | ".join(FRAMEWORKS) + " |", "|---|" + "---:|" * len(FRAMEWORKS)]
        for tool, s in trap_data["tools"].items():
            cells = []
            for fw in FRAMEWORKS:
                f = s["by_framework"].get(fw, {})
                cells.append(
                    f"{f.get('found', 0)}/{f.get('positive', 0)} found, {f.get('false_alarms', 0)}/{f.get('negative', 0)} false"
                    if f.get("positive") or f.get("negative")
                    else "-"
                )
            out.append(f"| {tool} | " + " | ".join(cells) + " |")
        out.append("")
        for tool, s in trap_data["tools"].items():
            if s["missed"] or s["false_alarm_cases"]:
                out.append(
                    f"{tool} missed: "
                    + (", ".join(f"`{m['case']}` ({m['note']})" for m in s["missed"]) or "none")
                    + "."
                )
                out.append("")
                out.append(
                    f"{tool} false alarms: "
                    + (", ".join(f"`{m['case']}` ({m['note']})" for m in s["false_alarm_cases"]) or "none")
                    + "."
                )
                out.append("")
    out += [
        "## Repositories",
        "",
        "| Repository | Kind | Files | Resources | Findings | iacaudit s | Agreed with Checkov | Only iacaudit | Only Checkov | Agreed with Trivy | Only iacaudit | Only Trivy |",
        "|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|",
    ]
    for r in data["corpora"]:
        cells = []
        for tool in TOOLS:
            c = r["comparison"].get(tool)
            if c:
                cells += [str(c["both"]), str(c["only_iacaudit"]), str(c["only_tool"])]
            else:
                cells += ["crashed", "", ""] if tool in r.get("tool_failed", []) else ["-", "-", "-"]
        out.append(
            f"| [{r['name']}]({r['url']}/tree/{r['commit']}) | {r['kind']} | {sum(r['files'].values())} | {r['resources']:,} | {r['findings']:,} | {r['scan_seconds']:.2f} | "
            + " | ".join(cells)
            + " |"
        )
    t = data["totals"]
    out += [
        "",
        f"Agreement (agreed / all findings of the mapped rules): Checkov {_pct(t['checkov']['agreement'])}, Trivy {_pct(t['trivy']['agreement'])}.",
        "",
    ]
    times = [r for r in data["corpora"] if r.get("wall_seconds")]
    if times:
        out += [
            "## Wall time in Docker (seconds)",
            "",
            "| Repository | iacaudit | Checkov | Trivy |",
            "|---|---:|---:|---:|",
        ]
        for r in times:
            w = r["wall_seconds"]
            out.append(
                f"| {r['name']} | "
                + " | ".join(
                    f"{w[k]:.1f}" if isinstance(w.get(k), (int, float)) else "-"
                    for k in ("iacaudit", "checkov", "trivy")
                )
                + " |"
            )
        out.append("")
    out += [
        "## Per rule (all repositories)",
        "",
        "| Rule | Findings | Checkov: agreed / only iacaudit / only Checkov | Trivy: agreed / only iacaudit / only Trivy |",
        "|---|---:|---|---|",
    ]
    counts: Counter[str] = Counter()
    for r in data["corpora"]:
        counts.update(r["by_rule"])
    for rule_id in sorted(set(counts) | set(t["checkov"]["per_rule"]) | set(t["trivy"]["per_rule"])):
        cells = []
        for tool in TOOLS:
            n = t[tool]["per_rule"].get(rule_id)
            cells.append(f"{n.get('both', 0)} / {n.get('only_iacaudit', 0)} / {n.get('only_tool', 0)}" if n else "-")
        out.append(f"| {rule_id} | {counts.get(rule_id, 0)} | " + " | ".join(cells) + " |")
    out.append("")
    return "\n".join(out)


def figure(data: dict[str, Any], path: Path) -> None:
    matplotlib = importlib.import_module("matplotlib")
    matplotlib.use("Agg")
    plt = importlib.import_module("matplotlib.pyplot")
    colors = {"iacaudit": "#2f6db5", "checkov": "#d08a1e", "trivy": "#3a9a5b"}
    fig, axes = plt.subplots(1, 3, figsize=(16, 5.2), gridspec_kw={"width_ratios": [1.1, 1.3, 1.3]})

    ax = axes[0]
    trap_data = data.get("trap", {"tools": {}})
    tools = list(trap_data["tools"])
    width = 0.8 / max(len(tools), 1)
    for i, tool in enumerate(tools):
        s = trap_data["tools"][tool]["by_framework"]
        values = [100 * s[fw]["found"] / s[fw]["positive"] if s.get(fw, {}).get("positive") else 0 for fw in FRAMEWORKS]
        ax.bar([x + i * width for x in range(len(FRAMEWORKS))], values, width, label=tool, color=colors.get(tool))
    ax.set_xticks(
        [x + width * (len(tools) - 1) / 2 for x in range(len(FRAMEWORKS))],
        ["Terraform", "CloudFormation", "Kubernetes", "Dockerfile"],
        fontsize=9,
    )
    ax.set_ylim(0, 118)
    ax.set_yticks(range(0, 101, 20))
    ax.set_ylabel("planted mistakes found (%)")
    ax.set_title("Trap set: mistakes found, on the rules each tool covers", fontsize=11)
    if tools:
        ax.legend(loc="upper center", ncol=len(tools), frameon=False)

    groups = {"AWS": "AWS (TF + CFN)", "K8S": "Kubernetes", "DKR": "Dockerfile", "SEC": "Credentials"}
    for ax, tool in zip(axes[1:], TOOLS, strict=True):
        per = data["totals"][tool]["per_rule"]
        sums: dict[str, Counter[str]] = {label: Counter() for label in groups.values()}
        for rule_id, n in per.items():
            sums[groups[rule_id[:3]]].update(n)
        labels = [label for label in groups.values() if sum(sums[label].values())]
        parts = [
            ("both", "#8a8a8a", "both"),
            ("only_iacaudit", colors["iacaudit"], "only iacaudit"),
            ("only_tool", colors[tool], f"only {tool}"),
        ]
        left = [0.0] * len(labels)
        for key, color, name in parts:
            shares = [100 * sums[k][key] / sum(sums[k].values()) for k in labels]
            ax.barh(labels, shares, left=left, color=color, label=name)
            for y, (x0, w, k) in enumerate(zip(left, shares, labels, strict=True)):
                if w >= 7:
                    ax.text(x0 + w / 2, y, f"{sums[k][key]:,}", ha="center", va="center", color="white", fontsize=9)
            left = [a + b for a, b in zip(left, shares, strict=True)]
        ax.set_xlim(0, 100)
        ax.set_title(f"Repositories: the same finding in iacaudit and {tool.capitalize()}", fontsize=11)
        ax.set_xlabel("share of the findings of the mapped rules (%), with counts")
        ax.invert_yaxis()
        if labels:
            ax.legend(loc="upper center", bbox_to_anchor=(0.5, -0.16), ncol=3, frameon=False)
    fig.suptitle(
        f"iacaudit {data['iacaudit']} against Checkov {data.get('versions', {}).get('checkov', '?')} and Trivy {data.get('versions', {}).get('trivy', '?')}"
    )
    fig.tight_layout()
    path.parent.mkdir(parents=True, exist_ok=True)
    fig.savefig(path, dpi=130)
    plt.close(fig)


def write(data: dict[str, Any], out: Path) -> None:
    out.mkdir(parents=True, exist_ok=True)
    (out / "measure.json").write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8", newline="\n")
    (out / "measure.md").write_text(to_markdown(data), encoding="utf-8", newline="\n")
    figure(data, out / "measure.png")
