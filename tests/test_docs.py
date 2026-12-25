"""Every number the README and the method quote comes from docs/results/measure.json (or the timings and versions
next to it), and the committed measure.md is exactly what `iacaudit render` makes of the JSON."""

from __future__ import annotations

import json
import re
from collections import Counter
from pathlib import Path

from iacaudit import measure
from iacaudit.rules import all_rules

ROOT = Path(__file__).resolve().parent.parent
RESULTS = ROOT / "docs" / "results"
M = json.loads((RESULTS / "measure.json").read_text(encoding="utf-8"))
TIMINGS = json.loads((RESULTS / "timings.json").read_text(encoding="utf-8-sig"))
VERSIONS = json.loads((RESULTS / "versions.json").read_text(encoding="utf-8-sig"))
CORPORA = {r["name"]: r for r in M["corpora"]}
TRAP = json.loads((ROOT / "bench" / "trap" / "expected.json").read_text(encoding="utf-8"))["cases"]


def flat(path: Path) -> str:
    """The text with line breaks and indentation collapsed, so a number can be looked for across a wrapped line."""
    return re.sub(r"\s+", " ", path.read_text(encoding="utf-8"))


README = flat(ROOT / "README.md")
METHOD = flat(ROOT / "docs" / "method.md")


def n(value: int) -> str:
    return f"{value:,}"


def pct(value: float) -> str:
    return f"{100 * value:.1f}%"


def test_measure_md_is_rendered_from_the_json() -> None:
    assert (RESULTS / "measure.md").read_text(encoding="utf-8") == measure.to_markdown(M)
    assert (RESULTS / "measure.png").stat().st_size > 50_000


def test_versions_and_machine() -> None:
    assert (M["iacaudit"], VERSIONS["checkov"], VERSIONS["trivy"]) == ("1.0.0", "3.4.17", "0.77.0")
    assert M["versions"]["checkov"] == VERSIONS["checkov"]
    assert "iacaudit 1.0.0, Checkov 3.4.17 and Trivy 0.77.0" in README
    machine = (RESULTS / "machine.txt").read_text(encoding="utf-8")
    assert "i7-12700H" in machine and "32 GB" in machine
    assert "Intel Core i7-12700H with 32 GB of RAM" in README


def test_rules_and_trap_counts() -> None:
    rules = [r for r, _ in all_rules()]
    assert M["rules"]["total"] == len(rules) == 59
    assert "**59 rules**" in README and "59 rules" in (ROOT / "pyproject.toml").read_text(encoding="utf-8")
    assert (M["mapped"]["checkov"], M["mapped"]["trivy"]) == (52, 48)
    assert "52 rules have a Checkov counterpart and 48 a Trivy one" in METHOD
    t = M["trap"]
    positive = sum(1 for c in TRAP.values() if c["expected"])
    assert (t["cases"], t["positive"]) == (len(TRAP), positive) == (196, 109)
    assert "196 cases: 109 planted mistakes, 87 near misses" in README
    assert "holds 196 cases" in METHOD and "109 cases, at least one" in METHOD and "87 cases, at least one" in METHOD
    assert "13 public repositories" in README and len(M["corpora"]) == 13


def test_trap_scores() -> None:
    tools = M["trap"]["tools"]
    i, c, v = tools["iacaudit"], tools["checkov"], tools["trivy"]
    assert (i["found"], i["positive"], i["false_alarms"]) == (109, 109, 0)
    assert f"**Checkov found {c['found']} of {c['positive']} ({pct(c['recall'])})**" in README
    assert f"reported **{c['false_alarms']}** of its {c['negative']} near misses" in README
    assert f"**Trivy found {v['found']} of {v['positive']} ({pct(v['recall'])})**" in README
    assert f"reported **{v['false_alarms']}** of {v['negative']}" in README
    cfn = c["by_framework"]["cloudformation"]
    assert f"**CloudFormation ({cfn['found']} of {cfn['positive']})**" in README


def test_trap_misses_and_false_alarms_quoted() -> None:
    tools = M["trap"]["tools"]
    missed = {t: {m["case"] for m in s["missed"]} for t, s in tools.items()}
    alarms = {t: {m["case"] for m in s["false_alarm_cases"]} for t, s in tools.items()}
    # Checkov in CloudFormation, and SSH from ::/0
    assert {
        "cloudformation/aws016-pos.yaml",
        "cloudformation/aws012-pos.yaml",
        "cloudformation/aws005-pos.yaml",
        "cloudformation/aws008-pos.yaml",
        "terraform/aws006-pos-ipv6",
    } <= missed["checkov"]
    # Trivy: database ports, a separate bucket ACL, a forwarding HTTP listener
    assert {
        "terraform/aws009-pos",
        "cloudformation/aws009-pos.yaml",
        "terraform/aws001-pos",
        "terraform/aws027-pos",
        "cloudformation/aws027-pos.yaml",
    } <= missed["trivy"]
    for tool in ("checkov", "trivy"):
        assert {"terraform/aws029-pos", "cloudformation/aws029-pos.yaml", "kubernetes/k8s017-pos.yaml"} <= missed[tool]
        assert "terraform/aws023-neg" in alarms[tool]
    assert {"terraform/aws005-neg", "terraform/aws018-neg", "terraform/sec001-neg-example"} <= alarms["checkov"]
    assert "terraform/aws011-neg-aurora" in alarms["trivy"]


def test_repositories_and_agreement() -> None:
    files = sum(sum(r["files"].values()) for r in M["corpora"])
    resources = sum(r["resources"] for r in M["corpora"])
    findings = sum(r["findings"] for r in M["corpora"])
    assert (M["totals"]["resources"], M["totals"]["findings"]) == (resources, findings)
    assert f"**13 repositories, {n(files)} files, {n(resources)} resources, {n(findings)} findings.**" in README
    ck, tv = M["totals"]["checkov"], M["totals"]["trivy"]
    assert f"**{pct(ck['agreement'])}**" in README and f"**{pct(tv['agreement'])}**" in README
    assert (
        f"({n(ck['both'])} agreed, {ck['only_iacaudit']} only iacaudit, {ck['only_tool']} only Checkov, {ck['corpora']} repositories"
        in README
    )
    assert (
        f"({n(tv['both'])} agreed, {tv['only_iacaudit']} only iacaudit, {tv['only_tool']} only Trivy, {tv['corpora']} repositories)"
        in README
    )
    assert CORPORA["aws-cloudformation-templates"]["tool_failed"] == ["checkov"]
    assert TIMINGS["aws-cloudformation-templates"]["checkov_exit"] == 2


def test_disagreements_quoted() -> None:
    def side(name: str, tool: str, who: str) -> list[dict[str, object]]:
        return [d for d in CORPORA[name]["comparison"][tool]["disagreements"] if d["side"] == who]

    slash0 = [
        d
        for d in side("aws-cloudformation-templates", "trivy", "iacaudit only")
        if re.search(r"open to \d+\.\d+\.\d+\.\d+/0$", str(d.get("message")))
        and not str(d.get("message")).endswith("0.0.0.0/0")
    ]
    assert len(slash0) == 8 and len({str(d["file"]).rsplit(".", 1)[0] for d in slash0}) == 4
    assert "`192.168.1.0/0` or `198.162.1.0/0`" in README and "iacaudit reports all 8 files" in README
    gpg = side("docker-python", "trivy", "trivy only")
    assert len(gpg) == 18 and {d["rule"] for d in gpg} == {"DKR005"}
    assert "(18 Dockerfiles)" in README
    goat = side("kubernetes-goat", "trivy", "trivy only")
    assert len(goat) == 7 and sum("/templates/" in str(d["file"]) for d in goat) == 6
    examples = side("kubernetes-examples", "trivy", "trivy only")
    assert len(examples) == 17 and all("template" in str(d["file"]) for d in examples)
    assert (
        "6 of the 7 findings only Trivy reports in kubernetes-goat" in README
        and "all 17 in the Kubernetes examples" in README
    )
    modules = [r for name, r in CORPORA.items() if name.startswith("terraform-aws-")]
    assert len(modules) == 6
    res, found = sum(r["resources"] for r in modules), sum(r["findings"] for r in modules)
    only = {t: sum(r["comparison"][t]["only_tool"] for r in modules) for t in ("checkov", "trivy")}
    assert (
        f"({res} resources), iacaudit reports {found} findings; the {only['checkov']} only Checkov and {only['trivy']} only Trivy"
        in README
    )
    secrets = [
        d for name in ("terragoat", "cfngoat") for d in side(name, "checkov", "checkov only") if d["rule"] == "SEC001"
    ]
    assert len(secrets) == 3 and "TerraGoat and CfnGoat (3)" in README


def test_times() -> None:
    names = [r["name"] for r in M["corpora"]]
    total = {tool: round(sum(TIMINGS[name][tool] for name in names), 1) for tool in ("iacaudit", "checkov", "trivy")}
    assert f"**iacaudit {total['iacaudit']} s, Trivy {total['trivy']} s, Checkov {total['checkov']:.1f} s**" in README
    assert f"({TIMINGS['terraform-aws-eks']['checkov']:.1f} s of it on terraform-aws-eks" in README
    inproc = sum(r["scan_seconds"] for r in M["corpora"])
    assert f"iacaudit's scans take {inproc:.1f} s" in README


def test_severity_counts_add_up() -> None:
    for r in M["corpora"]:
        assert sum(r["by_severity"].values()) == r["findings"] == sum(r["by_rule"].values())
    assert sum(Counter(r["kind"] for r in M["corpora"]).values()) == 13
