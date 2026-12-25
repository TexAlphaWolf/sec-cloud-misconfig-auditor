from __future__ import annotations

import json

import pytest

from conftest import ROOT, rules_of
from iacaudit import report
from iacaudit.engine import IGNORE
from iacaudit.rules import REGISTRY, all_rules, rule

TF_IGNORED = """
# iacaudit:ignore AWS032 internal alerts only, no personal data
resource "aws_sns_topic" "a" {
  name = "a"
}

resource "aws_sns_topic" "b" {
  # iacaudit:ignore ALL sandbox account
  name = "b"
}

resource "aws_sns_topic" "c" {
  name = "c" // iacaudit:ignore AWS001,AWS002 wrong rules
}
"""


def test_ignore_comments(scan) -> None:
    result = scan({"main.tf": TF_IGNORED})
    by_resource = {f.resource: f for f in result.findings}
    assert by_resource["aws_sns_topic.a"].suppressed == "internal alerts only, no personal data"
    assert by_resource["aws_sns_topic.b"].suppressed == "sandbox account"
    assert by_resource["aws_sns_topic.c"].suppressed is None
    assert [f.resource for f in result.active] == ["aws_sns_topic.c"]


def test_ignore_in_yaml_and_dockerfile(scan) -> None:
    result = scan(
        {
            "pod.yaml": """
            apiVersion: v1
            kind: Pod
            metadata: {name: p}
            spec:
              containers:
                # iacaudit:ignore K8S013 the tag is pinned by the deploy job
                - name: app
                  image: app:latest
            """,
            "Dockerfile": "FROM python:3.14\n# iacaudit:ignore DKR001\nUSER root\nHEALTHCHECK CMD true\n",
        }
    )
    suppressed = {f.rule.id: f.suppressed for f in result.findings if f.suppressed is not None}
    assert suppressed == {"K8S013": "the tag is pinned by the deploy job", "DKR001": "no reason given"}
    match = IGNORE.search("  # iacaudit:ignore AWS001, AWS002   two rules  ")
    assert match is not None and match.groups() == ("AWS001, AWS002", "two rules")


def test_only_skip_and_min_severity(scan) -> None:
    files = {
        "main.tf": 'resource "aws_sns_topic" "t" {}\nresource "aws_db_instance" "d" {\n  publicly_accessible = true\n}\n'
    }
    assert rules_of(scan(files)) == ["AWS010", "AWS011", "AWS032"]
    assert rules_of(scan(files, only={"AWS010"})) == ["AWS010"]
    assert rules_of(scan(files, skip={"AWS010"})) == ["AWS011", "AWS032"]
    assert rules_of(scan(files, min_severity="medium")) == ["AWS010", "AWS011"]
    assert rules_of(scan(files, min_severity="critical")) == []


def test_registry_rejects_duplicates_and_rules_are_complete() -> None:
    with pytest.raises(ValueError, match="duplicate"):
        rule("AWS001", "t", "low", ("terraform",), "w", "f")(lambda project: iter(()))
    assert len(REGISTRY) == len(all_rules())
    for r, _ in all_rules():
        assert r.severity in ("critical", "high", "medium", "low")
        assert r.why.endswith(".") and r.fix.endswith(".") and r.title[0].isupper()
        assert all(c.startswith(("CKV_", "CKV2_")) for c in r.checkov)
        assert all(c.startswith(("AVD-AWS-", "KSV", "DS")) for c in r.trivy)


def test_text_report(scan) -> None:
    result = scan({"main.tf": TF_IGNORED, "bad.yaml": "apiVersion: v1\nkind: Pod\n  x: [\n"})
    text = report.to_text(result)
    assert "main.tf:11: LOW AWS032 SNS topic is not encrypted\n    aws_sns_topic.c: no KMS key" in text
    assert "suppressed" not in text.split("\n")[0]
    assert "bad.yaml: not loaded: not valid YAML" in text
    assert text.rstrip().endswith("1 findings (1 low), 2 suppressed, 1 files not loaded")
    shown = report.to_text(result, show_suppressed=True)
    assert "(suppressed: sandbox account)" in shown
    empty = report.to_text(scan({"x.txt": "nothing"}))
    assert empty == "0 files, 0 resources, 59 rules: 0 findings (none)\n"


def test_json_and_markdown_reports(scan) -> None:
    result = scan(
        {
            "main.tf": TF_IGNORED
            + 'resource "aws_db_instance" "d" {\n  publicly_accessible = true\n  identifier = "a|b"\n}\n',
            "bad.yaml": "apiVersion: v1\nkind: Pod\n  x: [\n",
        }
    )
    data = json.loads(report.to_json(result))
    assert data["summary"]["by_severity"] == {"critical": 0, "high": 1, "medium": 1, "low": 1}
    assert data["summary"]["suppressed"] == 2 and data["errors"][0]["file"] == "bad.yaml"
    assert {f.get("suppressed") for f in data["findings"]} == {
        None,
        "sandbox account",
        "internal alerts only, no personal data",
    }
    md = report.to_markdown(result)
    assert "**3 findings** (1 high, 1 medium, 1 low)" in md and "2 findings suppressed" in md
    assert "| high | AWS010 RDS instance is publicly accessible | `main.tf:" in md
    assert "- `bad.yaml`: not valid YAML" in md
    assert report.render(result, "json") == report.to_json(result)
    assert report.render(result, "markdown") == md
    assert report.render(result, "text") == report.to_text(result)


def test_sarif_report(scan) -> None:
    result = scan({"main.tf": TF_IGNORED, "bad.yaml": "apiVersion: v1\nkind: Pod\n  x: [\n"})
    sarif = json.loads(report.render(result, "sarif", prefix="infra/"))
    assert sarif["version"] == "2.1.0"
    run = sarif["runs"][0]
    rules = run["tool"]["driver"]["rules"]
    assert len(rules) == 59 and rules[0]["id"] == "AWS001" and rules[0]["properties"]["security-severity"] == "9.5"
    assert rules[0]["helpUri"].endswith("docs/rules.md#aws001")
    results = run["results"]
    assert {r["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] for r in results} == {"infra/main.tf"}
    assert all(rules[r["ruleIndex"]]["id"] == r["ruleId"] for r in results)
    suppressed = [r for r in results if "suppressions" in r]
    assert len(suppressed) == 2 and suppressed[0]["suppressions"][0]["kind"] == "inSource"
    assert results[0]["partialFingerprints"]["iacaudit/v1"].startswith("AWS032/main.tf/aws_sns_topic.")
    notes = run["invocations"][0]["toolExecutionNotifications"]
    assert notes[0]["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] == "infra/bad.yaml"


def test_rule_catalogue_and_docs() -> None:
    rules = [r for r, _ in all_rules()]
    text = report.catalogue(rules)
    assert text.splitlines()[0].startswith("AWS001  critical")
    data = json.loads(report.catalogue(rules, "json"))
    assert data[0]["checkov"] == ["CKV_AWS_20", "CKV_AWS_57"]
    md = report.catalogue(rules, "markdown")
    assert (ROOT / "docs" / "rules.md").read_text(encoding="utf-8") == md, (
        "run: iacaudit rules -f markdown -o docs/rules.md"
    )
