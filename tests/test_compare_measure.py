from __future__ import annotations

import json
from pathlib import Path

from iacaudit import compare, engine, measure
from iacaudit.rules import all_rules

RULES = [r for r, _ in all_rules()]

PROJECT = {
    "main.tf": """
    resource "aws_security_group" "g" {
      ingress {
        from_port   = 22
        to_port     = 22
        protocol    = "tcp"
        cidr_blocks = ["0.0.0.0/0"]
      }
    }

    resource "aws_sns_topic" "t" {
      name = "t"
    }
    """,
    "k8s/pod.yaml": """
    apiVersion: v1
    kind: Pod
    metadata: {name: p}
    spec:
      containers:
        - name: a
          image: app:latest
        - name: b
          image: app:latest
    """,
    "Dockerfile": "FROM python:latest\nUSER app\nHEALTHCHECK CMD true\n",
}


def checkov_report(root: str) -> list[dict[str, object]]:
    def failed(check: str, path: str, lines: list[int], resource: str) -> dict[str, object]:
        return {"check_id": check, "file_path": path, "file_line_range": lines, "resource": resource}

    return [
        {
            "check_type": "terraform",
            "results": {
                "failed_checks": [
                    failed("CKV_AWS_24", "/main.tf", [1, 8], "aws_security_group.g"),
                    failed("CKV_AWS_26", "/main.tf", [10, 12], "aws_sns_topic.t"),
                    failed("CKV_AWS_26", "/main.tf", [10, 12], "aws_sns_topic.t"),  # twice: counted once
                    failed("CKV_AWS_999", "/main.tf", [1, 8], "aws_security_group.g"),  # no rule for it
                ]
            },
        },
        {
            "check_type": "kubernetes",
            "results": {"failed_checks": [failed("CKV_K8S_14", f"/{root}/k8s/pod.yaml", [1, 9], "Pod.default.p")]},
        },
        {
            "check_type": "dockerfile",
            "results": {
                "failed_checks": [
                    failed("CKV_DOCKER_7", "/Dockerfile", [1, 1], "Dockerfile.FROM"),
                    failed("CKV_DOCKER_3", "/Dockerfile", [1, 3], "Dockerfile."),  # we see a USER: theirs only
                ]
            },
        },
        "not a block",
    ]


def trivy_report() -> dict[str, object]:
    def m(check: str, start: int, end: int, status: str = "FAIL", key: str = "AVDID") -> dict[str, object]:
        return {key: check, "Status": status, "CauseMetadata": {"Resource": "x", "StartLine": start, "EndLine": end}}

    return {
        "Results": [
            {"Target": "main.tf", "Misconfigurations": [m("AVD-AWS-0107", 3, 7), m("AVD-AWS-0095", 10, 12, "PASS")]},
            {"Target": "k8s/pod.yaml", "Misconfigurations": [m("KSV013", 6, 7, key="ID"), m("AVD-KSV-0013", 8, 9)]},
            {"Target": "Dockerfile"},
        ]
    }


def test_read_checkov_and_trivy(tmp_path: Path) -> None:
    path = tmp_path / "c.json"
    path.write_text(json.dumps(checkov_report("proj")), encoding="utf-8")
    found = compare.load(path, "checkov", "proj")
    assert [(f.check, f.file, f.start, f.end) for f in found][:2] == [
        ("CKV_AWS_24", "main.tf", 1, 8),
        ("CKV_AWS_26", "main.tf", 10, 12),
    ]
    assert found[4].file == "k8s/pod.yaml"
    t = compare.read_trivy(trivy_report())
    assert [(f.check, f.file, f.start) for f in t] == [
        ("AWS-0107", "main.tf", 3),
        ("KSV-0013", "k8s/pod.yaml", 6),
        ("KSV-0013", "k8s/pod.yaml", 8),
    ]
    assert compare.read_trivy(None) == [] and compare.read_checkov({"results": {}}) == []
    assert compare.trivy_id("custom check") == "custom check"
    assert compare._rel(r"C:\work\proj\a\b.tf", "proj") == "a/b.tf" and compare._rel("./x.tf") == "x.tf"


def test_compare_counts_agreement_per_resource(write) -> None:
    root = write(PROJECT)
    result = engine.scan(root)
    c = compare.compare(result.findings, compare.read_checkov(checkov_report("proj"), "proj"), result.rules, "checkov")
    assert c.per_rule["AWS006"].both == 1 and c.per_rule["AWS032"].both == 1
    assert c.per_rule["K8S013"].both == 1  # two containers of one pod: one location for both tools
    assert c.per_rule["DKR002"].both == 1
    assert c.per_rule["DKR001"].only_theirs == 1
    assert c.outside == 1
    assert c.per_rule["K8S011"].only_ours == 1  # Checkov's report above leaves it out
    d = compare.to_dict(c)
    assert d["both"] == c.both and d["only_iacaudit"] == c.only_ours and d["only_tool"] == c.only_theirs
    assert d["disagreements"] == sorted(d["disagreements"], key=lambda x: (x["rule"], x["file"], x["line"], x["side"]))
    t = compare.compare(result.findings, compare.read_trivy(trivy_report()), result.rules, "trivy")
    assert t.per_rule["AWS006"].both == 1 and t.per_rule["K8S013"].both == 1 and t.per_rule["K8S013"].only_theirs == 1


def test_overlap() -> None:
    assert (
        compare._overlap((0, 0), (5, 6)) and compare._overlap((3, 9), (5, 6)) and not compare._overlap((1, 2), (5, 6))
    )


def _results(tmp: Path, corpora: Path) -> Path:
    results = tmp / "results"
    (results / "demo").mkdir(parents=True)
    (results / "demo" / "checkov.json").write_text(json.dumps(checkov_report("demo")), encoding="utf-8")
    (results / "demo" / "trivy.json").write_text(json.dumps(trivy_report()), encoding="utf-8")
    (results / "crashed").mkdir()
    (results / "crashed" / "checkov.json").write_text("[]", encoding="utf-8")
    (results / "timings.json").write_text(
        json.dumps(
            {
                "demo": {"iacaudit": 1.5, "checkov": 9.25, "trivy": 2.0, "checkov_exit": 1},
                "crashed": {"checkov_exit": 2, "trivy_exit": 1},
            }
        ),
        encoding="utf-8",
    )
    (results / "versions.json").write_text(json.dumps({"checkov": "3.2.0", "trivy": "0.60.0"}), encoding="utf-8")
    (results / "trap").mkdir()
    (results / "trap" / "checkov.json").write_text(
        json.dumps({"results": {"failed_checks": [
            {"check_id": "CKV_AWS_24", "file_path": "/terraform/aws006-pos/main.tf", "file_line_range": [1, 9]},
            {"check_id": "CKV_AWS_24", "file_path": "/terraform/aws006-neg/main.tf", "file_line_range": [1, 9]},
            {"check_id": "CKV_AWS_24", "file_path": "/elsewhere/main.tf", "file_line_range": [1, 9]},
        ]}}),
        encoding="utf-8",
    )  # fmt: skip
    listing = tmp / "corpora.json"
    listing.write_text(
        json.dumps({"corpora": [
            {"name": "demo", "url": "https://example.com/demo", "commit": "abc", "kind": "vulnerable by design"},
            {"name": "crashed", "url": "https://example.com/crashed", "commit": "def", "kind": "maintained"},
            {"name": "absent", "url": "https://example.com/absent", "commit": "0", "kind": "maintained"},
        ]}),
        encoding="utf-8",
    )  # fmt: skip
    return results


def test_measure_end_to_end(tmp_path: Path, write, trap: Path) -> None:
    corpora = tmp_path / "corpora"
    demo = write(PROJECT)
    corpora.mkdir()
    demo.rename(corpora / "demo")
    (corpora / "crashed").mkdir()
    (corpora / "crashed" / "Dockerfile").write_text("FROM python:3.14\n", encoding="utf-8")
    results = _results(tmp_path, corpora)
    data = measure.measure(tmp_path / "corpora.json", corpora, results, trap)
    assert [r["name"] for r in data["corpora"]] == ["demo", "crashed"]
    demo_row, crashed = data["corpora"]
    assert demo_row["comparison"]["checkov"]["both"] == 4 and demo_row["wall_seconds"] == {
        "iacaudit": 1.5,
        "checkov": 9.25,
        "trivy": 2.0,
    }
    assert crashed["tool_failed"] == ["checkov", "trivy"] and crashed["comparison"] == {}
    assert data["totals"]["checkov"]["corpora"] == 1 and 0 < data["totals"]["checkov"]["agreement"] < 1
    t = data["trap"]["tools"]
    assert t["iacaudit"]["recall"] == 1.0 and t["iacaudit"]["false_alarms"] == 0
    ck = t["checkov"]
    assert ck["found"] == 1 and ck["false_alarms"] == 1 and ck["false_alarm_cases"][0]["case"] == "terraform/aws006-neg"
    assert "trivy" not in t
    assert measure.headline(data).startswith("2 repositories")
    out = tmp_path / "out"
    measure.write(data, out)
    md = (out / "measure.md").read_text(encoding="utf-8")
    assert "| [demo](https://example.com/demo/tree/abc) | vulnerable by design |" in md and "| crashed |" in md
    assert "checkov false alarms: `terraform/aws006-neg`" in md
    assert (out / "measure.png").stat().st_size > 10_000
    assert measure.to_markdown(json.loads((out / "measure.json").read_text(encoding="utf-8"))) == md


def test_measure_without_trap_or_tools(tmp_path: Path) -> None:
    listing = tmp_path / "corpora.json"
    listing.write_text(json.dumps({"corpora": []}), encoding="utf-8")
    data = measure.measure(listing, tmp_path, tmp_path, None)
    assert data["corpora"] == [] and "trap" not in data and data["totals"]["checkov"]["agreement"] is None
    assert "Measurement" in measure.to_markdown(data)
    measure.figure(data, tmp_path / "f.png")
    assert (tmp_path / "f.png").exists()
    assert measure._json(tmp_path / "none.json") == {}
    (tmp_path / "list.json").write_text("[1]", encoding="utf-8")
    assert measure._json(tmp_path / "list.json") == {}
