from __future__ import annotations

import json
from pathlib import Path

import pytest

from iacaudit import __version__, demo
from iacaudit.cli import main, parser
from test_compare_measure import _results, checkov_report, trivy_report


@pytest.fixture
def project(tmp_path: Path) -> Path:
    demo.write(tmp_path / "demo")
    return tmp_path / "demo"


def test_scan_text_and_exit_codes(project: Path, capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["scan", str(project)]) == 1
    out = capsys.readouterr().out
    assert "terraform/main.tf:" in out and "26 findings (4 critical, 8 high, 5 medium, 9 low), 1 suppressed" in out
    assert main(["scan", str(project), "--fail-on", "none"]) == 0
    assert main(["scan", str(project), "--fail-on", "critical", "--skip", "AWS001,AWS016,SEC001,K8S001"]) == 0
    assert main(["scan", str(project), "--fail-on", "critical"]) == 1
    assert main(["scan", str(project), "--only", "aws031", "--show-suppressed"]) == 0
    assert "suppressed: the bastion needs a public address" in capsys.readouterr().out
    assert main(["scan", str(project), "--min-severity", "critical", "-f", "json"]) == 1
    assert json.loads(capsys.readouterr().out)["summary"]["rules"] == 9


def test_scan_writes_reports(
    project: Path, tmp_path: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.chdir(project.parent)
    for fmt in ("json", "sarif", "markdown", "text"):
        out = tmp_path / "reports" / f"r.{fmt}"
        assert main(["scan", "demo/terraform", "-f", fmt, "-o", str(out)]) == 1
        assert out.read_text(encoding="utf-8")
    assert "findings ->" in capsys.readouterr().err
    sarif = json.loads((tmp_path / "reports" / "r.sarif").read_text(encoding="utf-8"))
    assert sarif["runs"][0]["results"][0]["locations"][0]["physicalLocation"]["artifactLocation"]["uri"].startswith(
        "demo/terraform/"
    )
    monkeypatch.chdir(project)
    assert main(["scan", "-f", "sarif", "-o", str(tmp_path / "here.sarif")]) == 1
    here = json.loads((tmp_path / "here.sarif").read_text(encoding="utf-8"))
    assert (
        here["runs"][0]["results"][0]["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
        == "cloudformation/logs.yaml"
    )
    monkeypatch.chdir(tmp_path / "reports")
    assert main(["scan", str(project / "docker" / "Dockerfile"), "-f", "sarif", "-o", "-"]) == 1
    outside = json.loads(capsys.readouterr().out)
    assert (
        outside["runs"][0]["results"][0]["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] == "Dockerfile"
    )


def test_scan_usage_errors(project: Path, tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["scan", str(tmp_path / "missing")]) == 2
    assert main(["scan", str(project), "--only", "AWS999"]) == 2
    assert "unknown rule AWS999" in capsys.readouterr().err
    (project / "broken.yaml").write_text("apiVersion: v1\nkind: Pod\n  x: [\n", encoding="utf-8")
    assert main(["scan", str(project), "--strict"]) == 2
    with pytest.raises(SystemExit):
        parser().parse_args(["--version"])
    assert __version__ in capsys.readouterr().out


def test_rules_and_demo(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["rules"]) == 0
    assert capsys.readouterr().out.count("\n") == 59
    assert main(["rules", "-f", "json", "-o", str(tmp_path / "rules.json")]) == 0
    assert len(json.loads((tmp_path / "rules.json").read_text(encoding="utf-8"))) == 59
    assert main(["demo", str(tmp_path / "d")]) == 0
    assert capsys.readouterr().out.count("\n") == 4
    key = (tmp_path / "d" / "terraform" / "main.tf").read_text(encoding="utf-8")
    assert demo.KEY_ID in key and "@KEY_ID@" not in key


def test_compare_command(tmp_path: Path, write, capsys: pytest.CaptureFixture[str]) -> None:
    from test_compare_measure import PROJECT

    root = write(PROJECT)
    (tmp_path / "c.json").write_text(json.dumps(checkov_report("proj")), encoding="utf-8")
    (tmp_path / "t.json").write_text(json.dumps(trivy_report()), encoding="utf-8")
    out = tmp_path / "cmp.json"
    assert (
        main(
            [
                "compare",
                str(root),
                "--checkov",
                str(tmp_path / "c.json"),
                "--trivy",
                str(tmp_path / "t.json"),
                "--root",
                "proj",
                "-o",
                str(out),
            ]
        )
        == 0
    )
    text = capsys.readouterr().out
    assert "checkov: 4 agreed" in text and "trivy: 2 agreed" in text
    assert set(json.loads(out.read_text(encoding="utf-8"))) == {"checkov", "trivy"}
    assert main(["compare", str(root), "--checkov", str(tmp_path / "none.json")]) == 2
    assert main(["compare", str(tmp_path / "none")]) == 2


def test_measure_and_render_commands(tmp_path: Path, write, trap: Path, capsys: pytest.CaptureFixture[str]) -> None:
    from test_compare_measure import PROJECT

    corpora = tmp_path / "corpora"
    corpora.mkdir()
    write(PROJECT).rename(corpora / "demo")
    (corpora / "crashed").mkdir()
    results = _results(tmp_path, corpora)
    out = tmp_path / "out"
    args = [
        "measure",
        "--list",
        str(tmp_path / "corpora.json"),
        "--corpora",
        str(corpora),
        "--results",
        str(results),
        "--trap",
        str(trap),
        "--out",
        str(out),
    ]
    assert main(args) == 0
    assert "agreement with checkov" in capsys.readouterr().out
    assert (
        main(
            [
                "render",
                str(out / "measure.json"),
                "-o",
                str(tmp_path / "again.md"),
                "--figure",
                str(tmp_path / "again.png"),
            ]
        )
        == 0
    )
    assert (tmp_path / "again.png").stat().st_size > 10_000
    assert (tmp_path / "again.md").read_text(encoding="utf-8") == (out / "measure.md").read_text(encoding="utf-8")
    assert main(["render", str(tmp_path / "none.json")]) == 2
    assert main(["measure", "--results", str(tmp_path / "none")]) == 2
    assert main(["measure", "--list", str(tmp_path / "none.json"), "--results", str(results)]) == 2
