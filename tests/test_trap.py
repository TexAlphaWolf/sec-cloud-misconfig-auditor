"""The trap set: every case gets exactly the rules it expects, and every rule has cases on both sides."""

from __future__ import annotations

import json
from collections import defaultdict
from pathlib import Path

import pytest

from conftest import TRAP
from iacaudit.rules import all_rules

CASES = json.loads((TRAP / "expected.json").read_text(encoding="utf-8"))["cases"]


def _case(file: str) -> str | None:
    return next((c for c in CASES if file == c or file.startswith(c + "/")), None)


@pytest.fixture(scope="module")
def found(trap_report) -> dict[str, set[str]]:
    out: dict[str, set[str]] = defaultdict(set)
    for f in trap_report.active:
        case = _case(f.file)
        assert case is not None, f"finding outside any case: {f.file}"
        out[case].add(f.rule.id)
    return out


@pytest.mark.parametrize("case", sorted(CASES))
def test_case(case: str, found: dict[str, set[str]]) -> None:
    assert sorted(found.get(case, set())) == CASES[case]["expected"], CASES[case]["note"]


def test_every_file_is_a_case_and_loads(trap: Path, trap_report) -> None:
    assert trap_report.project.errors == []
    files = {p.relative_to(trap).as_posix() for p in trap.rglob("*") if p.is_file()} - {"expected.json"}
    assert {_case(f) for f in files} == set(CASES)


def test_every_rule_has_a_positive_and_a_negative_case() -> None:
    positive = {r for c in CASES.values() for r in c["expected"]}
    negative = {c.split("/")[-1].split("-")[0].upper() for c, v in CASES.items() if not v["expected"]}
    ids = {r.id for r, _ in all_rules()}
    assert positive == ids
    assert negative == ids


def test_credentials_are_only_placeholders_in_the_repository() -> None:
    for path in TRAP.rglob("*"):
        if path.is_file():
            text = path.read_text(encoding="utf-8")
            assert "PRIVATE KEY-----" not in text
            assert "AKIA" not in text or "AKIAIOSFODNN7EXAMPLE" in text


def test_prepare_replaces_every_placeholder(trap: Path) -> None:
    for path in trap.rglob("*"):
        if path.is_file():
            assert "@@" not in path.read_text(encoding="utf-8"), path
