from __future__ import annotations

import importlib.util
import textwrap
from collections.abc import Callable
from pathlib import Path

import pytest

from iacaudit import engine

ROOT = Path(__file__).resolve().parents[1]
TRAP = ROOT / "bench" / "trap"


def _prepare_module():  # bench/prepare_trap.py is a script, not part of the package
    spec = importlib.util.spec_from_file_location("prepare_trap", ROOT / "bench" / "prepare_trap.py")
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@pytest.fixture(scope="session")
def prepare_trap():
    return _prepare_module()


@pytest.fixture(scope="session")
def trap(tmp_path_factory: pytest.TempPathFactory, prepare_trap) -> Path:
    target = tmp_path_factory.mktemp("trap") / "trap"
    prepare_trap.prepare(TRAP, target)
    return target


@pytest.fixture(scope="session")
def trap_report(trap: Path) -> engine.Report:
    return engine.scan(trap)


Write = Callable[..., Path]


@pytest.fixture
def write(tmp_path: Path) -> Write:
    """write({"main.tf": "..."}) puts the files in a fresh folder and returns it."""

    count = 0

    def put(files: dict[str, str]) -> Path:
        nonlocal count
        count += 1
        root = tmp_path / f"project{count}"  # each call a new folder: two scans in a test do not mix
        for rel, text in files.items():
            path = root / rel
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(textwrap.dedent(text).lstrip("\n"), encoding="utf-8")
        root.mkdir(parents=True, exist_ok=True)
        return root

    return put


@pytest.fixture
def scan(write: Write) -> Callable[..., engine.Report]:
    def run(files: dict[str, str], **options: object) -> engine.Report:
        return engine.scan(write(files), **options)  # type: ignore[arg-type]

    return run


def rules_of(report: engine.Report) -> list[str]:
    return sorted(f.rule.id for f in report.active)
