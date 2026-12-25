"""The rule registry. Each rule is a function that reads a Project and yields hits; `rule` registers it with its
metadata (severity, why it matters, how to fix it, and the matching Checkov and Trivy check ids)."""

from __future__ import annotations

from collections.abc import Callable, Iterator
from typing import NamedTuple

from iacaudit.model import Project, Resource, Rule


class Hit(NamedTuple):
    resource: Resource
    message: str
    line: int = 0  # 0: the resource's own line


RuleFunction = Callable[[Project], Iterator[Hit]]
REGISTRY: list[tuple[Rule, RuleFunction]] = []


def rule(
    id: str,
    title: str,
    severity: str,
    frameworks: tuple[str, ...],
    why: str,
    fix: str,
    *,
    checkov: tuple[str, ...] = (),
    trivy: tuple[str, ...] = (),
) -> Callable[[RuleFunction], RuleFunction]:
    def register(function: RuleFunction) -> RuleFunction:
        if any(r.id == id for r, _ in REGISTRY):
            raise ValueError(f"duplicate rule id {id}")
        REGISTRY.append((Rule(id, title, severity, frameworks, why, fix, checkov, trivy), function))
        return function

    return register


def all_rules() -> list[tuple[Rule, RuleFunction]]:
    from iacaudit.rules import aws, dockerfile, kubernetes, secrets  # noqa: F401 - importing registers the rules

    return sorted(REGISTRY, key=lambda pair: pair[0].id)
