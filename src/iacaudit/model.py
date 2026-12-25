"""The records the loaders, the rules and the reports share."""

from __future__ import annotations

from collections.abc import Callable, Iterator
from dataclasses import dataclass, field
from typing import Any

SEVERITIES = ("critical", "high", "medium", "low")
FRAMEWORKS = ("terraform", "cloudformation", "kubernetes", "dockerfile")


class Unknown:
    """A value the file does not fix: a Terraform variable without a default, a reference to another resource's
    output, a CloudFormation parameter. A rule that needs the value does not guess: it stays silent."""

    __slots__ = ("expression",)

    def __init__(self, expression: str = "") -> None:
        self.expression = expression

    def __repr__(self) -> str:
        return f"Unknown({self.expression!r})"

    def __eq__(self, other: object) -> bool:
        return isinstance(other, Unknown)

    def __hash__(self) -> int:
        return hash(Unknown)

    def __bool__(self) -> bool:
        return False


def known(value: Any) -> bool:
    return not isinstance(value, Unknown)


def as_dict(value: Any) -> dict[str, Any]:
    """The value when it is a mapping, else an empty one (a YAML field that holds a string or a list by mistake)."""
    return value if isinstance(value, dict) else {}


@dataclass(slots=True)
class Resource:
    framework: str
    type: str  # aws_s3_bucket, AWS::S3::Bucket, Deployment, Dockerfile
    name: str  # the address a user would search for: aws_s3_bucket.data, LogsBucket, deployment/web
    file: str  # relative to the scanned folder, with forward slashes
    line: int
    end_line: int
    attrs: dict[str, Any] = field(default_factory=dict)
    lines: dict[str, int] = field(default_factory=dict)  # attribute -> line, where the loader knows it

    def line_of(self, *keys: str) -> int:
        for key in keys:
            if key in self.lines:
                return self.lines[key]
        return self.line


@dataclass(frozen=True, slots=True)
class Rule:
    id: str
    title: str
    severity: str
    frameworks: tuple[str, ...]
    why: str
    fix: str
    checkov: tuple[str, ...] = ()
    trivy: tuple[str, ...] = ()


@dataclass(slots=True)
class Finding:
    rule: Rule
    file: str
    line: int
    resource: str
    message: str
    suppressed: str | None = None  # the reason given in an ignore comment
    resource_line: int = 0  # where the resource starts and ends (for matching other tools' findings)
    resource_end: int = 0

    @property
    def key(self) -> tuple[str, str, str]:
        return (self.rule.id, self.file, self.resource)


@dataclass(slots=True)
class LoadError:
    file: str
    message: str


@dataclass(slots=True)
class Project:
    """Everything loaded from one folder."""

    root: str
    resources: list[Resource] = field(default_factory=list)
    errors: list[LoadError] = field(default_factory=list)
    files: dict[str, str] = field(default_factory=dict)  # relative path -> framework
    texts: dict[str, list[str]] = field(default_factory=dict)  # relative path -> lines, for ignore comments

    def of(self, framework: str, *types: str) -> Iterator[Resource]:
        for r in self.resources:
            if r.framework == framework and (not types or r.type in types):
                yield r


Check = Callable[[Project], Iterator[Finding]]
