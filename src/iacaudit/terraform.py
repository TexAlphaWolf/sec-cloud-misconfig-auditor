"""Terraform: every `resource` block of every .tf file, with variables and locals resolved where the folder fixes them.

The values a rule reads are plain Python values. An expression the folder does not fix (a variable without a
default, another resource's attribute, a function call) becomes `Unknown(expression)`, so a rule never treats
"cannot tell" as "not set". Nested blocks (`ingress { ... }`) are lists of dicts; a `dynamic "x"` block makes `x`
present but Unknown.
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

import hcl2

from iacaudit.model import LoadError, Resource, Unknown

_OPTIONS = hcl2.SerializationOptions(with_meta=True, strip_string_quotes=True, with_comments=False)
_FULL = re.compile(r"^\$\{(.*)\}$", re.DOTALL)
_JSONENCODE = re.compile(r"^jsonencode\((.*)\)$", re.DOTALL)
_NAME = re.compile(r"^(var|local)\.([A-Za-z_][A-Za-z0-9_-]*)$")
_HEREDOC = re.compile(r"^<<-?([A-Za-z_]+)\n(.*)\n\s*\1\s*$", re.DOTALL)
_META = ("__is_block__", "__start_line__", "__end_line__", "__comments__")


def _key(text: str) -> str:
    return text.strip('"')


def _unquote(value: Any) -> Any:
    if isinstance(value, dict):
        return {_key(k): _unquote(v) for k, v in value.items() if k not in _META}
    if isinstance(value, list):
        return [_unquote(v) for v in value]
    return value


def parse(text: str) -> dict[str, Any]:
    result: dict[str, Any] = hcl2.loads(text, serialization_options=_OPTIONS)
    return result


class Scope:
    """The variables and locals of one Terraform folder (module)."""

    def __init__(self) -> None:
        self.variables: dict[str, Any] = {}
        self.locals: dict[str, Any] = {}
        self._resolving: set[str] = set()

    def resolve(self, value: Any) -> Any:
        if isinstance(value, str):
            return self._string(value)
        if isinstance(value, list):
            return [self.resolve(v) for v in value]
        if isinstance(value, dict):
            return {k: self.resolve(v) for k, v in value.items() if k not in _META}
        return value

    def _jsonencode(self, inner: str, expression: str) -> Any:
        """jsonencode({ Version = "2012-10-17", Statement = [...] }): the object, read as HCL (policies are
        usually written this way)."""
        try:
            value = hcl2.loads(f"v = {inner}", serialization_options=_OPTIONS)["v"]
        except Exception:  # an expression the parser does not accept on its own
            return Unknown(expression)
        return self.resolve(_unquote(value))

    def _string(self, text: str) -> Any:
        heredoc = _HEREDOC.match(text)
        if heredoc:
            # a heredoc is a document (a policy, a script): kept as text, interpolations and all
            return heredoc.group(2)
        if "${" not in text:
            return text
        if text.startswith("${") and text.endswith("}"):
            encoded = _JSONENCODE.match(text[2:-1].strip())
            if encoded:  # interpolations inside it are fine: they become Unknown values in the document
                return self._jsonencode(encoded.group(1), text[2:-1].strip())
        full = _FULL.match(text)
        if full is None or "${" in full.group(1):
            return Unknown(text)  # a template: "${local.prefix}-data"
        expression = full.group(1).strip()
        if expression in ("true", "false"):
            return expression == "true"
        if expression == "null":
            return None
        name = _NAME.match(expression)
        if name is None:
            return Unknown(expression)
        kind, key = name.groups()
        table = self.variables if kind == "var" else self.locals
        if key not in table or f"{kind}.{key}" in self._resolving:
            return Unknown(expression)
        self._resolving.add(f"{kind}.{key}")
        try:
            return self.resolve(table[key])
        finally:
            self._resolving.discard(f"{kind}.{key}")


def _clean(block: dict[str, Any], scope: Scope, lines: dict[str, int], prefix: str = "") -> dict[str, Any]:
    out: dict[str, Any] = {}
    for key, value in block.items():
        if key in _META:
            continue
        if key == "dynamic" and isinstance(value, list):
            for entry in value:
                for name in entry:
                    if name not in _META:
                        out[_key(name)] = Unknown(f"dynamic {_key(name)}")
            continue
        if isinstance(value, list) and value and all(isinstance(v, dict) and v.get("__is_block__") for v in value):
            nested = []
            for n, v in enumerate(value):
                if "__start_line__" in v:
                    lines.setdefault(prefix + key, v["__start_line__"])
                    lines[f"{prefix}{key}[{n}]"] = v["__start_line__"]
                nested.append(_clean(v, scope, lines, prefix + key + "."))
            out[key] = nested
        else:
            out[key] = scope.resolve(value)
    return out


def load(root: Path, paths: list[Path]) -> tuple[list[Resource], list[LoadError]]:
    """All the resources of the .tf files, folder by folder (a folder is one module and shares its variables)."""
    resources: list[Resource] = []
    errors: list[LoadError] = []
    by_folder: dict[Path, list[tuple[Path, dict[str, Any]]]] = {}
    for path in paths:
        rel = path.relative_to(root).as_posix()
        try:
            doc = parse(path.read_text(encoding="utf-8", errors="replace"))
        except Exception as exc:  # the HCL parser raises several unrelated exception types
            errors.append(LoadError(rel, f"not valid HCL: {str(exc).splitlines()[0][:200]}"))
            continue
        by_folder.setdefault(path.parent, []).append((path, doc))
    for docs in by_folder.values():
        scope = Scope()
        for _, doc in docs:
            for entry in doc.get("variable", []):
                for name, body in entry.items():
                    if isinstance(body, dict) and "default" in body:
                        scope.variables[_key(name)] = body["default"]
            for entry in doc.get("locals", []):
                scope.locals.update({k: v for k, v in entry.items() if k not in _META})
        for path, doc in docs:
            rel = path.relative_to(root).as_posix()
            for entry in doc.get("resource", []):
                for rtype, named in entry.items():
                    for name, body in named.items():
                        lines: dict[str, int] = {}
                        attrs = _clean(body, scope, lines)
                        resources.append(
                            Resource(
                                "terraform",
                                _key(rtype),
                                f"{_key(rtype)}.{_key(name)}",
                                rel,
                                int(body.get("__start_line__", 1)),
                                int(body.get("__end_line__", body.get("__start_line__", 1))),
                                attrs,
                                lines,
                            )
                        )
            for entry in doc.get("data", []):
                for dtype, named in entry.items():
                    for name, body in named.items():
                        lines = {}
                        resources.append(
                            Resource(
                                "terraform",
                                f"data.{_key(dtype)}",
                                f"data.{_key(dtype)}.{_key(name)}",
                                rel,
                                int(body.get("__start_line__", 1)),
                                int(body.get("__end_line__", body.get("__start_line__", 1))),
                                _clean(body, scope, lines),
                                lines,
                            )
                        )
            for entry in doc.get("provider", []):
                for name, body in entry.items():
                    if isinstance(body, dict):
                        lines = {}
                        resources.append(
                            Resource(
                                "terraform",
                                "provider",
                                f"provider.{_key(name)}",
                                rel,
                                int(body.get("__start_line__", 1)),
                                int(body.get("__end_line__", 1)),
                                _clean(body, scope, lines),
                                lines,
                            )
                        )
    return resources, errors


def reference(value: Any, rtype: str) -> str | None:
    """`aws_s3_bucket.data` when the value is `${aws_s3_bucket.data.id}` (or `.bucket`, `.arn`)."""
    if not isinstance(value, Unknown):
        return None
    match = re.match(rf"^({re.escape(rtype)}\.[A-Za-z_][A-Za-z0-9_-]*)(\[[^\]]*\])?\.", value.expression)
    return match.group(1) if match else None
