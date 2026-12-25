"""CloudFormation: the `Resources` of a template (YAML with short tags, or JSON), with parameter defaults resolved.

`!Ref Param` becomes the parameter's default when it has one; a reference to a resource, a `!GetAtt`, an `!If`
and the other functions become `Unknown`, so a rule does not decide on a value the template leaves open. `!Sub`
of plain text is that text. CloudFormation often writes booleans as the strings "true" and "false": rules read
them with `truthy`.
"""

from __future__ import annotations

import json
import re
from typing import Any, TypeGuard

from iacaudit.model import LoadError, Resource, Unknown, as_dict
from iacaudit.yamlload import LineDict, line_of


def is_template(doc: Any) -> TypeGuard[dict[str, Any]]:
    if not isinstance(doc, dict) or not isinstance(doc.get("Resources"), dict):
        return False
    if "AWSTemplateFormatVersion" in doc:
        return True
    return any(
        isinstance(r, dict) and str(r.get("Type", "")).startswith(("AWS::", "Alexa::", "Custom::"))
        for r in doc["Resources"].values()
    )


class Resolver:
    def __init__(self, template: dict[str, Any]) -> None:
        params = as_dict(template.get("Parameters"))
        self.defaults = {
            name: spec["Default"] for name, spec in params.items() if isinstance(spec, dict) and "Default" in spec
        }

    def resolve(self, value: Any) -> Any:
        if isinstance(value, dict):
            if len(value) == 1:
                ((key, arg),) = value.items()
                if key == "Ref":
                    if isinstance(arg, str) and arg in self.defaults:
                        return self.resolve(self.defaults[arg])
                    return Unknown(f"Ref {arg}")
                if key == "Fn::Sub" and isinstance(arg, str) and "${" not in arg:
                    return arg
                if key == "Fn::Base64":
                    # user data: the encoding is transport only, the text is what the rules read
                    inner = arg.get("Fn::Sub") if isinstance(arg, dict) and len(arg) == 1 else arg
                    if isinstance(inner, list) and inner and isinstance(inner[0], str):
                        inner = inner[0]
                    if isinstance(inner, str):
                        return inner
                if key.startswith("Fn::") or key == "Condition":
                    return Unknown(key)
            out = LineDict() if isinstance(value, LineDict) else {}
            if isinstance(value, LineDict) and isinstance(out, LineDict):
                out.key_lines = dict(value.key_lines)
                out.start_line = value.start_line
            for k, v in value.items():
                out[k] = self.resolve(v)
            return out
        if isinstance(value, list):
            return [self.resolve(v) for v in value]
        return value


def truthy(value: Any) -> bool | None:
    """True, False, or None when the template does not fix it."""
    if isinstance(value, bool):
        return value
    if isinstance(value, str) and value.lower() in ("true", "false"):
        return value.lower() == "true"
    return None


def resources(rel: str, template: dict[str, Any], text: str, is_json: bool) -> tuple[list[Resource], list[LoadError]]:
    out: list[Resource] = []
    resolver = Resolver(template)
    block = template["Resources"]
    text_lines = text.splitlines()
    for logical, body in block.items():
        if not isinstance(body, dict) or not isinstance(body.get("Type"), str):
            continue
        line = line_of(block, logical)
        end = max(getattr(body, "end_line", 0), line)
        if is_json:
            pattern = re.compile(rf'^\s*"{re.escape(logical)}"\s*:')
            line = next((i + 1 for i, t in enumerate(text_lines) if pattern.match(t)), 1)
            end = _json_end(text_lines, line)
        props = as_dict(body.get("Properties"))
        attrs = resolver.resolve(props)
        lines = dict(getattr(props, "key_lines", {}))
        out.append(Resource("cloudformation", body["Type"], logical, rel, line, end, attrs, lines))
    return out, []


def _json_end(lines: list[str], start: int) -> int:
    """The line where the JSON object that opens on line `start` closes (counting braces outside strings)."""
    depth, opened, in_string, escaped = 0, False, False, False
    for number in range(start, len(lines) + 1):
        for ch in lines[number - 1]:
            if in_string:
                if escaped:
                    escaped = False
                elif ch == "\\":
                    escaped = True
                elif ch == '"':
                    in_string = False
            elif ch == '"':
                in_string = True
            elif ch == "{":
                depth, opened = depth + 1, True
            elif ch == "}":
                depth -= 1
                if opened and depth == 0:
                    return number
    return start


def load_json(text: str) -> Any:
    return json.loads(text)
