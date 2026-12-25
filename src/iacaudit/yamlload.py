"""YAML with line numbers, and with CloudFormation's short tags (!Ref, !Sub, !GetAtt...) read as their long form.

A finding has to point at a line, so every mapping the loader builds remembers the line of each of its keys.
"""

from __future__ import annotations

from typing import Any

import yaml


class LineDict(dict[str, Any]):
    """A mapping that knows the line (1-based) where each key, and the mapping itself, start."""

    __slots__ = ("end_line", "key_lines", "start_line")

    def __init__(self) -> None:
        super().__init__()
        self.key_lines: dict[str, int] = {}
        self.start_line = 0
        self.end_line = 0


def line_of(value: object, key: str | None = None, default: int = 0) -> int:
    """The line of `key` in a mapping read from YAML; without the key, the mapping's own first line; `default` for
    anything else (a value built by code, a list)."""
    if isinstance(value, LineDict):
        if key is not None and key in value.key_lines:
            return value.key_lines[key]
        return value.start_line or default
    return default


class Loader(yaml.SafeLoader):
    pass


def _mapping(loader: Loader, node: yaml.MappingNode) -> LineDict:
    result = LineDict()
    result.start_line = node.start_mark.line + 1
    result.end_line = max(node.end_mark.line, node.start_mark.line + 1)
    loader.flatten_mapping(node)
    for key_node, value_node in node.value:
        key = loader.construct_object(key_node, deep=True)
        key = key if isinstance(key, str) else str(key)
        result[key] = loader.construct_object(value_node, deep=True)
        result.key_lines[key] = key_node.start_mark.line + 1
    return result


Loader.add_constructor(yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG, _mapping)

_SHORT_TAGS = (
    "And", "Base64", "Cidr", "Equals", "FindInMap", "GetAtt", "GetAZs", "If", "ImportValue", "Join", "Not", "Or",
    "Select", "Split", "Sub", "Transform", "Length", "ToJsonString",
)  # fmt: skip


def _short(name: str) -> Any:
    def construct(loader: Loader, node: yaml.Node) -> dict[str, Any]:
        if isinstance(node, yaml.ScalarNode):
            value: Any = loader.construct_scalar(node)
            if name == "GetAtt" and isinstance(value, str):
                value = value.split(".", 1)
        elif isinstance(node, yaml.SequenceNode):
            value = loader.construct_sequence(node, deep=True)
        else:  # a mapping: built directly (construct_object would call this constructor again)
            value = _mapping(loader, node)  # type: ignore[arg-type]
        key = "Ref" if name == "Ref" else "Condition" if name == "Condition" else f"Fn::{name}"
        out = LineDict()
        out.start_line = node.start_mark.line + 1
        out[key] = value
        return out

    return construct


for _name in (*_SHORT_TAGS, "Ref", "Condition"):
    Loader.add_constructor(f"!{_name}", _short(_name))


def _unknown_tag(loader: Loader, suffix: str, node: yaml.Node) -> dict[str, Any]:
    """A tag of another tool (`!Rain::Embed`, `!ValueOf`): kept as a function whose value cannot be known."""
    return _short(f"Tag:{suffix}")(loader, node)  # type: ignore[no-any-return]


Loader.add_multi_constructor("!", _unknown_tag)


def load_all(text: str) -> list[Any]:
    """Every document in the text (a Kubernetes file can hold several)."""
    return [doc for doc in yaml.load_all(text, Loader=Loader) if doc is not None]  # a SafeLoader subclass
