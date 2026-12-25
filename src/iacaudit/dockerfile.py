"""Dockerfiles: one resource per file, holding its instructions with their line numbers, split into build stages."""

from __future__ import annotations

import re
from dataclasses import dataclass

from iacaudit.model import Resource

NAMES = ("Dockerfile", "Containerfile")
_DIRECTIVE = re.compile(r"^#\s*(syntax|escape|check)\s*=", re.IGNORECASE)


@dataclass(slots=True)
class Instruction:
    line: int
    keyword: str  # upper case: FROM, RUN, USER...
    args: str
    stage: int


def is_dockerfile(name: str) -> bool:
    lower = name.lower()
    return (
        lower in ("dockerfile", "containerfile")
        or lower.startswith(("dockerfile.", "containerfile."))
        or lower.endswith(".dockerfile")
    )


def parse(text: str) -> list[Instruction]:
    escape = "\\"
    out: list[Instruction] = []
    lines = text.splitlines()
    i = 0
    stage = -1
    header = True
    while i < len(lines):
        raw = lines[i]
        stripped = raw.strip()
        if header and _DIRECTIVE.match(stripped):
            if stripped.lower().replace(" ", "").startswith("#escape="):
                escape = stripped.split("=", 1)[1].strip()[:1] or "\\"
            i += 1
            continue
        if not stripped or stripped.startswith("#"):
            i += 1
            continue
        header = False
        start = i + 1
        parts: list[str] = []
        while True:
            content = lines[i].rstrip()
            if parts and (not content.strip() or content.strip().startswith("#")):
                i += 1  # comment and empty lines inside a continued instruction are dropped, as Docker does
                if i >= len(lines):
                    break
                continue
            continued = content.endswith(escape)
            if continued:
                content = content[:-1]
            if not content.strip().startswith("#") or not parts:
                parts.append(content.strip())
            i += 1
            if not continued or i >= len(lines):
                break
        full = " ".join(p for p in parts if p)
        keyword, _, args = full.partition(" ")
        keyword = keyword.upper()
        if keyword == "FROM":
            stage += 1
        out.append(Instruction(start, keyword, args.strip(), max(stage, 0)))
    return out


def resource(rel: str, text: str) -> Resource:
    instructions = parse(text)
    end = instructions[-1].line if instructions else 1
    return Resource("dockerfile", "Dockerfile", rel, rel, 1, end, {"instructions": instructions})
