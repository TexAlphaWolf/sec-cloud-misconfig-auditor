"""Dockerfile rules. Only the final build stage becomes the image, so user and health checks look at that stage."""

from __future__ import annotations

import re
from collections.abc import Iterator

from iacaudit.dockerfile import Instruction
from iacaudit.model import Project, Resource
from iacaudit.rules import Hit, rule

DKR = ("dockerfile",)


def _files(project: Project) -> Iterator[tuple[Resource, list[Instruction]]]:
    for r in project.of("dockerfile", "Dockerfile"):
        instructions = r.attrs.get("instructions") or []
        if instructions:
            yield r, instructions


def _final(instructions: list[Instruction]) -> list[Instruction]:
    last = max(i.stage for i in instructions)
    return [i for i in instructions if i.stage == last]


@rule(
    "DKR001",
    "Image runs as root",
    "medium",
    DKR,
    "Without a USER instruction (or with USER root last) the container's main process runs as root.",
    "Create an unprivileged user and add USER <name> (or a numeric UID) at the end of the final stage.",
    checkov=("CKV_DOCKER_3", "CKV_DOCKER_8"),
    trivy=("DS002",),
)
def root_user(project: Project) -> Iterator[Hit]:
    for r, instructions in _files(project):
        final = _final(instructions)
        users = [i for i in final if i.keyword == "USER"]
        if not users:
            yield Hit(r, "no USER instruction in the final stage", final[0].line)
        elif users[-1].args.split(":")[0].strip() in ("root", "0"):
            yield Hit(r, f"last USER is {users[-1].args}", users[-1].line)


def _base(args: str) -> str:
    parts = [p for p in args.split() if not p.startswith("--")]
    return parts[0] if parts else ""


@rule(
    "DKR002",
    "Base image is not pinned",
    "medium",
    DKR,
    "FROM without a tag, or with latest, builds on whatever the registry serves that day: builds are not "
    "reproducible and a compromised tag flows straight in.",
    "Use a version tag, or better a digest: FROM python:3.13-slim@sha256:...",
    checkov=("CKV_DOCKER_7",),
    trivy=("DS001",),
)
def unpinned_base(project: Project) -> Iterator[Hit]:
    for r, instructions in _files(project):
        stages = {
            i.args.split()[-1].lower() for i in instructions if i.keyword == "FROM" and " as " in f" {i.args.lower()} "
        }
        for i in instructions:
            if i.keyword != "FROM":
                continue
            image = _base(i.args)
            if not image or image.lower() in stages or image == "scratch" or "@sha256:" in image or "$" in image:
                continue
            name = image.rsplit("/", 1)[-1]
            if ":" not in name or name.endswith(":latest"):
                yield Hit(r, f"FROM {image}", i.line)


@rule(
    "DKR003",
    "ADD used where COPY would do",
    "low",
    DKR,
    "ADD also downloads URLs and unpacks archives, so the instruction can do more than it appears to; a download "
    "without --checksum is not verified.",
    "Use COPY for local files; for a download, ADD --checksum=sha256:... or curl with a checksum check in a RUN step.",
    checkov=("CKV_DOCKER_4",),
    trivy=("DS005",),
)
def add_instead_of_copy(project: Project) -> Iterator[Hit]:
    for r, instructions in _files(project):
        for i in instructions:
            if i.keyword != "ADD":
                continue
            if "--checksum=" in i.args:
                continue  # a download checked against its digest: what ADD is for
            sources = [p for p in i.args.split() if not p.startswith("--")][:-1]
            if sources and all(ARCHIVE.search(s) and "://" not in s for s in sources):
                continue  # a local archive unpacked into the image, which COPY cannot do
            yield Hit(r, f"ADD {i.args[:60]}", i.line)


ARCHIVE = re.compile(r"\.(tar|tar\.gz|tgz|tar\.bz2|tbz2?|tar\.xz|txz|tar\.zst)$", re.IGNORECASE)


PIPE_TO_SHELL = re.compile(r"\b(curl|wget)\b[^|;&]*\|\s*(sudo\s+)?(ba|z|da)?sh\b")


@rule(
    "DKR004",
    "Script downloaded and piped straight to a shell",
    "high",
    DKR,
    "curl ... | sh runs whatever the server (or anyone in the middle) sends, with no checksum or signature check.",
    "Download the script, verify its checksum or signature, then run it.",
)
def pipe_to_shell(project: Project) -> Iterator[Hit]:
    for r, instructions in _files(project):
        for i in instructions:
            if i.keyword == "RUN" and PIPE_TO_SHELL.search(i.args):
                yield Hit(r, "curl/wget piped to a shell", i.line)


SECRET_KEY = re.compile(r"(?i)^[A-Z0-9_]*(PASSWORD|PASSWD|SECRET|TOKEN|API_?KEY|ACCESS_?KEY|PRIVATE_?KEY)[A-Z0-9_]*$")


def _pairs(args: str) -> Iterator[tuple[str, str]]:
    if "=" not in args.split()[0] if args.split() else True:
        name, _, value = args.partition(" ")
        yield name, value.strip()
        return
    for match in re.finditer(r"([A-Za-z_][A-Za-z0-9_]*)=(\"[^\"]*\"|'[^']*'|\S*)", args):
        yield match.group(1), match.group(2).strip("\"'")


@rule(
    "DKR005",
    "Secret baked into the image with ENV or ARG",
    "high",
    DKR,
    "ENV and ARG values are stored in the image's metadata: anyone who can pull the image can read them.",
    "Pass secrets at build time with RUN --mount=type=secret, and at run time from the orchestrator's secrets.",
    trivy=("DS031",),
)
def env_secrets(project: Project) -> Iterator[Hit]:
    for r, instructions in _files(project):
        for i in instructions:
            if i.keyword not in ("ENV", "ARG"):
                continue
            for name, value in _pairs(i.args):
                if SECRET_KEY.match(name) and value and not value.startswith("$"):
                    yield Hit(r, f"{i.keyword} {name} has a value", i.line)


@rule(
    "DKR006",
    "Image has no HEALTHCHECK",
    "low",
    DKR,
    "Without a health check the runtime only knows whether the process exists, not whether it works.",
    "Add a HEALTHCHECK (or define the probe in the orchestrator, for Kubernetes).",
    checkov=("CKV_DOCKER_2",),
    trivy=("DS026",),
)
def no_healthcheck(project: Project) -> Iterator[Hit]:
    for r, instructions in _files(project):
        final = _final(instructions)
        if not any(i.keyword == "HEALTHCHECK" for i in final):
            yield Hit(r, "no HEALTHCHECK in the final stage", final[0].line)


@rule(
    "DKR007",
    "Image exposes the SSH port",
    "medium",
    DKR,
    "An SSH server in a container is another way in, with its own keys and passwords to manage.",
    "Remove the SSH server; use docker exec or kubectl exec for interactive access.",
    checkov=("CKV_DOCKER_1",),
    trivy=("DS004",),
)
def ssh_port(project: Project) -> Iterator[Hit]:
    for r, instructions in _files(project):
        for i in instructions:
            if i.keyword == "EXPOSE" and any(p.split("/")[0] == "22" for p in i.args.split()):
                yield Hit(r, "EXPOSE 22", i.line)


@rule(
    "DKR008",
    "RUN instruction uses sudo",
    "medium",
    DKR,
    "Build steps already run as the current USER; sudo in an image usually means sudo is installed and usable at "
    "run time too.",
    "Switch USER for the steps that need root instead of using sudo, and do not install sudo.",
    trivy=("DS010",),
)
def sudo(project: Project) -> Iterator[Hit]:
    for r, instructions in _files(project):
        for i in instructions:
            if i.keyword == "RUN" and re.search(r"(^|[;&|]\s*|\s)sudo\s", i.args):
                yield Hit(r, "RUN uses sudo", i.line)
