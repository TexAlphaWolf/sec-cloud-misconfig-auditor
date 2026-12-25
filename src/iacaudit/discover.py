"""Walk a folder, recognise each file by its content (a .yaml file can be a CloudFormation template, Kubernetes
manifests, or neither), and load what can be audited."""

from __future__ import annotations

import re
from pathlib import Path

import yaml

from iacaudit import cloudformation, dockerfile, kubernetes, terraform
from iacaudit.model import LoadError, Project
from iacaudit.yamlload import load_all

SKIP_DIRS = {".git", ".terraform", "node_modules", "vendor", ".venv", "venv", "__pycache__", ".tox", ".mypy_cache"}
MAX_BYTES = 5 * 1024 * 1024
YAML = (".yaml", ".yml")
JSON = (".json", ".template")
# template markers ({{ .Values.x }} of Helm, {{name}} of other tools) in Kubernetes YAML: a template, not a manifest
# until it is rendered. A CloudFormation template is read whatever it holds ({{resolve:...}}, SSM documents' {{x}}).
HELM = re.compile(r"\{\{(?!resolve:)")


def files(root: Path) -> list[Path]:
    out: list[Path] = []
    if root.is_file():
        return [root]
    for path in sorted(root.rglob("*")):
        if any(part in SKIP_DIRS for part in path.relative_to(root).parts[:-1]):
            continue
        if path.is_file() and not path.is_symlink():
            out.append(path)
    return out


def load(target: Path) -> Project:
    root = target if target.is_dir() else target.parent
    project = Project(str(target))
    tf_paths: list[Path] = []
    for path in files(target):
        rel = path.relative_to(root).as_posix()
        name = path.name
        suffix = path.suffix.lower()
        if suffix == ".tf":
            tf_paths.append(path)
            continue
        is_docker = dockerfile.is_dockerfile(name)
        if not (is_docker or suffix in YAML or suffix in JSON):
            continue
        try:
            if path.stat().st_size > MAX_BYTES:
                project.errors.append(LoadError(rel, f"skipped: larger than {MAX_BYTES // (1024 * 1024)} MB"))
                continue
            text = path.read_text(encoding="utf-8-sig", errors="replace")
        except OSError as exc:
            project.errors.append(LoadError(rel, f"unreadable: {exc.strerror or exc}"))
            continue
        if is_docker:
            project.resources.append(dockerfile.resource(rel, text))
            project.files[rel] = "dockerfile"
            project.texts[rel] = text.splitlines()
            continue
        templated = HELM.search(text) is not None
        if suffix in YAML:
            try:
                docs = yaml_docs(text)
            except yaml.YAMLError as exc:
                if _looks_audited(text) and not templated:
                    project.errors.append(LoadError(rel, f"not valid YAML: {str(exc).splitlines()[0][:200]}"))
                continue
        else:
            try:
                docs = [cloudformation.load_json(text)]
            except ValueError:
                if '"Resources"' in text or '"apiVersion"' in text:
                    project.errors.append(LoadError(rel, "not valid JSON"))
                continue
        templates = [d for d in docs if cloudformation.is_template(d)]
        if templates:
            for template in templates:
                found, errors = cloudformation.resources(rel, template, text, suffix in JSON)
                project.resources.extend(found)
                project.errors.extend(errors)
            project.files[rel] = "cloudformation"
            project.texts[rel] = text.splitlines()
            continue
        if templated:
            continue  # Kubernetes YAML with {{ ... }}: a Helm (or other) template, not a manifest until it is rendered
        manifests = kubernetes.objects(rel, docs, len(text.splitlines()))
        if manifests:
            project.resources.extend(manifests)
            project.files[rel] = "kubernetes"
            project.texts[rel] = text.splitlines()
    if tf_paths:
        found, errors = terraform.load(root, tf_paths)
        project.resources.extend(found)
        project.errors.extend(errors)
        for path in tf_paths:
            rel = path.relative_to(root).as_posix()
            project.files[rel] = "terraform"
            try:
                project.texts[rel] = path.read_text(encoding="utf-8", errors="replace").splitlines()
            except OSError:
                project.texts[rel] = []
    return project


def yaml_docs(text: str) -> list[object]:
    return load_all(text)


def _looks_audited(text: str) -> bool:
    head = text[:4000]
    return "AWSTemplateFormatVersion" in head or ("apiVersion:" in head and "kind:" in head)
