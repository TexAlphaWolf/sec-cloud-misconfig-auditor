"""Kubernetes manifests: every object of every YAML document; the workload rules read the pod template inside."""

from __future__ import annotations

from collections.abc import Iterator
from typing import Any

from iacaudit.model import Resource, as_dict
from iacaudit.yamlload import line_of

WORKLOADS = ("Pod", "Deployment", "StatefulSet", "DaemonSet", "ReplicaSet", "ReplicationController", "Job", "CronJob")


def is_manifest(doc: Any) -> bool:
    return isinstance(doc, dict) and isinstance(doc.get("apiVersion"), str) and isinstance(doc.get("kind"), str)


def objects(rel: str, docs: list[Any], last_line: int = 0) -> list[Resource]:
    out: list[Resource] = []
    queue = list(docs)
    while queue:
        doc = queue.pop(0)
        if not is_manifest(doc):
            continue
        if doc["kind"].endswith("List") and isinstance(doc.get("items"), list):
            queue[:0] = doc["items"]
            continue
        meta = as_dict(doc.get("metadata"))
        name = str(meta.get("name") or meta.get("generateName") or "unnamed")
        namespace = meta.get("namespace")
        label = f"{doc['kind']}/{name}" if not namespace else f"{doc['kind']}/{namespace}/{name}"
        line = line_of(doc, default=1)
        end = getattr(doc, "end_line", 0) or last_line or line
        out.append(Resource("kubernetes", doc["kind"], label, rel, line, max(end, line), doc))
    return out


def pod_spec(resource: Resource) -> dict[str, Any] | None:
    doc = resource.attrs
    spec = doc.get("spec")
    if not isinstance(spec, dict):
        return None
    if resource.type == "Pod":
        return spec
    if resource.type == "CronJob":
        spec = spec.get("jobTemplate", {}).get("spec", {}) if isinstance(spec.get("jobTemplate"), dict) else {}
    template = spec.get("template") if isinstance(spec, dict) else None
    inner = template.get("spec") if isinstance(template, dict) else None
    return inner if isinstance(inner, dict) else None


def containers(spec: dict[str, Any]) -> Iterator[tuple[str, dict[str, Any]]]:
    """(kind, container) for init containers, containers and ephemeral containers."""
    for key, kind in (
        ("initContainers", "init container"),
        ("containers", "container"),
        ("ephemeralContainers", "ephemeral container"),
    ):
        for c in spec.get(key) or []:
            if isinstance(c, dict):
                yield kind, c
