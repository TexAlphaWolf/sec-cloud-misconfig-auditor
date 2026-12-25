"""Kubernetes workload and RBAC rules, aligned with the Pod Security Standards (baseline and restricted)."""

from __future__ import annotations

import re
from collections.abc import Iterator
from typing import Any

from iacaudit.kubernetes import WORKLOADS, containers, pod_spec
from iacaudit.model import Project, Resource, as_dict
from iacaudit.rules import Hit, rule
from iacaudit.yamlload import line_of

K8S = ("kubernetes",)


def _workloads(project: Project) -> Iterator[tuple[Resource, dict[str, Any]]]:
    for r in project.of("kubernetes", *WORKLOADS):
        spec = pod_spec(r)
        if spec is not None:
            yield r, spec


def _each(project: Project) -> Iterator[tuple[Resource, dict[str, Any], str, dict[str, Any], dict[str, Any]]]:
    """(workload, pod spec, container kind, container, container securityContext)."""
    for r, spec in _workloads(project):
        for kind, c in containers(spec):
            sc = as_dict(c.get("securityContext"))
            yield r, spec, kind, c, sc


def _pod_sc(spec: dict[str, Any]) -> dict[str, Any]:
    sc = spec.get("securityContext")
    return sc if isinstance(sc, dict) else {}


def _label(kind: str, c: dict[str, Any]) -> str:
    return f"{kind} {c.get('name', '?')}"


@rule(
    "K8S001",
    "Privileged container",
    "critical",
    K8S,
    "A privileged container has every capability and access to the host's devices: escaping to the node is trivial.",
    "Remove privileged: true; grant the single capability the workload needs instead.",
    checkov=("CKV_K8S_16",),
    trivy=("KSV017",),
)
def privileged(project: Project) -> Iterator[Hit]:
    for r, _, kind, c, sc in _each(project):
        if sc.get("privileged") is True:
            yield Hit(r, f"{_label(kind, c)} is privileged", line_of(sc, "privileged", line_of(c)))


@rule(
    "K8S002",
    "Container may gain more privileges than its parent process",
    "high",
    K8S,
    "Unless allowPrivilegeEscalation is false, a setuid binary in the image can raise the process to root.",
    "Set securityContext.allowPrivilegeEscalation: false on every container.",
    checkov=("CKV_K8S_20",),
    trivy=("KSV001",),
)
def privilege_escalation(project: Project) -> Iterator[Hit]:
    for r, _, kind, c, sc in _each(project):
        if sc.get("allowPrivilegeEscalation") is not False:
            yield Hit(r, f"{_label(kind, c)}: allowPrivilegeEscalation not false", line_of(c))


@rule(
    "K8S003",
    "Container may run as root",
    "medium",
    K8S,
    "A process running as root inside the container is root on the node as soon as it escapes the container.",
    "Set runAsNonRoot: true (and a non-zero runAsUser) in the pod or container securityContext.",
    checkov=("CKV_K8S_23",),
    trivy=("KSV012", "KSV105"),
)
def runs_as_root(project: Project) -> Iterator[Hit]:
    for r, spec, kind, c, sc in _each(project):
        pod = _pod_sc(spec)
        user = sc.get("runAsUser", pod.get("runAsUser"))
        non_root = sc.get("runAsNonRoot", pod.get("runAsNonRoot"))
        if user == 0:
            yield Hit(r, f"{_label(kind, c)} runs as user 0", line_of(c))
        elif non_root is not True and not (isinstance(user, int) and user > 0):
            yield Hit(r, f"{_label(kind, c)}: runAsNonRoot not true", line_of(c))


def _host(key: str, title: str, checkov: str, trivy: str, number: str, why: str) -> None:
    @rule(f"K8S00{number}", f"Pod shares the host's {title}", "high", K8S, why,
          f"Remove {key}: true from the pod spec.", checkov=(checkov,), trivy=(trivy,))  # fmt: skip
    def check(project: Project) -> Iterator[Hit]:
        for r, spec in _workloads(project):
            if spec.get(key) is True:
                yield Hit(r, f"{key}: true", line_of(spec, key, r.line))


_host("hostNetwork", "network namespace", "CKV_K8S_19", "KSV009", "4",
      "With the host's network the pod can listen on any node port and reach services bound to localhost.")  # fmt: skip
_host("hostPID", "process namespace", "CKV_K8S_17", "KSV010", "5",
      "With the host's PID namespace the pod sees, and may signal or trace, every process on the node.")  # fmt: skip
_host("hostIPC", "IPC namespace", "CKV_K8S_18", "KSV008", "6",
      "With the host's IPC namespace the pod can read shared memory of every process on the node.")  # fmt: skip

SOCKETS = (
    "/var/run/docker.sock",
    "/run/docker.sock",
    "/run/containerd/containerd.sock",
    "/var/run/crio/crio.sock",
    "/run/crio/crio.sock",
)


def _host_paths(spec: dict[str, Any]) -> Iterator[tuple[dict[str, Any], str]]:
    for v in spec.get("volumes") or []:
        if isinstance(v, dict) and isinstance(v.get("hostPath"), dict):
            yield v, str(v["hostPath"].get("path", ""))


@rule(
    "K8S007",
    "Pod mounts a directory of the host",
    "medium",
    K8S,
    "A hostPath volume reads or writes the node's filesystem; a writable one is a straight path to the node.",
    "Use a persistent volume, an emptyDir, a ConfigMap or a CSI driver instead of hostPath.",
    trivy=("KSV023",),
)
def host_path(project: Project) -> Iterator[Hit]:
    for r, spec in _workloads(project):
        for v, path in _host_paths(spec):
            if path.rstrip("/") not in SOCKETS:
                yield Hit(r, f"hostPath volume {v.get('name', '?')} ({path})", line_of(v, default=r.line))


@rule(
    "K8S008",
    "Pod mounts the container runtime socket",
    "critical",
    K8S,
    "Whoever reaches the Docker or containerd socket can start a privileged container on the node: it is root on "
    "the node.",
    "Do not mount the runtime socket; use the Kubernetes API, or a rootless builder such as BuildKit or Kaniko.",
    checkov=("CKV_K8S_27",),
    trivy=("KSV006",),
)
def runtime_socket(project: Project) -> Iterator[Hit]:
    for r, spec in _workloads(project):
        for v, path in _host_paths(spec):
            if path.rstrip("/") in SOCKETS:
                yield Hit(r, f"hostPath volume {v.get('name', '?')} mounts {path}", line_of(v, default=r.line))


DANGEROUS = {
    "ALL",
    "SYS_ADMIN",
    "NET_ADMIN",
    "SYS_PTRACE",
    "SYS_MODULE",
    "DAC_READ_SEARCH",
    "NET_RAW",
    "BPF",
    "PERFMON",
}


def _caps(sc: dict[str, Any], key: str) -> set[str]:
    caps = as_dict(sc.get("capabilities"))
    return {str(c).upper().removeprefix("CAP_") for c in caps.get(key) or []}


@rule(
    "K8S009",
    "Container adds a dangerous Linux capability",
    "high",
    K8S,
    "SYS_ADMIN, NET_ADMIN, SYS_PTRACE, SYS_MODULE and the like turn a compromised container into a compromised node.",
    "Remove the capability, or replace it with the narrowest one the workload needs.",
    checkov=("CKV_K8S_39",),
    trivy=("KSV005",),
)
def dangerous_caps(project: Project) -> Iterator[Hit]:
    for r, _, kind, c, sc in _each(project):
        added = sorted(_caps(sc, "add") & DANGEROUS)
        if added:
            yield Hit(r, f"{_label(kind, c)} adds {', '.join(added)}", line_of(sc, "capabilities", line_of(c)))


@rule(
    "K8S010",
    "Container keeps the default Linux capabilities",
    "low",
    K8S,
    "The runtime's default set includes NET_RAW, CHOWN, SETUID and others most applications never use.",
    "Drop ALL capabilities and add back only what the workload needs.",
    checkov=("CKV_K8S_37", "CKV_K8S_28"),
    trivy=("KSV003",),
)
def caps_not_dropped(project: Project) -> Iterator[Hit]:
    for r, _, kind, c, sc in _each(project):
        if "ALL" not in _caps(sc, "drop"):
            yield Hit(r, f"{_label(kind, c)} does not drop ALL capabilities", line_of(c))


@rule(
    "K8S011",
    "Container root filesystem is writable",
    "low",
    K8S,
    "A writable root filesystem lets an intruder drop tools and modify binaries inside the running container.",
    "Set readOnlyRootFilesystem: true and mount an emptyDir where the application needs to write.",
    checkov=("CKV_K8S_22",),
    trivy=("KSV014",),
)
def writable_root(project: Project) -> Iterator[Hit]:
    for r, _, kind, c, sc in _each(project):
        if sc.get("readOnlyRootFilesystem") is not True:
            yield Hit(r, f"{_label(kind, c)}: readOnlyRootFilesystem not true", line_of(c))


@rule(
    "K8S012",
    "Container has no memory or CPU limit",
    "low",
    K8S,
    "Without limits one container can starve the node: a leak or an attack becomes an outage of everything on it.",
    "Set resources.limits.memory and resources.limits.cpu (or a LimitRange in the namespace).",
    checkov=("CKV_K8S_11", "CKV_K8S_13"),
    trivy=("KSV011", "KSV018"),
)
def no_limits(project: Project) -> Iterator[Hit]:
    for r, _, kind, c, _sc in _each(project):
        resources = as_dict(c.get("resources"))
        limits = as_dict(resources.get("limits"))
        missing = [k for k in ("memory", "cpu") if k not in limits]
        if missing:
            yield Hit(r, f"{_label(kind, c)} has no {' or '.join(missing)} limit", line_of(c))


@rule(
    "K8S013",
    "Container image is not pinned",
    "medium",
    K8S,
    "An image without a tag, or tagged latest, changes under the deployment: what runs is not what was reviewed.",
    "Use a specific version tag, or better an image digest (@sha256:...).",
    checkov=("CKV_K8S_14",),
    trivy=("KSV013",),
)
def unpinned_image(project: Project) -> Iterator[Hit]:
    for r, _, kind, c, _sc in _each(project):
        image = str(c.get("image", ""))
        if not image or "@sha256:" in image:
            continue
        name = image.rsplit("/", 1)[-1]
        if ":" not in name or name.endswith(":latest"):
            yield Hit(r, f"{_label(kind, c)} uses {image}", line_of(c, "image", line_of(c)))


SECRET_NAME = re.compile(r"(?i)(PASSWORD|PASSWD|SECRET|TOKEN|API_?KEY|ACCESS_?KEY|PRIVATE_?KEY|CREDENTIAL)")


@rule(
    "K8S014",
    "Secret value written in a container's environment",
    "high",
    K8S,
    "A password or token written as an env value is in the manifest, in version control and in kubectl describe.",
    "Put it in a Secret (or an external secret store) and use valueFrom.secretKeyRef.",
)
def env_secrets(project: Project) -> Iterator[Hit]:
    for r, _, kind, c, _sc in _each(project):
        for env in c.get("env") or []:
            if not isinstance(env, dict):
                continue
            name, value = str(env.get("name", "")), env.get("value")
            if SECRET_NAME.search(name) and isinstance(value, str) and len(value) >= 4 and "$(" not in value:
                yield Hit(r, f"{_label(kind, c)}: {name} has a literal value", line_of(env, default=line_of(c)))


@rule(
    "K8S015",
    "Service account token mounted automatically",
    "low",
    K8S,
    "Every container gets the pod's API token; if the application is compromised, so is whatever the account may do.",
    "Set automountServiceAccountToken: false unless the workload calls the Kubernetes API.",
    checkov=("CKV_K8S_38",),
)
def automount_token(project: Project) -> Iterator[Hit]:
    for r, spec in _workloads(project):
        if spec.get("automountServiceAccountToken") is not False:
            yield Hit(r, "automountServiceAccountToken not false", line_of(spec, default=r.line))


@rule(
    "K8S016",
    "No seccomp profile",
    "low",
    K8S,
    "Without a seccomp profile the container may make every system call, including the rare ones kernel exploits use.",
    "Set securityContext.seccompProfile.type: RuntimeDefault on the pod.",
    checkov=("CKV_K8S_31",),
    trivy=("KSV030",),
)
def no_seccomp(project: Project) -> Iterator[Hit]:
    for r, spec in _workloads(project):
        pod_profile = _profile(_pod_sc(spec).get("seccompProfile"))
        if pod_profile == "unconfined":
            yield Hit(r, "seccomp profile Unconfined", line_of(spec, default=r.line))
            continue
        meta = as_dict(r.attrs.get("metadata"))
        annotations = as_dict(meta.get("annotations"))
        # the annotations of Kubernetes before 1.19: seccomp.security.alpha.kubernetes.io/pod (or /<container>)
        old_style = [str(v).lower() for k, v in annotations.items() if str(k).partition("/")[0] == SECCOMP_ANNOTATION]
        if pod_profile or (old_style and "unconfined" not in old_style):
            continue  # the pod's profile covers every container that does not set its own
        uncovered = []
        for _, c in containers(spec):
            sc = as_dict(c.get("securityContext"))
            if _profile(sc.get("seccompProfile")) in ("", "unconfined"):
                uncovered.append(str(c.get("name", "?")))
        if uncovered:
            yield Hit(r, f"no seccomp profile for {', '.join(uncovered)}", line_of(spec, default=r.line))


SECCOMP_ANNOTATION = "seccomp.security.alpha.kubernetes.io"


def _profile(value: Any) -> str:
    """The profile type in lower case ("runtimedefault", "localhost", "unconfined"), "" when none is set."""
    return str(value.get("type", "")).lower() if isinstance(value, dict) else ""


@rule(
    "K8S017",
    "RBAC grants cluster-admin or wildcard permissions",
    "high",
    K8S,
    "A binding to cluster-admin, or a role with the wildcard '*' in its verbs or resources, gives control over "
    "far more than the subject needs, including resources added to the cluster later.",
    "Bind a role with the specific verbs on the specific resources the subject needs.",
    checkov=("CKV_K8S_49", "CKV_K8S_155"),
    trivy=("KSV044", "KSV046", "KSV112"),
)
def rbac_wildcards(project: Project) -> Iterator[Hit]:
    for r in project.of("kubernetes", "ClusterRoleBinding", "RoleBinding"):
        ref = r.attrs.get("roleRef") or {}
        if isinstance(ref, dict) and ref.get("name") == "cluster-admin":
            yield Hit(r, "binds cluster-admin", line_of(r.attrs, "roleRef", r.line))
    for r in project.of("kubernetes", "ClusterRole", "Role"):
        for rule_ in r.attrs.get("rules") or []:
            if not isinstance(rule_, dict):
                continue
            verbs, resources = rule_.get("verbs") or [], rule_.get("resources") or []
            if "*" in verbs or "*" in resources:
                yield Hit(
                    r,
                    f"grants verbs {', '.join(map(str, verbs))} on {', '.join(map(str, resources))}",
                    line_of(rule_, default=r.line),
                )
                break
