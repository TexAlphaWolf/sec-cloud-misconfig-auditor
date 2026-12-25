"""One view of AWS resources for both Terraform and CloudFormation, so each AWS rule is written once.

Terraform and CloudFormation describe an S3 bucket, a security group rule or an IAM policy with different names and
shapes, and Terraform (AWS provider 4 and later) splits a bucket over several resources (`aws_s3_bucket_acl`,
`aws_s3_bucket_public_access_block`, ...). The functions here turn both into the same small records.
"""

from __future__ import annotations

import ipaddress
import json
from collections.abc import Iterator
from dataclasses import dataclass, field
from typing import Any

from iacaudit.cloudformation import truthy
from iacaudit.model import Project, Resource, Unknown, known
from iacaudit.terraform import reference


def items(value: Any) -> list[Any]:
    """A block or a list as a list; a single value as a one-item list; nothing as an empty list."""
    if value is None or isinstance(value, Unknown):
        return []
    return value if isinstance(value, list) else [value]


def first(value: Any) -> dict[str, Any]:
    """The first block of a Terraform block list (`versioning { ... }`), or the CloudFormation object itself."""
    for item in items(value):
        if isinstance(item, dict):
            return item
    return {}


def flag(value: Any) -> bool | None:
    """A boolean as Terraform (true) or CloudFormation ("true") writes it; None when not fixed."""
    if isinstance(value, list) and len(value) == 1:
        value = value[0]
    return truthy(value)


def number(value: Any) -> int | None:
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value
    if isinstance(value, str) and value.strip().lstrip("-").isdigit():
        return int(value)
    return None


def text(value: Any) -> str | None:
    return value if isinstance(value, str) else None


# --- S3 -------------------------------------------------------------------------------------------------------

PUBLIC_ACLS = {
    "public-read",
    "public-read-write",
    "authenticated-read",
    "publicread",
    "publicreadwrite",
    "authenticatedread",
}
BLOCK_SETTINGS = (
    ("block_public_acls", "BlockPublicAcls"),
    ("block_public_policy", "BlockPublicPolicy"),
    ("ignore_public_acls", "IgnorePublicAcls"),
    ("restrict_public_buckets", "RestrictPublicBuckets"),
)


@dataclass(slots=True)
class Bucket:
    resource: Resource
    acl: Any = None
    acl_line: int = 0
    block: dict[str, Any] | Unknown | None = None  # setting -> value; None when there is no public access block
    encryption: bool | None = None  # None: cannot tell
    versioning: bool | None = None
    policies: list[tuple[Resource, Any]] = field(default_factory=list)


def module(r: Resource) -> str:
    """The folder of a Terraform file: one module, where references such as aws_s3_bucket.logs.id resolve."""
    return r.file.rsplit("/", 1)[0] if "/" in r.file else ""


def buckets(project: Project) -> list[Bucket]:
    out: list[Bucket] = []
    tf = {(module(r), r.name): Bucket(r) for r in project.of("terraform", "aws_s3_bucket")}
    # a bucket name is global in AWS: a literal name links resources across modules too
    by_literal = {
        r.attrs.get("bucket"): b
        for b, r in ((b, b.resource) for b in tf.values())
        if isinstance(r.attrs.get("bucket"), str)
    }
    for b in tf.values():
        a = b.resource.attrs
        b.acl, b.acl_line = a.get("acl"), b.resource.line_of("acl")
        sse = a.get("server_side_encryption_configuration")
        b.encryption = None if isinstance(sse, Unknown) else bool(sse)
        versioning = a.get("versioning")
        if isinstance(versioning, Unknown):
            b.versioning = None
        else:
            v = first(versioning).get("enabled")
            b.versioning = flag(v) if versioning else False

    def target(r: Resource) -> Bucket | None:
        ref = reference(r.attrs.get("bucket"), "aws_s3_bucket")
        if ref is not None:
            return tf.get((module(r), ref))
        return by_literal.get(r.attrs.get("bucket"))

    for r in project.of("terraform", "aws_s3_bucket_acl"):
        bucket = target(r)
        if bucket is not None and r.attrs.get("acl") is not None:
            bucket.acl, bucket.acl_line = r.attrs.get("acl"), r.line
    for r in project.of("terraform", "aws_s3_bucket_public_access_block"):
        bucket = target(r)
        if bucket is not None:
            bucket.block = {tf_key: r.attrs.get(tf_key) for tf_key, _ in BLOCK_SETTINGS}
    for r in project.of("terraform", "aws_s3_bucket_server_side_encryption_configuration"):
        bucket = target(r)
        if bucket is not None:
            bucket.encryption = True
    for r in project.of("terraform", "aws_s3_bucket_versioning"):
        bucket = target(r)
        if bucket is not None:
            status = first(r.attrs.get("versioning_configuration")).get("status")
            bucket.versioning = None if not known(status) else str(status).lower() == "enabled"
    for r in project.of("terraform", "aws_s3_bucket_policy"):
        bucket = target(r)
        if bucket is not None:
            bucket.policies.append((r, r.attrs.get("policy")))
    # a bucket that another resource refers to in a way this file does not resolve cannot be judged absent
    unresolved = [
        r for r in project.of("terraform", "aws_s3_bucket_public_access_block", "aws_s3_bucket_versioning",
                              "aws_s3_bucket_server_side_encryption_configuration")
        if target(r) is None
    ]  # fmt: skip
    for (folder, _), b in tf.items():
        kinds = {r.type for r in unresolved if module(r) == folder}
        if kinds:
            if b.block is None and "aws_s3_bucket_public_access_block" in kinds:
                b.block = Unknown("public access block of another bucket")
            if b.encryption is False and "aws_s3_bucket_server_side_encryption_configuration" in kinds:
                b.encryption = None
            if b.versioning is False and "aws_s3_bucket_versioning" in kinds:
                b.versioning = None
    out.extend(tf.values())

    cfn_policies: dict[str, list[tuple[Resource, Any]]] = {}
    for r in project.of("cloudformation", "AWS::S3::BucketPolicy"):
        ref = r.attrs.get("Bucket")
        name = ref.expression.removeprefix("Ref ") if isinstance(ref, Unknown) else None
        if name:
            cfn_policies.setdefault(f"{r.file}:{name}", []).append((r, r.attrs.get("PolicyDocument")))
    for r in project.of("cloudformation", "AWS::S3::Bucket"):
        a = r.attrs
        b = Bucket(r, acl=a.get("AccessControl"), acl_line=r.line_of("AccessControl"))
        pab = a.get("PublicAccessBlockConfiguration")
        if isinstance(pab, dict):
            b.block = {tf_key: pab.get(cfn_key) for tf_key, cfn_key in BLOCK_SETTINGS}
        elif isinstance(pab, Unknown):
            b.block = pab
        enc = a.get("BucketEncryption")
        b.encryption = None if isinstance(enc, Unknown) else bool(enc)
        ver = a.get("VersioningConfiguration")
        status = ver.get("Status") if isinstance(ver, dict) else ver
        b.versioning = None if isinstance(status, Unknown) else (str(status).lower() == "enabled" if status else False)
        b.policies = cfn_policies.get(f"{r.file}:{r.name}", [])
        out.append(b)
    return out


# --- policies -------------------------------------------------------------------------------------------------


@dataclass(slots=True)
class Statement:
    effect: str
    actions: list[str]
    not_actions: bool
    resources: list[str]
    principals: list[str]  # "*" for anyone
    conditions: bool


def statements(document: Any) -> list[Statement] | None:
    """The statements of a policy document (a dict, a JSON string, or Terraform `statement` blocks); None when the
    document cannot be read (an expression, a `jsonencode()` call)."""
    if isinstance(document, str):
        try:
            document = json.loads(document)
        except ValueError:
            return None
    if not isinstance(document, dict):
        return None
    out = []
    for s in items(document.get("Statement")):
        if not isinstance(s, dict):
            continue
        principals: list[str] = []
        p = s.get("Principal")
        if p == "*":
            principals.append("*")
        elif isinstance(p, dict):
            for v in p.values():
                principals.extend(str(x) for x in items(v))
        actions = items(s.get("Action")) or items(s.get("NotAction"))
        out.append(
            Statement(
                effect=str(s.get("Effect", "Allow")),
                actions=[str(a) for a in actions if known(a)],
                not_actions="NotAction" in s,
                resources=[str(x) for x in items(s.get("Resource")) if known(x)],
                principals=principals,
                conditions=bool(s.get("Condition")),
            )
        )
    return out


def document_statements(r: Resource) -> list[Statement] | None:
    """Terraform's `data "aws_iam_policy_document"`: statement blocks instead of JSON."""
    out = []
    for s in items(r.attrs.get("statement")):
        if not isinstance(s, dict):
            continue
        principals = [
            str(i) for p in items(s.get("principals")) if isinstance(p, dict) for i in items(p.get("identifiers"))
        ]
        actions = items(s.get("actions")) or items(s.get("not_actions"))
        out.append(
            Statement(
                effect=str(s.get("effect", "Allow")),
                actions=[str(a) for a in actions if known(a)],
                not_actions="not_actions" in s,
                resources=[str(x) for x in items(s.get("resources")) if known(x)],
                principals=principals,
                conditions=bool(s.get("condition")),
            )
        )
    return out


POLICY_ATTRS = {
    "aws_iam_policy": "policy",
    "aws_iam_role_policy": "policy",
    "aws_iam_user_policy": "policy",
    "aws_iam_group_policy": "policy",
}


def permission_policies(project: Project) -> Iterator[tuple[Resource, list[Statement]]]:
    """Every policy that grants permissions (not trust policies, not bucket policies)."""
    for r in project.of("terraform", *POLICY_ATTRS):
        found = statements(r.attrs.get(POLICY_ATTRS[r.type]))
        if found is not None:
            yield r, found
    for r in project.of("terraform", "aws_iam_role"):
        for inline in items(r.attrs.get("inline_policy")):
            if isinstance(inline, dict):
                found = statements(inline.get("policy"))
                if found is not None:
                    yield r, found
    for r in project.of("terraform", "data.aws_iam_policy_document"):
        found = document_statements(r)
        if found:
            yield r, found
    for r in project.of("cloudformation", "AWS::IAM::Policy", "AWS::IAM::ManagedPolicy"):
        found = statements(r.attrs.get("PolicyDocument"))
        if found is not None:
            yield r, found
    for r in project.of("cloudformation", "AWS::IAM::Role", "AWS::IAM::User", "AWS::IAM::Group"):
        for policy in items(r.attrs.get("Policies")):
            if isinstance(policy, dict):
                found = statements(policy.get("PolicyDocument"))
                if found is not None:
                    yield r, found


def trust_policies(project: Project) -> Iterator[tuple[Resource, list[Statement]]]:
    for r in project.of("terraform", "aws_iam_role"):
        found = statements(r.attrs.get("assume_role_policy"))
        if found is not None:
            yield r, found
    for r in project.of("cloudformation", "AWS::IAM::Role"):
        found = statements(r.attrs.get("AssumeRolePolicyDocument"))
        if found is not None:
            yield r, found


# --- security groups -----------------------------------------------------------------------------------------


@dataclass(slots=True)
class Ingress:
    resource: Resource
    line: int
    protocol: str
    low: int | None  # None: every port
    high: int | None
    sources: list[str]

    def covers(self, port: int) -> bool:
        if self.protocol in ("-1", "all"):
            return True
        if self.protocol not in ("tcp", "6", "udp", "17"):
            return False
        if self.low is None or self.high is None:
            return True
        if self.low == 0 and self.high in (0, 65535):
            return True
        return self.low <= port <= self.high

    @property
    def all_ports(self) -> bool:
        if self.protocol in ("-1", "all"):
            return True
        return self.protocol in ("tcp", "6", "udp", "17") and self.low in (0, None) and self.high in (65535, None)


def anywhere(sources: list[str]) -> list[str]:
    """The sources that are the whole internet (0.0.0.0/0, ::/0)."""
    out = []
    for s in sources:
        try:
            if ipaddress.ip_network(s, strict=False).prefixlen == 0:
                out.append(s)
        except ValueError:
            continue
    return out


def ingress_rules(project: Project) -> Iterator[Ingress]:
    def ports(a: dict[str, Any], low: str, high: str) -> tuple[int | None, int | None]:
        return number(a.get(low)), number(a.get(high))

    for r in project.of("terraform", "aws_security_group"):
        for i, rule in enumerate(items(r.attrs.get("ingress"))):
            if not isinstance(rule, dict):
                continue
            low, high = ports(rule, "from_port", "to_port")
            sources = [str(c) for c in items(rule.get("cidr_blocks")) + items(rule.get("ipv6_cidr_blocks")) if known(c)]
            yield Ingress(
                r, r.line_of(f"ingress[{i}]", "ingress"), str(rule.get("protocol", "")).lower(), low, high, sources
            )
    for r in project.of("terraform", "aws_security_group_rule"):
        if str(r.attrs.get("type", "")).lower() != "ingress":
            continue
        low, high = ports(r.attrs, "from_port", "to_port")
        sources = [
            str(c) for c in items(r.attrs.get("cidr_blocks")) + items(r.attrs.get("ipv6_cidr_blocks")) if known(c)
        ]
        yield Ingress(r, r.line, str(r.attrs.get("protocol", "")).lower(), low, high, sources)
    for r in project.of("terraform", "aws_vpc_security_group_ingress_rule"):
        low, high = ports(r.attrs, "from_port", "to_port")
        sources = [str(c) for c in (r.attrs.get("cidr_ipv4"), r.attrs.get("cidr_ipv6")) if isinstance(c, str)]
        yield Ingress(r, r.line, str(r.attrs.get("ip_protocol", "")).lower(), low, high, sources)
    for r in project.of("cloudformation", "AWS::EC2::SecurityGroup"):
        for rule in items(r.attrs.get("SecurityGroupIngress")):
            if isinstance(rule, dict):
                low, high = ports(rule, "FromPort", "ToPort")
                sources = [str(c) for c in (rule.get("CidrIp"), rule.get("CidrIpv6")) if isinstance(c, str)]
                yield Ingress(
                    r, r.line_of("SecurityGroupIngress"), str(rule.get("IpProtocol", "")).lower(), low, high, sources
                )
    for r in project.of("cloudformation", "AWS::EC2::SecurityGroupIngress"):
        low, high = ports(r.attrs, "FromPort", "ToPort")
        sources = [str(c) for c in (r.attrs.get("CidrIp"), r.attrs.get("CidrIpv6")) if isinstance(c, str)]
        yield Ingress(r, r.line, str(r.attrs.get("IpProtocol", "")).lower(), low, high, sources)
