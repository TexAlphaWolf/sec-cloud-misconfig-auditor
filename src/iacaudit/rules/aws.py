"""AWS rules, for Terraform and CloudFormation alike (through the views in iacaudit.aws).

A rule reports what the file fixes. A value the file leaves to a variable without a default, or to another
resource, is Unknown, and the rule stays silent rather than guess; a setting that is absent is judged by the
provider's documented default.
"""

from __future__ import annotations

import re
from collections.abc import Iterator
from typing import Any

from iacaudit.aws import (
    PUBLIC_ACLS,
    anywhere,
    buckets,
    first,
    flag,
    ingress_rules,
    items,
    module,
    number,
    permission_policies,
    statements,
    text,
    trust_policies,
)
from iacaudit.model import Project, Resource, Unknown, known
from iacaudit.rules import Hit, rule

TF, CFN = "terraform", "cloudformation"
BOTH = (TF, CFN)


def _get(r: Resource, tf: str, cfn: str) -> Any:
    return r.attrs.get(tf if r.framework == TF else cfn)


@rule(
    "AWS001",
    "S3 bucket ACL makes it readable or writable by anyone",
    "critical",
    BOTH,
    "A public-read, public-read-write or authenticated-read ACL lets anyone on the internet (or any AWS account) list "
    "and read the bucket, or write to it.",
    "Use a private ACL (or none: ACLs are disabled on new buckets) and grant access with IAM or a bucket policy.",
    checkov=("CKV_AWS_20", "CKV_AWS_57"),
    trivy=("AVD-AWS-0092",),
)
def s3_public_acl(project: Project) -> Iterator[Hit]:
    for b in buckets(project):
        if isinstance(b.acl, str) and b.acl.replace("_", "-").lower() in PUBLIC_ACLS:
            yield Hit(b.resource, f"ACL {b.acl}", b.acl_line)


@rule(
    "AWS002",
    "S3 bucket without a complete public access block",
    "high",
    BOTH,
    "The public access block is the safety net that stops a later ACL or bucket policy from making the bucket "
    "public. Without all four settings, one mistaken grant exposes the data.",
    "Add a public access block with block_public_acls, block_public_policy, ignore_public_acls and "
    "restrict_public_buckets all true (in CloudFormation: PublicAccessBlockConfiguration).",
    checkov=("CKV2_AWS_6", "CKV_AWS_53", "CKV_AWS_54", "CKV_AWS_55", "CKV_AWS_56"),
    trivy=("AVD-AWS-0086", "AVD-AWS-0087", "AVD-AWS-0091", "AVD-AWS-0093", "AVD-AWS-0094"),
)
def s3_public_access_block(project: Project) -> Iterator[Hit]:
    for b in buckets(project):
        if b.block is None:
            yield Hit(b.resource, "no public access block")
        elif isinstance(b.block, dict):
            off = [k for k, v in b.block.items() if flag(v) is not True and known(v)]
            if off:
                yield Hit(b.resource, f"public access block with {', '.join(off)} not true")


@rule(
    "AWS003",
    "S3 bucket without a default encryption configuration",
    "low",
    BOTH,
    "Since January 2023 S3 encrypts new objects with S3-managed keys anyway; an explicit configuration (ideally "
    "with a KMS key) documents the intent and allows key policies and auditing of each decryption.",
    "Add a server-side encryption configuration, with SSE-KMS where access to the key should be controlled.",
    checkov=("CKV_AWS_19",),
)
def s3_encryption(project: Project) -> Iterator[Hit]:
    for b in buckets(project):
        if b.encryption is False:
            yield Hit(b.resource, "no server-side encryption configuration")


@rule(
    "AWS004",
    "S3 bucket without versioning",
    "low",
    BOTH,
    "Without versioning, an overwritten or deleted object is gone: ransomware or a mistaken script cannot be undone.",
    "Enable versioning (and a lifecycle rule that expires old versions).",
    checkov=("CKV_AWS_21",),
    trivy=("AVD-AWS-0090",),
)
def s3_versioning(project: Project) -> Iterator[Hit]:
    for b in buckets(project):
        if b.versioning is False:
            yield Hit(b.resource, "versioning not enabled")


@rule(
    "AWS005",
    "S3 bucket policy allows any principal",
    "critical",
    BOTH,
    'A statement with Principal "*" and no condition grants its actions to everyone on the internet.',
    "Name the accounts or roles that need access, or add a condition (aws:SourceVpce, aws:PrincipalOrgID...).",
    checkov=("CKV_AWS_70",),
)
def s3_policy_any_principal(project: Project) -> Iterator[Hit]:
    for b in buckets(project):
        for policy_resource, document in b.policies:
            for s in statements(document) or []:
                if s.effect == "Allow" and "*" in s.principals and not s.conditions:
                    yield Hit(policy_resource, f"allows {', '.join(s.actions) or 'actions'} to any principal")
                    break


def _open_port(project: Project, port: int, label: str) -> Iterator[Hit]:
    for ingress in ingress_rules(project):
        wide = anywhere(ingress.sources)
        if wide and not ingress.all_ports and ingress.covers(port):
            yield Hit(ingress.resource, f"{label} ({port}) open to {', '.join(wide)}", ingress.line)


@rule(
    "AWS006",
    "Security group allows SSH from the internet",
    "high",
    BOTH,
    "SSH open to 0.0.0.0/0 is scanned and brute-forced within minutes of an instance starting.",
    "Allow SSH only from a bastion or VPN range, or use SSM Session Manager and close port 22.",
    checkov=("CKV_AWS_24",),
    trivy=("AVD-AWS-0107",),
)
def sg_ssh(project: Project) -> Iterator[Hit]:
    yield from _open_port(project, 22, "SSH")


@rule(
    "AWS007",
    "Security group allows RDP from the internet",
    "high",
    BOTH,
    "RDP open to the internet is one of the most common ways in for ransomware operators.",
    "Allow RDP only from a VPN or bastion range, or use Fleet Manager / SSM.",
    checkov=("CKV_AWS_25",),
    trivy=("AVD-AWS-0107",),
)
def sg_rdp(project: Project) -> Iterator[Hit]:
    yield from _open_port(project, 3389, "RDP")


@rule(
    "AWS008",
    "Security group allows every port from the internet",
    "critical",
    BOTH,
    "An ingress rule for all protocols or all ports from 0.0.0.0/0 exposes every service on the instance.",
    "Open only the ports the service needs, to the sources that need them.",
    checkov=("CKV_AWS_277",),
    trivy=("AVD-AWS-0107",),
)
def sg_all_ports(project: Project) -> Iterator[Hit]:
    for ingress in ingress_rules(project):
        wide = anywhere(ingress.sources)
        if wide and ingress.all_ports:
            yield Hit(ingress.resource, f"all ports open to {', '.join(wide)}", ingress.line)


DATA_PORTS = {
    3306: "MySQL", 5432: "PostgreSQL", 1433: "SQL Server", 1521: "Oracle", 6379: "Redis", 11211: "Memcached",
    27017: "MongoDB", 9200: "Elasticsearch", 5601: "Kibana", 2375: "Docker API", 2379: "etcd", 9092: "Kafka",
}  # fmt: skip


@rule(
    "AWS009",
    "Security group exposes a database or admin port to the internet",
    "high",
    BOTH,
    "Databases, caches and admin APIs (MySQL, PostgreSQL, Redis, MongoDB, Elasticsearch, the Docker API, etcd...) "
    "open to the internet are found by scanners and emptied or held to ransom.",
    "Keep data stores in private subnets and allow them only from the application's security group.",
    trivy=("AVD-AWS-0107",),
)
def sg_data_ports(project: Project) -> Iterator[Hit]:
    for ingress in ingress_rules(project):
        wide = anywhere(ingress.sources)
        if not wide or ingress.all_ports:
            continue
        exposed = [f"{name} ({port})" for port, name in DATA_PORTS.items() if ingress.covers(port)]
        if exposed:
            yield Hit(ingress.resource, f"{', '.join(exposed)} open to {', '.join(wide)}", ingress.line)


RDS_INSTANCE = {TF: ("aws_db_instance",), CFN: ("AWS::RDS::DBInstance",)}


def _rds(project: Project) -> Iterator[Resource]:
    yield from project.of(TF, *RDS_INSTANCE[TF])
    yield from project.of(CFN, *RDS_INSTANCE[CFN])


@rule(
    "AWS010",
    "RDS instance is publicly accessible",
    "high",
    BOTH,
    "A publicly accessible database gets a public DNS name and address; only its password stands between it and "
    "the internet.",
    "Set publicly_accessible (PubliclyAccessible) to false and reach the database through the VPC.",
    checkov=("CKV_AWS_17",),
    trivy=("AVD-AWS-0180",),
)
def rds_public(project: Project) -> Iterator[Hit]:
    for r in _rds(project):
        if flag(_get(r, "publicly_accessible", "PubliclyAccessible")) is True:
            yield Hit(r, "publicly accessible", r.line_of("publicly_accessible", "PubliclyAccessible"))


@rule(
    "AWS011",
    "RDS storage is not encrypted",
    "medium",
    BOTH,
    "Unencrypted database storage, snapshots and backups can be read by anyone who obtains a copy of them.",
    "Set storage_encrypted (StorageEncrypted) to true; encryption can only be chosen when the database is created.",
    checkov=("CKV_AWS_16", "CKV_AWS_96"),
    trivy=("AVD-AWS-0080", "AVD-AWS-0079"),
)
def rds_encryption(project: Project) -> Iterator[Hit]:
    candidates = (
        list(_rds(project)) + list(project.of(TF, "aws_rds_cluster")) + list(project.of(CFN, "AWS::RDS::DBCluster"))
    )
    for r in candidates:
        engine = str(_get(r, "engine", "Engine") or "")
        in_cluster = known(_get(r, "cluster_identifier", "DBClusterIdentifier")) and _get(
            r, "cluster_identifier", "DBClusterIdentifier"
        )
        if r.type in ("aws_db_instance", "AWS::RDS::DBInstance") and (engine.startswith("aurora") or in_cluster):
            continue  # an Aurora instance's storage is the cluster's
        if _get(r, "replicate_source_db", "SourceDBInstanceIdentifier") is not None:
            continue  # a read replica has its source's encryption
        value = _get(r, "storage_encrypted", "StorageEncrypted")
        if value is None or flag(value) is False:
            yield Hit(r, "storage not encrypted", r.line_of("storage_encrypted", "StorageEncrypted"))


@rule(
    "AWS012",
    "RDS automated backups are disabled",
    "medium",
    BOTH,
    "A backup retention period of 0 turns off automated backups and point-in-time recovery.",
    "Set backup_retention_period (BackupRetentionPeriod) to 7 days or more.",
    checkov=("CKV_AWS_133",),
)
def rds_backups(project: Project) -> Iterator[Hit]:
    for r in (
        list(_rds(project)) + list(project.of(TF, "aws_rds_cluster")) + list(project.of(CFN, "AWS::RDS::DBCluster"))
    ):
        if number(_get(r, "backup_retention_period", "BackupRetentionPeriod")) == 0:
            yield Hit(r, "backup retention period 0", r.line_of("backup_retention_period", "BackupRetentionPeriod"))


def _encrypted_by_default(project: Project) -> set[str]:
    """The Terraform folders that turn on EBS encryption by default (for the account and region they deploy to)."""
    return {
        module(r)
        for r in project.of(TF, "aws_ebs_encryption_by_default")
        if flag(r.attrs.get("enabled", True)) is not False
    }


@rule(
    "AWS013",
    "EBS volume is not encrypted",
    "medium",
    BOTH,
    "An unencrypted volume and its snapshots can be read by anyone a snapshot is shared with or copied to.",
    "Set encrypted (Encrypted) to true, or turn on EBS encryption by default for the account and region.",
    checkov=("CKV_AWS_3",),
    trivy=("AVD-AWS-0026",),
)
def ebs_encryption(project: Project) -> Iterator[Hit]:
    by_default = _encrypted_by_default(project)
    for r in list(project.of(TF, "aws_ebs_volume")) + list(project.of(CFN, "AWS::EC2::Volume")):
        if r.framework == TF and module(r) in by_default:
            continue
        value = _get(r, "encrypted", "Encrypted")
        from_snapshot = _get(r, "snapshot_id", "SnapshotId") is not None  # a volume inherits its snapshot's encryption
        if (value is None and not from_snapshot) or flag(value) is False:
            yield Hit(r, "volume not encrypted", r.line_of("encrypted", "Encrypted"))


def _metadata_options(r: Resource) -> tuple[Any, bool]:
    """(http_tokens, endpoint enabled) for an instance or launch template."""
    if r.framework == TF:
        options = r.attrs.get("metadata_options")
        if isinstance(options, Unknown):
            return options, True
        block = first(options)
        return block.get("http_tokens"), (text(block.get("http_endpoint")) or "").lower() != "disabled"
    data = r.attrs.get("LaunchTemplateData")
    if not isinstance(data, dict):
        return Unknown("LaunchTemplateData"), True
    options = data.get("MetadataOptions")
    if not isinstance(options, dict):
        return options, True
    return options.get("HttpTokens"), (text(options.get("HttpEndpoint")) or "").lower() != "disabled"


@rule(
    "AWS014",
    "EC2 instance metadata accepts IMDSv1",
    "high",
    BOTH,
    "IMDSv1 answers any request from the instance, so a server-side request forgery in the application can steal "
    "the instance role's credentials (the Capital One breach). IMDSv2 requires a session token.",
    'Set metadata_options { http_tokens = "required" } (MetadataOptions.HttpTokens: required).',
    checkov=("CKV_AWS_79",),
    trivy=("AVD-AWS-0028", "AVD-AWS-0130"),
)
def imdsv1(project: Project) -> Iterator[Hit]:
    candidates = list(project.of(TF, "aws_instance", "aws_launch_template", "aws_launch_configuration")) + list(
        project.of(CFN, "AWS::EC2::LaunchTemplate")
    )
    for r in project.of(CFN, "AWS::AutoScaling::LaunchConfiguration"):
        options = r.attrs.get("MetadataOptions")
        tokens = options.get("HttpTokens") if isinstance(options, dict) else options
        endpoint = (text(options.get("HttpEndpoint")) or "").lower() if isinstance(options, dict) else ""
        if endpoint != "disabled" and (tokens is None or (isinstance(tokens, str) and tokens.lower() != "required")):
            yield Hit(r, f"HttpTokens {tokens or 'not set (optional)'}", r.line_of("MetadataOptions"))
    for r in project.of(CFN, "AWS::EC2::Instance"):
        if r.attrs.get("LaunchTemplate") is None:
            # an instance's own properties cannot require IMDSv2: only a launch template (or the AMI) can
            yield Hit(r, "no launch template requiring IMDSv2 (an instance alone accepts IMDSv1)")
    for r in candidates:
        if (
            r.type == "aws_instance"
            and r.attrs.get("metadata_options") is None
            and r.attrs.get("launch_template") is not None
        ):
            continue  # the launch template decides
        tokens, enabled = _metadata_options(r)
        if not enabled:
            continue  # no metadata service at all
        if tokens is None or (isinstance(tokens, str) and tokens.lower() != "required"):
            yield Hit(r, f"http_tokens {tokens or 'not set (optional)'}", r.line_of("metadata_options"))


@rule(
    "AWS015",
    "EC2 block device is not encrypted",
    "medium",
    BOTH,
    "A root or data volume declared without encryption is stored, and snapshotted, in clear.",
    "Set encrypted = true on root_block_device and ebs_block_device (Ebs.Encrypted in CloudFormation), or turn on "
    "EBS encryption by default for the account.",
    checkov=("CKV_AWS_8",),
    trivy=("AVD-AWS-0131", "AVD-AWS-0008"),
)
def ec2_block_devices(project: Project) -> Iterator[Hit]:
    by_default = _encrypted_by_default(project)
    for r in project.of(TF, "aws_instance", "aws_launch_configuration"):
        if module(r) in by_default:
            continue
        if r.attrs.get("root_block_device") is None and r.attrs.get("launch_template") is None:
            # the root volume comes from the AMI's snapshot, which is unencrypted for most public AMIs
            yield Hit(r, "root volume not declared encrypted (no root_block_device)")
        for key in ("root_block_device", "ebs_block_device"):
            for device in items(r.attrs.get(key)):
                if (
                    isinstance(device, dict)
                    and device.get("encrypted") is not None
                    and flag(device.get("encrypted")) is False
                ) or (isinstance(device, dict) and "encrypted" not in device and not device.get("snapshot_id")):
                    yield Hit(r, f"{key} not encrypted", r.line_of(key))
    for r in project.of(CFN, "AWS::EC2::Instance", "AWS::AutoScaling::LaunchConfiguration"):
        mappings = r.attrs.get("BlockDeviceMappings")
        if isinstance(mappings, Unknown):
            continue
        volumes = [m.get("Ebs") for m in items(mappings) if isinstance(m, dict) and isinstance(m.get("Ebs"), dict)]
        if not volumes and r.attrs.get("LaunchTemplate") is None:
            # no EBS mapping at all (none, or only instance-store ones): the root volume is the AMI's
            yield Hit(r, "root volume not declared encrypted (no EBS block device mapping)")
        for mapping in items(mappings):
            ebs = mapping.get("Ebs") if isinstance(mapping, dict) else None
            if (
                isinstance(ebs, dict)
                and flag(ebs.get("Encrypted")) is not True
                and known(ebs.get("Encrypted"))
                and not ebs.get("SnapshotId")
            ):
                yield Hit(
                    r, f"block device {mapping.get('DeviceName', '')} not encrypted", r.line_of("BlockDeviceMappings")
                )


@rule(
    "AWS016",
    "IAM policy grants every action on every resource",
    "critical",
    BOTH,
    'Action "*" on Resource "*" is administrator access: whoever holds it can do anything, including grant '
    "themselves more.",
    "Grant the specific actions on the specific resources the workload uses (IAM Access Analyzer can generate them).",
    checkov=("CKV_AWS_1", "CKV_AWS_62", "CKV_AWS_63"),
)
def iam_admin(project: Project) -> Iterator[Hit]:
    for r, found in permission_policies(project):
        for s in found:
            if s.effect == "Allow" and not s.not_actions and "*" in s.actions and "*" in s.resources:
                yield Hit(r, 'allows Action "*" on Resource "*"')
                break


@rule(
    "AWS017",
    "IAM policy grants all actions of a service on every resource",
    "medium",
    BOTH,
    'A wildcard such as "s3:*" or "iam:*" on Resource "*" grants every present and future action of the service, '
    "including the destructive and the privilege-escalating ones.",
    "List the actions the workload needs, and scope Resource to its ARNs.",
)
def iam_service_wildcard(project: Project) -> Iterator[Hit]:
    for r, found in permission_policies(project):
        wild = sorted(
            {
                a
                for s in found
                if s.effect == "Allow" and not s.not_actions and "*" in s.resources
                for a in s.actions
                if re.fullmatch(r"[a-z0-9-]+:\*", a)
            }
        )
        if wild:
            yield Hit(r, f'allows {", ".join(wild)} on Resource "*"')


@rule(
    "AWS018",
    "IAM role can be assumed by any principal",
    "critical",
    BOTH,
    'A trust policy with Principal "*" and no condition lets any AWS account assume the role.',
    "Name the account, service or role that may assume it, and add sts:ExternalId or aws:PrincipalOrgID conditions.",
    checkov=("CKV_AWS_60",),
)
def iam_trust_anyone(project: Project) -> Iterator[Hit]:
    for r, found in trust_policies(project):
        for s in found:
            if s.effect == "Allow" and "*" in s.principals and not s.conditions:
                yield Hit(r, 'trust policy allows Principal "*"')
                break


def _trails(project: Project) -> Iterator[Resource]:
    yield from project.of(TF, "aws_cloudtrail")
    yield from project.of(CFN, "AWS::CloudTrail::Trail")


@rule(
    "AWS019",
    "CloudTrail trail is not multi-region",
    "medium",
    BOTH,
    "A single-region trail misses API activity in every other region, where an attacker can start resources unseen.",
    "Set is_multi_region_trail (IsMultiRegionTrail) to true.",
    checkov=("CKV_AWS_67",),
    trivy=("AVD-AWS-0014",),
)
def trail_multi_region(project: Project) -> Iterator[Hit]:
    for r in _trails(project):
        value = _get(r, "is_multi_region_trail", "IsMultiRegionTrail")
        if value is None or flag(value) is False:
            yield Hit(r, "not multi-region", r.line_of("is_multi_region_trail", "IsMultiRegionTrail"))


@rule(
    "AWS020",
    "CloudTrail log file validation is off",
    "medium",
    BOTH,
    "Without digest files nobody can prove that the logs were not altered or deleted after an incident.",
    "Set enable_log_file_validation (EnableLogFileValidation) to true.",
    checkov=("CKV_AWS_36",),
    trivy=("AVD-AWS-0016",),
)
def trail_validation(project: Project) -> Iterator[Hit]:
    for r in _trails(project):
        value = _get(r, "enable_log_file_validation", "EnableLogFileValidation")
        if value is None or flag(value) is False:
            yield Hit(r, "log file validation off", r.line_of("enable_log_file_validation", "EnableLogFileValidation"))


@rule(
    "AWS021",
    "CloudTrail logs are not encrypted with a KMS key",
    "low",
    BOTH,
    "With SSE-KMS, reading the logs also needs permission on the key, and every decryption is itself logged.",
    "Set kms_key_id (KMSKeyId) to a customer managed key.",
    checkov=("CKV_AWS_35",),
    trivy=("AVD-AWS-0015",),
)
def trail_kms(project: Project) -> Iterator[Hit]:
    for r in _trails(project):
        if _get(r, "kms_key_id", "KMSKeyId") is None:
            yield Hit(r, "no KMS key")


@rule(
    "AWS022",
    "KMS key rotation is off",
    "medium",
    BOTH,
    "Without rotation the same key material protects data for years; rotation limits what one leaked key exposes.",
    "Set enable_key_rotation (EnableKeyRotation) to true on symmetric keys.",
    checkov=("CKV_AWS_7",),
    trivy=("AVD-AWS-0065",),
)
def kms_rotation(project: Project) -> Iterator[Hit]:
    for r in list(project.of(TF, "aws_kms_key")) + list(project.of(CFN, "AWS::KMS::Key")):
        spec = _get(r, "customer_master_key_spec", "KeySpec")
        if spec not in (None, "SYMMETRIC_DEFAULT"):
            continue  # asymmetric and HMAC keys cannot rotate automatically
        value = _get(r, "enable_key_rotation", "EnableKeyRotation")
        if value is None or flag(value) is False:
            yield Hit(r, "key rotation off", r.line_of("enable_key_rotation", "EnableKeyRotation"))


@rule(
    "AWS023",
    "EKS API endpoint is public to the whole internet",
    "high",
    BOTH,
    "The Kubernetes API of the cluster is reachable from anywhere; a leaked kubeconfig or an API vulnerability is "
    "exploitable from the internet.",
    "Turn endpoint_public_access off, or restrict public_access_cidrs to your offices and CI.",
    checkov=("CKV_AWS_39", "CKV_AWS_38"),
    trivy=("AVD-AWS-0040", "AVD-AWS-0041"),
)
def eks_public(project: Project) -> Iterator[Hit]:
    for r in list(project.of(TF, "aws_eks_cluster")) + list(project.of(CFN, "AWS::EKS::Cluster")):
        if r.framework == TF:
            vpc = r.attrs.get("vpc_config")
            if isinstance(vpc, Unknown):
                continue
            config = first(vpc)
            public, cidrs = config.get("endpoint_public_access"), config.get("public_access_cidrs")
        else:
            if not isinstance(r.attrs.get("ResourcesVpcConfig"), dict):
                continue
            config = r.attrs["ResourcesVpcConfig"]
            public, cidrs = config.get("EndpointPublicAccess"), config.get("PublicAccessCidrs")
        if public is not None and flag(public) is not True:
            continue
        if isinstance(cidrs, Unknown) or not known(public):
            continue
        sources = [str(c) for c in items(cidrs) if known(c)]
        if cidrs is None or anywhere(sources):
            yield Hit(r, "public endpoint open to 0.0.0.0/0")


@rule(
    "AWS024",
    "EKS secrets are not encrypted with a KMS key",
    "low",
    BOTH,
    "Envelope encryption with your own KMS key protects Kubernetes secrets in etcd and lets you audit their use.",
    "Add an encryption_config block (EncryptionConfig) for the secrets resource with a customer managed key.",
    checkov=("CKV_AWS_58",),
    trivy=("AVD-AWS-0039",),
)
def eks_secrets(project: Project) -> Iterator[Hit]:
    for r in list(project.of(TF, "aws_eks_cluster")) + list(project.of(CFN, "AWS::EKS::Cluster")):
        if _get(r, "encryption_config", "EncryptionConfig") is None:
            yield Hit(r, "no encryption configuration for secrets")


def _repositories(project: Project) -> Iterator[Resource]:
    yield from project.of(TF, "aws_ecr_repository")
    yield from project.of(CFN, "AWS::ECR::Repository")


@rule(
    "AWS025",
    "ECR repository allows overwriting image tags",
    "low",
    BOTH,
    "With mutable tags, a pushed image can silently replace the one a deployment expects under the same tag.",
    'Set image_tag_mutability (ImageTagMutability) to "IMMUTABLE".',
    checkov=("CKV_AWS_51",),
    trivy=("AVD-AWS-0031",),
)
def ecr_mutable(project: Project) -> Iterator[Hit]:
    for r in _repositories(project):
        value = _get(r, "image_tag_mutability", "ImageTagMutability")
        if value is None or (isinstance(value, str) and value.upper() == "MUTABLE"):
            yield Hit(r, "image tags are mutable", r.line_of("image_tag_mutability", "ImageTagMutability"))


@rule(
    "AWS026",
    "ECR repository does not scan images on push",
    "low",
    BOTH,
    "Scan on push reports known vulnerabilities in each image as it arrives (unless the registry scans them).",
    "Set image_scanning_configuration { scan_on_push = true } (ImageScanningConfiguration.ScanOnPush).",
    checkov=("CKV_AWS_163",),
    trivy=("AVD-AWS-0030",),
)
def ecr_scan(project: Project) -> Iterator[Hit]:
    for r in _repositories(project):
        if r.framework == TF:
            config = r.attrs.get("image_scanning_configuration")
            value = (
                None
                if config is None
                else (Unknown("") if isinstance(config, Unknown) else first(config).get("scan_on_push"))
            )
        else:
            config = r.attrs.get("ImageScanningConfiguration")
            value = config.get("ScanOnPush") if isinstance(config, dict) else config
        if value is None or flag(value) is False:
            yield Hit(r, "scan on push off")


@rule(
    "AWS027",
    "Load balancer listener serves plain HTTP",
    "medium",
    BOTH,
    "An HTTP listener that does not redirect to HTTPS sends cookies, tokens and form data in clear.",
    "Listen on HTTPS with a certificate, and make the HTTP listener a redirect to HTTPS.",
    checkov=("CKV_AWS_2",),
    trivy=("AVD-AWS-0054",),
)
def lb_http(project: Project) -> Iterator[Hit]:
    for r in project.of(TF, "aws_lb_listener", "aws_alb_listener"):
        if str(r.attrs.get("protocol", "")).upper() != "HTTP":
            continue
        actions = items(r.attrs.get("default_action"))
        if isinstance(r.attrs.get("default_action"), Unknown):
            continue
        if not any(isinstance(a, dict) and str(a.get("type")) == "redirect" for a in actions):
            yield Hit(r, "HTTP listener without a redirect to HTTPS")
    for r in project.of(CFN, "AWS::ElasticLoadBalancingV2::Listener"):
        if str(r.attrs.get("Protocol", "")).upper() != "HTTP":
            continue
        actions = items(r.attrs.get("DefaultActions"))
        if not any(isinstance(a, dict) and str(a.get("Type")) == "redirect" for a in actions):
            yield Hit(r, "HTTP listener without a redirect to HTTPS")


@rule(
    "AWS028",
    "AWS access keys written in the provider configuration",
    "critical",
    (TF,),
    "Keys in a .tf file end up in version control and in every copy of the repository.",
    "Remove them, rotate the keys, and use environment variables, a profile or an assumed role.",
    checkov=("CKV_AWS_41",),
)
def provider_keys(project: Project) -> Iterator[Hit]:
    for r in project.of(TF, "provider"):
        if r.name != "provider.aws":
            continue
        literal = [k for k in ("access_key", "secret_key") if isinstance(r.attrs.get(k), str) and r.attrs[k].strip()]
        if literal:
            yield Hit(r, f"{' and '.join(literal)} set to literal values")


SECRET_ASSIGNMENT = re.compile(
    r"(?i)\b([A-Z0-9_]*(?:PASSWORD|PASSWD|SECRET|TOKEN|API_?KEY|ACCESS_?KEY)[A-Z0-9_]*)\s*[=:]\s*['\"]?([^\s'\"$]{6,})"
)


def _literal(value: Any) -> bool:
    if not isinstance(value, str) or not value.strip():
        return False
    return not value.startswith(("{{resolve:", "arn:aws:secretsmanager", "arn:aws:ssm"))


@rule(
    "AWS029",
    "Secret written in plain text in a resource",
    "high",
    BOTH,
    "A database password, a Lambda environment secret or a key exported in user data is readable by anyone with "
    "the code, the state file or describe permissions on the resource.",
    "Use Secrets Manager or SSM Parameter Store (manage_master_user_password, {{resolve:secretsmanager:...}}).",
    checkov=("CKV_AWS_46", "CKV_AWS_45"),
    trivy=("AVD-AWS-0029",),
)
def plaintext_secrets(project: Project) -> Iterator[Hit]:
    for r in project.of(TF, "aws_db_instance", "aws_rds_cluster"):
        for key in ("password", "master_password"):
            if _literal(r.attrs.get(key)):
                yield Hit(r, f"{key} is a literal value", r.line_of(key))
    for r in project.of(CFN, "AWS::RDS::DBInstance", "AWS::RDS::DBCluster"):
        if _literal(r.attrs.get("MasterUserPassword")):
            yield Hit(
                r, "MasterUserPassword is a literal value (or a parameter default)", r.line_of("MasterUserPassword")
            )
    for r in project.of(TF, "aws_instance", "aws_launch_template", "aws_launch_configuration"):
        data = text(r.attrs.get("user_data"))
        match = SECRET_ASSIGNMENT.search(data or "")
        if match:
            yield Hit(r, f"user data sets {match.group(1)}")
    for r in project.of(CFN, "AWS::EC2::Instance"):
        data = r.attrs.get("UserData")
        match = SECRET_ASSIGNMENT.search(text(data) or "")
        if match:
            yield Hit(r, f"user data sets {match.group(1)}")
    for r in list(project.of(TF, "aws_lambda_function")) + list(project.of(CFN, "AWS::Lambda::Function")):
        if r.framework == TF:
            variables = first(r.attrs.get("environment")).get("variables")
        else:
            env = r.attrs.get("Environment")
            variables = env.get("Variables") if isinstance(env, dict) else None
        names = [
            str(name)
            for name, value in (variables.items() if isinstance(variables, dict) else [])
            if SECRET_ASSIGNMENT.match(f"{name}={value}") and _literal(value)
        ]
        if names:
            yield Hit(
                r,
                f"environment variables {', '.join(names)} hold literal secrets",
                r.line_of("environment", "Environment"),
            )


@rule(
    "AWS030",
    "OpenSearch / Elasticsearch domain is not encrypted at rest",
    "medium",
    BOTH,
    "Indices, logs and snapshots of the domain are stored in clear.",
    "Enable encrypt_at_rest (EncryptionAtRestOptions.Enabled).",
    checkov=("CKV_AWS_5",),
    trivy=("AVD-AWS-0048",),
)
def search_encryption(project: Project) -> Iterator[Hit]:
    for r in project.of(TF, "aws_elasticsearch_domain", "aws_opensearch_domain"):
        block = r.attrs.get("encrypt_at_rest")
        if isinstance(block, Unknown):
            continue
        if block is None or flag(first(block).get("enabled")) is False:
            yield Hit(r, "encryption at rest off", r.line_of("encrypt_at_rest"))
    for r in project.of(CFN, "AWS::Elasticsearch::Domain", "AWS::OpenSearchService::Domain"):
        options = r.attrs.get("EncryptionAtRestOptions")
        if options is None or (
            isinstance(options, dict) and flag(options.get("Enabled")) is not True and known(options.get("Enabled"))
        ):
            yield Hit(r, "encryption at rest off")


@rule(
    "AWS031",
    "EC2 instance gets a public IP address",
    "low",
    BOTH,
    "A public address puts the instance directly on the internet; its security group becomes the only barrier.",
    "Place instances in private subnets behind a load balancer or NAT, and set associate_public_ip_address = false.",
    checkov=("CKV_AWS_88",),
    trivy=("AVD-AWS-0009",),
)
def ec2_public_ip(project: Project) -> Iterator[Hit]:
    for r in project.of(TF, "aws_instance", "aws_launch_configuration"):
        if flag(r.attrs.get("associate_public_ip_address")) is True:
            yield Hit(r, "associate_public_ip_address = true", r.line_of("associate_public_ip_address"))
    for r in project.of(TF, "aws_launch_template"):
        for nic in items(r.attrs.get("network_interfaces")):
            if isinstance(nic, dict) and flag(nic.get("associate_public_ip_address")) is True:
                yield Hit(r, "network interface with a public IP", r.line_of("network_interfaces"))
    for r in project.of(CFN, "AWS::EC2::Instance"):
        for nic in items(r.attrs.get("NetworkInterfaces")):
            if isinstance(nic, dict) and flag(nic.get("AssociatePublicIpAddress")) is True:
                yield Hit(r, "network interface with a public IP", r.line_of("NetworkInterfaces"))
    for r in project.of(CFN, "AWS::AutoScaling::LaunchConfiguration"):
        if flag(r.attrs.get("AssociatePublicIpAddress")) is True:
            yield Hit(r, "AssociatePublicIpAddress true", r.line_of("AssociatePublicIpAddress"))


@rule(
    "AWS032",
    "SNS topic is not encrypted",
    "low",
    BOTH,
    "Messages published to the topic, which often carry alerts and personal data, are stored unencrypted.",
    "Set kms_master_key_id (KmsMasterKeyId), for example to alias/aws/sns.",
    checkov=("CKV_AWS_26",),
    trivy=("AVD-AWS-0095",),
)
def sns_encryption(project: Project) -> Iterator[Hit]:
    for r in list(project.of(TF, "aws_sns_topic")) + list(project.of(CFN, "AWS::SNS::Topic")):
        if _get(r, "kms_master_key_id", "KmsMasterKeyId") is None:
            yield Hit(r, "no KMS key")


@rule(
    "AWS033",
    "DynamoDB table without point-in-time recovery",
    "low",
    BOTH,
    "Without point-in-time recovery a bad write or a deletion cannot be rolled back to the second before it.",
    "Enable point_in_time_recovery (PointInTimeRecoverySpecification).",
    checkov=("CKV_AWS_28",),
    trivy=("AVD-AWS-0024",),
)
def dynamodb_pitr(project: Project) -> Iterator[Hit]:
    for r in project.of(TF, "aws_dynamodb_table"):
        block = r.attrs.get("point_in_time_recovery")
        if isinstance(block, Unknown):
            continue
        if block is None or flag(first(block).get("enabled")) is False:
            yield Hit(r, "point-in-time recovery off")
    for r in project.of(CFN, "AWS::DynamoDB::Table"):
        spec = r.attrs.get("PointInTimeRecoverySpecification")
        value = spec.get("PointInTimeRecoveryEnabled") if isinstance(spec, dict) else spec
        if value is None or flag(value) is False:
            yield Hit(r, "point-in-time recovery off")
