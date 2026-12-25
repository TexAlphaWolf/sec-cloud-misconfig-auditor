"""Rule behaviour beyond the trap set: the other resource shapes each rule reads, and values it cannot know."""

from __future__ import annotations

from conftest import rules_of
from iacaudit.aws import Ingress, anywhere, first, flag, number, statements
from iacaudit.model import Resource


def found(scan, files: dict[str, str], *rules: str) -> list[tuple[str, int, str]]:
    report = scan(files, only=set(rules) if rules else None)
    return [(f.rule.id, f.line, f.message) for f in report.active]


def test_value_helpers() -> None:
    assert first([1, {"a": 1}]) == {"a": 1} and first(None) == {}
    assert flag(["true"]) is True and flag("no") is None
    assert number("8") == 8 and number(True) is None and number("x") is None and number(-1) == -1
    assert anywhere(["0.0.0.0/0", "10.0.0.0/8", "::/0", "not-a-cidr"]) == ["0.0.0.0/0", "::/0"]
    r = Resource("terraform", "t", "t.n", "f", 1, 1)
    assert Ingress(r, 1, "icmp", 0, 0, []).covers(22) is False
    assert Ingress(r, 1, "tcp", None, None, []).covers(22) and Ingress(r, 1, "6", 0, 65535, []).all_ports
    assert statements("not json") is None and statements(["x"]) is None
    assert statements({"Statement": ["junk", {"Effect": "Allow", "NotAction": "s3:*", "Principal": {"AWS": ["*"]}}]})[
        0
    ].not_actions


def test_security_group_shapes(scan) -> None:
    files = {
        "main.tf": """
        resource "aws_security_group" "g" {
          ingress {
            from_port   = 80
            to_port     = 80
            protocol    = "tcp"
            cidr_blocks = ["0.0.0.0/0"]
          }
          ingress {
            from_port   = 3389
            to_port     = 3389
            protocol    = "tcp"
            cidr_blocks = ["0.0.0.0/0", var.office]
          }
        }
        resource "aws_security_group_rule" "all" {
          type        = "ingress"
          from_port   = 0
          to_port     = 65535
          protocol    = "tcp"
          cidr_blocks = ["0.0.0.0/0"]
        }
        resource "aws_security_group_rule" "out" {
          type        = "egress"
          from_port   = 0
          to_port     = 0
          protocol    = "-1"
          cidr_blocks = ["0.0.0.0/0"]
        }
        """,
        "cfn.yaml": """
        AWSTemplateFormatVersion: "2010-09-09"
        Resources:
          Mongo:
            Type: AWS::EC2::SecurityGroupIngress
            Properties:
              GroupId: sg-1
              IpProtocol: tcp
              FromPort: 27017
              ToPort: 27017
              CidrIpv6: ::/0
        """,
    }
    assert found(scan, files, "AWS006", "AWS007", "AWS008", "AWS009") == [
        ("AWS009", 3, "MongoDB (27017) open to ::/0"),
        ("AWS007", 8, "RDP (3389) open to 0.0.0.0/0"),
        ("AWS008", 15, "all ports open to 0.0.0.0/0"),
    ]


def test_s3_shapes_and_unknowns(scan) -> None:
    files = {
        "a/main.tf": """
        resource "aws_s3_bucket" "inline" {
          bucket = "inline-bucket"
          acl    = "public-read-write"
          versioning {
            enabled = false
          }
        }
        resource "aws_s3_bucket_public_access_block" "by_name" {
          bucket              = "inline-bucket"
          block_public_acls   = true
          block_public_policy = var.unknown
        }
        resource "aws_s3_bucket_policy" "p" {
          bucket = "inline-bucket"
          policy = "{\\"Statement\\": [{\\"Effect\\": \\"Allow\\", \\"Principal\\": \\"*\\", \\"Action\\": \\"s3:GetObject\\"}]}"
        }
        """,
        "b/main.tf": """
        variable "versioning" {}
        resource "aws_s3_bucket" "elsewhere" {
          bucket = "b"
        }
        resource "aws_s3_bucket_public_access_block" "other" {
          bucket = module.other.bucket_id
        }
        resource "aws_s3_bucket_server_side_encryption_configuration" "other" {
          bucket = module.other.bucket_id
        }
        resource "aws_s3_bucket_versioning" "other" {
          bucket = aws_s3_bucket.elsewhere.id
          versioning_configuration {
            status = var.versioning
          }
        }
        """,
        "cfn.yaml": """
        AWSTemplateFormatVersion: "2010-09-09"
        Parameters:
          Block:
            Type: String
        Resources:
          B:
            Type: AWS::S3::Bucket
            Properties:
              PublicAccessBlockConfiguration: !Ref Block
              BucketEncryption: !Ref Block
              VersioningConfiguration:
                Status: !Ref Block
        """,
    }
    # bucket b and the CloudFormation bucket depend on values the files do not fix: nothing is reported for them
    assert found(scan, files, "AWS001", "AWS002", "AWS003", "AWS004", "AWS005") == [
        ("AWS001", 1, "ACL public-read-write"),
        ("AWS002", 1, "public access block with ignore_public_acls, restrict_public_buckets not true"),
        ("AWS003", 1, "no server-side encryption configuration"),
        ("AWS004", 1, "versioning not enabled"),
        ("AWS005", 13, "allows s3:GetObject to any principal"),
    ]


def test_iam_shapes(scan) -> None:
    files = {
        "main.tf": """
        resource "aws_iam_role" "r" {
          name               = "r"
          assume_role_policy = "{\\"Statement\\": [{\\"Effect\\": \\"Allow\\", \\"Principal\\": \\"*\\", \\"Action\\": \\"sts:AssumeRole\\"}]}"
          inline_policy {
            name   = "i"
            policy = "{\\"Statement\\": {\\"Effect\\": \\"Allow\\", \\"Action\\": [\\"ec2:*\\", \\"s3:*\\"], \\"Resource\\": \\"*\\"}}"
          }
        }
        resource "aws_iam_user_policy" "u" {
          policy = data.aws_iam_policy_document.x.json
        }
        data "aws_iam_policy_document" "deny" {
          statement {
            effect      = "Deny"
            not_actions = ["*"]
            resources   = ["*"]
          }
        }
        data "aws_iam_policy_document" "trust" {
          statement {
            actions = ["sts:AssumeRole"]
            principals {
              type        = "AWS"
              identifiers = ["*"]
            }
            condition {
              test     = "StringEquals"
              variable = "sts:ExternalId"
              values   = ["x"]
            }
          }
        }
        """,
        "cfn.yaml": """
        AWSTemplateFormatVersion: "2010-09-09"
        Resources:
          User:
            Type: AWS::IAM::User
            Properties:
              Policies:
                - PolicyName: admin
                  PolicyDocument:
                    Statement:
                      - Effect: Allow
                        Action: "*"
                        Resource: "*"
                - not a policy
        """,
    }
    assert found(scan, files, "AWS016", "AWS017", "AWS018") == [
        ("AWS016", 3, 'allows Action "*" on Resource "*"'),
        ("AWS018", 1, 'trust policy allows Principal "*"'),
        ("AWS017", 1, 'allows ec2:*, s3:* on Resource "*"'),
    ]


def test_compute_and_storage_shapes(scan) -> None:
    files = {
        "main.tf": """
        resource "aws_launch_template" "t" {
          metadata_options = var.options
          user_data        = "export API_KEY=abcdef123456"
          network_interfaces {
            associate_public_ip_address = true
          }
        }
        resource "aws_launch_configuration" "c" {
          associate_public_ip_address = true
          root_block_device {
            encrypted = true
          }
          ebs_block_device {
            device_name = "/dev/sdb"
          }
          ebs_block_device {
            device_name = "/dev/sdc"
            snapshot_id = "snap-1"
          }
          metadata_options {
            http_tokens = "required"
          }
        }
        resource "aws_ebs_volume" "from_snapshot" {
          snapshot_id = "snap-1"
        }
        resource "aws_rds_cluster" "c" {
          backup_retention_period = "0"
          master_password         = "literal-password"
        }
        resource "aws_db_instance" "member" {
          cluster_identifier = "c"
        }
        resource "aws_kms_key" "hmac" {
          customer_master_key_spec = "HMAC_256"
        }
        resource "aws_eks_cluster" "u" {
          vpc_config = var.vpc
          encryption_config {
            resources = ["secrets"]
          }
        }
        resource "aws_eks_cluster" "p" {
          vpc_config {
            endpoint_public_access = var.public
          }
          encryption_config {
            resources = ["secrets"]
          }
        }
        resource "aws_ecr_repository" "r" {
          image_tag_mutability         = "IMMUTABLE"
          image_scanning_configuration = var.scanning
        }
        resource "aws_lb_listener" "dyn" {
          protocol       = "HTTP"
          default_action = var.actions
        }
        resource "aws_lb_listener" "tls" {
          protocol = "HTTPS"
        }
        resource "aws_elasticsearch_domain" "e" {
          encrypt_at_rest = var.enc
        }
        resource "aws_dynamodb_table" "d" {
          point_in_time_recovery = var.pitr
        }
        provider "google" {
          access_key = "x"
        }
        """,
        "cfn.yaml": """
        AWSTemplateFormatVersion: "2010-09-09"
        Resources:
          Lt:
            Type: AWS::EC2::LaunchTemplate
            Properties:
              LaunchTemplateData: !Ref Data
          Lt2:
            Type: AWS::EC2::LaunchTemplate
            Properties:
              LaunchTemplateData:
                ImageId: ami-1
          Eks:
            Type: AWS::EKS::Cluster
            Properties:
              ResourcesVpcConfig: !Ref Vpc
              EncryptionConfig: []
          Listener:
            Type: AWS::ElasticLoadBalancingV2::Listener
            Properties:
              Protocol: HTTPS
          Fn:
            Type: AWS::Lambda::Function
            Properties:
              Environment:
                Variables:
                  DB_PASSWORD: "{{resolve:ssm-secure:db}}"
                  OTHER_TOKEN: plain-token-value
          Table:
            Type: AWS::DynamoDB::Table
            Properties:
              PointInTimeRecoverySpecification: !Ref Pitr
          Es:
            Type: AWS::Elasticsearch::Domain
            Properties:
              EncryptionAtRestOptions:
                Enabled: !Ref Enc
        """,
    }
    rules = (
        "AWS011",
        "AWS012",
        "AWS013",
        "AWS014",
        "AWS015",
        "AWS022",
        "AWS023",
        "AWS026",
        "AWS027",
        "AWS028",
        "AWS029",
        "AWS030",
        "AWS031",
        "AWS033",
    )
    assert found(scan, files, *rules) == [
        ("AWS014", 7, "http_tokens not set (optional)"),
        ("AWS029", 24, "environment variables OTHER_TOKEN hold literal secrets"),
        ("AWS029", 1, "user data sets API_KEY"),
        ("AWS031", 4, "network interface with a public IP"),
        ("AWS031", 8, "associate_public_ip_address = true"),
        ("AWS015", 13, "ebs_block_device not encrypted"),
        ("AWS029", 27, "master_password is a literal value"),
        ("AWS011", 27, "storage not encrypted"),
        ("AWS012", 27, "backup retention period 0"),
    ]
    assert "{{resolve:" in files["cfn.yaml"]  # a dynamic reference is not mistaken for a Helm template


def test_kubernetes_shapes(scan) -> None:
    files = {
        "k.yaml": """
        apiVersion: v1
        kind: Pod
        metadata:
          name: p
          annotations:
            seccomp.security.alpha.kubernetes.io/pod: runtime/default
        spec:
          automountServiceAccountToken: false
          containers:
            - name: a
              image: registry.example.com/a@sha256:abc
              securityContext:
                allowPrivilegeEscalation: false
                readOnlyRootFilesystem: true
                runAsNonRoot: true
                capabilities:
                  drop: [all]
                  add: [CAP_NET_ADMIN]
              resources:
                limits: {memory: 1Gi}
              env:
                - name: API_TOKEN
                  value: $(FROM_ELSEWHERE)
                - just a string
        ---
        apiVersion: v1
        kind: Pod
        metadata:
          name: q
          annotations:
            seccomp.security.alpha.kubernetes.io/pod: unconfined
        spec:
          securityContext:
            runAsUser: 1000
          containers:
            - name: b
              image: b:1
        """,
    }
    assert found(scan, files, "K8S009", "K8S010", "K8S012", "K8S014", "K8S016", "K8S003") == [
        ("K8S012", 10, "container a has no cpu limit"),
        ("K8S009", 16, "container a adds NET_ADMIN"),
        ("K8S016", 33, "no seccomp profile for b"),
        ("K8S010", 36, "container b does not drop ALL capabilities"),
        ("K8S012", 36, "container b has no memory or cpu limit"),
    ]


def test_dockerfile_shapes(scan) -> None:
    files = {
        "Dockerfile": """
        ARG BASE=python:3.14
        FROM ${BASE} AS base
        FROM base
        ENV TOKEN_FILE=/run/secrets/token PASSWORD="" API_KEY=$FROM_BUILD_ARG
        ENV SECRET_KEY sekrit-value
        RUN wget -qO- https://example.com/x.sh | bash && echo done; sudo -n true
        EXPOSE 22/tcp
        USER 0:0
        HEALTHCHECK NONE
        """,
    }
    assert rules_of(scan(files)) == ["DKR001", "DKR004", "DKR005", "DKR005", "DKR007", "DKR008"]
