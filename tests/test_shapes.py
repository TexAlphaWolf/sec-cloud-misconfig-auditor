"""Shapes found in real repositories while measuring: launch configurations, replicas, templates, JSON lines."""

from __future__ import annotations

from conftest import rules_of
from iacaudit import compare, discover, engine
from iacaudit.rules import all_rules

RULES = [r for r, _ in all_rules()]


def test_cloudformation_launch_configuration_and_instances(scan) -> None:
    files = {
        "lc.yaml": """
        AWSTemplateFormatVersion: "2010-09-09"
        Resources:
          Optional:
            Type: AWS::AutoScaling::LaunchConfiguration
            Properties:
              ImageId: ami-1
              AssociatePublicIpAddress: true
              BlockDeviceMappings:
                - DeviceName: /dev/sdb
                  VirtualName: ephemeral0
          Required:
            Type: AWS::AutoScaling::LaunchConfiguration
            Properties:
              ImageId: ami-1
              MetadataOptions:
                HttpTokens: required
              BlockDeviceMappings:
                - DeviceName: /dev/xvda
                  Ebs:
                    Encrypted: true
          Off:
            Type: AWS::AutoScaling::LaunchConfiguration
            Properties:
              MetadataOptions:
                HttpEndpoint: disabled
              BlockDeviceMappings: !Ref Mappings
          FromTemplate:
            Type: AWS::EC2::Instance
            Properties:
              LaunchTemplate:
                LaunchTemplateId: lt-1
                Version: "1"
        """,
    }
    report = scan(files, only={"AWS014", "AWS015", "AWS031"})
    assert [(f.rule.id, f.resource) for f in report.active] == [
        ("AWS014", "Optional"),
        ("AWS015", "Optional"),
        ("AWS031", "Optional"),
    ]


def test_read_replicas_inherit_encryption(scan) -> None:
    files = {
        "main.tf": 'resource "aws_db_instance" "replica" {\n  replicate_source_db = "primary"\n}\n',
        "cfn.yaml": """
        AWSTemplateFormatVersion: "2010-09-09"
        Resources:
          Replica:
            Type: AWS::RDS::DBInstance
            Properties:
              SourceDBInstanceIdentifier: !Ref Primary
        """,
    }
    assert rules_of(scan(files, only={"AWS011"})) == []


def test_templates(write) -> None:
    root = write(
        {
            "helm/deploy.yaml": "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: {{ .Values.name }}\n",
            "helm/broken.yaml": "apiVersion: v1\nkind: Pod\nmetadata:\n  name: {{ include x }}\n  bad: [\n",
            "ssm.yaml": """
            AWSTemplateFormatVersion: "2010-09-09"
            Resources:
              Doc:
                Type: AWS::SSM::Document
                Properties:
                  Content:
                    mainSteps:
                      - inputs: {runCommand: ["echo {{ domainName }}"]}
              Topic:
                Type: AWS::SNS::Topic
            """,
        }
    )
    project = discover.load(root)
    assert project.files == {"ssm.yaml": "cloudformation"} and project.errors == []


def test_json_resources_span_their_lines(write) -> None:
    root = write(
        {
            "t.json": '{\n  "Resources": {\n    "A": {\n      "Type": "AWS::SNS::Topic",\n      "Properties": {"TopicName": "}{"}\n    },\n    "B": {"Type": "AWS::SNS::Topic"}\n  }\n}\n'
        }
    )
    spans = {r.name: (r.line, r.end_line) for r in discover.load(root).resources}
    assert spans == {"A": (3, 6), "B": (7, 7)}


def test_tool_findings_are_located_at_the_resource(write) -> None:
    root = write(
        {
            "pod.yaml": """
            apiVersion: v1
            kind: Pod
            metadata: {name: p}
            spec:
              containers:
                - name: a
                  image: a:latest
                - name: b
                  image: b:latest
            """,
            "Dockerfile": "FROM python:latest\nUSER app\nHEALTHCHECK CMD true\n",
        }
    )
    report = engine.scan(root)
    theirs = [
        compare.ToolFinding("trivy", "KSV-0013", "pod.yaml", 6, 7, ""),  # each container separately
        compare.ToolFinding("trivy", "KSV-0013", "pod.yaml", 8, 9, ""),
        compare.ToolFinding("trivy", "DS-0001", "Dockerfile", 1, 1, ""),
    ]
    c = compare.compare(report.findings, theirs, RULES, "trivy", report.project.resources)
    assert (c.per_rule["K8S013"].both, c.per_rule["K8S013"].only_theirs) == (1, 0)
    assert c.per_rule["DKR002"].both == 1
    without = compare.compare(report.findings, theirs, RULES, "trivy")
    assert without.per_rule["K8S013"].only_theirs == 1
