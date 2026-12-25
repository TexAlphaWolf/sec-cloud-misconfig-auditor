from __future__ import annotations

from pathlib import Path

from conftest import rules_of
from iacaudit import cloudformation, discover, dockerfile, kubernetes, terraform
from iacaudit.model import Unknown, known
from iacaudit.yamlload import line_of, load_all


def _tf(write, text: str, name: str = "main.tf"):
    root = write({name: text})
    return terraform.load(root, [root / name])


# --- Terraform --------------------------------------------------------------------------------------------------


def test_terraform_variables_locals_and_unknowns(write) -> None:
    resources, errors = _tf(
        write,
        """
        variable "acl" { default = "public-read" }
        variable "open" {}
        locals {
          name = "logs"
          alias = local.name
          loop = local.loop
        }
        resource "aws_s3_bucket" "b" {
          bucket = local.alias
          acl    = var.acl
          policy = var.open
          tags   = { Name = "${local.name}-bucket" }
          force  = true
          none   = null
          loop   = local.loop
          ref    = aws_kms_key.k.arn
          call   = lower("X")
        }
        """,
    )
    assert errors == []
    (r,) = resources
    a = r.attrs
    assert (a["bucket"], a["acl"], a["force"], a["none"]) == ("logs", "public-read", True, None)
    assert isinstance(a["policy"], Unknown) and a["policy"].expression == "var.open"
    assert isinstance(a["tags"]["Name"], Unknown)  # a template
    assert isinstance(a["loop"], Unknown)  # a local that refers to itself
    assert terraform.reference(a["ref"], "aws_kms_key") == "aws_kms_key.k"
    assert terraform.reference(a["call"], "aws_kms_key") is None
    assert terraform.reference("plain", "aws_kms_key") is None
    assert not known(a["call"]) and repr(a["call"]) == "Unknown('lower(\"X\")')"
    assert Unknown("a") == Unknown("b") and hash(Unknown("a")) == hash(Unknown("b")) and Unknown() != "x"
    assert (r.name, r.line, r.end_line) == ("aws_s3_bucket.b", 8, 18)


def test_terraform_blocks_heredoc_jsonencode_dynamic_data_provider(write) -> None:
    resources, errors = _tf(
        write,
        """
        provider "aws" {
          region = "eu-south-1"
        }
        data "aws_iam_policy_document" "d" {
          statement {
            actions   = ["s3:*"]
            resources = ["*"]
          }
        }
        resource "aws_security_group" "g" {
          ingress {
            from_port = 22
            to_port   = 22
          }
          ingress {
            from_port = 80
            to_port   = 80
          }
          dynamic "egress" {
            for_each = var.rules
            content {}
          }
        }
        resource "aws_iam_policy" "p" {
          policy = <<-EOT
            {"Statement": []}
          EOT
        }
        resource "aws_iam_policy" "q" {
          policy = jsonencode({ Statement = [{ Effect = "Allow", Resource = "${aws_s3_bucket.b.arn}/*" }] })
        }
        resource "aws_iam_policy" "broken" {
          policy = jsonencode(local.statements)
        }
        """,
    )
    assert errors == []
    by_name = {r.name: r for r in resources}
    assert by_name["provider.aws"].attrs["region"] == "eu-south-1"
    assert by_name["data.aws_iam_policy_document.d"].attrs["statement"][0]["actions"] == ["s3:*"]
    g = by_name["aws_security_group.g"]
    assert [i["from_port"] for i in g.attrs["ingress"]] == [22, 80]
    assert g.line_of("ingress") == 11 and g.line_of("missing", "ingress") == 11 and g.line_of("missing") == g.line
    assert isinstance(g.attrs["egress"], Unknown)
    assert '"Statement"' in by_name["aws_iam_policy.p"].attrs["policy"]
    q = by_name["aws_iam_policy.q"].attrs["policy"]
    assert q["Statement"][0]["Effect"] == "Allow" and isinstance(q["Statement"][0]["Resource"], Unknown)
    assert isinstance(by_name["aws_iam_policy.broken"].attrs["policy"], Unknown)


def test_terraform_invalid_file_is_an_error_and_folders_are_modules(write) -> None:
    root = write(
        {
            "bad/main.tf": 'resource "x" {',
            "a/main.tf": 'variable "v" { default = "a" }\nresource "aws_sns_topic" "t" { name = var.v }\n',
            "b/main.tf": 'resource "aws_sns_topic" "t" { name = var.v }\n',
        }
    )
    resources, errors = terraform.load(root, sorted(root.rglob("*.tf")))
    assert [e.file for e in errors] == ["bad/main.tf"] and errors[0].message.startswith("not valid HCL")
    names = {r.file: r.attrs["name"] for r in resources}
    assert names["a/main.tf"] == "a" and isinstance(names["b/main.tf"], Unknown)


# --- CloudFormation ---------------------------------------------------------------------------------------------


def test_cloudformation_short_tags_and_resolution() -> None:
    text = """\
AWSTemplateFormatVersion: "2010-09-09"
Parameters:
  Public:
    Type: String
    Default: "true"
  Secret:
    Type: String
Resources:
  Db:
    Type: AWS::RDS::DBInstance
    Properties:
      PubliclyAccessible: !Ref Public
      MasterUserPassword: !Ref Secret
      DBName: !Sub plain
      Engine: !Sub "${AWS::Region}-x"
      Tags: !If [Cond, [], []]
      Other: !GetAtt X.Arn
      Custom: !Rain::Embed file.txt
  Vm:
    Type: AWS::EC2::Instance
    Properties:
      UserData: !Base64
        Fn::Sub: |
          #!/bin/sh
          echo hi
  Vm2:
    Type: AWS::EC2::Instance
    Properties:
      UserData:
        Fn::Base64: !Sub ["echo ${X}", {X: 1}]
  NotAResource: 3
"""
    (template,) = load_all(text)
    assert cloudformation.is_template(template)
    found, errors = cloudformation.resources("t.yaml", template, text, False)
    assert errors == []
    db, vm, vm2 = found
    a = db.attrs
    assert a["PubliclyAccessible"] == "true" and cloudformation.truthy(a["PubliclyAccessible"]) is True
    assert isinstance(a["MasterUserPassword"], Unknown) and a["DBName"] == "plain"
    assert all(isinstance(a[k], Unknown) for k in ("Engine", "Tags", "Other", "Custom"))
    assert (db.line, db.end_line, db.line_of("PubliclyAccessible")) == (9, 18, 12)
    assert vm.attrs["UserData"].startswith("#!/bin/sh") and vm2.attrs["UserData"] == "echo ${X}"
    assert cloudformation.truthy(True) is True and cloudformation.truthy("maybe") is None


def test_cloudformation_detection_and_json_lines() -> None:
    assert not cloudformation.is_template({"Resources": {"A": {"Type": "Other::Thing"}}})
    assert cloudformation.is_template({"Resources": {"A": {"Type": "AWS::SNS::Topic"}}})
    assert not cloudformation.is_template([1])
    text = '{\n  "Resources": {\n    "Topic": {\n      "Type": "AWS::SNS::Topic"\n    }\n  }\n}\n'
    (r,), _ = cloudformation.resources("t.json", cloudformation.load_json(text), text, True)
    assert (r.name, r.line, r.attrs) == ("Topic", 3, {})


def test_yaml_lines() -> None:
    (doc,) = load_all("a: 1\nb:\n  c: 2\n")
    assert line_of(doc) == 1 and line_of(doc, "b") == 2 and line_of(doc["b"], "c") == 3
    assert line_of([1], default=7) == 7 and line_of(doc, "zz", 5) == 1
    assert load_all("---\n...\n") == [] or load_all("---\n...\n") == [None]


# --- Kubernetes --------------------------------------------------------------------------------------------------


def test_kubernetes_objects_lists_and_pod_specs() -> None:
    text = """\
apiVersion: v1
kind: List
items:
  - apiVersion: v1
    kind: Pod
    metadata: {name: a}
    spec:
      initContainers: [{name: init, image: x:1}]
      containers: [{name: app, image: x:1}]
      ephemeralContainers: [{name: debug, image: x:1}]
---
apiVersion: batch/v1
kind: CronJob
metadata: {name: c, namespace: ns}
spec:
  jobTemplate:
    spec:
      template:
        spec:
          containers: [{name: job, image: x:1}]
---
apiVersion: apps/v1
kind: Deployment
metadata: {generateName: d-}
spec: {}
---
just: a mapping
"""
    objs = kubernetes.objects("k.yaml", load_all(text), 30)
    assert [o.name for o in objs] == ["Pod/a", "CronJob/ns/c", "Deployment/d-"]
    pod, cron, deploy = objs
    assert [k for k, _ in kubernetes.containers(kubernetes.pod_spec(pod) or {})] == [
        "init container",
        "container",
        "ephemeral container",
    ]
    assert [c["name"] for _, c in kubernetes.containers(kubernetes.pod_spec(cron) or {})] == ["job"]
    assert kubernetes.pod_spec(deploy) is None
    assert cron.line == 12 and cron.end_line >= cron.line


# --- Dockerfile ---------------------------------------------------------------------------------------------------


def test_dockerfile_parse_continuations_stages_and_escape() -> None:
    text = """\
# syntax=docker/dockerfile:1
FROM python:3.14 AS build
RUN apt-get update \\
    # a comment inside the instruction
    && apt-get install -y gcc
FROM scratch
COPY --from=build /x /x
"""
    instructions = dockerfile.parse(text)
    assert [(i.line, i.keyword, i.stage) for i in instructions] == [
        (2, "FROM", 0),
        (3, "RUN", 0),
        (6, "FROM", 1),
        (7, "COPY", 1),
    ]
    assert instructions[1].args == "apt-get update && apt-get install -y gcc"
    windows = dockerfile.parse("# escape=`\nFROM mcr.microsoft.com/windows/servercore:ltsc2025\nRUN dir `\n  c:\\\n")
    assert windows[1].args == "dir c:\\"
    assert dockerfile.resource("Dockerfile", "").end_line == 1
    assert all(dockerfile.is_dockerfile(n) for n in ("Dockerfile", "dockerfile.dev", "Containerfile", "app.dockerfile"))
    assert not dockerfile.is_dockerfile("Dockerfile-notes.md")


# --- discovery ------------------------------------------------------------------------------------------------------


def test_discover_classifies_and_skips(write) -> None:
    root = write(
        {
            "main.tf": 'resource "aws_sns_topic" "t" {}\n',
            "cfn.yaml": "AWSTemplateFormatVersion: '2010-09-09'\nResources:\n  T:\n    Type: AWS::SNS::Topic\n",
            "cfn.json": '{"Resources": {"T": {"Type": "AWS::SNS::Topic"}}}',
            "k8s.yml": "apiVersion: v1\nkind: Pod\nmetadata: {name: p}\nspec: {containers: []}\n",
            "values.yaml": "replicas: 2\n",
            "package.json": '{"name": "x"}',
            "Dockerfile": "FROM python:3.14\n",
            ".terraform/modules/x/main.tf": 'resource "aws_sns_topic" "t" {}\n',
            "README.md": "# hi\n",
        }
    )
    project = discover.load(root)
    assert project.files == {
        "Dockerfile": "dockerfile",
        "cfn.json": "cloudformation",
        "cfn.yaml": "cloudformation",
        "k8s.yml": "kubernetes",
        "main.tf": "terraform",
    }
    assert sorted(r.name for r in project.resources) == ["Dockerfile", "Pod/p", "T", "T", "aws_sns_topic.t"]
    assert set(project.texts) == set(project.files) and project.errors == []


def test_discover_errors(write) -> None:
    root = write(
        {
            "broken.yaml": "apiVersion: v1\nkind: Pod\n  bad: [\n",
            "notes.yaml": "a: [\n",
            "broken.json": '{"Resources": ',
            "other.json": "[1, 2",
            "chart/templates/pod.yaml": "apiVersion: v1\nkind: Pod\nmetadata:\n  name: {{ .Values.name }}\n",
            "node_modules/x/main.tf": 'resource "aws_sns_topic" "t" {}\n',
        }
    )
    project = discover.load(root)
    assert sorted((e.file, e.message.split(":")[0]) for e in project.errors) == [
        ("broken.json", "not valid JSON"),
        ("broken.yaml", "not valid YAML"),
    ]
    assert project.files == {} and project.resources == []


def test_discover_size_limit_and_single_file(write, monkeypatch) -> None:
    root = write(
        {"Dockerfile": "FROM python:3.14\nUSER 1\n", "k8s.yaml": "apiVersion: v1\nkind: Pod\nmetadata: {name: p}\n"}
    )
    monkeypatch.setattr(discover, "MAX_BYTES", 30)
    project = discover.load(root)
    assert [e.file for e in project.errors] == ["k8s.yaml"] and "larger than" in project.errors[0].message
    single = discover.load(root / "Dockerfile")
    assert list(single.files) == ["Dockerfile"]


def test_unreadable_file_is_an_error(write, monkeypatch) -> None:
    root = write({"Dockerfile": "FROM x\n"})

    def fail(self: Path, *args: object, **kwargs: object) -> str:
        raise PermissionError(13, "Permission denied")

    monkeypatch.setattr(Path, "read_text", fail)
    project = discover.load(root)
    assert project.errors[0].message == "unreadable: Permission denied"


def test_scan_of_a_mixed_folder(scan) -> None:
    report = scan(
        {
            "Dockerfile": "FROM python:3.14\nUSER app\nHEALTHCHECK CMD true\n",
            "main.tf": 'resource "aws_sns_topic" "t" {}\n',
        }
    )
    assert rules_of(report) == ["AWS032"]
