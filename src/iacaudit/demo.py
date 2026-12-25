"""A small project with one mistake of each common kind, in each of the four formats: `iacaudit demo DIR` writes
it, to try the tool (and its reports) without a project of one's own.

The access key in it is not a real one, but it has the format of one: it is put together when the files are
written, so that no file of this repository contains a string that secret scanners would flag.
"""

from __future__ import annotations

from pathlib import Path

KEY_ID = "AKIA" + "Q3MZ7TXN4WB2LP5K"

MAIN_TF = """\
provider "aws" {
  region = var.region
}

variable "region" {
  default = "eu-south-1"
}

variable "db_password" {
  type      = string
  sensitive = true
}

resource "aws_s3_bucket" "reports" {
  bucket = "demo-reports"
}

resource "aws_s3_bucket_acl" "reports" {
  bucket = aws_s3_bucket.reports.id
  acl    = "public-read"
}

resource "aws_security_group" "admin" {
  name = "admin"

  ingress {
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
}

# iacaudit:ignore AWS031 the bastion needs a public address; SSH is limited to the office by the NACL
resource "aws_instance" "bastion" {
  ami                         = "ami-0123456789abcdef0"
  instance_type               = "t3.micro"
  associate_public_ip_address = true
  vpc_security_group_ids      = [aws_security_group.admin.id]

  root_block_device {
    encrypted = true
  }

  metadata_options {
    http_tokens = "required"
  }
}

resource "aws_db_instance" "orders" {
  identifier          = "orders"
  engine              = "postgres"
  instance_class      = "db.t4g.micro"
  allocated_storage   = 20
  username            = "orders"
  password            = var.db_password
  publicly_accessible = true
}

resource "aws_iam_policy" "deploy" {
  name = "deploy"
  policy = jsonencode({
    Version   = "2012-10-17"
    Statement = [{ Effect = "Allow", Action = "*", Resource = "*" }]
  })
}

resource "aws_iam_user" "ci" {
  name = "ci"
}

locals {
  ci_key = "@KEY_ID@"
}
"""

TEMPLATE_YAML = """\
AWSTemplateFormatVersion: "2010-09-09"
Description: Logs of the demo application
Resources:
  Logs:
    Type: AWS::S3::Bucket
    Properties:
      BucketEncryption:
        ServerSideEncryptionConfiguration:
          - ServerSideEncryptionByDefault:
              SSEAlgorithm: aws:kms
      VersioningConfiguration:
        Status: Enabled
  Trail:
    Type: AWS::CloudTrail::Trail
    Properties:
      IsLogging: true
      S3BucketName: !Ref Logs
      IsMultiRegionTrail: false
      EnableLogFileValidation: true
"""

DEPLOYMENT_YAML = """\
apiVersion: apps/v1
kind: Deployment
metadata:
  name: web
  namespace: shop
spec:
  replicas: 2
  selector:
    matchLabels:
      app: web
  template:
    metadata:
      labels:
        app: web
    spec:
      containers:
        - name: web
          image: nginx:latest
          ports:
            - containerPort: 80
          securityContext:
            privileged: true
          env:
            - name: DB_PASSWORD
              value: hunter2-but-longer
"""

DOCKERFILE = """\
FROM python:3.14-slim
RUN curl -fsSL https://example.com/install.sh | sh
COPY app /app
ENV API_TOKEN=s3cr3t-t0k3n-v4lue
CMD ["python", "/app/main.py"]
"""

FILES = {
    "terraform/main.tf": MAIN_TF,
    "cloudformation/logs.yaml": TEMPLATE_YAML,
    "kubernetes/web.yaml": DEPLOYMENT_YAML,
    "docker/Dockerfile": DOCKERFILE,
}


def write(target: Path) -> list[Path]:
    written = []
    for rel, text in FILES.items():
        path = target / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text.replace("@KEY_ID@", KEY_ID), encoding="utf-8", newline="\n")
        written.append(path)
    return written
