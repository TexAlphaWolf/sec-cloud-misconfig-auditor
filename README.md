# sec-cloud-misconfig-auditor

[![CI](https://github.com/TexAlphaWolf/sec-cloud-misconfig-auditor/actions/workflows/ci.yml/badge.svg)](https://github.com/TexAlphaWolf/sec-cloud-misconfig-auditor/actions/workflows/ci.yml)
[![CodeQL](https://github.com/TexAlphaWolf/sec-cloud-misconfig-auditor/actions/workflows/codeql.yml/badge.svg)](https://github.com/TexAlphaWolf/sec-cloud-misconfig-auditor/actions/workflows/codeql.yml)

`iacaudit` reads infrastructure as code before it is deployed (Terraform and CloudFormation for AWS, Kubernetes
manifests, Dockerfiles) and reports the security mistakes in it: public buckets, SSH open to the internet,
unencrypted databases, administrator policies, IMDSv1, privileged containers, the Docker socket mounted into a pod,
images running as root, credentials written in the code. **59 rules**, each with the reason it matters and the fix
([docs/rules.md](docs/rules.md)), reports in text, JSON, Markdown and **SARIF** for GitHub code scanning, and ignore
comments that must say why and stay visible in the reports.

Two choices shape it:

- **What the file does not fix is unknown, not wrong.** A variable without a default, an attribute of another
  resource, a CloudFormation parameter, a `dynamic` block: the rule that needs the value stays silent instead of
  guessing. A setting that is absent is judged by the provider's documented default (an `aws_db_instance` without
  `storage_encrypted` is unencrypted).
- **It is measured against the tools people already use.** Every rule lists the Checkov and Trivy checks that test
  the same thing, and `iacaudit measure` compares the three tools on a **trap set** (196 small cases: a planted
  mistake in an otherwise safe resource, or a near miss that must not be reported) and on 13 public repositories
  pinned to a commit. The numbers below come from that run; `tests/test_docs.py` checks each of them against
  [docs/results/measure.json](docs/results/measure.json).

## Results

iacaudit 1.0.0, Checkov 3.4.17 and Trivy 0.77.0, each in its own Docker container, on an Intel Core i7-12700H with
32 GB of RAM ([measure.md](docs/results/measure.md), [measure.json](docs/results/measure.json)):

- **Trap set** (196 cases: 109 planted mistakes, 87 near misses). Each tool is scored on the cases of the rules it has
  a check for. **Checkov found 82 of 100 (82.0%)** and reported **8** of its 79 near misses; **Trivy found 75 of 89
  (84.3%)** and reported **7** of 73. iacaudit finds all 109 with no false alarm, but the set was written with its
  rules, so for iacaudit that is a regression test, not a score.
  - Checkov misses most in **CloudFormation (21 of 32)**: `Action: "*"` on `"*"`, `BackupRetentionPeriod: 0`, a
    bucket policy for `Principal: "*"`, all protocols open to `0.0.0.0/0`. It also misses SSH open to `::/0`.
  - Trivy's security group check (AWS-0107) only looks at SSH and RDP, so **a database port open to the internet is
    not reported**; it also misses a public ACL set by a separate `aws_s3_bucket_acl`, and an HTTP listener that
    forwards instead of redirecting.
  - Neither reports a database password written in clear, nor a service account bound to `cluster-admin`.
  - Near misses they report: `Principal: "*"` restricted to a VPC endpoint or to one AWS organization (Checkov), the
    instances of an encrypted Aurora cluster (Trivy), an EKS endpoint open to one office range (both), and AWS's
    documentation key `AKIAIOSFODNN7EXAMPLE` (Checkov).
- **13 repositories, 1,541 files, 3,323 resources, 1,959 findings.** On the rules they share, **97.0%** of the findings
  are the same for iacaudit and Checkov (1,367 agreed, 20 only iacaudit, 23 only Checkov, 12 repositories: Checkov
  crashed on aws-cloudformation-templates with `unhashable type: 'DictNode'`), and **92.8%** for iacaudit and Trivy
  (1,572 agreed, 66 only iacaudit, 55 only Trivy, 13 repositories). The disagreements, read one by one:
  - **4 of AWS's own CloudFormation templates** (each in JSON and YAML) open SSH to `192.168.1.0/0` or
    `198.162.1.0/0`. A `/0` prefix is the whole internet, whatever address is in front of it; iacaudit reports all 8
    files, Trivy none.
  - Trivy reports `ENV GPG_KEY` in the official Python images (18 Dockerfiles) as a secret: it is the fingerprint of
    a public key.
  - Trivy renders Helm charts and reads files with `{{...}}` placeholders, which iacaudit skips: 6 of the 7 findings
    only Trivy reports in kubernetes-goat are in a Helm chart, and all 17 in the Kubernetes examples are in templates.
  - Checkov and Trivy expand Terraform modules. On the six terraform-aws-modules repositories (566 resources),
    iacaudit reports 17 findings; the 14 only Checkov and 7 only Trivy report are in resources configured through
    module inputs, which iacaudit leaves unknown.
  - Checkov's secret scanner reports the AWS documentation key in TerraGoat and CfnGoat (3), which SEC001 skips on
    purpose (the literal keys are still reported by AWS028 and AWS029).
- **Time**, container start included, for the 13 repositories: **iacaudit 45.8 s, Trivy 175.7 s, Checkov 612.0 s**
  (156.1 s of it on terraform-aws-eks, where Checkov expands the modules). In process, iacaudit's scans take 26.3 s.

![measurement](docs/results/measure.png)

## Quick start

```bash
pip install .                       # Python 3.11 or later
iacaudit demo demo                  # a small project with one mistake of each common kind
iacaudit scan demo
```

```
cloudformation/logs.yaml:4: HIGH AWS002 S3 bucket without a complete public access block
    Logs: no public access block
...
kubernetes/web.yaml:22: CRITICAL K8S001 Privileged container
    Deployment/shop/web: container web is privileged
...
terraform/main.tf:26: HIGH AWS006 Security group allows SSH from the internet
    aws_security_group.admin: SSH (22) open to 0.0.0.0/0
terraform/main.tf:60: CRITICAL AWS016 IAM policy grants every action on every resource
    aws_iam_policy.deploy: allows Action "*" on Resource "*"
terraform/main.tf:73: CRITICAL SEC001 AWS access key or private key in the code
    terraform/main.tf: AWS access key id AKIAQ3MZ...
4 files, 12 resources, 59 rules: 26 findings (4 critical, 8 high, 5 medium, 9 low), 1 suppressed
```

With Docker (the image runs as an unprivileged user and needs nothing but the folder, read-only):

```bash
docker build -t iacaudit .
docker run --rm --read-only --network none -v "$PWD:/src:ro" iacaudit scan /src
```

## Usage

```
iacaudit scan [PATH] [-f text|json|sarif|markdown] [-o FILE]
              [--only IDS] [--skip IDS] [--min-severity LEVEL] [--fail-on LEVEL|none]
              [--show-suppressed] [--strict]
iacaudit rules [-f text|json|markdown]
iacaudit compare PATH --checkov checkov.json --trivy trivy.json [--root NAME] [-o comparison.json]
iacaudit measure --list bench/corpora.json --corpora corpora --results results --trap trap --out docs/results
iacaudit render docs/results/measure.json -o measure.md --figure measure.png
```

`scan` exits with **0** when no finding reaches the `--fail-on` severity (by default: any finding), **1** when one
does, and **2** on bad usage, a path that does not exist, or (with `--strict`) a file that could not be loaded.
`--min-severity` leaves out the rules below a level altogether; `--fail-on high` keeps reporting everything but only
fails the build on high and critical findings.

The files are recognised by their content, not only their name: a `.yaml` file can be a CloudFormation template,
Kubernetes manifests (several documents, `List` kinds, CronJobs and every workload kind) or neither. Terraform files
are read folder by folder, one module each, with their variables' defaults and their locals; the `.terraform`,
`node_modules`, `.git` and similar folders are skipped, and so are YAML files with template markers (`{{ ... }}`:
render a Helm chart with `helm template` first).

### Ignoring a finding

A comment names the rules it silences and the reason:

```hcl
# iacaudit:ignore AWS031 the bastion needs a public address; SSH is limited to the office by the NACL
resource "aws_instance" "bastion" {
```

```yaml
containers:
  # iacaudit:ignore K8S013 the tag is pinned by the deploy job
  - name: app
    image: app:latest
```

It applies on the finding's line, on the line above it, on the resource's first line or the line above that, and
anywhere inside the resource (a Terraform block, a CloudFormation resource, a Kubernetes object); in a Dockerfile, on
the instruction's line or the line above. Several rules are separated by commas, `ALL` silences every rule. A
silenced finding does not fail the scan, but it is still in the JSON report with its reason, in SARIF as an in-source
suppression with the reason as its justification, and in the text report with `--show-suppressed`.

### In GitHub Actions

```yaml
name: iacaudit
on: [push, pull_request]
permissions:
  contents: read
  security-events: write          # to upload the SARIF report
jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v7
      - uses: actions/setup-python@v7
        with:
          python-version: "3.14"
      - run: pip install git+https://github.com/TexAlphaWolf/sec-cloud-misconfig-auditor@v1.0.0
      - run: iacaudit scan infra -f sarif -o iacaudit.sarif --fail-on none
      - uses: github/codeql-action/upload-sarif@v4
        with:
          sarif_file: iacaudit.sarif
      - run: iacaudit scan infra --fail-on high      # the build fails on high and critical findings
```

The SARIF report carries each rule's description, fix and a `security-severity`, so code scanning ranks the alerts,
and a fingerprint made of the rule, the file and the resource, so an alert keeps its identity when lines move.

## The rules

| Area | Rules | Examples |
|---|---|---|
| S3 | AWS001-005 | public ACL, incomplete public access block, no encryption configuration, no versioning, policy for any principal |
| Network | AWS006-009, AWS031 | SSH, RDP, all ports or a database port open to `0.0.0.0/0` or `::/0`, instance with a public IP |
| Databases and storage | AWS010-013, AWS030, AWS033 | public RDS, unencrypted RDS, EBS or OpenSearch, no backups, no point-in-time recovery |
| Compute | AWS014, AWS015 | IMDSv1 accepted, unencrypted root or data volume |
| IAM | AWS016-018 | `*` on `*`, `service:*` on `*`, a role any principal can assume |
| Logging and keys | AWS019-022 | CloudTrail single-region, without validation or KMS, KMS key rotation off |
| EKS, ECR, ELB, SNS | AWS023-027, AWS032 | public API endpoint, secrets not encrypted, mutable tags, no scan on push, plain HTTP listener, unencrypted topic |
| Credentials | AWS028, AWS029, SEC001 | keys in the provider block, passwords in RDS, user data or Lambda environment, AWS keys and private keys in any file |
| Kubernetes | K8S001-017 | privileged, privilege escalation, root, host namespaces, hostPath, runtime socket, dangerous capabilities, writable root, no limits, unpinned image, secrets in env, token automount, no seccomp, cluster-admin and wildcard RBAC |
| Dockerfile | DKR001-008 | root user, unpinned base, ADD, `curl \| sh`, secrets in ENV or ARG, no HEALTHCHECK, SSH port, sudo |

Every rule, its severity, the reason, the fix and the Checkov and Trivy checks it corresponds to:
[docs/rules.md](docs/rules.md) (generated by `iacaudit rules -f markdown`).

## The measurement

`tools/run_real.ps1` (Windows, Docker Desktop) clones the repositories of [bench/corpora.json](bench/corpora.json)
at their pinned commits, builds the image, and runs iacaudit, Checkov and Trivy, each in its own container, on the
trap set and on every repository, timing each run; `iacaudit measure` then compares the reports. How the comparison
works, and why agreement is not accuracy: [docs/method.md](docs/method.md).

## Documentation

- [docs/rules.md](docs/rules.md): every rule.
- [docs/method.md](docs/method.md): unknown values, the trap set, how findings of different tools are matched.
- [docs/architecture.md](docs/architecture.md): loaders, the AWS view shared by Terraform and CloudFormation, rules,
  reports.
- [docs/limitations.md](docs/limitations.md): what it does not do.

## Development

```bash
pip install -e ".[dev]"
ruff check . && ruff format --check . && mypy && pytest --cov
```

The tests run every trap case (each must produce exactly the rules it expects), the loaders on the shapes real files
take, every report format, the comparison and the measurement; CI also validates the SARIF report against the OASIS
schema and runs the Docker image end to end, from bash and from PowerShell. See [CONTRIBUTING.md](CONTRIBUTING.md)
to add a rule.

## License

MIT, see [LICENSE](LICENSE).
