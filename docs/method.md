# Method

## What a rule may conclude

A rule reads the values a loader gives it. Three kinds of value matter:

- **A value the file fixes**: a literal, a Terraform variable's default, a local, a CloudFormation parameter's
  default, `jsonencode({...})` read as the object it encodes, a heredoc kept as text. Rules judge these.
- **A value the file does not fix**: a variable without a default, a reference to another resource
  (`aws_kms_key.logs.arn`), a function call, a template string (`"${local.prefix}-data"`), a `dynamic` block,
  `!Ref` to a parameter without a default, `!GetAtt`, `!If`, a tag of another tool (`!Rain::Embed`). The loader turns
  these into `Unknown(expression)`, and every rule treats Unknown as "cannot tell": it reports nothing. A public
  access block whose `restrict_public_buckets = var.restrict` is not reported as incomplete; a security group whose
  CIDR comes from a variable is not reported as open.
- **A setting that is absent**: judged by the provider's documented default. `storage_encrypted` defaults to false
  on RDS, `http_tokens` to optional on EC2 (in the AWS provider), `automountServiceAccountToken` to true in
  Kubernetes, `endpoint_public_access` to true and `public_access_cidrs` to `0.0.0.0/0` on EKS. Where the default
  depends on something the file does not show, the rule stays silent: an S3 bucket's encryption configuration that
  lives in an `aws_s3_bucket_server_side_encryption_configuration` the scan cannot link to its bucket (it refers to
  a module output, say) makes "no encryption configuration" unknown for the buckets of that folder.

Linked resources are resolved within one Terraform folder (one module): `aws_s3_bucket_acl`,
`aws_s3_bucket_public_access_block`, `aws_s3_bucket_server_side_encryption_configuration`, `aws_s3_bucket_versioning`
and `aws_s3_bucket_policy` are attached to their bucket by reference (`aws_s3_bucket.logs.id`) in the same folder,
or by the bucket's literal name anywhere (bucket names are global). `aws_ebs_encryption_by_default` covers the
volumes and instances of its own folder. In CloudFormation, a bucket policy is attached to its bucket by `!Ref`.

Modules are not expanded: a `module "x" { source = ... }` block is not followed, and the resources inside a module
are judged with the module's own variable defaults, not with the values a caller passes. Checkov expands local
modules, which is one source of disagreement on the terraform-aws-modules repositories (see the results).

## Severity

- **critical**: exposure that needs no further mistake to be exploited: a public bucket ACL, all ports open to the
  internet, `*` on `*`, a role anyone can assume, a privileged container, the runtime socket in a pod, credentials in
  the code.
- **high**: exposure to the internet or an easy path to more privilege: SSH, RDP or a database port open, a public
  database, IMDSv1, host namespaces, dangerous capabilities, `curl | sh` in a build.
- **medium**: a missing protection that turns another incident into a worse one: unencrypted storage, no backups,
  single-region CloudTrail, root in a container, unpinned images.
- **low**: hardening and hygiene: default S3 encryption made explicit, versioning, KMS for logs and topics, limits,
  seccomp, health checks.

The severities are a judgement, written down so that `--fail-on` means the same thing in every project; they do not
affect the measurement.

## The trap set

`bench/trap/` holds 196 cases, one per file (one per folder for Terraform, where a folder is a module). Each case is
a resource configured safely except for one thing:

- **a positive case** plants one mistake: `cidr_blocks = ["0.0.0.0/0"]` on port 22, `privileged: true`,
  `FROM python:latest`. 109 cases, at least one for each of the 59 rules, several for the shapes a rule must
  recognise (SSH from `::/0`, a port range containing 22, a separate `aws_vpc_security_group_ingress_rule`, a
  privileged container in a Deployment's template, a policy written with `aws_iam_policy_document`).
- **a negative case** is a near miss a careless check would report: SSH from a private range, HTTPS from anywhere,
  `Principal: "*"` limited to a VPC endpoint by a condition, an asymmetric KMS key (which cannot rotate), an
  encrypted Aurora cluster whose instances say nothing about encryption, a Docker-in-Docker sidecar whose
  `/var/run/docker.sock` is an `emptyDir`, `ADD` unpacking a local archive or checking a download against a digest,
  AWS's documentation key `AKIAIOSFODNN7EXAMPLE`. 87 cases, at least one for each rule.

`bench/trap/expected.json` lists, for every case, the rules it must produce (exactly: one for a positive case, none
for a negative one) and a one-line note. The test suite checks iacaudit against it, so on the trap set iacaudit is
right by construction: the trap set is a regression test for iacaudit and a **measurement of the other tools**.

Checkov and Trivy are scored only on the cases of the rules they have a check for (the rule's `checkov` and `trivy`
lists): a positive case is **found** when the tool reports one of those checks on the case's file; a negative case
is a **false alarm** when it does. A tool's other checks (it has hundreds) are not counted: the trap cases are
configured safely for the 59 rules here, not for everything another tool tests.

The credentials of the SEC001 cases are placeholders in the repository (`@@AWS_KEY_ID@@`); `bench/prepare_trap.py`
copies the set and fills them in, so that no file of the repository holds a string a secret scanner would flag.

## Matching findings across tools

On the repositories there is no ground truth, so the measurement is **agreement**: the same rule on the same
resource.

- **Which checks count.** A rule lists the checks of each tool that test the same thing (docs/rules.md). Only those
  are compared. A check whose meaning differs is left out even when its title sounds alike: Checkov's CKV_K8S_28
  (NET_RAW not dropped) is mapped to "does not drop ALL capabilities" (K8S010), not to "adds a dangerous
  capability" (K8S009), because dropping ALL is what satisfies it. Trivy's AVD-AWS-0057 (any wildcard in a policy)
  is not mapped at all: it fires on `ec2:Describe*`, which neither AWS016 nor AWS017 reports. Left out for the same
  reason, after reading what they report on the repositories: Trivy's AWS-0132 and Checkov's CKV_AWS_145 (S3
  encrypted with a customer managed key, not encrypted at all), AWS-0077 (backup retention longer than one day, not
  backups off), KSV020 and CKV_K8S_40 (a UID above 10000, not root), KSV022 (any added capability, not a dangerous
  one), KSV111 (a binding to `admin` or `edit` too, not only `cluster-admin`). Trivy's AWS-0088 and KSV036 are not
  mapped either: version 0.77.0 never reports them. In the end 52 rules have a Checkov counterpart and 48 a Trivy one.
- **The location** of a finding is its file and the lines of its resource: a Terraform block, a CloudFormation
  resource, a Kubernetes object (a document of the file), a Dockerfile instruction. A finding of another tool that
  falls inside one of the scanned resources is located at that resource (Trivy reports each container of a pod, or
  each rule of a security group, on its own lines). Two findings agree when the rule corresponds and the line ranges
  overlap. Several checks of one tool on one resource count once (Checkov tests
  each of the four public access block settings separately; two containers of one pod without limits are one
  finding of each tool).
- **Paths**: Checkov writes paths relative to the folder it was given, sometimes with the folder's name in front;
  Trivy writes them relative to the target. Both are made relative to the repository's root. Trivy's check ids are
  normalised (AVD-AWS-0088 and AWS-0088, KSV017 and AVD-KSV-0017 are the same check).

**Agreement is the share of findings both tools report** among all the findings of the mapped rules
(both / (both + only iacaudit + only the other tool)). It is not accuracy: two tools can agree on a wrong finding,
and a finding only one tool reports can be right. The disagreements are listed one by one in measure.json; the
results section explains the main groups, read case by case.

A tool run that crashes is not a result: Checkov exits 0 or 1, anything else (and a Trivy run that does not exit 0)
removes that tool from the comparison for that repository, and the report says so.

## The repositories

[bench/corpora.json](../bench/corpora.json) lists 13 public repositories, each pinned to a commit, of two kinds:

- **vulnerable by design**: Bridgecrew's TerraGoat and CfnGoat (made to test Checkov) and Kubernetes Goat. Here many
  findings are the point, and agreement shows whether the tools see the same planted mistakes.
- **maintained**: six terraform-aws-modules modules (EC2, EKS, RDS, S3, security groups, VPC), AWS's own
  CloudFormation templates, the Kubernetes examples, and the official Docker images of Python and PostgreSQL. Here
  findings are mostly hygiene, and differences show how each tool treats variables, defaults and modules.

The time of each run is measured from PowerShell around `docker run` (container start included, the same for the
three tools); iacaudit's own scan time, in process, is in measure.json too. The machine is in
`docs/results/machine.txt`.
