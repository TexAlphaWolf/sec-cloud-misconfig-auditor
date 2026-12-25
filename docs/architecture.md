# Architecture

```
files ──> discover ──> loaders ──> Project ──> rules ──> engine ──> report
          (by content)  terraform     resources    59 functions   ignore       text, JSON,
                        cloudformation + texts     over views     comments,    Markdown, SARIF
                        kubernetes                 (aws.py)       order
                        dockerfile
                                                      │
                                    Checkov / Trivy JSON ──> compare ──> measure (+ trap set)
```

**discover** (`discover.py`) walks the folder, skips `.git`, `.terraform`, `node_modules`, virtual environments and
files over 5 MB, and recognises each file by its content: `.tf` files are loaded folder by folder; a YAML or JSON
file is a CloudFormation template when it has `AWSTemplateFormatVersion` or resources of AWS types, Kubernetes
manifests when its documents have `apiVersion` and `kind`, and is ignored otherwise (a `values.yaml`, a
`package.json`). A file that should have been loaded and cannot be parsed is a load error, reported and not fatal.

**Loaders** turn each file into `Resource`s: framework, type, an address a user would search for
(`aws_s3_bucket.logs`, `LogsBucket`, `Deployment/shop/web`, the Dockerfile's path), file, first and last line, the
attributes, and the lines of the attributes or nested blocks where the parser gives them.

- `terraform.py` parses HCL with python-hcl2 (with line numbers), resolves `var.` and `local.` references within the
  folder, reads `jsonencode({...})` as the object, keeps heredocs as text, and makes everything else `Unknown`.
  `resource`, `data` and `provider` blocks become resources; nested blocks are lists of dicts.
- `yamlload.py` is a PyYAML safe loader that records the line of every mapping and key, turns CloudFormation's short
  tags (`!Ref`, `!Sub`, `!GetAtt`...) into their long form, and any other tag into a function nobody can evaluate.
  `cloudformation.py` resolves `Ref` to a parameter's default, `Fn::Sub` of plain text, `Fn::Base64` (user data
  stays readable), and makes other functions `Unknown`.
- `kubernetes.py` splits multi-document files and `List` kinds, and finds the pod spec of every workload kind (Pod,
  Deployment, StatefulSet, DaemonSet, ReplicaSet, ReplicationController, Job, CronJob) and its init, regular and
  ephemeral containers.
- `dockerfile.py` splits instructions, joins continuation lines (with the `escape` directive, and dropping comment
  lines inside an instruction as Docker does), and numbers the build stages: only the last one becomes the image.

**The AWS view** (`aws.py`) is what lets one rule serve Terraform and CloudFormation: a `Bucket` gathers a bucket's
ACL, public access block, encryption, versioning and policies from the bucket and the separate resources that
configure it; `Ingress` is one inbound rule from any of the five ways to write one (inline `ingress` blocks,
`aws_security_group_rule`, `aws_vpc_security_group_ingress_rule`, `SecurityGroupIngress` inside a group or as its own
resource); `Statement` is one IAM statement from a JSON string, a decoded `jsonencode`, an
`aws_iam_policy_document` or a CloudFormation document.

**Rules** (`rules/`) are functions registered with `@rule`: metadata (id, title, severity, frameworks, why, fix,
the Checkov and Trivy checks that test the same thing) and a generator of hits (resource, message, line).

**The engine** (`engine.py`) runs the selected rules, removes duplicate hits, applies the ignore comments (a
silenced finding is kept, marked with its reason) and sorts by file, line and severity.

**Reports** (`report.py`): text for a terminal, JSON for scripts, Markdown for a pull request or a job summary,
SARIF 2.1.0 with the rule metadata, `security-severity`, a fingerprint per finding and suppressions; the rule
catalogue in text, JSON or Markdown (docs/rules.md is generated from it).

**compare and measure** read Checkov's and Trivy's JSON reports, map their checks to rules, match findings by rule
and location, and score the three tools on the trap set; `measure` writes measure.json, measure.md and the figure,
and `render` rebuilds measure.md from the JSON. matplotlib is needed only here (the `measure` extra).

Dependencies: python-hcl2 and PyYAML; matplotlib for the measurement. No network access, no Terraform binary, no
cloud credentials.
