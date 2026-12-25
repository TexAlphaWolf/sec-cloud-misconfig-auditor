# Measurement

iacaudit 1.0.0, Checkov 3.4.17, Trivy 0.77.0. 59 rules; 52 have a Checkov counterpart, 48 a Trivy one.

## Trap set

196 cases, 109 with a planted mistake. Each tool is scored on the cases of the rules it has a check for.

| Tool | Positive cases | Found | Recall | Negative cases | False alarms |
|---|---:|---:|---:|---:|---:|
| iacaudit | 109 | 109 | 100.0% | 87 | 0 |
| checkov | 100 | 82 | 82.0% | 79 | 8 |
| trivy | 89 | 75 | 84.3% | 73 | 7 |

| Tool | terraform | cloudformation | kubernetes | dockerfile |
|---|---:|---:|---:|---:|
| iacaudit | 42/42 found, 0/39 false | 34/34 found, 0/20 false | 22/22 found, 0/18 false | 11/11 found, 0/10 false |
| checkov | 34/40 found, 6/37 false | 21/32 found, 0/19 false | 19/20 found, 0/16 false | 8/8 found, 2/7 false |
| trivy | 27/33 found, 4/31 false | 21/28 found, 1/17 false | 18/19 found, 1/16 false | 9/9 found, 1/9 false |

checkov missed: `cloudformation/aws003-pos.yaml` (no BucketEncryption), `cloudformation/aws005-pos.yaml` (bucket policy granting s3:GetObject to Principal *), `cloudformation/aws008-pos.yaml` (all protocols from 0.0.0.0/0), `cloudformation/aws012-pos.yaml` (BackupRetentionPeriod 0), `cloudformation/aws014-pos-instance.yaml` (an instance without a launch template: IMDSv1 accepted), `cloudformation/aws015-pos.yaml` (block device not encrypted), `cloudformation/aws016-pos.yaml` (Action * on Resource *), `cloudformation/aws023-pos.yaml` (public endpoint (the default) open to everyone), `cloudformation/aws029-pos-user-data.yaml` (a token exported in user data), `cloudformation/aws029-pos.yaml` (MasterUserPassword written as a literal), `cloudformation/aws030-pos.yaml` (no EncryptionAtRestOptions), `kubernetes/k8s017-pos.yaml` (a service account bound to cluster-admin), `terraform/aws003-pos` (no server-side encryption configuration), `terraform/aws006-pos-ipv6` (SSH from ::/0), `terraform/aws028-pos` (access_key and secret_key written in the provider block), `terraform/aws029-pos` (password written as a literal), `terraform/aws029-pos-lambda` (API token as a literal Lambda environment variable), `terraform/aws029-pos-user-data` (a password exported in user data).

checkov false alarms: `docker/dkr003-neg-archive` (ADD unpacking a local archive, which COPY cannot do), `docker/dkr003-neg-checksum` (ADD download checked against a digest), `terraform/aws005-neg` (Principal * limited to one VPC endpoint by a condition), `terraform/aws013-neg-default` (EBS encryption by default turned on in the same configuration), `terraform/aws014-neg-launch-template` (an instance that takes its metadata options and volumes from a launch template), `terraform/aws018-neg` (any principal of one AWS organization), `terraform/aws023-neg` (public endpoint limited to one office range), `terraform/sec001-neg-example` (AWS's own documentation example key).

trivy missed: `cloudformation/aws001-pos.yaml` (AccessControl PublicRead), `cloudformation/aws009-pos.yaml` (Redis from 0.0.0.0/0), `cloudformation/aws022-pos.yaml` (rotation off), `cloudformation/aws027-pos.yaml` (HTTP listener that forwards), `cloudformation/aws029-pos-user-data.yaml` (a token exported in user data), `cloudformation/aws029-pos.yaml` (MasterUserPassword written as a literal), `cloudformation/aws031-pos.yaml` (network interface with a public address), `kubernetes/k8s017-pos.yaml` (a service account bound to cluster-admin), `terraform/aws001-pos` (public-read ACL set by a separate aws_s3_bucket_acl), `terraform/aws009-pos` (PostgreSQL from 0.0.0.0/0), `terraform/aws027-pos` (HTTP listener that forwards), `terraform/aws029-pos` (password written as a literal), `terraform/aws029-pos-lambda` (API token as a literal Lambda environment variable), `terraform/aws031-pos` (associate_public_ip_address = true).

trivy false alarms: `cloudformation/aws023-neg.yaml` (public endpoint limited to one range), `docker/dkr005-neg` (ARG declared without a value, ENV of a harmless setting), `kubernetes/k8s003-neg-uid.yaml` (no runAsNonRoot, but a non-zero runAsUser), `terraform/aws002-neg-variable` (a setting left to a variable without a default: unknown, not reported), `terraform/aws011-neg-aurora` (an encrypted Aurora cluster: its instances need no storage setting of their own), `terraform/aws013-neg-default` (EBS encryption by default turned on in the same configuration), `terraform/aws023-neg` (public endpoint limited to one office range).

## Repositories

| Repository | Kind | Files | Resources | Findings | iacaudit s | Agreed with Checkov | Only iacaudit | Only Checkov | Agreed with Trivy | Only iacaudit | Only Trivy |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| [cfngoat](https://github.com/bridgecrewio/cfngoat/tree/0c09b69cfc3dbc6cb3ef01883415c35c588ced48) | vulnerable by design | 2 | 69 | 35 | 0.18 | 20 | 12 | 1 | 20 | 4 | 0 |
| [kubernetes-goat](https://github.com/madhuakula/kubernetes-goat/tree/723a0db478f050d173d23b4ce5044b65bce0bdd0) | vulnerable by design | 31 | 50 | 213 | 1.83 | 156 | 1 | 0 | 148 | 1 | 7 |
| [terragoat](https://github.com/bridgecrewio/terragoat/tree/729f8da62c6a85ce4af5ad3d123de97776d954c4) | vulnerable by design | 48 | 149 | 50 | 1.12 | 41 | 6 | 2 | 35 | 2 | 0 |
| [aws-cloudformation-templates](https://github.com/aws-cloudformation/aws-cloudformation-templates/tree/a0f43bc6d20813052892546f445037cf84c75b54) | maintained | 299 | 2,131 | 449 | 3.78 | crashed |  |  | 363 | 37 | 6 |
| [kubernetes-examples](https://github.com/kubernetes/examples/tree/22934a040acbb0c0aa103023ccbd871507bf17f6) | maintained | 268 | 298 | 1,075 | 3.04 | 1013 | 1 | 6 | 872 | 21 | 17 |
| [docker-postgres](https://github.com/docker-library/postgres/tree/5f4fd2610c1a678ef1bc7ec2962e39f32d895387) | maintained | 20 | 20 | 40 | 0.56 | 40 | 0 | 0 | 40 | 0 | 0 |
| [docker-python](https://github.com/docker-library/python/tree/89e9db243d3a124a6948af087471e49f91535589) | maintained | 40 | 40 | 80 | 0.47 | 80 | 0 | 0 | 80 | 0 | 18 |
| [terraform-aws-ec2-instance](https://github.com/terraform-aws-modules/terraform-aws-ec2-instance/tree/4dfedcdd1f26006009c52439bbadba40a76ddb79) | maintained | 16 | 28 | 1 | 0.73 | 1 | 0 | 4 | 1 | 0 | 2 |
| [terraform-aws-eks](https://github.com/terraform-aws-modules/terraform-aws-eks/tree/f057d60777dce405957db9afe9a22cac1783a365) | maintained | 90 | 220 | 16 | 2.60 | 16 | 0 | 4 | 13 | 1 | 1 |
| [terraform-aws-rds](https://github.com/terraform-aws-modules/terraform-aws-rds/tree/175da043429cbbe41c512f976105719f6d0e538c) | maintained | 104 | 56 | 0 | 1.62 | 0 | 0 | 2 | 0 | 0 | 2 |
| [terraform-aws-s3-bucket](https://github.com/terraform-aws-modules/terraform-aws-s3-bucket/tree/65413ddedcd584e8e7601bc72792a827ec773c23) | maintained | 105 | 116 | 0 | 1.93 | 0 | 0 | 4 | 0 | 0 | 1 |
| [terraform-aws-security-group](https://github.com/terraform-aws-modules/terraform-aws-security-group/tree/b3c1b2e8beff9671960f874f5569d77c803b0127) | maintained | 441 | 14 | 0 | 6.27 | 0 | 0 | 0 | 0 | 0 | 0 |
| [terraform-aws-vpc](https://github.com/terraform-aws-modules/terraform-aws-vpc/tree/de96717ffa9ef9315ea14687055c0d53f85db5c6) | maintained | 77 | 132 | 0 | 2.13 | 0 | 0 | 0 | 0 | 0 | 1 |

Agreement (agreed / all findings of the mapped rules): Checkov 97.0%, Trivy 92.8%.

## Wall time in Docker (seconds)

| Repository | iacaudit | Checkov | Trivy |
|---|---:|---:|---:|
| cfngoat | 1.0 | 4.1 | 1.7 |
| kubernetes-goat | 2.3 | 3.9 | 12.9 |
| terragoat | 3.3 | 8.1 | 3.9 |
| aws-cloudformation-templates | 5.0 | 15.2 | 24.4 |
| kubernetes-examples | 4.1 | 7.6 | 27.9 |
| docker-postgres | 1.4 | 4.1 | 2.7 |
| docker-python | 1.3 | 4.1 | 3.8 |
| terraform-aws-ec2-instance | 3.0 | 27.8 | 7.6 |
| terraform-aws-eks | 5.0 | 156.1 | 21.8 |
| terraform-aws-rds | 3.8 | 85.7 | 26.3 |
| terraform-aws-s3-bucket | 3.7 | 116.3 | 16.8 |
| terraform-aws-security-group | 7.9 | 55.4 | 12.6 |
| terraform-aws-vpc | 4.2 | 123.6 | 13.4 |

## Per rule (all repositories)

| Rule | Findings | Checkov: agreed / only iacaudit / only Checkov | Trivy: agreed / only iacaudit / only Trivy |
|---|---:|---|---|
| AWS001 | 1 | 1 / 0 / 0 | 1 / 0 / 0 |
| AWS002 | 38 | 12 / 0 / 2 | 38 / 0 / 0 |
| AWS003 | 36 | 0 / 10 / 1 | - |
| AWS004 | 42 | 6 / 0 / 1 | 42 / 0 / 3 |
| AWS006 | 66 | 2 / 0 / 0 | 57 / 9 / 0 |
| AWS007 | 2 | - | 2 / 0 / 0 |
| AWS008 | 9 | 0 / 1 / 0 | 9 / 0 / 0 |
| AWS009 | 2 | - | 0 / 2 / 0 |
| AWS010 | 2 | 2 / 0 / 0 | 2 / 0 / 0 |
| AWS011 | 11 | 11 / 0 / 1 | 11 / 0 / 3 |
| AWS012 | 3 | 2 / 1 / 1 | - |
| AWS013 | 4 | 2 / 0 / 1 | 4 / 0 / 0 |
| AWS014 | 124 | 2 / 2 / 4 | 119 / 5 / 0 |
| AWS015 | 109 | 3 / 2 / 0 | 90 / 19 / 2 |
| AWS017 | 28 | - | - |
| AWS022 | 6 | 3 / 0 / 0 | 2 / 4 / 0 |
| AWS023 | 4 | 1 / 1 / 1 | 4 / 0 / 1 |
| AWS024 | 4 | 2 / 0 / 1 | 4 / 0 / 0 |
| AWS025 | 1 | 1 / 0 / 0 | 1 / 0 / 0 |
| AWS026 | 1 | 1 / 0 / 0 | 1 / 0 / 0 |
| AWS027 | 14 | - | 14 / 0 / 0 |
| AWS028 | 1 | 1 / 0 / 0 | - |
| AWS029 | 5 | 4 / 1 / 0 | 1 / 4 / 0 |
| AWS030 | 1 | 1 / 0 / 0 | 1 / 0 / 0 |
| AWS031 | 1 | 1 / 0 / 1 | 0 / 1 / 0 |
| AWS032 | 6 | - | 6 / 0 / 4 |
| AWS033 | 2 | - | 2 / 0 / 0 |
| DKR001 | 90 | 90 / 0 / 0 | 90 / 0 / 0 |
| DKR002 | 8 | 8 / 0 / 0 | 8 / 0 / 0 |
| DKR003 | 12 | 12 / 0 / 0 | 12 / 0 / 0 |
| DKR005 | 1 | - | 1 / 0 / 18 |
| DKR006 | 90 | 90 / 0 / 0 | 90 / 0 / 0 |
| DKR008 | 1 | - | 1 / 0 / 0 |
| K8S001 | 14 | 12 / 0 / 0 | 12 / 0 / 0 |
| K8S002 | 152 | 143 / 0 / 1 | 141 / 3 / 4 |
| K8S003 | 152 | 143 / 0 / 1 | 141 / 3 / 4 |
| K8S004 | 5 | 5 / 0 / 0 | 5 / 0 / 0 |
| K8S005 | 8 | 8 / 0 / 0 | 8 / 0 / 0 |
| K8S006 | 4 | 4 / 0 / 0 | 4 / 0 / 0 |
| K8S007 | 50 | - | 10 / 0 / 3 |
| K8S008 | 12 | 7 / 0 / 0 | 7 / 0 / 0 |
| K8S010 | 152 | 143 / 0 / 1 | 141 / 3 / 4 |
| K8S011 | 152 | 143 / 0 / 1 | 141 / 3 / 4 |
| K8S012 | 130 | 124 / 0 / 0 | 122 / 3 / 0 |
| K8S013 | 89 | 85 / 0 / 0 | 83 / 3 / 1 |
| K8S014 | 18 | - | - |
| K8S015 | 144 | 143 / 0 / 1 | - |
| K8S016 | 144 | 143 / 0 / 1 | 141 / 3 / 4 |
| K8S017 | 4 | 2 / 2 / 0 | 3 / 1 / 0 |
| SEC001 | 4 | 4 / 0 / 3 | - |
