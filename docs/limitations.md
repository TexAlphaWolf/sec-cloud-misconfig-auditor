# Limitations

- **AWS only.** Terraform and CloudFormation rules cover AWS resources; Azure, Google Cloud and other providers are
  not checked (Checkov and Trivy cover them).
- **No module expansion.** `module` blocks are not followed and a module's resources are judged with the module's
  own defaults, not with what its callers pass. A value that comes through a module input is Unknown, so the rule
  stays silent: fewer findings on module repositories than Checkov, which expands local modules.
- **No plan.** The scan reads the source, not `terraform plan` output: `count`, `for_each`, conditionals and
  functions are not evaluated (a resource with `count = 0` is still checked), and provider defaults are the ones
  documented when the rules were written.
- **Templates are skipped.** YAML with template markers (`{{ ... }}`, Helm and similar) is not a manifest until it is
  rendered; run `helm template` (or `kustomize build`) and scan the output. CloudFormation's `{{resolve:...}}`
  dynamic references are not templates and are read normally.
- **Unknown is silent.** A misconfiguration hidden behind a variable without a default is not reported. This is
  deliberate (no guessed findings), and it means a clean scan of a heavily parameterised project says less than a
  clean scan of a concrete one.
- **Credentials** are found by format: AWS access key ids, AWS secret keys next to their name, private key headers.
  Other providers' tokens and passwords in free text are not (except the passwords and tokens the AWS, Kubernetes
  and Dockerfile rules look for by name).
- **One account, one region.** Nothing knows which account a configuration deploys to: EBS encryption by default
  counts only for the folder that turns it on, and an account-level S3 public access block
  (`aws_s3_account_public_access_block`) is not taken into account, so buckets are judged on their own settings.
- **Agreement is not accuracy.** The comparison with Checkov and Trivy measures how often the tools report the same
  rule on the same resource; on the repositories there is no ground truth. The trap set has one, but it was written
  together with the rules, so iacaudit's own score on it is a regression test, not a measurement.
