# Security policy

## Supported versions

Only the latest release receives fixes.

## Reporting a vulnerability

Please do not open a public issue for a security problem. Use GitHub's
[private vulnerability reporting](https://github.com/TexAlphaWolf/sec-cloud-misconfig-auditor/security/advisories/new)
for this repository instead. Describe the problem, how to reproduce it and the version you used; you will get an
answer within a week.

## How the tool treats what it scans

- The files it scans are untrusted input. They are parsed as data only: HCL with python-hcl2, YAML with PyYAML's safe
  loader (CloudFormation's short tags become plain mappings, any other tag an unknown value), JSON with the standard
  library. Nothing in them is evaluated, no Terraform provider or module is run or downloaded, and no network
  connection is made.
- Files larger than 5 MB are skipped and reported; symbolic links are not followed; a file that cannot be parsed is
  reported as not loaded and the scan goes on.
- Reports never print a secret: SEC001 shows the first eight characters of an access key id and nothing of a secret
  key or a private key; the rules about passwords and tokens (AWS029, K8S014, DKR005) name the variable, not its
  value.
- The Docker image runs as an unprivileged user (uid 10001), works with a read-only root filesystem, no capabilities
  and no network, and only needs the scanned folder mounted read-only.

The access keys and private keys in the demo project and in the trap set are made up. They are put together when
the files are written (`iacaudit demo`, `bench/prepare_trap.py`), so that no file of the repository holds a string a
secret scanner would flag.
