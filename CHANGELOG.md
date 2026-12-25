# Changelog

## 1.0.0

First release. 59 rules for Terraform and CloudFormation (AWS), Kubernetes manifests and Dockerfiles, each with the
reason it matters, the fix, and the Checkov and Trivy checks that test the same thing. Values the files do not fix
are treated as unknown rather than guessed; ignore comments carry their reason and stay visible in the reports.
Reports in text, JSON, Markdown and SARIF 2.1.0 (validated against the OASIS schema in CI), a Docker image, a trap
set of planted mistakes and near misses, and a measurement against Checkov and Trivy on public repositories.
