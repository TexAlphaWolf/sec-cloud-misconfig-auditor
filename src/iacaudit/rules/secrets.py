"""Credentials written in any of the audited files, whatever the framework."""

from __future__ import annotations

import re
from collections.abc import Iterator

from iacaudit.model import Project, Resource
from iacaudit.rules import Hit, rule

AWS_KEY_ID = re.compile(r"\b((?:AKIA|ASIA)[0-9A-Z]{16})\b")
AWS_SECRET = re.compile(
    r"(?i)aws_?secret_?(?:access_?)?key[\"']?\s*[=:]\s*[\"']?([A-Za-z0-9/+=]{40})(?![A-Za-z0-9/+=])"
)
PRIVATE_KEY = re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY-----")
EXAMPLE = re.compile(r"(?i)example|xxxx|0{8}")


@rule(
    "SEC001",
    "AWS access key or private key in the code",
    "critical",
    ("terraform", "cloudformation", "kubernetes", "dockerfile"),
    "A credential in the repository is in every clone, fork and backup of it, and is found by bots within minutes "
    "of a push to a public repository.",
    "Remove it, rotate it now (it must be considered leaked), and load credentials from a secret store.",
    checkov=("CKV_SECRET_2", "CKV_SECRET_13"),
)
def credentials(project: Project) -> Iterator[Hit]:
    for rel, lines in sorted(project.texts.items()):
        anchor = Resource(project.files.get(rel, "file"), "file", rel, rel, 1, len(lines))
        for number, line in enumerate(lines, 1):
            key = AWS_KEY_ID.search(line)
            if key and not EXAMPLE.search(key.group(1)):
                yield Hit(anchor, f"AWS access key id {key.group(1)[:8]}...", number)
            secret = AWS_SECRET.search(line)
            if secret and not EXAMPLE.search(secret.group(1)):
                yield Hit(anchor, "AWS secret access key", number)
            if PRIVATE_KEY.search(line):
                yield Hit(anchor, "private key", number)
