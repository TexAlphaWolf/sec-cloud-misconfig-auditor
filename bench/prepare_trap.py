"""Copy the trap set and fill in its credentials.

The cases about leaked credentials need strings in the format of an AWS key and of a private key. Written in the
repository, they would be flagged by secret scanners (GitHub refuses the push), so the files hold placeholders and
this script puts the strings together when it copies the set. Usage: python bench/prepare_trap.py SRC DST
"""

from __future__ import annotations

import shutil
import sys
from pathlib import Path

PLACEHOLDERS = {
    "@@AWS_KEY_ID@@": "AKIA" + "W7QZ3NMX5TBK2RPL",
    "@@AWS_SECRET@@": "wJ4rT9xQ" + "pL2mN8vB5cZ7kH3gF6dS1aY0eU4iO9wQ",
    "@@PRIVATE_KEY_HEADER@@": "-----BEGIN RSA " + "PRIVATE KEY-----",
    "@@PRIVATE_KEY_FOOTER@@": "-----END RSA " + "PRIVATE KEY-----",
}


def prepare(src: Path, dst: Path) -> int:
    if dst.exists():
        shutil.rmtree(dst)
    shutil.copytree(src, dst)
    filled = 0
    for path in sorted(dst.rglob("*")):
        if not path.is_file():
            continue
        text = path.read_text(encoding="utf-8")
        new = text
        for placeholder, value in PLACEHOLDERS.items():
            new = new.replace(placeholder, value)
        if new != text:
            path.write_text(new, encoding="utf-8", newline="\n")
            filled += 1
    return filled


if __name__ == "__main__":
    if len(sys.argv) != 3:
        sys.exit("usage: prepare_trap.py SRC DST")
    count = prepare(Path(sys.argv[1]), Path(sys.argv[2]))
    print(f"trap set copied to {sys.argv[2]}, credentials filled in {count} files")
