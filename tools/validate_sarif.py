"""Validate SARIF files against the OASIS SARIF 2.1.0 JSON schema. Usage: validate_sarif.py SCHEMA FILE..."""

from __future__ import annotations

import json
import sys
from pathlib import Path

import jsonschema

if len(sys.argv) < 3:
    sys.exit("usage: validate_sarif.py SCHEMA FILE...")
schema = json.loads(Path(sys.argv[1]).read_text(encoding="utf-8"))
for name in sys.argv[2:]:
    document = json.loads(Path(name).read_text(encoding="utf-8"))
    jsonschema.validate(document, schema)
    results = sum(len(run.get("results", [])) for run in document["runs"])
    print(f"{name}: valid SARIF 2.1.0, {results} results")
