# Contributing

Thank you for taking the time to help.

## Setup

```bash
python -m venv .venv
. .venv/bin/activate            # Windows: .venv\Scripts\Activate.ps1
pip install -e ".[dev]"
```

## Before opening a pull request

```bash
ruff check .
ruff format --check .
mypy
pytest --cov
```

All four must pass; CI runs the same on Python 3.11 to 3.14, on Linux, Windows and macOS, validates the SARIF
report against the OASIS schema, and runs the Docker image end to end.

## A new rule

1. Write it in `src/iacaudit/rules/` with the `@rule` decorator: an id that follows the series (AWS034, K8S018...),
   a severity, why it matters, how to fix it, and the Checkov and Trivy checks that test the same thing (only
   those whose meaning is the same: a check that is stricter or looser is left out, see `docs/method.md`).
2. Add a positive case (the mistake, in a resource that is otherwise configured safely) and a negative case (a near
   miss that must not be reported) to `bench/trap/`, and list them in `bench/trap/expected.json`.
3. Regenerate the rule list: `iacaudit rules -f markdown -o docs/rules.md` (a test compares them).

A value the file does not fix (a variable without a default, a reference to another resource, a CloudFormation
parameter) is `Unknown`: the rule must stay silent on it rather than guess.

## Commit messages

Short imperative subject line in English ("Add a rule for public Lambda URLs"), with a body when the reason is not
obvious.
