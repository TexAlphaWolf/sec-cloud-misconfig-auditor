"""Command line: iacaudit scan | rules | demo | compare | measure | render

Exit codes of `scan`: 0 no finding at or above the --fail-on severity; 1 at least one; 2 bad usage, a path that
does not exist, or (with --strict) a file that could not be loaded.
"""

from __future__ import annotations

import argparse
import json
import sys
import time
from pathlib import Path

from iacaudit import __version__, compare, demo, engine, report
from iacaudit.model import SEVERITIES
from iacaudit.rules import all_rules


def _write(text: str, out: str | None) -> None:
    if out in (None, "-"):
        sys.stdout.write(text)
        return
    path = Path(str(out))
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8", newline="\n")


def _ids(text: str | None) -> set[str] | None:
    if not text:
        return None
    return {i.strip().upper() for i in text.split(",") if i.strip()}


def _prefix(target: Path) -> str:
    """The scanned folder relative to the current one, for SARIF locations ("" when it is the current folder)."""
    folder = target if target.is_dir() else target.parent
    try:
        rel = folder.resolve().relative_to(Path.cwd().resolve()).as_posix()
    except ValueError:
        return ""
    return "" if rel == "." else rel + "/"


def cmd_scan(args: argparse.Namespace) -> int:
    target = Path(args.path)
    if not target.exists():
        print(f"iacaudit: no such file or folder: {target}", file=sys.stderr)
        return 2
    known = {r.id for r, _ in all_rules()}
    for option in (args.only, args.skip):
        unknown = sorted((_ids(option) or set()) - known)
        if unknown:
            print(f"iacaudit: unknown rule {', '.join(unknown)} (see iacaudit rules)", file=sys.stderr)
            return 2
    started = time.perf_counter()
    result = engine.scan(target, only=_ids(args.only), skip=_ids(args.skip), min_severity=args.min_severity)
    elapsed = time.perf_counter() - started
    _write(
        report.render(result, args.format, show_suppressed=args.show_suppressed, prefix=_prefix(target)), args.output
    )
    if args.output not in (None, "-"):
        print(f"{len(result.active)} findings -> {args.output} ({elapsed:.2f} s)", file=sys.stderr)
    if args.strict and result.project.errors:
        return 2
    if args.fail_on == "none":
        return 0
    floor = SEVERITIES.index(args.fail_on)
    return 1 if any(SEVERITIES.index(f.rule.severity) <= floor for f in result.active) else 0


def cmd_rules(args: argparse.Namespace) -> int:
    _write(report.catalogue([r for r, _ in all_rules()], args.format), args.output)
    return 0


def cmd_demo(args: argparse.Namespace) -> int:
    target = Path(args.dir)
    for path in demo.write(target):
        print(path.as_posix())
    return 0


def cmd_compare(args: argparse.Namespace) -> int:
    target = Path(args.path)
    if not target.exists():
        print(f"iacaudit: no such file or folder: {target}", file=sys.stderr)
        return 2
    result = engine.scan(target)
    out: dict[str, object] = {}
    for tool, file in (("checkov", args.checkov), ("trivy", args.trivy)):
        if not file:
            continue
        path = Path(file)
        if not path.is_file():
            print(f"iacaudit: no such file: {path}", file=sys.stderr)
            return 2
        theirs = compare.load(path, tool, args.root)
        c = compare.compare(result.findings, theirs, result.rules, tool, result.project.resources)
        out[tool] = compare.to_dict(c)
        print(
            f"{tool}: {c.both} agreed, {c.only_ours} iacaudit only, {c.only_theirs} {tool} only, {c.outside} {tool} findings of checks iacaudit has no rule for"
        )
    if args.output:
        _write(json.dumps(out, indent=2) + "\n", args.output)
    return 0


def cmd_measure(args: argparse.Namespace) -> int:
    from iacaudit import measure  # matplotlib is only needed here

    results = Path(args.results)
    if not results.is_dir():
        print(f"iacaudit: no such folder: {results}", file=sys.stderr)
        return 2
    listing = Path(args.list)
    if not listing.is_file():
        print(f"iacaudit: no such file: {listing}", file=sys.stderr)
        return 2
    data = measure.measure(listing, Path(args.corpora), results, Path(args.trap) if args.trap else None)
    out = Path(args.out)
    measure.write(data, out)
    print(measure.headline(data))
    return 0


def cmd_render(args: argparse.Namespace) -> int:
    from iacaudit import measure

    path = Path(args.json)
    if not path.is_file():
        print(f"iacaudit: no such file: {path}", file=sys.stderr)
        return 2
    data = json.loads(path.read_text(encoding="utf-8"))
    _write(measure.to_markdown(data), args.output)
    if args.figure:
        measure.figure(data, Path(args.figure))
    return 0


def parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="iacaudit",
        description="Audit Terraform, CloudFormation, Kubernetes manifests and Dockerfiles for security misconfigurations.",
    )
    p.add_argument("--version", action="version", version=f"iacaudit {__version__}")
    sub = p.add_subparsers(dest="command", required=True)

    s = sub.add_parser("scan", help="scan a folder or a file")
    s.add_argument("path", nargs="?", default=".")
    s.add_argument("-f", "--format", choices=report.FORMATS, default="text")
    s.add_argument("-o", "--output", help="write the report to this file instead of the standard output")
    s.add_argument("--only", help="comma-separated rule ids to run")
    s.add_argument("--skip", help="comma-separated rule ids not to run")
    s.add_argument("--min-severity", choices=SEVERITIES, default="low", help="leave out the rules below this severity")
    s.add_argument(
        "--fail-on",
        choices=(*SEVERITIES, "none"),
        default="low",
        help="exit 1 when a finding has this severity or a higher one (default: any finding)",
    )
    s.add_argument(
        "--show-suppressed",
        action="store_true",
        help="list the findings silenced by ignore comments in the text report",
    )
    s.add_argument("--strict", action="store_true", help="exit 2 when a file could not be loaded")
    s.set_defaults(func=cmd_scan)

    r = sub.add_parser("rules", help="list the rules")
    r.add_argument("-f", "--format", choices=("text", "json", "markdown"), default="text")
    r.add_argument("-o", "--output")
    r.set_defaults(func=cmd_rules)

    d = sub.add_parser("demo", help="write a small project with a mistake of each common kind")
    d.add_argument("dir")
    d.set_defaults(func=cmd_demo)

    c = sub.add_parser("compare", help="compare a scan with Checkov's and Trivy's JSON reports of the same folder")
    c.add_argument("path")
    c.add_argument("--checkov", help="checkov -o json report")
    c.add_argument("--trivy", help="trivy config -f json report")
    c.add_argument("--root", help="the folder the other tool was pointed at, as it appears in its paths")
    c.add_argument("-o", "--output", help="write the per-rule comparison and every disagreement as JSON")
    c.set_defaults(func=cmd_compare)

    m = sub.add_parser("measure", help="measure iacaudit, Checkov and Trivy on the pinned corpora")
    m.add_argument("--list", default="bench/corpora.json", help="the repositories and their pinned commits")
    m.add_argument("--corpora", default="corpora", help="the folder with the repositories checked out")
    m.add_argument("--results", default="results", help="the folder with the tools' reports and timings")
    m.add_argument("--trap", default="bench/trap", help="the trap set (with expected.json)")
    m.add_argument("--out", default="docs/results")
    m.set_defaults(func=cmd_measure)

    n = sub.add_parser("render", help="rebuild the measurement report from its JSON")
    n.add_argument("json")
    n.add_argument("-o", "--output")
    n.add_argument("--figure", help="also draw the figure again, to this PNG file")
    n.set_defaults(func=cmd_render)
    return p


def main(argv: list[str] | None = None) -> int:
    args = parser().parse_args(argv)
    code: int = args.func(args)
    return code
