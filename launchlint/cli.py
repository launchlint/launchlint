"""Command line interface.

    launchlint scan .                 # human summary
    launchlint scan . --format md -o report.md
    launchlint scan . --online --fail-on high   # CI gate with live CVE data
    launchlint rules                  # list rule sets and IDs

Exit codes: 0 = under threshold, 2 = findings at/above --fail-on, 3 = usage error.
"""

from __future__ import annotations

import argparse
import sys

from . import __version__
from .engine import scan as run_scan
from .models import SEVERITY_ORDER, Severity
from .report import render_json, render_markdown, render_sarif, render_text
from .rules import RULES

EXIT_OK = 0
EXIT_FINDINGS = 2


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="launchlint",
        description="Pre-launch security audit for AI-built web apps.",
    )
    parser.add_argument("--version", action="version", version=f"launchlint {__version__}")
    sub = parser.add_subparsers(dest="command")

    scan_cmd = sub.add_parser("scan", help="scan a project directory")
    scan_cmd.add_argument("path", nargs="?", default=".", help="project directory (default: .)")
    scan_cmd.add_argument(
        "--format", "-f",
        choices=["text", "md", "json", "sarif"],
        default="text",
        help="output format (default: text)",
    )
    scan_cmd.add_argument("--output", "-o", help="write the report to a file")
    scan_cmd.add_argument(
        "--fail-on",
        choices=["critical", "high", "medium", "low", "none"],
        default="high",
        help="exit non-zero when a finding at or above this severity exists (default: high)",
    )
    scan_cmd.add_argument(
        "--rules",
        help="comma-separated rule sets to run (secrets,supabase,nextjs,env,deps)",
    )
    scan_cmd.add_argument(
        "--ignore",
        action="append",
        default=[],
        help="skip paths containing this substring (repeatable)",
    )
    scan_cmd.add_argument(
        "--online",
        action="store_true",
        help="query OSV.dev for live CVE data (network)",
    )
    scan_cmd.add_argument("--no-color", action="store_true", help="disable ANSI colour")
    scan_cmd.add_argument("--quiet", "-q", action="store_true", help="print only the verdict line")

    rules_cmd = sub.add_parser("rules", help="list rule sets")
    rules_cmd.add_argument("--format", choices=["text", "json"], default="text")
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.command == "rules":
        if args.format == "json":
            import json as _json

            print(_json.dumps(
                [{"key": r.key, "title": r.title, "ids": list(r.ids)} for r in RULES],
                indent=2,
            ))
        else:
            for rule in RULES:
                print(f"{rule.key:10s} {rule.title}")
                print(f"{'':10s} {', '.join(rule.ids)}")
        return EXIT_OK

    if args.command != "scan":
        parser.print_help()
        return EXIT_OK

    rules = [r.strip() for r in args.rules.split(",")] if args.rules else None
    result = run_scan(
        args.path,
        rules=rules,
        online=args.online,
        ignore=args.ignore,
    )

    color = sys.stdout.isatty() and not args.no_color
    if args.format == "text":
        if args.quiet:
            payload = (
                f"{result.verdict()} · score {result.score()}/100 · "
                f"{result.counts()['critical']} critical / {result.counts()['high']} high"
            )
        else:
            payload = render_text(result, color=color)
    elif args.format == "md":
        payload = render_markdown(result, target=args.path)
    elif args.format == "json":
        payload = render_json(result)
    else:
        payload = render_sarif(result, target=args.path)

    if args.output:
        with open(args.output, "w", encoding="utf-8") as handle:
            handle.write(payload + ("\n" if not payload.endswith("\n") else ""))
        if not args.quiet:
            print(f"report written to {args.output}")
    else:
        print(payload)

    if args.fail_on == "none":
        return EXIT_OK
    threshold = Severity.coerce(args.fail_on)
    return EXIT_FINDINGS if result.at_or_above(threshold) else EXIT_OK


if __name__ == "__main__":
    raise SystemExit(main())
