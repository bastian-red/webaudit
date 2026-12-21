"""argparse CLI entry point for webaudit."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from core.models import Severity
from offensive.guard import LabGuardError
from report.generator import render
from webaudit import WebAuditor, build_config

_SEVERITY_CHOICES = [s.value for s in Severity]


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="webaudit", description="Basic web security auditor (own apps only)."
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    scan = subparsers.add_parser("scan", help="Crawl a target and report OWASP-mapped findings.")
    scan.add_argument("url", help="Target URL to scan, e.g. http://127.0.0.1:5000")
    scan.add_argument("--max-pages", type=int, default=20)
    scan.add_argument("--max-depth", type=int, default=2)
    scan.add_argument("--timeout", type=float, default=10.0)
    scan.add_argument("--user-agent", default="webaudit/1.0 (+educational security scanner)")
    scan.add_argument(
        "--no-robots", action="store_true", help="Ignore robots.txt (respected by default)."
    )
    scan.add_argument(
        "--active-probes",
        action="store_true",
        help="Enable active probing for exposed sensitive paths (.git, .env, backups). Opt-in.",
    )
    scan.add_argument(
        "--i-understand-lab",
        action="store_true",
        help="Required to scan non-lab hosts (anything besides localhost/private IP/.local-.test-.internal-.lab).",
    )
    scan.add_argument("--format", choices=["text", "json", "html"], default="text")
    scan.add_argument("--output", help="Write the report to this path instead of stdout.")
    scan.add_argument(
        "--fail-on",
        choices=_SEVERITY_CHOICES,
        default=None,
        help="Exit 1 if any finding at or above this severity is present (for CI gating).",
    )
    scan.add_argument(
        "--verbose", action="store_true", help="Print each page as it's crawled, to stderr."
    )
    scan.set_defaults(func=_cmd_scan)

    return parser


def _cmd_scan(args: argparse.Namespace) -> int:
    config = build_config(args)
    auditor = WebAuditor(config)

    def on_page(page):
        if args.verbose:
            print(f"scanned {page.url} ({page.status_code})", file=sys.stderr)

    try:
        report = auditor.run(args.url, on_page=on_page)
    except LabGuardError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    output = render(report, args.format)
    if args.output:
        path = Path(args.output)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(output)
        print(f"report written to {path}")
    else:
        print(output)

    if config.fail_on is not None:
        worst = report.worst_severity()
        if worst is not None and worst.rank >= config.fail_on.rank:
            return 1
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
