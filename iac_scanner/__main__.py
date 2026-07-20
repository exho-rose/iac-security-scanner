"""CLI entrypoint: `python -m iac_scanner` / the `iac-scanner` console script."""
from __future__ import annotations

import argparse
import sys
from typing import List

from iac_scanner import __version__
from iac_scanner.checks import run_all
from iac_scanner.parser import discover_tf_files, parse_file
from iac_scanner.report import Report, Severity


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="iac-scanner",
        description="Scan Terraform (.tf) files for common AWS security misconfigurations.",
    )
    parser.add_argument(
        "path",
        nargs="?",
        default=".",
        help="File or directory to scan (recurses into directories). Default: current directory.",
    )
    parser.add_argument(
        "-f",
        "--format",
        choices=("text", "json"),
        default="text",
        help="Output format. Default: text.",
    )
    parser.add_argument(
        "-o",
        "--output",
        metavar="FILE",
        help="Write the report to FILE instead of stdout.",
    )
    parser.add_argument(
        "--min-severity",
        default="info",
        choices=[s.name.lower() for s in Severity],
        help="Only report findings at or above this severity. Default: info (report everything).",
    )
    parser.add_argument(
        "--fail-severity",
        default="high",
        choices=[s.name.lower() for s in Severity],
        help="Exit with status 1 if any finding at or above this severity is present. Default: high.",
    )
    parser.add_argument(
        "--exit-zero",
        action="store_true",
        help="Always exit 0, regardless of findings (useful in CI dashboards that just collect the report).",
    )
    parser.add_argument(
        "--no-color",
        action="store_true",
        help="Disable ANSI color in text output.",
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"iac-scanner {__version__}",
    )
    return parser


def main(argv: List[str] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    tf_files = discover_tf_files(args.path)
    if not tf_files:
        print(f"No .tf files found under: {args.path}", file=sys.stderr)
        return 2

    report = Report()
    report.files_scanned = len(tf_files)

    for file_path in tf_files:
        try:
            ctx = parse_file(file_path)
        except OSError as exc:
            print(f"error: could not read {file_path}: {exc}", file=sys.stderr)
            continue
        report.extend(run_all(ctx))

    min_severity = Severity.from_str(args.min_severity)
    visible_report = report.filter_min_severity(min_severity)

    if args.format == "json":
        output = visible_report.to_json()
    else:
        use_color = (not args.no_color) and sys.stdout.isatty() and args.output is None
        output = visible_report.to_text(color=use_color)

    if args.output:
        with open(args.output, "w", encoding="utf-8") as f:
            f.write(output + "\n")
    else:
        print(output)

    if args.exit_zero:
        return 0

    fail_severity = Severity.from_str(args.fail_severity)
    highest = report.highest_severity()
    if highest is not None and highest >= fail_severity:
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
