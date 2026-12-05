"""Command-line interface for CyberShield Code Guardian."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Sequence

from . import __version__
from .models import ScanLimits, Severity
from .reporters import format_json, format_sarif, format_text
from .rules import all_rule_metadata
from .scanner import scan_path


def _positive_int(raw: str) -> int:
    try:
        value = int(raw)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(f"invalid integer value: {raw}") from exc
    if value <= 0:
        raise argparse.ArgumentTypeError("value must be greater than 0")
    return value


def _non_negative_int(raw: str) -> int:
    try:
        value = int(raw)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(f"invalid integer value: {raw}") from exc
    if value < 0:
        raise argparse.ArgumentTypeError("value must be 0 or greater")
    return value


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="cybershield",
        description="Privacy-first local security scanner for source code.",
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"%(prog)s {__version__}",
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    scan_parser = subparsers.add_parser(
        "scan",
        help="Scan a local directory or file for secrets and security issues.",
    )
    scan_parser.add_argument(
        "path",
        nargs="?",
        default=".",
        help="Target file or directory to scan (default: current directory).",
    )
    scan_parser.add_argument(
        "--format",
        choices=("text", "json", "sarif"),
        default="text",
        help="Output report format (default: text).",
    )
    scan_parser.add_argument(
        "--output",
        type=Path,
        default=None,
        help="Optional file path to write the report to.",
    )
    scan_parser.add_argument(
        "--fail-on",
        choices=("none", "low", "medium", "high", "critical"),
        default="high",
        help="Exit with code 1 when findings meet or exceed this severity (default: high).",
    )
    scan_parser.add_argument(
        "--min-severity",
        choices=("low", "medium", "high", "critical"),
        default="low",
        help="Minimum finding severity to report (default: low).",
    )
    scan_parser.add_argument(
        "--max-file-bytes",
        type=_positive_int,
        default=1_048_576,
        help="Maximum bytes per scanned file (default: 1048576).",
    )
    scan_parser.add_argument(
        "--max-total-bytes",
        type=_positive_int,
        default=50_000_000,
        help="Maximum total bytes scanned across all files (default: 50000000).",
    )
    scan_parser.add_argument(
        "--max-files",
        type=_positive_int,
        default=5_000,
        help="Maximum number of files to scan (default: 5000).",
    )
    scan_parser.add_argument(
        "--max-depth",
        type=_non_negative_int,
        default=20,
        help="Maximum directory traversal depth (default: 20).",
    )
    scan_parser.add_argument(
        "--exclude",
        action="append",
        default=[],
        metavar="PATTERN",
        help="Glob pattern of relative paths or filenames to exclude (repeatable).",
    )

    rules_parser = subparsers.add_parser(
        "rules",
        help="List built-in security rules.",
    )
    rules_parser.add_argument(
        "--format",
        choices=("text", "json"),
        default="text",
        help="Output format (default: text).",
    )

    return parser


def _write_report_safely(path: Path, content: str) -> None:
    if path.is_symlink():
        raise ValueError("Refusing to overwrite a symlink output path.")
    if path.exists() and path.is_dir():
        raise ValueError("Output path points to a directory.")
    if path.parent:
        path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content + "\n", encoding="utf-8")


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.command == "rules":
        rules = all_rule_metadata()
        if args.format == "json":
            print(json.dumps({"rules": rules}, indent=2))
        else:
            for rule in rules:
                cwe = f" ({rule['cwe']})" if rule["cwe"] else ""
                print(
                    f"{rule['id']} [{rule['severity'].upper()}] {rule['title']}{cwe}"
                )
        return 0

    try:
        limits = ScanLimits(
            max_file_bytes=args.max_file_bytes,
            max_total_bytes=args.max_total_bytes,
            max_files=args.max_files,
            max_depth=args.max_depth,
        )
        result = scan_path(
            args.path,
            limits=limits,
            min_severity=Severity(args.min_severity),
            exclude_patterns=args.exclude,
        )
    except (OSError, ValueError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2

    if args.format == "json":
        rendered = format_json(result)
    elif args.format == "sarif":
        rendered = format_sarif(result)
    else:
        rendered = format_text(result)

    if args.output is not None:
        try:
            _write_report_safely(args.output, rendered)
        except (OSError, ValueError) as exc:
            print(f"Error writing output: {exc}", file=sys.stderr)
            return 2
    else:
        print(rendered)

    if args.fail_on != "none" and result.has_findings_at_or_above(
        Severity(args.fail_on)
    ):
        return 1
    return 0
