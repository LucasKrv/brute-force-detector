#!/usr/bin/env python3
"""CLI entry point for auth-bruteforce-detector."""

from __future__ import annotations

import argparse
import sys
from collections.abc import Sequence

from dotenv import load_dotenv
from rich.console import Console

from src import __version__
from src.detector import BruteForceDetector
from src.parser import parse_log_file
from src.reporter import export_json_report, render_terminal_report
from src.threat_intel import AbuseIPDBClient


def build_parser() -> argparse.ArgumentParser:
    """Build and configure the command-line argument parser."""
    parser = argparse.ArgumentParser(
        prog="auth-bruteforce-detector",
        description=(
            "Analyze OpenSSH authentication logs (/var/log/auth.log) to detect "
            "Brute Force and Password Spraying attacks, enrich suspicious IPs via "
            "AbuseIPDB Threat Intelligence, and generate Rich terminal & JSON reports."
        ),
    )
    parser.add_argument(
        "-f",
        "--file",
        default="/var/log/auth.log",
        help="Path to the SSH authentication log file (default: /var/log/auth.log).",
    )
    parser.add_argument(
        "-t",
        "--threshold",
        type=int,
        default=5,
        help="Minimum failed attempts from a single IP to flag Brute Force (default: 5).",
    )
    parser.add_argument(
        "-s",
        "--spray",
        type=int,
        default=3,
        help=(
            "Minimum distinct usernames targeted by a single IP to flag "
            "Password Spraying (default: 3)."
        ),
    )
    parser.add_argument(
        "-o",
        "--output",
        default=None,
        help="Optional output file path to export the structured JSON report.",
    )
    parser.add_argument(
        "--no-intel",
        action="store_true",
        help="Disable AbuseIPDB Threat Intelligence lookups even if ABUSEIPDB_API_KEY is set.",
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"%(prog)s {__version__}",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    """Execute the SSH log analysis CLI pipeline.

    Args:
        argv: Optional list of CLI arguments (defaults to sys.argv[1:]).

    Returns:
        Process exit code (0 on success, 1 on error).
    """
    load_dotenv()
    parser = build_parser()
    args = parser.parse_args(argv)
    console = Console()

    try:
        detector = BruteForceDetector(
            brute_force_threshold=args.threshold,
            spray_threshold=args.spray,
        )
    except ValueError as exc:
        console.print(f"[bold red]Configuration error:[/bold red] {exc}")
        return 1

    try:
        events = parse_log_file(args.file)
        summary = detector.analyze(events)
    except (FileNotFoundError, IsADirectoryError, PermissionError) as exc:
        console.print(f"[bold red]Input error:[/bold red] {exc}")
        return 1

    if args.no_intel:
        intel_status_label = "[dim]Disabled (--no-intel)[/dim]"
    else:
        client = AbuseIPDBClient(load_env=False)
        if client.is_configured:
            intel_status_label = "[green]Enabled (AbuseIPDB API v2)[/green]"
        else:
            intel_status_label = (
                "[yellow]Fallback mode (ABUSEIPDB_API_KEY not set in .env)[/yellow]"
            )
        detector.enrich_alerts(summary, client)

    render_terminal_report(
        summary=summary,
        log_file=args.file,
        brute_force_threshold=args.threshold,
        spray_threshold=args.spray,
        intel_status_label=intel_status_label,
        console=console,
    )

    if args.output:
        try:
            written_path = export_json_report(
                summary=summary,
                output_path=args.output,
                log_file=args.file,
                brute_force_threshold=args.threshold,
                spray_threshold=args.spray,
            )
            console.print(
                f"[bold green]JSON report exported successfully:[/bold green] {written_path}"
            )
        except OSError as exc:
            console.print(f"[bold red]Failed to write JSON report:[/bold red] {exc}")
            return 1

    return 0


if __name__ == "__main__":
    sys.exit(main())
