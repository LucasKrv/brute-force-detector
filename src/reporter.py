"""Terminal (Rich) and structured JSON reporting for SSH threat detections."""

from __future__ import annotations

import json
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from rich import box
from rich.console import Console
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

from src import __version__
from src.detector import DetectionAlert, DetectionSummary, Severity

SEVERITY_STYLES: dict[Severity, str] = {
    Severity.CRITICAL: "bold white on red",
    Severity.HIGH: "bold red",
    Severity.MEDIUM: "bold yellow",
    Severity.LOW: "bold cyan",
}


def _format_severity(severity: Severity) -> Text:
    """Format an alert severity badge with color-coded styling."""
    return Text(f" {severity.value} ", style=SEVERITY_STYLES[severity])


def _format_targeted_users(users: list[str], max_display: int = 4) -> str:
    """Summarize targeted usernames without overflowing terminal columns."""
    if len(users) <= max_display:
        return ", ".join(users)
    shown = ", ".join(users[:max_display])
    remaining = len(users) - max_display
    return f"{shown} (+{remaining} more)"


def _format_threat_intel(alert: DetectionAlert) -> Text:
    """Render AbuseIPDB threat intelligence status cleanly for terminal display."""
    intel = alert.threat_intel
    if intel is None:
        return Text("Disabled (--no-intel)", style="dim")

    if intel.status == "skipped_no_api_key":
        return Text("N/A (No API Key)", style="dim")
    if intel.status == "skipped_private_ip":
        return Text("Private / Internal IP", style="cyan")
    if intel.status == "rate_limited":
        return Text("Rate Limited (HTTP 429)", style="yellow")
    if intel.status == "timeout":
        return Text("Lookup Timeout", style="yellow")
    if intel.status != "ok":
        return Text("Lookup Error", style="red")

    score = intel.abuse_confidence_score if intel.abuse_confidence_score is not None else 0
    if score >= 80:
        score_style = "bold red"
    elif score >= 40:
        score_style = "yellow"
    else:
        score_style = "green"

    text = Text()
    text.append(f"{score}% confidence", style=score_style)

    details: list[str] = []
    if intel.country_code:
        details.append(intel.country_code)
    if intel.isp:
        isp_short = intel.isp if len(intel.isp) <= 24 else f"{intel.isp[:21]}..."
        details.append(isp_short)
    if intel.total_reports is not None:
        details.append(f"{intel.total_reports} reports")

    if details:
        text.append(f"\n{' | '.join(details)}", style="dim")
    return text


def render_terminal_report(
    summary: DetectionSummary,
    log_file: str,
    brute_force_threshold: int,
    spray_threshold: int,
    intel_status_label: str,
    console: Console | None = None,
) -> None:
    """Display an executive summary and alert table in the terminal using Rich.

    Args:
        summary: Completed DetectionSummary object.
        log_file: Path to the analyzed SSH authentication log.
        brute_force_threshold: Active Brute Force attempt threshold.
        spray_threshold: Active Password Spraying distinct-user threshold.
        intel_status_label: Human-readable status of Threat Intelligence enrichment.
        console: Optional Rich Console instance (useful for testing/redirection).
    """
    out = console or Console()

    header_lines = (
        f"[bold cyan]Log Source:[/bold cyan] {log_file}\n"
        f"[bold cyan]Failed Auth Events:[/bold cyan] {summary.total_events} "
        f"across [bold]{summary.unique_ips}[/bold] unique source IP(s)\n"
        f"[bold cyan]Detection Rules:[/bold cyan] "
        f"Brute Force >= {brute_force_threshold} attempts | "
        f"Password Spraying >= {spray_threshold} distinct users\n"
        f"[bold cyan]Threat Intel (AbuseIPDB):[/bold cyan] {intel_status_label}\n"
        f"[bold cyan]Triggered Alerts:[/bold cyan] {len(summary.alerts)} "
        f"(Brute Force: {summary.brute_force_count}, "
        f"Password Spraying: {summary.password_spraying_count})"
    )
    out.print(
        Panel(
            header_lines,
            title="[bold white]auth-bruteforce-detector — SecOps SSH Analysis[/bold white]",
            border_style="bright_blue",
            expand=False,
        )
    )

    if not summary.alerts:
        out.print(
            Panel(
                "[bold green]No Brute Force or Password Spraying activity exceeded the configured thresholds.[/bold green]",
                border_style="green",
                expand=False,
            )
        )
        return

    table = Table(
        title="Suspicious Source IPs & Detection Findings",
        box=box.ROUNDED,
        header_style="bold magenta",
        show_lines=True,
    )
    table.add_column("Severity", justify="center", no_wrap=True)
    table.add_column("Source IP", style="bold white", no_wrap=True)
    table.add_column("Attack Type & MITRE", style="white")
    table.add_column("Attempts", justify="right", no_wrap=True)
    table.add_column("Targeted Users", style="white")
    table.add_column("Threat Intel (AbuseIPDB)", style="white")
    table.add_column("Activity Window", style="dim")

    for alert in summary.alerts:
        attack_text = Text(alert.attack_label, style="bold")
        attack_text.append(
            f"\n{', '.join(t.split(' ')[0] for t in alert.mitre_techniques)}",
            style="dim",
        )

        attempts_str = f"{alert.total_attempts} total"
        if alert.invalid_user_attempts:
            attempts_str += f"\n({alert.invalid_user_attempts} invalid)"

        users_str = f"{alert.unique_users_count} user(s):\n{_format_targeted_users(alert.targeted_users)}"
        window_str = (
            alert.first_seen
            if alert.first_seen == alert.last_seen
            else f"{alert.first_seen}\n-> {alert.last_seen}"
        )

        table.add_row(
            _format_severity(alert.severity),
            alert.ip,
            attack_text,
            attempts_str,
            users_str,
            _format_threat_intel(alert),
            window_str,
        )

    out.print(table)

    high_risk_ips = [
        alert.ip
        for alert in summary.alerts
        if alert.severity in (Severity.HIGH, Severity.CRITICAL)
    ]
    recommendations: list[str] = []
    if high_risk_ips:
        recommendations.append(
            f"Immediate containment: review and block HIGH/CRITICAL source IP(s) at the perimeter firewall: [bold red]{', '.join(high_risk_ips)}[/bold red]."
        )
    recommendations.extend(
        [
            "Enforce SSH key-based authentication (`PasswordAuthentication no`) and disable direct root login (`PermitRootLogin no`).",
            "Deploy automated intrusion prevention (`fail2ban` or `crowdsec`) with progressive ban windows.",
        ]
    )
    numbered_recommendations = "\n".join(
        f"{idx}. {rec}" for idx, rec in enumerate(recommendations, start=1)
    )

    out.print(
        Panel(
            numbered_recommendations,
            title="[bold yellow]Blue Team Recommended Actions[/bold yellow]",
            border_style="yellow",
            expand=False,
        )
    )


def build_json_report(
    summary: DetectionSummary,
    log_file: str,
    brute_force_threshold: int,
    spray_threshold: int,
) -> dict[str, Any]:
    """Build a structured SIEM-ready JSON report dictionary from detection findings."""
    severity_counts = Counter(alert.severity.value for alert in summary.alerts)
    return {
        "report_metadata": {
            "tool": "auth-bruteforce-detector",
            "version": __version__,
            "generated_at_utc": datetime.now(timezone.utc).isoformat(),
            "source_file": str(log_file),
            "thresholds": {
                "brute_force_attempts": brute_force_threshold,
                "password_spraying_distinct_users": spray_threshold,
            },
        },
        "summary": {
            "total_failed_events": summary.total_events,
            "unique_source_ips": summary.unique_ips,
            "total_alerts": len(summary.alerts),
            "brute_force_alerts": summary.brute_force_count,
            "password_spraying_alerts": summary.password_spraying_count,
            "severity_breakdown": {
                Severity.CRITICAL.value: severity_counts.get(Severity.CRITICAL.value, 0),
                Severity.HIGH.value: severity_counts.get(Severity.HIGH.value, 0),
                Severity.MEDIUM.value: severity_counts.get(Severity.MEDIUM.value, 0),
                Severity.LOW.value: severity_counts.get(Severity.LOW.value, 0),
            },
        },
        "alerts": [alert.to_dict() for alert in summary.alerts],
    }


def export_json_report(
    summary: DetectionSummary,
    output_path: str | Path,
    log_file: str,
    brute_force_threshold: int,
    spray_threshold: int,
) -> Path:
    """Export the structured detection report to a JSON file on disk.

    Args:
        summary: Completed DetectionSummary object.
        output_path: Destination file path for the JSON output.
        log_file: Path to the analyzed SSH authentication log.
        brute_force_threshold: Active Brute Force threshold.
        spray_threshold: Active Password Spraying threshold.

    Returns:
        Resolved Path to the written JSON report file.
    """
    destination = Path(output_path)
    if destination.parent and not destination.parent.exists():
        destination.parent.mkdir(parents=True, exist_ok=True)

    payload = build_json_report(
        summary=summary,
        log_file=log_file,
        brute_force_threshold=brute_force_threshold,
        spray_threshold=spray_threshold,
    )
    destination.write_text(
        json.dumps(payload, indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )
    return destination
