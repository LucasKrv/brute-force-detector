"""Efficient streaming parser for OpenSSH authentication logs (/var/log/auth.log)."""

from __future__ import annotations

import ipaddress
import re
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path

# Supports both traditional syslog timestamps (e.g., "Nov 26 10:15:32")
# and RFC 3339 / ISO-8601 timestamps (e.g., "2026-11-26T10:15:32.123456+00:00").
FAILED_PASSWORD_PATTERN: re.Pattern[str] = re.compile(
    r"^(?P<timestamp>"
    r"(?:[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})"
    r"|(?:\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2}))"
    r")\s+"
    r"\S+\s+"  # hostname
    r"sshd(?:-[\w-]+)?\[\d+\]:\s+"  # sshd or sshd-session process
    r"Failed password for\s+"
    r"(?:(?P<invalid>invalid user)\s+)?"
    r"(?P<username>\S+)\s+"
    r"from\s+(?P<ip>[0-9a-fA-F:.]+)"
    r"(?:\s+port\s+(?P<port>\d+))?"
)


@dataclass(frozen=True, slots=True)
class AuthEvent:
    """Represents a single failed SSH password authentication attempt."""

    timestamp: str
    username: str
    ip: str
    is_invalid_user: bool = False
    port: int | None = None


def parse_line(line: str) -> AuthEvent | None:
    """Parse a single auth.log line and extract a failed SSH password event.

    Args:
        line: Raw line from an SSH authentication log.

    Returns:
        An AuthEvent if the line represents a failed SSH password attempt with a
        valid IPv4/IPv6 address; otherwise None.
    """
    match = FAILED_PASSWORD_PATTERN.search(line)
    if not match:
        return None

    raw_ip = match.group("ip")
    try:
        normalized_ip = str(ipaddress.ip_address(raw_ip))
    except ValueError:
        return None

    raw_port = match.group("port")
    return AuthEvent(
        timestamp=match.group("timestamp"),
        username=match.group("username"),
        ip=normalized_ip,
        is_invalid_user=bool(match.group("invalid")),
        port=int(raw_port) if raw_port is not None else None,
    )


def parse_log_file(file_path: str | Path) -> Iterator[AuthEvent]:
    """Stream and parse failed SSH login events from a log file line by line.

    Uses lazy line iteration so large production log files can be analyzed with
    minimal memory overhead.

    Args:
        file_path: Path to the SSH authentication log file.

    Yields:
        AuthEvent objects for each matched failed password log entry.

    Raises:
        FileNotFoundError: If the target log file does not exist.
        IsADirectoryError: If the target path points to a directory.
        PermissionError: If the current user lacks read permissions.
    """
    path = Path(file_path)
    if not path.exists():
        raise FileNotFoundError(f"Log file not found: {path}")
    if path.is_dir():
        raise IsADirectoryError(f"Expected a log file, got a directory: {path}")

    with path.open("r", encoding="utf-8", errors="replace") as handle:
        for line in handle:
            if "Failed password for" not in line:
                continue
            event = parse_line(line)
            if event is not None:
                yield event
