"""Detection engine for SSH Brute Force and Password Spraying attacks."""

from __future__ import annotations

from collections import Counter, defaultdict
from collections.abc import Iterable
from dataclasses import dataclass, field
from enum import Enum
from typing import Any

from src.parser import AuthEvent
from src.threat_intel import AbuseIPDBClient, ThreatIntelResult


class AttackType(str, Enum):
    """Supported SSH authentication attack classifications."""

    BRUTE_FORCE = "Brute Force"
    PASSWORD_SPRAYING = "Password Spraying"


class Severity(str, Enum):
    """Alert severity levels ordered from lowest to highest priority."""

    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"


SEVERITY_RANK: dict[Severity, int] = {
    Severity.LOW: 1,
    Severity.MEDIUM: 2,
    Severity.HIGH: 3,
    Severity.CRITICAL: 4,
}

MITRE_ATTACK_MAP: dict[AttackType, str] = {
    AttackType.BRUTE_FORCE: "T1110.001 (Password Guessing)",
    AttackType.PASSWORD_SPRAYING: "T1110.003 (Password Spraying)",
}


@dataclass(slots=True)
class DetectionAlert:
    """Actionable security finding for a suspicious source IP address."""

    ip: str
    attack_types: list[AttackType]
    mitre_techniques: list[str]
    severity: Severity
    total_attempts: int
    unique_users_count: int
    targeted_users: list[str]
    invalid_user_attempts: int
    first_seen: str
    last_seen: str
    threat_intel: ThreatIntelResult | None = None

    @property
    def attack_label(self) -> str:
        """Human-readable combined attack classification label."""
        return " + ".join(attack.value for attack in self.attack_types)

    def to_dict(self) -> dict[str, Any]:
        """Serialize alert details into a JSON-compatible dictionary."""
        return {
            "ip": self.ip,
            "severity": self.severity.value,
            "attack_types": [attack.value for attack in self.attack_types],
            "mitre_attack": self.mitre_techniques,
            "total_attempts": self.total_attempts,
            "unique_users_count": self.unique_users_count,
            "targeted_users": self.targeted_users,
            "invalid_user_attempts": self.invalid_user_attempts,
            "first_seen": self.first_seen,
            "last_seen": self.last_seen,
            "threat_intel": self.threat_intel.to_dict() if self.threat_intel else None,
        }


@dataclass(slots=True)
class DetectionSummary:
    """Aggregated telemetry and findings produced by a detection run."""

    total_events: int
    unique_ips: int
    alerts: list[DetectionAlert] = field(default_factory=list)
    brute_force_count: int = 0
    password_spraying_count: int = 0


@dataclass(slots=True)
class _IPActivity:
    """Internal per-IP accumulator used during single-pass log analysis."""

    total_attempts: int = 0
    invalid_user_attempts: int = 0
    user_counts: Counter[str] = field(default_factory=Counter)
    first_seen: str = ""
    last_seen: str = ""

    def record(self, event: AuthEvent) -> None:
        self.total_attempts += 1
        if event.is_invalid_user:
            self.invalid_user_attempts += 1
        self.user_counts[event.username] += 1
        if not self.first_seen:
            self.first_seen = event.timestamp
        self.last_seen = event.timestamp


class BruteForceDetector:
    """Separately detects Brute Force and Password Spraying patterns per source IP.

    - **Brute Force** (MITRE T1110.001): High volume of failed authentication
      attempts originating from a single IP (`total_attempts >= brute_force_threshold`).
    - **Password Spraying** (MITRE T1110.003): A single IP probing multiple
      distinct usernames (`unique_users >= spray_threshold`), even at low volume
      per account.
    """

    def __init__(
        self,
        brute_force_threshold: int = 5,
        spray_threshold: int = 3,
    ) -> None:
        """Initialize the detector with configurable alert thresholds.

        Args:
            brute_force_threshold: Minimum failed attempts from one IP to trigger
                a Brute Force alert.
            spray_threshold: Minimum distinct usernames targeted by one IP to
                trigger a Password Spraying alert.

        Raises:
            ValueError: If either threshold is less than 1.
        """
        if brute_force_threshold < 1:
            raise ValueError("brute_force_threshold must be at least 1.")
        if spray_threshold < 1:
            raise ValueError("spray_threshold must be at least 1.")

        self.brute_force_threshold = brute_force_threshold
        self.spray_threshold = spray_threshold

    def _calculate_severity(
        self,
        attack_types: list[AttackType],
        total_attempts: int,
        unique_users_count: int,
    ) -> Severity:
        """Derive baseline severity from attack volume and multi-vector behavior."""
        is_combined = len(attack_types) > 1
        if (
            total_attempts >= self.brute_force_threshold * 4
            or (
                is_combined
                and (
                    total_attempts >= self.brute_force_threshold * 3
                    or unique_users_count >= self.spray_threshold * 3
                )
            )
        ):
            return Severity.CRITICAL

        if (
            is_combined
            or total_attempts >= self.brute_force_threshold * 2
            or unique_users_count >= self.spray_threshold * 2
        ):
            return Severity.HIGH

        return Severity.MEDIUM

    @staticmethod
    def _sort_alerts(alerts: list[DetectionAlert]) -> None:
        """Sort alerts in-place by severity (desc), total attempts (desc), IP (asc)."""
        alerts.sort(
            key=lambda alert: (
                -SEVERITY_RANK[alert.severity],
                -alert.total_attempts,
                alert.ip,
            )
        )

    def analyze(self, events: Iterable[AuthEvent]) -> DetectionSummary:
        """Analyze a stream of failed SSH authentication events.

        Args:
            events: Iterable or generator of parsed AuthEvent instances.

        Returns:
            A DetectionSummary containing telemetry counters and prioritized alerts.
        """
        activity_by_ip: dict[str, _IPActivity] = defaultdict(_IPActivity)
        total_events = 0

        for event in events:
            total_events += 1
            activity_by_ip[event.ip].record(event)

        alerts: list[DetectionAlert] = []
        brute_force_count = 0
        password_spraying_count = 0

        for ip, stats in activity_by_ip.items():
            attack_types: list[AttackType] = []
            unique_users_count = len(stats.user_counts)

            if stats.total_attempts >= self.brute_force_threshold:
                attack_types.append(AttackType.BRUTE_FORCE)
                brute_force_count += 1

            if unique_users_count >= self.spray_threshold:
                attack_types.append(AttackType.PASSWORD_SPRAYING)
                password_spraying_count += 1

            if not attack_types:
                continue

            # Order targeted usernames by hit frequency descending, then alphabetically.
            targeted_users = [
                user
                for user, _ in sorted(
                    stats.user_counts.items(),
                    key=lambda item: (-item[1], item[0]),
                )
            ]
            severity = self._calculate_severity(
                attack_types=attack_types,
                total_attempts=stats.total_attempts,
                unique_users_count=unique_users_count,
            )
            mitre_techniques = [MITRE_ATTACK_MAP[attack] for attack in attack_types]

            alerts.append(
                DetectionAlert(
                    ip=ip,
                    attack_types=attack_types,
                    mitre_techniques=mitre_techniques,
                    severity=severity,
                    total_attempts=stats.total_attempts,
                    unique_users_count=unique_users_count,
                    targeted_users=targeted_users,
                    invalid_user_attempts=stats.invalid_user_attempts,
                    first_seen=stats.first_seen,
                    last_seen=stats.last_seen,
                )
            )

        self._sort_alerts(alerts)

        return DetectionSummary(
            total_events=total_events,
            unique_ips=len(activity_by_ip),
            alerts=alerts,
            brute_force_count=brute_force_count,
            password_spraying_count=password_spraying_count,
        )

    def enrich_alerts(
        self,
        summary: DetectionSummary,
        client: AbuseIPDBClient,
    ) -> DetectionSummary:
        """Enrich flagged alerts with AbuseIPDB reputation data and adjust severity.

        High-confidence malicious IPs (>= 80% AbuseIPDB score) are escalated to
        CRITICAL; moderately malicious IPs (>= 50%) are escalated to at least HIGH.

        Args:
            summary: DetectionSummary returned by analyze().
            client: Configured (or fallback) AbuseIPDBClient instance.

        Returns:
            The enriched and re-sorted DetectionSummary.
        """
        for alert in summary.alerts:
            intel = client.check_ip(alert.ip)
            alert.threat_intel = intel

            score = intel.abuse_confidence_score
            if intel.status == "ok" and score is not None:
                if score >= 80:
                    alert.severity = Severity.CRITICAL
                elif score >= 50 and SEVERITY_RANK[alert.severity] < SEVERITY_RANK[Severity.HIGH]:
                    alert.severity = Severity.HIGH

        self._sort_alerts(summary.alerts)
        return summary
