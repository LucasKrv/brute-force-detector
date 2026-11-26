"""Unit tests for SSH log parsing, attack detection, Threat Intel, and reporting."""

from __future__ import annotations

import json
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest
import requests

from main import main
from src.detector import AttackType, BruteForceDetector, Severity
from src.parser import AuthEvent, parse_line, parse_log_file
from src.reporter import export_json_report
from src.threat_intel import AbuseIPDBClient, ThreatIntelResult


# ---------------------------------------------------------------------------
# Parser & Regex Tests
# ---------------------------------------------------------------------------


class TestLogParser:
    """Validate Regex extraction across SSH auth.log formats and edge cases."""

    def test_parse_valid_user_syslog(self) -> None:
        line = (
            "Nov 26 08:22:01 prod-web-01 sshd[18301]: "
            "Failed password for root from 185.220.101.42 port 44102 ssh2"
        )
        event = parse_line(line)

        assert event == AuthEvent(
            timestamp="Nov 26 08:22:01",
            username="root",
            ip="185.220.101.42",
            is_invalid_user=False,
            port=44102,
        )

    def test_parse_invalid_user_syslog(self) -> None:
        line = (
            "Nov 26 08:30:11 prod-web-01 sshd[18402]: "
            "Failed password for invalid user admin from 91.240.118.172 port 55210 ssh2"
        )
        event = parse_line(line)

        assert event == AuthEvent(
            timestamp="Nov 26 08:30:11",
            username="admin",
            ip="91.240.118.172",
            is_invalid_user=True,
            port=55210,
        )

    def test_parse_iso8601_timestamp_and_sshd_session_ipv6(self) -> None:
        line = (
            "2026-11-26T10:15:32.456789+00:00 edge-gw sshd-session[9012]: "
            "Failed password for invalid user deploy-ci from 2001:db8:85a3::8a2e:370:7334 port 51200 ssh2"
        )
        event = parse_line(line)

        assert event is not None
        assert event.timestamp == "2026-11-26T10:15:32.456789+00:00"
        assert event.username == "deploy-ci"
        assert event.ip == "2001:db8:85a3::8a2e:370:7334"
        assert event.is_invalid_user is True
        assert event.port == 51200

    @pytest.mark.parametrize(
        "line",
        [
            "Nov 26 08:05:44 prod-web-01 sshd[18105]: Accepted publickey for lucas from 10.0.0.15 port 51204 ssh2",
            "Nov 26 08:15:24 prod-web-01 sshd[18210]: Accepted password for deploy from 10.0.0.22 port 49812 ssh2",
            "Nov 26 08:30:10 prod-web-01 sshd[18402]: Invalid user admin from 91.240.118.172 port 55210",
            "Nov 26 08:01:12 prod-web-01 CRON[18012]: pam_unix(cron:session): session opened for user root",
            "Nov 26 08:22:01 prod-web-01 sshd[18301]: Failed password for root from 999.999.999.999 port 22 ssh2",
            "",
        ],
    )
    def test_parse_ignores_non_matching_or_invalid_lines(self, line: str) -> None:
        assert parse_line(line) is None

    def test_parse_log_file_missing_raises(self, tmp_path: Path) -> None:
        with pytest.raises(FileNotFoundError):
            list(parse_log_file(tmp_path / "does_not_exist.log"))

    def test_parse_sample_log_file(self) -> None:
        sample_path = Path(__file__).resolve().parent.parent / "samples" / "auth.log"
        events = list(parse_log_file(sample_path))
        # 1 (deploy typo) + 12 (brute force) + 4 (spray) + 10 (combined) + 2 (stray scan) = 29
        assert len(events) == 29


# ---------------------------------------------------------------------------
# Detection Engine Tests
# ---------------------------------------------------------------------------


class TestBruteForceDetector:
    """Validate Brute Force vs. Password Spraying classification and severities."""

    def test_detects_pure_brute_force(self) -> None:
        events = [
            AuthEvent(f"Nov 26 08:22:0{i}", "root", "185.220.101.42", False, 40000 + i)
            for i in range(6)
        ]
        detector = BruteForceDetector(brute_force_threshold=5, spray_threshold=3)
        summary = detector.analyze(events)

        assert summary.total_events == 6
        assert summary.unique_ips == 1
        assert summary.brute_force_count == 1
        assert summary.password_spraying_count == 0
        assert len(summary.alerts) == 1

        alert = summary.alerts[0]
        assert alert.ip == "185.220.101.42"
        assert alert.attack_types == [AttackType.BRUTE_FORCE]
        assert alert.total_attempts == 6
        assert alert.unique_users_count == 1
        assert alert.targeted_users == ["root"]
        assert alert.severity == Severity.MEDIUM

    def test_detects_pure_password_spraying(self) -> None:
        users = ["admin", "ubuntu", "deploy", "postgres"]
        events = [
            AuthEvent(f"Nov 26 08:30:0{i}", user, "91.240.118.172", user in ("admin", "postgres"))
            for i, user in enumerate(users)
        ]
        detector = BruteForceDetector(brute_force_threshold=5, spray_threshold=3)
        summary = detector.analyze(events)

        assert summary.brute_force_count == 0
        assert summary.password_spraying_count == 1
        assert len(summary.alerts) == 1

        alert = summary.alerts[0]
        assert alert.ip == "91.240.118.172"
        assert alert.attack_types == [AttackType.PASSWORD_SPRAYING]
        assert alert.total_attempts == 4
        assert alert.unique_users_count == 4
        assert alert.invalid_user_attempts == 2
        assert alert.severity == Severity.MEDIUM

    def test_detects_combined_brute_force_and_password_spraying(self) -> None:
        users = ["oracle", "jenkins", "git", "backup", "root"]
        events = [
            AuthEvent(f"Nov 26 08:40:{idx:02d}", user, "45.155.205.99", user != "root")
            for idx, user in enumerate(users * 2)
        ]
        detector = BruteForceDetector(brute_force_threshold=5, spray_threshold=3)
        summary = detector.analyze(events)

        assert summary.brute_force_count == 1
        assert summary.password_spraying_count == 1
        assert len(summary.alerts) == 1

        alert = summary.alerts[0]
        assert alert.attack_types == [AttackType.BRUTE_FORCE, AttackType.PASSWORD_SPRAYING]
        assert alert.severity == Severity.HIGH
        assert alert.total_attempts == 10
        assert alert.unique_users_count == 5

    def test_benign_traffic_below_thresholds_produces_no_alerts(self) -> None:
        events = [
            AuthEvent("Nov 26 08:15:19", "deploy", "10.0.0.22"),
            AuthEvent("Nov 26 08:15:25", "deploy", "10.0.0.22"),
            AuthEvent("Nov 26 08:45:11", "test", "103.145.12.88", True),
            AuthEvent("Nov 26 08:45:14", "admin", "103.145.12.88", True),
        ]
        detector = BruteForceDetector(brute_force_threshold=5, spray_threshold=3)
        summary = detector.analyze(events)

        assert summary.total_events == 4
        assert summary.unique_ips == 2
        assert summary.alerts == []

    def test_invalid_thresholds_raise_value_error(self) -> None:
        with pytest.raises(ValueError):
            BruteForceDetector(brute_force_threshold=0, spray_threshold=3)
        with pytest.raises(ValueError):
            BruteForceDetector(brute_force_threshold=5, spray_threshold=0)

    def test_enrich_alerts_escalates_severity_on_high_abuse_score(self) -> None:
        events = [
            AuthEvent(f"Nov 26 08:22:0{i}", "root", "185.220.101.42")
            for i in range(5)
        ]
        detector = BruteForceDetector(brute_force_threshold=5, spray_threshold=3)
        summary = detector.analyze(events)
        assert summary.alerts[0].severity == Severity.MEDIUM

        mock_client = MagicMock(spec=AbuseIPDBClient)
        mock_client.check_ip.return_value = ThreatIntelResult(
            ip="185.220.101.42",
            status="ok",
            abuse_confidence_score=95,
            country_code="DE",
            isp="Example Hosting GmbH",
            total_reports=420,
        )

        detector.enrich_alerts(summary, mock_client)
        assert summary.alerts[0].severity == Severity.CRITICAL
        assert summary.alerts[0].threat_intel is not None
        assert summary.alerts[0].threat_intel.abuse_confidence_score == 95


# ---------------------------------------------------------------------------
# Threat Intelligence Client Tests
# ---------------------------------------------------------------------------


class TestAbuseIPDBClient:
    """Validate AbuseIPDB API v2 integration, fallbacks, caching, and error paths."""

    def test_missing_api_key_falls_back_gracefully(self) -> None:
        client = AbuseIPDBClient(api_key="", load_env=False)
        assert client.is_configured is False

        result = client.check_ip("185.220.101.42")
        assert result.status == "skipped_no_api_key"
        assert result.abuse_confidence_score is None

    def test_private_ip_is_skipped_without_http_call(self) -> None:
        client = AbuseIPDBClient(api_key="dummy-key", load_env=False)
        with patch("src.threat_intel.requests.get") as mock_get:
            result = client.check_ip("192.168.1.10")

        assert result.status == "skipped_private_ip"
        mock_get.assert_not_called()

    def test_successful_lookup_and_cache(self) -> None:
        client = AbuseIPDBClient(api_key="dummy-key", load_env=False)
        mock_response = MagicMock()
        mock_response.status_code = 200
        mock_response.json.return_value = {
            "data": {
                "abuseConfidenceScore": 87,
                "countryCode": "NL",
                "isp": "Bulletproof VPS",
                "domain": "example.net",
                "usageType": "Data Center/Web Hosting/Transit",
                "totalReports": 152,
                "lastReportedAt": "2026-11-26T08:00:00+00:00",
                "isWhitelisted": False,
            }
        }

        with patch("src.threat_intel.requests.get", return_value=mock_response) as mock_get:
            first = client.check_ip("185.220.101.42")
            second = client.check_ip("185.220.101.42")

        assert mock_get.call_count == 1
        assert first is second
        assert first.status == "ok"
        assert first.abuse_confidence_score == 87
        assert first.country_code == "NL"
        assert first.total_reports == 152

    def test_handles_timeout_gracefully(self) -> None:
        client = AbuseIPDBClient(api_key="dummy-key", timeout=2.0, load_env=False)
        with patch("src.threat_intel.requests.get", side_effect=requests.Timeout):
            result = client.check_ip("185.220.101.42")

        assert result.status == "timeout"
        assert result.error_message is not None

    def test_handles_rate_limit_and_short_circuits_subsequent_calls(self) -> None:
        client = AbuseIPDBClient(api_key="dummy-key", load_env=False)
        mock_response = MagicMock()
        mock_response.status_code = 429
        mock_response.headers = {"Retry-After": "60"}

        with patch("src.threat_intel.requests.get", return_value=mock_response) as mock_get:
            first = client.check_ip("185.220.101.42")
            second = client.check_ip("91.240.118.172")

        assert first.status == "rate_limited"
        assert second.status == "rate_limited"
        assert mock_get.call_count == 1


# ---------------------------------------------------------------------------
# Reporter & CLI Integration Tests
# ---------------------------------------------------------------------------


class TestReporterAndCLI:
    """Validate JSON export and end-to-end CLI execution."""

    def test_export_json_report_structure(self, tmp_path: Path) -> None:
        sample_path = Path(__file__).resolve().parent.parent / "samples" / "auth.log"
        detector = BruteForceDetector(brute_force_threshold=5, spray_threshold=3)
        summary = detector.analyze(parse_log_file(sample_path))

        out_file = tmp_path / "report.json"
        written = export_json_report(
            summary=summary,
            output_path=out_file,
            log_file=str(sample_path),
            brute_force_threshold=5,
            spray_threshold=3,
        )

        data = json.loads(written.read_text(encoding="utf-8"))
        assert data["report_metadata"]["tool"] == "auth-bruteforce-detector"
        assert data["summary"]["total_failed_events"] == 29
        assert data["summary"]["total_alerts"] == 3
        assert data["summary"]["brute_force_alerts"] == 2
        assert data["summary"]["password_spraying_alerts"] == 2
        assert len(data["alerts"]) == 3

    def test_cli_end_to_end_with_sample_log(self, tmp_path: Path) -> None:
        sample_path = Path(__file__).resolve().parent.parent / "samples" / "auth.log"
        out_file = tmp_path / "cli_report.json"

        exit_code = main(
            ["-f", str(sample_path), "-t", "5", "-s", "3", "-o", str(out_file), "--no-intel"]
        )

        assert exit_code == 0
        assert out_file.exists()
        payload = json.loads(out_file.read_text(encoding="utf-8"))
        flagged_ips = {alert["ip"] for alert in payload["alerts"]}
        assert flagged_ips == {"185.220.101.42", "91.240.118.172", "45.155.205.99"}
