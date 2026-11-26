"""Threat Intelligence enrichment client for AbuseIPDB API v2."""

from __future__ import annotations

import ipaddress
import os
from dataclasses import asdict, dataclass
from typing import Any

import requests
from dotenv import load_dotenv


@dataclass(slots=True)
class ThreatIntelResult:
    """Structured AbuseIPDB reputation lookup result for a single IP address."""

    ip: str
    status: str
    abuse_confidence_score: int | None = None
    country_code: str | None = None
    isp: str | None = None
    domain: str | None = None
    usage_type: str | None = None
    total_reports: int | None = None
    last_reported_at: str | None = None
    is_whitelisted: bool | None = None
    error_message: str | None = None

    def to_dict(self) -> dict[str, Any]:
        """Serialize the threat intelligence result to a JSON-compatible dict."""
        return asdict(self)


def is_public_ip(ip: str) -> bool:
    """Return True if the given IP address is globally routable on the internet."""
    try:
        return ipaddress.ip_address(ip).is_global
    except ValueError:
        return False


class AbuseIPDBClient:
    """Client for enriching suspicious IPs via the AbuseIPDB v2 check endpoint.

    Handles missing API keys, private/non-routable IPs, request timeouts,
    HTTP 429 rate limits, and in-memory per-run caching gracefully.
    """

    API_URL = "https://api.abuseipdb.com/api/v2/check"

    def __init__(
        self,
        api_key: str | None = None,
        timeout: float = 5.0,
        max_age_days: int = 90,
        load_env: bool = True,
    ) -> None:
        """Initialize the AbuseIPDB client.

        Args:
            api_key: Optional explicit API key. If omitted, reads ABUSEIPDB_API_KEY
                from the environment (loading .env first when load_env=True).
            timeout: HTTP request timeout in seconds.
            max_age_days: Lookback window in days for AbuseIPDB reports (1-365).
            load_env: Whether to call python-dotenv's load_dotenv() on startup.
        """
        if load_env and api_key is None:
            load_dotenv()

        resolved_key = api_key if api_key is not None else os.getenv("ABUSEIPDB_API_KEY", "")
        self._api_key = resolved_key.strip()
        self.timeout = timeout
        self.max_age_days = max_age_days
        self._cache: dict[str, ThreatIntelResult] = {}
        self._rate_limited = False

    @property
    def is_configured(self) -> bool:
        """Return True if a non-empty AbuseIPDB API key is available."""
        return bool(self._api_key)

    def check_ip(self, ip: str) -> ThreatIntelResult:
        """Query AbuseIPDB reputation data for a given IP address.

        Args:
            ip: IPv4 or IPv6 address to enrich.

        Returns:
            A ThreatIntelResult capturing reputation data or a graceful fallback status.
        """
        if ip in self._cache:
            return self._cache[ip]

        if not is_public_ip(ip):
            result = ThreatIntelResult(
                ip=ip,
                status="skipped_private_ip",
                error_message="Non-routable or private IP address skipped.",
            )
            self._cache[ip] = result
            return result

        if not self.is_configured:
            result = ThreatIntelResult(
                ip=ip,
                status="skipped_no_api_key",
                error_message="ABUSEIPDB_API_KEY not configured.",
            )
            self._cache[ip] = result
            return result

        if self._rate_limited:
            result = ThreatIntelResult(
                ip=ip,
                status="rate_limited",
                error_message="AbuseIPDB rate limit reached earlier in this run.",
            )
            self._cache[ip] = result
            return result

        headers = {
            "Key": self._api_key,
            "Accept": "application/json",
        }
        params = {
            "ipAddress": ip,
            "maxAgeInDays": str(self.max_age_days),
        }

        try:
            response = requests.get(
                self.API_URL,
                headers=headers,
                params=params,
                timeout=self.timeout,
            )
        except requests.Timeout:
            result = ThreatIntelResult(
                ip=ip,
                status="timeout",
                error_message=f"Request timed out after {self.timeout:.1f}s.",
            )
            self._cache[ip] = result
            return result
        except requests.RequestException as exc:
            result = ThreatIntelResult(
                ip=ip,
                status="error",
                error_message=f"Network error contacting AbuseIPDB: {exc}",
            )
            self._cache[ip] = result
            return result

        if response.status_code == 429:
            self._rate_limited = True
            retry_after = response.headers.get("Retry-After")
            detail = (
                f"Rate limit exceeded (Retry-After: {retry_after}s)."
                if retry_after
                else "Rate limit exceeded (HTTP 429)."
            )
            result = ThreatIntelResult(ip=ip, status="rate_limited", error_message=detail)
            self._cache[ip] = result
            return result

        if response.status_code in (401, 403):
            result = ThreatIntelResult(
                ip=ip,
                status="error",
                error_message=f"Authentication failed (HTTP {response.status_code}). Check ABUSEIPDB_API_KEY.",
            )
            self._cache[ip] = result
            return result

        if response.status_code != 200:
            result = ThreatIntelResult(
                ip=ip,
                status="error",
                error_message=f"Unexpected HTTP {response.status_code} from AbuseIPDB.",
            )
            self._cache[ip] = result
            return result

        try:
            payload = response.json()
            data = payload.get("data", {})
        except ValueError:
            result = ThreatIntelResult(
                ip=ip,
                status="error",
                error_message="Malformed JSON response from AbuseIPDB.",
            )
            self._cache[ip] = result
            return result

        result = ThreatIntelResult(
            ip=ip,
            status="ok",
            abuse_confidence_score=data.get("abuseConfidenceScore"),
            country_code=data.get("countryCode"),
            isp=data.get("isp"),
            domain=data.get("domain"),
            usage_type=data.get("usageType"),
            total_reports=data.get("totalReports"),
            last_reported_at=data.get("lastReportedAt"),
            is_whitelisted=data.get("isWhitelisted"),
        )
        self._cache[ip] = result
        return result
