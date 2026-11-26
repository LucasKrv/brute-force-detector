# auth-bruteforce-detector

[![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-blue.svg)](https://www.python.org/downloads/)
[![Security: Blue Team / SecOps](https://img.shields.io/badge/domain-Blue%20Team%20%2F%20SecOps-critical.svg)]()
[![MITRE ATT&CK: T1110](https://img.shields.io/badge/MITRE%20ATT%26CK-T1110-orange.svg)](https://attack.mitre.org/techniques/T1110/)
[![Tests: pytest](https://img.shields.io/badge/tests-pytest-brightgreen.svg)]()

A production-ready Blue Team / SecOps command-line tool built in Python to analyze OpenSSH authentication logs (`/var/log/auth.log`), distinguish **Brute Force** from **Password Spraying** attacks, enrich suspicious source IPs with **AbuseIPDB Threat Intelligence**, and generate both color-coded terminal dashboards and SIEM-ready JSON reports.

---

## Problem Statement

Internet-facing Linux servers running OpenSSH are constantly targeted by automated credential attacks. Traditional threshold-only checks (counting raw failures per IP) often miss **low-and-slow Password Spraying** attacks where an adversary tests one or two common passwords across many distinct accounts to stay below lockout thresholds.

`auth-bruteforce-detector` solves this by:

1. **Streaming log parsing** line by line (low memory footprint even on multi-gigabyte `/var/log/auth.log` files), supporting both classic syslog and ISO-8601/RFC 3339 timestamps, valid and invalid user failures, and IPv4/IPv6 addresses.
2. **Dual-vector detection** separating:
   - **Brute Force (`MITRE T1110.001`)**: High volume of failed password attempts from a single IP.
   - **Password Spraying (`MITRE T1110.003`)**: Single IP probing multiple distinct usernames even at low attempts per account.
3. **Threat Intelligence enrichment** via **AbuseIPDB API v2**, automatically escalating alert severity when an IP has a high abuse confidence score, while gracefully handling missing API keys, private/RFC 1918 IPs, timeouts, and HTTP `429` rate limits.
4. **Actionable reporting** with `rich` terminal tables, color-coded severities, recommended containment actions, and structured JSON export for SIEM/SOAR ingestion.

---

## Architecture

```mermaid
flowchart LR
    A["/var/log/auth.log"] --> B["src/parser.py<br/>Streaming Regex Parser"]
    B -->|"AuthEvent stream"| C["src/detector.py<br/>Brute Force & Spray Engine"]
    C -->|"Flagged IPs"| D["src/threat_intel.py<br/>AbuseIPDB API v2 Client"]
    E[".env<br/>ABUSEIPDB_API_KEY"] -.->|"python-dotenv"| D
    D -->|"Confidence Score, ISP, Country<br/>(or graceful fallback)"| C
    C -->|"Enriched DetectionSummary"| F["src/reporter.py<br/>Rich CLI + JSON Exporter"]
    F --> G["Color-Coded Terminal Table"]
    F --> H["SIEM-Ready JSON Report"]
```

---

## Project Structure

```text
auth-bruteforce-detector/
├── main.py                  # CLI entry point (argparse)
├── src/
│   ├── __init__.py
│   ├── parser.py            # Streaming SSH log reader & Regex extractor
│   ├── detector.py          # Brute Force & Password Spraying detection engine
│   ├── threat_intel.py      # AbuseIPDB API v2 client with caching & graceful fallback
│   └── reporter.py          # Rich terminal dashboard & JSON report generator
├── samples/
│   └── auth.log             # Realistic sample log (normal traffic + Brute Force + Spraying)
├── tests/
│   └── test_detector.py     # Pytest unit & integration test suite
├── requirements.txt
├── .env.example
├── .gitignore
└── README.md
```

---

## Installation

### 1. Clone the repository

```bash
git clone https://github.com/LucasKrv/brute-force-detector.git
cd brute-force-detector
```

### 2. Create a virtual environment and install dependencies

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

### 3. Configure Threat Intelligence (Optional)

Copy `.env.example` to `.env` and add your free [AbuseIPDB API v2](https://www.abuseipdb.com/account/api) key:

```bash
cp .env.example .env
```

```env
ABUSEIPDB_API_KEY=your_abuseipdb_api_key_here
```

> **Note:** Never commit `.env` to version control (it is excluded by `.gitignore`). If `ABUSEIPDB_API_KEY` is omitted or empty, the tool continues working smoothly in offline fallback mode.

---

## Usage

### CLI Arguments

| Flag | Long Flag | Default | Description |
| :--- | :--- | :--- | :--- |
| `-f` | `--file` | `/var/log/auth.log` | Path to the SSH authentication log file |
| `-t` | `--threshold` | `5` | Minimum failed attempts from one IP to trigger **Brute Force** |
| `-s` | `--spray` | `3` | Minimum distinct usernames from one IP to trigger **Password Spraying** |
| `-o` | `--output` | `None` | Optional file path to export the structured JSON report |
| — | `--no-intel` | `False` | Skip AbuseIPDB queries even if an API key is configured |

### Example Commands

Analyze the included realistic sample log and export a JSON report:

```bash
python main.py -f samples/auth.log -o report_sample.json
```

Analyze a live Linux server log with stricter thresholds:

```bash
sudo python main.py -f /var/log/auth.log -t 10 -s 4 -o /tmp/ssh_audit.json
```

Run fully offline without making external API calls:

```bash
python main.py -f samples/auth.log --no-intel
```

---

## Sample Terminal Output

Output generated by running `python main.py -f samples/auth.log -o report_sample.json`:

```text
╭────────────────── auth-bruteforce-detector — SecOps SSH Analysis ──────────────────╮
│ Log Source: samples/auth.log                                                       │
│ Failed Auth Events: 29 across 5 unique source IP(s)                                │
│ Detection Rules: Brute Force >= 5 attempts | Password Spraying >= 3 distinct users │
│ Threat Intel (AbuseIPDB): Fallback mode (ABUSEIPDB_API_KEY not set in .env)        │
│ Triggered Alerts: 3 (Brute Force: 2, Password Spraying: 2)                         │
╰────────────────────────────────────────────────────────────────────────────────────╯
                                       Suspicious Source IPs & Detection Findings
╭──────────┬────────────────┬──────────────────┬─────────────┬──────────────────┬──────────────────┬───────────────────╮
│          │                │ Attack Type &    │             │                  │ Threat Intel     │                   │
│ Severity │ Source IP      │ MITRE            │    Attempts │ Targeted Users   │ (AbuseIPDB)      │ Activity Window   │
├──────────┼────────────────┼──────────────────┼─────────────┼──────────────────┼──────────────────┼───────────────────┤
│   HIGH   │ 185.220.101.42 │ Brute Force      │    12 total │ 1 user(s):       │ N/A (No API Key) │ Nov 26 08:22:01   │
│          │                │ T1110.001        │             │ root             │                  │ -> Nov 26         │
│          │                │                  │             │                  │                  │ 08:22:23          │
├──────────┼────────────────┼──────────────────┼─────────────┼──────────────────┼──────────────────┼───────────────────┤
│   HIGH   │ 45.155.205.99  │ Brute Force +    │    10 total │ 5 user(s):       │ N/A (No API Key) │ Nov 26 08:40:04   │
│          │                │ Password         │ (8 invalid) │ backup, git,     │                  │ -> Nov 26         │
│          │                │ Spraying         │             │ jenkins, oracle  │                  │ 08:40:27          │
│          │                │ T1110.001,       │             │ (+1 more)        │                  │                   │
│          │                │ T1110.003        │             │                  │                  │                   │
├──────────┼────────────────┼──────────────────┼─────────────┼──────────────────┼──────────────────┼───────────────────┤
│  MEDIUM  │ 91.240.118.172 │ Password         │     4 total │ 4 user(s):       │ N/A (No API Key) │ Nov 26 08:30:11   │
│          │                │ Spraying         │ (2 invalid) │ admin, deploy,   │                  │ -> Nov 26         │
│          │                │ T1110.003        │             │ postgres, ubuntu │                  │ 08:34:50          │
╰──────────┴────────────────┴──────────────────┴─────────────┴──────────────────┴──────────────────┴───────────────────╯
╭─────────────────────────────────────────── Blue Team Recommended Actions ────────────────────────────────────────────╮
│ 1. Immediate containment: review and block HIGH/CRITICAL source IP(s) at the perimeter firewall: 185.220.101.42,     │
│ 45.155.205.99.                                                                                                       │
│ 2. Enforce SSH key-based authentication (`PasswordAuthentication no`) and disable direct root login                  │
│ (`PermitRootLogin no`).                                                                                              │
│ 3. Deploy automated intrusion prevention (`fail2ban` or `crowdsec`) with progressive ban windows.                    │
╰──────────────────────────────────────────────────────────────────────────────────────────────────────────────────────╯
JSON report exported successfully: report_sample.json
```

### Sample JSON Output (`-o report_sample.json`)

```json
{
  "report_metadata": {
    "tool": "auth-bruteforce-detector",
    "version": "1.0.0",
    "generated_at_utc": "2026-11-26T16:40:00+00:00",
    "source_file": "samples/auth.log",
    "thresholds": {
      "brute_force_attempts": 5,
      "password_spraying_distinct_users": 3
    }
  },
  "summary": {
    "total_failed_events": 29,
    "unique_source_ips": 5,
    "total_alerts": 3,
    "brute_force_alerts": 2,
    "password_spraying_alerts": 2,
    "severity_breakdown": {
      "CRITICAL": 0,
      "HIGH": 2,
      "MEDIUM": 1,
      "LOW": 0
    }
  },
  "alerts": [
    {
      "ip": "185.220.101.42",
      "severity": "HIGH",
      "attack_types": ["Brute Force"],
      "mitre_attack": ["T1110.001 (Password Guessing)"],
      "total_attempts": 12,
      "unique_users_count": 1,
      "targeted_users": ["root"],
      "invalid_user_attempts": 0,
      "first_seen": "Nov 26 08:22:01",
      "last_seen": "Nov 26 08:22:23",
      "threat_intel": {
        "ip": "185.220.101.42",
        "status": "skipped_no_api_key"
      }
    }
  ]
}
```

---

## Running Tests

Execute the full `pytest` unit and integration test suite:

```bash
pytest -v
```

Tests verify:
- Regex extraction for valid users, invalid users, syslog & ISO-8601 timestamps, `sshd`/`sshd-session`, and IPv4/IPv6.
- Separation of pure **Brute Force**, pure **Password Spraying**, and combined attacks.
- Severity calculation and Threat Intelligence escalation.
- AbuseIPDB API v2 client caching, private IP skipping, missing key fallback, timeouts, and HTTP `429` rate-limit handling.
- End-to-end CLI execution and JSON report schema validation.
