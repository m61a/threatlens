"""
log_parser.py — Parses real log files and generates realistic mock data.
Supports: Windows Event Logs (CSV export), Syslog, Apache/Nginx access logs,
          and a generic JSON format.
"""

from __future__ import annotations

import re
import csv
import json
import time
import random
from datetime import datetime, timedelta
from pathlib import Path
from typing import Iterator

from .ueba_engine import LogEvent, EventType


# ──────────────────────────────────────────────────────────────────────────────
# Parsers
# ──────────────────────────────────────────────────────────────────────────────

def parse_csv(path: str) -> Iterator[LogEvent]:
    """Parse a CSV log file with columns: timestamp, user, event_type, ip, resource, bytes."""
    with open(path, newline="", encoding="utf-8") as f:
        reader = csv.DictReader(f)
        for row in reader:
            try:
                ts = float(row.get("timestamp", 0)) or \
                     datetime.strptime(row["timestamp"], "%Y-%m-%d %H:%M:%S").timestamp()
                yield LogEvent(
                    timestamp        = ts,
                    user             = row.get("user", "unknown"),
                    event_type       = EventType(row.get("event_type", "login")),
                    source_ip        = row.get("source_ip", ""),
                    country          = row.get("country", ""),
                    resource         = row.get("resource", ""),
                    bytes_transferred= int(row.get("bytes", 0) or 0),
                    success          = row.get("success", "true").lower() == "true",
                    department       = row.get("department", ""),
                    raw              = str(row),
                )
            except Exception:
                continue


def parse_json_log(path: str) -> Iterator[LogEvent]:
    """Parse a JSON-lines log file."""
    with open(path, encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            try:
                row = json.loads(line)
                yield LogEvent(
                    timestamp         = row.get("timestamp", time.time()),
                    user              = row.get("user", "unknown"),
                    event_type        = EventType(row.get("event_type", "login")),
                    source_ip         = row.get("source_ip", ""),
                    country           = row.get("country", ""),
                    resource          = row.get("resource", ""),
                    bytes_transferred = int(row.get("bytes", 0)),
                    success           = row.get("success", True),
                    department        = row.get("department", ""),
                    raw               = line,
                )
            except Exception:
                continue


# ──────────────────────────────────────────────────────────────────────────────
# Realistic mock generator
# ──────────────────────────────────────────────────────────────────────────────

USERS = [
    {"name": "alice.johnson",   "dept": "Finance",   "country": "SA", "typical_hours": range(8, 18)},
    {"name": "bob.smith",       "dept": "IT",         "country": "SA", "typical_hours": range(9, 19)},
    {"name": "carol.white",     "dept": "HR",         "country": "SA", "typical_hours": range(8, 17)},
    {"name": "david.lee",       "dept": "Engineering","country": "SA", "typical_hours": range(10, 20)},
    {"name": "emma.brown",      "dept": "Finance",   "country": "SA", "typical_hours": range(8, 18)},
    {"name": "frank.miller",    "dept": "IT",         "country": "SA", "typical_hours": range(7, 17)},
]

RESOURCES = {
    "Finance":    ["/finance/reports/", "/finance/payroll/", "/shared/docs/"],
    "IT":         ["/systems/logs/", "/admin/configs/", "/shared/tools/"],
    "HR":         ["/hr/employees/", "/hr/payroll/", "/shared/policies/"],
    "Engineering":["/repos/code/", "/shared/specs/", "/builds/artifacts/"],
}

SENSITIVE = ["/hr/salaries.xlsx", "/finance/confidential/", "/exec/board_meeting/",
             "/payroll/q4_bonuses.xlsx", "/confidential/merger_docs/"]

IPS_SA  = ["10.0.1.", "10.0.2.", "192.168.1."]
IPS_BAD = ["185.220.101.", "91.108.4.", "45.142.212."]


def generate_mock_events(
    days:           int = 7,
    events_per_day: int = 200,
    inject_threats: bool = True,
    callback=None,
    stop_event=None,
    realtime: bool = False,
    speed: float = 0.1,
) -> Iterator[LogEvent]:
    """
    Generate realistic log events with injected threat scenarios.
    If realtime=True, yields events with sleep between them (for live demo).
    """
    rng   = random.Random(42)
    start = time.time() - days * 86400

    all_events = []

    for day_offset in range(days):
        day_start = start + day_offset * 86400

        for _ in range(events_per_day):
            user_info = rng.choice(USERS)
            user      = user_info["name"]
            dept      = user_info["dept"]
            country   = user_info["country"]
            hour      = rng.choice(list(user_info["typical_hours"]))
            ts        = day_start + hour * 3600 + rng.randint(0, 3599)
            ip        = rng.choice(IPS_SA) + str(rng.randint(1, 254))
            resources = RESOURCES.get(dept, ["/shared/"])
            resource  = rng.choice(resources) + f"file_{rng.randint(1,100)}.pdf"

            # Normal login
            all_events.append(LogEvent(
                timestamp   = ts,
                user        = user,
                event_type  = EventType.LOGIN,
                source_ip   = ip,
                country     = country,
                resource    = resource,
                success     = True,
                department  = dept,
            ))

            # Normal file access
            if rng.random() > 0.3:
                all_events.append(LogEvent(
                    timestamp         = ts + rng.randint(60, 3600),
                    user              = user,
                    event_type        = EventType.FILE_ACCESS,
                    source_ip         = ip,
                    resource          = resource,
                    bytes_transferred = rng.randint(1_000, 5_000_000),
                    success           = True,
                    department        = dept,
                ))

    # ── Inject threat scenarios ──────────────────────────────────────────────
    if inject_threats:
        threat_day = start + (days - 1) * 86400  # last day

        # Scenario 1: Brute force attack on bob.smith
        for i in range(8):
            all_events.append(LogEvent(
                timestamp   = threat_day + 14 * 3600 + i * 45,
                user        = "bob.smith",
                event_type  = EventType.LOGIN_FAILED,
                source_ip   = IPS_BAD[0] + "55",
                country     = "RU",
                success     = False,
                department  = "IT",
            ))

        # Scenario 2: Impossible travel — alice.johnson
        all_events.append(LogEvent(
            timestamp   = threat_day + 9 * 3600,
            user        = "alice.johnson",
            event_type  = EventType.LOGIN,
            source_ip   = IPS_SA[0] + "10",
            country     = "SA",
            success     = True,
            department  = "Finance",
        ))
        all_events.append(LogEvent(
            timestamp   = threat_day + 10 * 3600,  # 1 hour later, different country
            user        = "alice.johnson",
            event_type  = EventType.LOGIN,
            source_ip   = IPS_BAD[1] + "22",
            country     = "CN",
            success     = True,
            department  = "Finance",
        ))

        # Scenario 3: Mass download — david.lee
        for i in range(6):
            all_events.append(LogEvent(
                timestamp         = threat_day + 22 * 3600 + i * 300,
                user              = "david.lee",
                event_type        = EventType.FILE_DOWNLOAD,
                source_ip         = IPS_SA[2] + "88",
                resource          = f"/repos/code/project_alpha_{i}.zip",
                bytes_transferred = 80_000_000,   # 80MB each
                success           = True,
                department        = "Engineering",
            ))

        # Scenario 4: After-hours sensitive access — carol.white
        all_events.append(LogEvent(
            timestamp   = threat_day + 2 * 3600,   # 2 AM
            user        = "carol.white",
            event_type  = EventType.LOGIN,
            source_ip   = IPS_SA[0] + "45",
            country     = "SA",
            success     = True,
            department  = "HR",
        ))
        all_events.append(LogEvent(
            timestamp   = threat_day + 2 * 3600 + 300,
            user        = "carol.white",
            event_type  = EventType.FILE_ACCESS,
            source_ip   = IPS_SA[0] + "45",
            resource    = "/finance/confidential/q4_strategy.pdf",
            success     = True,
            department  = "HR",
        ))

        # Scenario 5: Privilege escalation
        all_events.append(LogEvent(
            timestamp   = threat_day + 16 * 3600,
            user        = "frank.miller",
            event_type  = EventType.PRIVILEGE_ESC,
            source_ip   = IPS_SA[1] + "33",
            resource    = "/admin/root_access",
            success     = True,
            department  = "IT",
        ))

    # Sort by timestamp
    all_events.sort(key=lambda e: e.timestamp)

    for event in all_events:
        if stop_event and stop_event.is_set():
            break
        if realtime:
            time.sleep(speed)
        if callback:
            callback(event)
        else:
            yield event
