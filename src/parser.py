"""
parser.py — Log ingestion layer.
Supports:
  - Windows Event Log (XML/CSV export)
  - Linux auth.log / syslog
  - Generic CSV format
  - Mock traffic generator for demos
"""

from __future__ import annotations

import csv
import time
import random
import threading
from datetime import datetime
from pathlib import Path
from typing import Iterator, Callable

from .analyzer import LogEvent, EventType


# ──────────────────────────────────────────────────────────────────────────────
# CSV parser (generic normalized format)
# ──────────────────────────────────────────────────────────────────────────────

REQUIRED_CSV_COLS = {"timestamp", "user", "event_type", "source_ip"}


def parse_csv(path: str) -> Iterator[LogEvent]:
    """
    Parse a normalized CSV log file.
    Expected columns: timestamp, user, event_type, source_ip,
                      destination, bytes_moved, success, country, department
    """
    with open(path, newline="", encoding="utf-8") as f:
        reader = csv.DictReader(f)
        if not REQUIRED_CSV_COLS.issubset(set(reader.fieldnames or [])):
            raise ValueError(
                f"CSV missing required columns: {REQUIRED_CSV_COLS}"
            )
        for row in reader:
            try:
                ts = datetime.fromisoformat(row["timestamp"]).timestamp()
                yield LogEvent(
                    timestamp   = ts,
                    user        = row["user"],
                    event_type  = EventType(row["event_type"].upper()),
                    source_ip   = row.get("source_ip", ""),
                    destination = row.get("destination", ""),
                    bytes_moved = int(row.get("bytes_moved", 0) or 0),
                    success     = row.get("success", "true").lower() == "true",
                    country     = row.get("country", ""),
                    department  = row.get("department", ""),
                )
            except (ValueError, KeyError):
                continue


# ──────────────────────────────────────────────────────────────────────────────
# Mock traffic generator
# ──────────────────────────────────────────────────────────────────────────────

USERS = [
    ("alice",   "Engineering", "SA"),
    ("bob",     "Finance",     "SA"),
    ("charlie", "HR",          "SA"),
    ("diana",   "IT",          "SA"),
    ("eve",     "Marketing",   "SA"),
]

# "eve" is the insider threat
THREAT_USER = "eve"

BENIGN_FILES = [
    "/docs/report_q1.pdf", "/docs/presentation.pptx",
    "/shared/team_notes.txt", "/projects/roadmap.xlsx",
    "/docs/meeting_notes.docx", "/shared/company_policy.pdf",
]

SENSITIVE_FILES = [
    "/hr/salary_2025.xlsx", "/finance/bank_accounts.xlsx",
    "/confidential/merger_plan.pdf", "/payroll/employee_data.csv",
    "/admin/passwords.txt", "/executive/board_meeting.pdf",
]

CLOUD_URLS = [
    "https://dropbox.com/upload", "https://wetransfer.com/send",
    "https://mega.nz/upload", "https://drive.google.com",
]


def mock_traffic_generator(
    callback:   Callable[[LogEvent], None],
    speed:      float = 0.2,
    stop_event = None,
) -> None:
    """
    Simulates realistic corporate log traffic with injected insider threat.
    Normal users: logins, file access, small downloads.
    Threat user:  after-hours login, sensitive access, large upload to cloud.
    """
    cycle = 0

    while not (stop_event and stop_event.is_set()):
        now  = time.time()
        cycle += 1

        # Normal activity for all users
        for username, dept, country in USERS:
            if random.random() < 0.4:
                # Normal login during work hours
                hour   = random.randint(8, 18)
                login_ts = now - random.uniform(0, 3600)
                callback(LogEvent(
                    timestamp  = login_ts,
                    user       = username,
                    event_type = EventType.LOGIN,
                    source_ip  = f"192.168.1.{random.randint(10, 50)}",
                    success    = True,
                    country    = country,
                    department = dept,
                ))

            if random.random() < 0.5:
                # Normal file access
                callback(LogEvent(
                    timestamp   = now,
                    user        = username,
                    event_type  = EventType.FILE_ACCESS,
                    source_ip   = f"192.168.1.{random.randint(10, 50)}",
                    destination = random.choice(BENIGN_FILES),
                    bytes_moved = random.randint(1024, 10 * 1024 * 1024),
                    success     = True,
                    department  = dept,
                ))

        # ── Insider threat: eve ───────────────────────────────────────────────

        # After-hours login (every 3 cycles)
        if cycle % 3 == 0:
            callback(LogEvent(
                timestamp  = now,
                user       = THREAT_USER,
                event_type = EventType.LOGIN,
                source_ip  = "185.220.101.45",   # suspicious external IP
                success    = True,
                country    = "RU" if cycle % 6 == 0 else "SA",
                department = "Marketing",
            ))

        # Sensitive file access (every 2 cycles)
        if cycle % 2 == 0:
            callback(LogEvent(
                timestamp   = now,
                user        = THREAT_USER,
                event_type  = EventType.FILE_DOWNLOAD,
                source_ip   = "185.220.101.45",
                destination = random.choice(SENSITIVE_FILES),
                bytes_moved = random.randint(50_000_000, 800_000_000),
                success     = True,
                department  = "Marketing",
            ))

        # Upload to cloud (every 5 cycles)
        if cycle % 5 == 0:
            callback(LogEvent(
                timestamp   = now,
                user        = THREAT_USER,
                event_type  = EventType.FILE_UPLOAD,
                source_ip   = "185.220.101.45",
                destination = random.choice(CLOUD_URLS),
                bytes_moved = random.randint(100_000_000, 2_000_000_000),
                success     = True,
                department  = "Marketing",
            ))

        # Brute force from bob every 10 cycles
        if cycle % 10 == 0:
            for _ in range(random.randint(5, 12)):
                callback(LogEvent(
                    timestamp  = now + random.uniform(0, 30),
                    user       = "bob",
                    event_type = EventType.AUTH_FAILURE,
                    source_ip  = f"10.0.0.{random.randint(1, 254)}",
                    success    = False,
                    department = "Finance",
                ))

        time.sleep(speed)
