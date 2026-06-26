"""
analyzer.py — Core UEBA behavioral analysis engine.
Handles:
  - Per-user behavioral baseline building
  - Anomaly detection (login time, data volume, access patterns)
  - Impossible travel detection
  - Brute force detection
  - Sensitive file access monitoring
  - One-Class SVM for ML-based anomaly scoring
"""

from __future__ import annotations

import math
import time
import sqlite3
import statistics
from collections import defaultdict, deque
from dataclasses import dataclass, field
from typing import Optional
from datetime import datetime, timedelta
from enum import Enum


# ──────────────────────────────────────────────────────────────────────────────
# Enums & Constants
# ──────────────────────────────────────────────────────────────────────────────

class RiskLevel(str, Enum):
    LOW      = "LOW"
    MEDIUM   = "MEDIUM"
    HIGH     = "HIGH"
    CRITICAL = "CRITICAL"


class EventType(str, Enum):
    LOGIN          = "LOGIN"
    LOGOUT         = "LOGOUT"
    FILE_ACCESS    = "FILE_ACCESS"
    FILE_DOWNLOAD  = "FILE_DOWNLOAD"
    FILE_UPLOAD    = "FILE_UPLOAD"
    AUTH_FAILURE   = "AUTH_FAILURE"
    PRIVILEGE_ESC  = "PRIVILEGE_ESC"
    NETWORK_ACCESS = "NETWORK_ACCESS"


SENSITIVE_PATHS = [
    "/hr/", "/payroll/", "/finance/", "/executive/", "/confidential/",
    "/passwords/", "/secrets/", "/backup/", "/admin/", "/root/",
    "salary", "password", "credential", "secret", "private", "confidential"
]

SUSPICIOUS_UPLOADS = [
    "dropbox", "wetransfer", "mega.nz", "sendspace",
    "filebin", "transfer.sh", "anonfiles"
]

# Working hours: 7AM - 9PM
WORK_HOUR_START = 7
WORK_HOUR_END   = 21

# Thresholds
BRUTE_FORCE_THRESHOLD   = 5     # failed logins in window
BRUTE_FORCE_WINDOW_SECS = 300   # 5 minutes
LARGE_DOWNLOAD_MB       = 500   # MB
IMPOSSIBLE_TRAVEL_SPEED = 800   # km/h (faster than any commercial flight)


# ──────────────────────────────────────────────────────────────────────────────
# Data models
# ──────────────────────────────────────────────────────────────────────────────

@dataclass
class LogEvent:
    """A single event from any log source."""
    timestamp:   float
    user:        str
    event_type:  EventType
    source_ip:   str        = ""
    destination: str        = ""   # file path, URL, host
    bytes_moved: int        = 0    # bytes downloaded/uploaded
    success:     bool       = True
    country:     str        = ""   # geolocation
    department:  str        = ""


@dataclass
class Alert:
    timestamp:   float
    user:        str
    alert_type:  str
    risk:        RiskLevel
    detail:      str
    source_ip:   str  = ""
    mitre_id:    str  = ""
    mitre_name:  str  = ""
    score:       float = 0.0

    @property
    def dt(self) -> str:
        return datetime.fromtimestamp(self.timestamp).strftime("%Y-%m-%d %H:%M:%S")

    @property
    def risk_icon(self) -> str:
        return {"LOW": "🔵", "MEDIUM": "🟡", "HIGH": "🔴", "CRITICAL": "💀"}[self.risk]


@dataclass
class UserProfile:
    """Behavioral baseline for a single user."""
    username:        str
    login_hours:     deque = field(default_factory=lambda: deque(maxlen=200))
    daily_bytes:     deque = field(default_factory=lambda: deque(maxlen=60))
    unique_ips:      set   = field(default_factory=set)
    countries:       set   = field(default_factory=set)
    accessed_paths:  set   = field(default_factory=set)
    auth_failures:   deque = field(default_factory=lambda: deque(maxlen=50))
    total_events:    int   = 0
    first_seen:      float = field(default_factory=time.time)
    last_seen:       float = field(default_factory=time.time)
    last_login_time: float = 0.0
    last_country:    str   = ""
    last_ip:         str   = ""

    def update(self, event: LogEvent) -> None:
        self.total_events += 1
        self.last_seen = event.timestamp

        if event.event_type in (EventType.LOGIN, EventType.AUTH_FAILURE):
            hour = datetime.fromtimestamp(event.timestamp).hour
            self.login_hours.append(hour)

        if event.event_type == EventType.AUTH_FAILURE:
            self.auth_failures.append(event.timestamp)

        if event.bytes_moved > 0:
            self.daily_bytes.append(event.bytes_moved)

        if event.source_ip:
            self.unique_ips.add(event.source_ip)
            self.last_ip = event.source_ip

        if event.country:
            self.countries.add(event.country)

        if event.destination:
            self.accessed_paths.add(event.destination)

        if event.event_type == EventType.LOGIN and event.success:
            if event.country:
                self.last_country = event.country
            self.last_login_time = event.timestamp

    @property
    def typical_hours(self) -> tuple[float, float]:
        """Mean and stdev of login hours."""
        if len(self.login_hours) < 3:
            return (12.0, 6.0)
        return (statistics.mean(self.login_hours),
                statistics.stdev(self.login_hours) if len(self.login_hours) > 1 else 3.0)

    @property
    def avg_daily_bytes(self) -> float:
        return statistics.mean(self.daily_bytes) if self.daily_bytes else 0.0

    def feature_vector(self) -> list[float]:
        mean_h, std_h = self.typical_hours
        return [
            mean_h,
            std_h,
            self.avg_daily_bytes / (1024 * 1024),  # MB
            len(self.unique_ips),
            len(self.countries),
            len(self.accessed_paths),
            self.total_events,
        ]


# ──────────────────────────────────────────────────────────────────────────────
# Rule-based detection engine
# ──────────────────────────────────────────────────────────────────────────────

class RuleEngine:

    def check(self, event: LogEvent, profile: UserProfile) -> list[Alert]:
        alerts: list[Alert] = []
        alerts += self._check_after_hours(event, profile)
        alerts += self._check_brute_force(event, profile)
        alerts += self._check_large_transfer(event)
        alerts += self._check_sensitive_access(event)
        alerts += self._check_suspicious_upload(event)
        alerts += self._check_impossible_travel(event, profile)
        alerts += self._check_privilege_escalation(event)
        return alerts

    # ── After-hours login ─────────────────────────────────────────────────────
    def _check_after_hours(self, event: LogEvent, profile: UserProfile) -> list[Alert]:
        if event.event_type != EventType.LOGIN or not event.success:
            return []
        hour = datetime.fromtimestamp(event.timestamp).hour
        if WORK_HOUR_START <= hour <= WORK_HOUR_END:
            return []
        mean_h, std_h = profile.typical_hours
        deviation = abs(hour - mean_h)
        if deviation > 3 * max(std_h, 1.0):
            risk = RiskLevel.CRITICAL if (hour < 5 or hour > 23) else RiskLevel.HIGH
        elif hour < WORK_HOUR_START or hour > WORK_HOUR_END:
            risk = RiskLevel.MEDIUM
        else:
            return []
        return [Alert(
            timestamp  = event.timestamp,
            user       = event.user,
            alert_type = "AFTER_HOURS_LOGIN",
            risk       = risk,
            detail     = (
                f"Login at {hour:02d}:00 — outside normal working hours. "
                f"User's typical login window: {mean_h:.0f}h ±{std_h:.0f}h"
            ),
            source_ip  = event.source_ip,
            mitre_id   = "T1078",
            mitre_name = "Valid Accounts",
            score      = deviation / 12.0,
        )]

    # ── Brute force ───────────────────────────────────────────────────────────
    def _check_brute_force(self, event: LogEvent, profile: UserProfile) -> list[Alert]:
        if event.event_type != EventType.AUTH_FAILURE:
            return []
        now      = event.timestamp
        recent   = [t for t in profile.auth_failures
                    if now - t <= BRUTE_FORCE_WINDOW_SECS]
        count    = len(recent)
        if count < BRUTE_FORCE_THRESHOLD:
            return []
        risk = RiskLevel.CRITICAL if count >= 10 else RiskLevel.HIGH
        return [Alert(
            timestamp  = event.timestamp,
            user       = event.user,
            alert_type = "BRUTE_FORCE",
            risk       = risk,
            detail     = (
                f"{count} failed authentication attempts in "
                f"{BRUTE_FORCE_WINDOW_SECS//60} minutes from {event.source_ip}"
            ),
            source_ip  = event.source_ip,
            mitre_id   = "T1110",
            mitre_name = "Brute Force",
            score      = min(1.0, count / 20.0),
        )]

    # ── Large data transfer ───────────────────────────────────────────────────
    def _check_large_transfer(self, event: LogEvent) -> list[Alert]:
        if event.event_type not in (EventType.FILE_DOWNLOAD, EventType.FILE_UPLOAD):
            return []
        mb = event.bytes_moved / (1024 * 1024)
        if mb < LARGE_DOWNLOAD_MB:
            return []
        risk = RiskLevel.CRITICAL if mb > 2000 else RiskLevel.HIGH if mb > 1000 else RiskLevel.MEDIUM
        action = "downloaded" if event.event_type == EventType.FILE_DOWNLOAD else "uploaded"
        return [Alert(
            timestamp  = event.timestamp,
            user       = event.user,
            alert_type = "LARGE_DATA_TRANSFER",
            risk       = risk,
            detail     = f"User {action} {mb:.0f} MB — threshold is {LARGE_DOWNLOAD_MB} MB",
            source_ip  = event.source_ip,
            mitre_id   = "T1048",
            mitre_name = "Exfiltration Over Alternative Protocol",
            score      = min(1.0, mb / 5000.0),
        )]

    # ── Sensitive file access ─────────────────────────────────────────────────
    def _check_sensitive_access(self, event: LogEvent) -> list[Alert]:
        if event.event_type not in (EventType.FILE_ACCESS, EventType.FILE_DOWNLOAD):
            return []
        dest_lower = event.destination.lower()
        matched    = [kw for kw in SENSITIVE_PATHS if kw in dest_lower]
        if not matched:
            return []
        return [Alert(
            timestamp  = event.timestamp,
            user       = event.user,
            alert_type = "SENSITIVE_FILE_ACCESS",
            risk       = RiskLevel.HIGH,
            detail     = (
                f"Access to sensitive path: {event.destination} "
                f"(matched keywords: {', '.join(matched)})"
            ),
            source_ip  = event.source_ip,
            mitre_id   = "T1083",
            mitre_name = "File and Directory Discovery",
            score      = 0.7,
        )]

    # ── Suspicious upload destination ─────────────────────────────────────────
    def _check_suspicious_upload(self, event: LogEvent) -> list[Alert]:
        if event.event_type != EventType.FILE_UPLOAD:
            return []
        dest_lower = event.destination.lower()
        matched    = [s for s in SUSPICIOUS_UPLOADS if s in dest_lower]
        if not matched:
            return []
        return [Alert(
            timestamp  = event.timestamp,
            user       = event.user,
            alert_type = "SUSPICIOUS_UPLOAD",
            risk       = RiskLevel.CRITICAL,
            detail     = (
                f"File upload to suspicious destination: {event.destination} "
                f"— possible data exfiltration"
            ),
            source_ip  = event.source_ip,
            mitre_id   = "T1567",
            mitre_name = "Exfiltration Over Web Service",
            score      = 0.95,
        )]

    # ── Impossible travel ─────────────────────────────────────────────────────
    def _check_impossible_travel(self, event: LogEvent, profile: UserProfile) -> list[Alert]:
        if event.event_type != EventType.LOGIN or not event.success:
            return []
        prev_country    = getattr(event, "_prev_country", "")
        prev_login_time = getattr(event, "_prev_login_time", 0.0)
        if not event.country or not prev_country:
            return []
        if event.country == prev_country:
            return []
        if prev_login_time <= 0:
            return []
        time_diff_hours = (event.timestamp - prev_login_time) / 3600
        if time_diff_hours <= 0.1:
            return []
        # Rough distance heuristic — flag if different country within 2 hours
        if time_diff_hours < 2.0:
            return [Alert(
                timestamp  = event.timestamp,
                user       = event.user,
                alert_type = "IMPOSSIBLE_TRAVEL",
                risk       = RiskLevel.CRITICAL,
                detail     = (
                    f"Login from {event.country} only {time_diff_hours:.1f}h after "
                    f"login from {profile.last_country} — impossible travel detected"
                ),
                source_ip  = event.source_ip,
                mitre_id   = "T1078",
                mitre_name = "Valid Accounts — Impossible Travel",
                score      = 1.0,
            )]
        return []

    # ── Privilege escalation ──────────────────────────────────────────────────
    def _check_privilege_escalation(self, event: LogEvent) -> list[Alert]:
        if event.event_type != EventType.PRIVILEGE_ESC:
            return []
        return [Alert(
            timestamp  = event.timestamp,
            user       = event.user,
            alert_type = "PRIVILEGE_ESCALATION",
            risk       = RiskLevel.CRITICAL,
            detail     = f"Privilege escalation attempt detected: {event.destination}",
            source_ip  = event.source_ip,
            mitre_id   = "T1068",
            mitre_name = "Exploitation for Privilege Escalation",
            score      = 1.0,
        )]


# ──────────────────────────────────────────────────────────────────────────────
# ML anomaly detector (One-Class SVM)
# ──────────────────────────────────────────────────────────────────────────────

class AnomalyDetector:
    def __init__(self, retrain_every: int = 100):
        self.retrain_every = retrain_every
        self._model        = None
        self._count        = 0
        try:
            from sklearn.svm import OneClassSVM
            self._OC_SVM = OneClassSVM
        except ImportError:
            self._OC_SVM = None

    def fit(self, profiles: dict[str, UserProfile]) -> None:
        if self._OC_SVM is None or len(profiles) < 3:
            return
        X = [p.feature_vector() for p in profiles.values()]
        self._model = self._OC_SVM(kernel="rbf", nu=0.05).fit(X)

    def score(self, profile: UserProfile) -> float:
        if self._model is None:
            return 0.0
        raw   = self._model.decision_function([profile.feature_vector()])[0]
        score = max(0.0, min(1.0, 0.5 - raw * 0.1))
        return round(score, 3)

    def maybe_retrain(self, profiles: dict[str, UserProfile]) -> None:
        self._count += 1
        if self._count % self.retrain_every == 0:
            self.fit(profiles)


# ──────────────────────────────────────────────────────────────────────────────
# SQLite persistence
# ──────────────────────────────────────────────────────────────────────────────

class AlertStore:
    def __init__(self, db_path: str = "threatlens.db"):
        self.conn = sqlite3.connect(db_path, check_same_thread=False)
        self._create_tables()

    def _create_tables(self) -> None:
        self.conn.execute("""
            CREATE TABLE IF NOT EXISTS alerts (
                id          INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp   REAL,
                user        TEXT,
                alert_type  TEXT,
                risk        TEXT,
                detail      TEXT,
                source_ip   TEXT,
                mitre_id    TEXT,
                mitre_name  TEXT,
                score       REAL
            )
        """)
        self.conn.commit()

    def save(self, alert: Alert) -> None:
        self.conn.execute(
            "INSERT INTO alerts VALUES (NULL,?,?,?,?,?,?,?,?,?)",
            (alert.timestamp, alert.user, alert.alert_type, alert.risk,
             alert.detail, alert.source_ip, alert.mitre_id, alert.mitre_name, alert.score),
        )
        self.conn.commit()

    def recent(self, limit: int = 50) -> list[dict]:
        cur = self.conn.execute(
            "SELECT * FROM alerts ORDER BY timestamp DESC LIMIT ?", (limit,)
        )
        cols = [d[0] for d in cur.description]
        return [dict(zip(cols, row)) for row in cur.fetchall()]

    def by_user(self, username: str) -> list[dict]:
        cur = self.conn.execute(
            "SELECT * FROM alerts WHERE user=? ORDER BY timestamp DESC", (username,)
        )
        cols = [d[0] for d in cur.description]
        return [dict(zip(cols, row)) for row in cur.fetchall()]


# ──────────────────────────────────────────────────────────────────────────────
# Main ThreatLens engine
# ──────────────────────────────────────────────────────────────────────────────

class ThreatLens:
    def __init__(self, db_path: str = "threatlens.db"):
        self.profiles:   dict[str, UserProfile] = {}
        self.rules       = RuleEngine()
        self.anomaly     = AnomalyDetector()
        self.store       = AlertStore(db_path)
        self.all_alerts: list[Alert] = []

    def ingest(self, event: LogEvent) -> list[Alert]:
        if event.user not in self.profiles:
            self.profiles[event.user] = UserProfile(username=event.user)
        profile = self.profiles[event.user]

        # Snapshot pre-update state for impossible travel check
        prev_country    = profile.last_country
        prev_login_time = profile.last_login_time

        profile.update(event)

        # Pass pre-update snapshot via event metadata
        event._prev_country    = prev_country
        event._prev_login_time = prev_login_time

        alerts = self.rules.check(event, profile)

        self.anomaly.maybe_retrain(self.profiles)
        ml_score = self.anomaly.score(profile)
        if ml_score > 0.7:
            risk = RiskLevel.CRITICAL if ml_score > 0.9 else RiskLevel.HIGH
            alerts.append(Alert(
                timestamp  = event.timestamp,
                user       = event.user,
                alert_type = "BEHAVIORAL_ANOMALY",
                risk       = risk,
                detail     = (
                    f"ML anomaly score {ml_score:.2f} — user behavior deviates "
                    "significantly from established baseline"
                ),
                source_ip  = event.source_ip,
                mitre_id   = "T1078",
                mitre_name = "Valid Accounts",
                score      = ml_score,
            ))

        for a in alerts:
            self.store.save(a)
            self.all_alerts.append(a)

        return alerts
