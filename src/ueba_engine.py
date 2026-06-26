"""
ueba_engine.py — User and Entity Behavior Analytics (UEBA) Core Engine
Builds behavioral baselines per user and detects anomalies using:
  - Statistical deviation from baseline
  - One-Class SVM for anomaly scoring
  - Rule-based detectors for known attack patterns
  - MITRE ATT&CK mapping
"""

from __future__ import annotations

import math
import time
import sqlite3
import statistics
from dataclasses import dataclass, field
from typing import Optional
from datetime import datetime, timedelta
from collections import defaultdict, deque
from enum import Enum


# ──────────────────────────────────────────────────────────────────────────────
# Enums & Constants
# ──────────────────────────────────────────────────────────────────────────────

class EventType(str, Enum):
    LOGIN          = "login"
    LOGIN_FAILED   = "login_failed"
    FILE_ACCESS    = "file_access"
    FILE_DOWNLOAD  = "file_download"
    FILE_UPLOAD    = "file_upload"
    PRIVILEGE_ESC  = "privilege_escalation"
    LATERAL_MOVE   = "lateral_movement"
    DATA_TRANSFER  = "data_transfer"
    AFTER_HOURS    = "after_hours_access"
    GEO_ANOMALY    = "geo_anomaly"


class Severity(str, Enum):
    LOW      = "LOW"
    MEDIUM   = "MEDIUM"
    HIGH     = "HIGH"
    CRITICAL = "CRITICAL"


# MITRE ATT&CK mappings
MITRE_MAP = {
    "brute_force":       ("T1110",   "Brute Force"),
    "data_exfil":        ("T1041",   "Exfiltration Over C2 Channel"),
    "after_hours":       ("T1078",   "Valid Accounts — Off-Hours"),
    "geo_anomaly":       ("T1078.4", "Cloud Accounts — Impossible Travel"),
    "privilege_esc":     ("T1068",   "Exploitation for Privilege Escalation"),
    "lateral_movement":  ("T1021",   "Remote Services — Lateral Movement"),
    "mass_download":     ("T1005",   "Data from Local System"),
    "sensitive_access":  ("T1083",   "File and Directory Discovery"),
}

WORK_HOURS_START = 7    # 7 AM
WORK_HOURS_END   = 20   # 8 PM
IMPOSSIBLE_TRAVEL_HOURS = 2   # same account, 2 different countries within 2h


# ──────────────────────────────────────────────────────────────────────────────
# Data models
# ──────────────────────────────────────────────────────────────────────────────

@dataclass
class LogEvent:
    """A single parsed log entry."""
    timestamp:  float
    user:       str
    event_type: EventType
    source_ip:  str        = ""
    country:    str        = ""
    resource:   str        = ""        # file path, URL, etc.
    bytes_transferred: int = 0
    success:    bool       = True
    department: str        = ""        # HR, Finance, IT, etc.
    raw:        str        = ""

    @property
    def hour(self) -> int:
        return datetime.fromtimestamp(self.timestamp).hour

    @property
    def is_after_hours(self) -> bool:
        return self.hour < WORK_HOURS_START or self.hour >= WORK_HOURS_END

    @property
    def dt(self) -> str:
        return datetime.fromtimestamp(self.timestamp).strftime("%Y-%m-%d %H:%M:%S")


@dataclass
class UserBaseline:
    """Behavioral baseline for a single user — built from historical data."""
    username:          str
    typical_hours:     set[int]        = field(default_factory=set)
    typical_countries: set[str]        = field(default_factory=set)
    typical_resources: set[str]        = field(default_factory=set)
    avg_daily_logins:  float           = 0.0
    avg_bytes_per_day: float           = 0.0
    avg_files_per_day: float           = 0.0
    failed_login_rate: float           = 0.0
    department:        str             = ""
    events_seen:       int             = 0
    login_times:       deque           = field(default_factory=lambda: deque(maxlen=200))
    daily_bytes:       deque           = field(default_factory=lambda: deque(maxlen=30))

    def is_typical_hour(self, hour: int) -> bool:
        return hour in self.typical_hours

    def is_typical_country(self, country: str) -> bool:
        return not country or country in self.typical_countries

    def feature_vector(self) -> list[float]:
        return [
            len(self.typical_hours),
            len(self.typical_countries),
            self.avg_daily_logins,
            self.avg_bytes_per_day / 1_000_000,   # in MB
            self.avg_files_per_day,
            self.failed_login_rate,
        ]


@dataclass
class ThreatAlert:
    """A detected anomaly or threat."""
    timestamp:    float
    user:         str
    alert_type:   str
    severity:     Severity
    description:  str
    mitre_id:     str    = ""
    mitre_name:   str    = ""
    risk_score:   float  = 0.0
    evidence:     str    = ""
    resource:     str    = ""
    source_ip:    str    = ""
    ai_summary:   str    = ""    # filled by Claude API later

    @property
    def dt(self) -> str:
        return datetime.fromtimestamp(self.timestamp).strftime("%Y-%m-%d %H:%M:%S")

    @property
    def severity_icon(self) -> str:
        return {"LOW": "🔵", "MEDIUM": "🟡", "HIGH": "🔴", "CRITICAL": "💀"}[self.severity.value]


# ──────────────────────────────────────────────────────────────────────────────
# Rule Engine
# ──────────────────────────────────────────────────────────────────────────────

class RuleEngine:
    """Fast rule-based detection — fires on known attack patterns."""

    def __init__(self):
        self._failed_logins: dict[str, deque] = defaultdict(lambda: deque(maxlen=50))
        self._geo_history:   dict[str, deque] = defaultdict(lambda: deque(maxlen=10))
        self._hourly_bytes:  dict[str, float] = defaultdict(float)

    def check(self, event: LogEvent, baseline: UserBaseline) -> list[ThreatAlert]:
        alerts = []

        # ── Brute Force ───────────────────────────────────────────────────────
        if event.event_type == EventType.LOGIN_FAILED:
            q = self._failed_logins[event.user]
            q.append(event.timestamp)
            # 5+ failures within 10 minutes
            recent = [t for t in q if event.timestamp - t < 600]
            if len(recent) >= 5:
                mitre = MITRE_MAP["brute_force"]
                alerts.append(ThreatAlert(
                    timestamp   = event.timestamp,
                    user        = event.user,
                    alert_type  = "BRUTE_FORCE",
                    severity    = Severity.HIGH,
                    description = f"{len(recent)} failed login attempts in 10 minutes",
                    mitre_id    = mitre[0],
                    mitre_name  = mitre[1],
                    risk_score  = min(0.95, 0.5 + len(recent) * 0.05),
                    evidence    = f"Failed attempts: {len(recent)} | IP: {event.source_ip}",
                    source_ip   = event.source_ip,
                ))

        # ── After-Hours Access ────────────────────────────────────────────────
        if event.event_type == EventType.LOGIN and event.success and event.is_after_hours:
            if baseline.events_seen > 30 and not baseline.is_typical_hour(event.hour):
                mitre = MITRE_MAP["after_hours"]
                alerts.append(ThreatAlert(
                    timestamp   = event.timestamp,
                    user        = event.user,
                    alert_type  = "AFTER_HOURS_ACCESS",
                    severity    = Severity.MEDIUM,
                    description = f"Login at {event.hour:02d}:00 — outside normal work hours",
                    mitre_id    = mitre[0],
                    mitre_name  = mitre[1],
                    risk_score  = 0.55,
                    evidence    = f"Typical hours: {sorted(baseline.typical_hours)} | Now: {event.hour}:00",
                    source_ip   = event.source_ip,
                ))

        # ── Impossible Travel ────────────────────────────────────────────────
        if event.country and event.event_type == EventType.LOGIN and event.success:
            geo_q = self._geo_history[event.user]
            for prev_ts, prev_country in geo_q:
                hours_diff = (event.timestamp - prev_ts) / 3600
                if (prev_country and prev_country != event.country
                        and hours_diff < IMPOSSIBLE_TRAVEL_HOURS):
                    mitre = MITRE_MAP["geo_anomaly"]
                    alerts.append(ThreatAlert(
                        timestamp   = event.timestamp,
                        user        = event.user,
                        alert_type  = "IMPOSSIBLE_TRAVEL",
                        severity    = Severity.CRITICAL,
                        description = (
                            f"Login from {event.country} — {hours_diff:.1f}h after "
                            f"login from {prev_country} (impossible travel)"
                        ),
                        mitre_id    = mitre[0],
                        mitre_name  = mitre[1],
                        risk_score  = 0.97,
                        evidence    = f"{prev_country} → {event.country} in {hours_diff:.1f}h",
                        source_ip   = event.source_ip,
                    ))
                    break
            geo_q.append((event.timestamp, event.country))

        # ── Mass Download / Data Exfiltration ────────────────────────────────
        if event.event_type in (EventType.FILE_DOWNLOAD, EventType.DATA_TRANSFER):
            self._hourly_bytes[event.user] += event.bytes_transferred
            hourly = self._hourly_bytes[event.user]
            avg    = baseline.avg_bytes_per_day / 8   # expected per hour
            if avg > 0 and hourly > avg * 5 and hourly > 50_000_000:  # 50MB threshold
                mitre = MITRE_MAP["mass_download"]
                alerts.append(ThreatAlert(
                    timestamp   = event.timestamp,
                    user        = event.user,
                    alert_type  = "MASS_DATA_DOWNLOAD",
                    severity    = Severity.HIGH,
                    description = (
                        f"Downloaded {hourly/1_000_000:.0f}MB this hour — "
                        f"{hourly/max(avg,1):.1f}x above baseline"
                    ),
                    mitre_id    = mitre[0],
                    mitre_name  = mitre[1],
                    risk_score  = min(0.92, 0.6 + (hourly / avg) * 0.02),
                    evidence    = f"This hour: {hourly/1e6:.1f}MB | Baseline avg/hr: {avg/1e6:.1f}MB",
                    resource    = event.resource,
                ))

        # ── Sensitive Resource Access ────────────────────────────────────────
        SENSITIVE_PATTERNS = ["/hr/", "/payroll/", "/confidential/", "/exec/", "/finance/"]
        if (event.event_type == EventType.FILE_ACCESS
                and any(p in event.resource.lower() for p in SENSITIVE_PATTERNS)
                and event.resource not in baseline.typical_resources):
            mitre = MITRE_MAP["sensitive_access"]
            alerts.append(ThreatAlert(
                timestamp   = event.timestamp,
                user        = event.user,
                alert_type  = "SENSITIVE_ACCESS",
                severity    = Severity.MEDIUM,
                description = f"Accessed sensitive resource outside normal scope",
                mitre_id    = mitre[0],
                mitre_name  = mitre[1],
                risk_score  = 0.60,
                evidence    = f"Resource: {event.resource} | Dept: {baseline.department}",
                resource    = event.resource,
            ))

        # ── Privilege Escalation ─────────────────────────────────────────────
        if event.event_type == EventType.PRIVILEGE_ESC:
            mitre = MITRE_MAP["privilege_esc"]
            alerts.append(ThreatAlert(
                timestamp   = event.timestamp,
                user        = event.user,
                alert_type  = "PRIVILEGE_ESCALATION",
                severity    = Severity.CRITICAL,
                description = "Privilege escalation attempt detected",
                mitre_id    = mitre[0],
                mitre_name  = mitre[1],
                risk_score  = 0.93,
                evidence    = f"Resource: {event.resource} | IP: {event.source_ip}",
                source_ip   = event.source_ip,
                resource    = event.resource,
            ))

        return alerts


# ──────────────────────────────────────────────────────────────────────────────
# ML Anomaly Detector
# ──────────────────────────────────────────────────────────────────────────────

class AnomalyDetector:
    """One-Class SVM trained on normal user behavior vectors."""

    def __init__(self):
        self._model      = None
        self._event_count = 0
        try:
            from sklearn.svm import OneClassSVM
            from sklearn.preprocessing import StandardScaler
            self._SVM     = OneClassSVM
            self._Scaler  = StandardScaler
            self._scaler  = StandardScaler()
        except ImportError:
            self._SVM = None

    def fit(self, baselines: dict[str, UserBaseline]) -> None:
        if self._SVM is None or len(baselines) < 3:
            return
        X = [b.feature_vector() for b in baselines.values()
             if b.events_seen >= 10]
        if len(X) < 3:
            return
        X_scaled    = self._scaler.fit_transform(X)
        self._model = self._SVM(nu=0.05, kernel="rbf", gamma="auto").fit(X_scaled)

    def score(self, baseline: UserBaseline) -> float:
        if self._model is None or baseline.events_seen < 10:
            return 0.0
        try:
            vec     = [baseline.feature_vector()]
            scaled  = self._scaler.transform(vec)
            raw     = self._model.decision_function(scaled)[0]
            score   = max(0.0, min(1.0, 0.5 - raw * 0.3))
            return round(score, 3)
        except Exception:
            return 0.0

    def maybe_retrain(self, baselines: dict[str, UserBaseline]) -> None:
        self._event_count += 1
        if self._event_count % 500 == 0:
            self.fit(baselines)


# ──────────────────────────────────────────────────────────────────────────────
# Baseline Builder
# ──────────────────────────────────────────────────────────────────────────────

class BaselineBuilder:
    """Builds and updates per-user behavioral baselines from log events."""

    def __init__(self):
        self.baselines: dict[str, UserBaseline] = {}

    def update(self, event: LogEvent) -> UserBaseline:
        if event.user not in self.baselines:
            self.baselines[event.user] = UserBaseline(username=event.user)

        b = self.baselines[event.user]
        b.events_seen += 1

        if event.department:
            b.department = event.department

        if event.event_type == EventType.LOGIN and event.success:
            b.typical_hours.add(event.hour)
            b.login_times.append(event.timestamp)

        if event.country:
            b.typical_countries.add(event.country)

        if event.resource:
            b.typical_resources.add(event.resource)

        if event.bytes_transferred > 0:
            b.daily_bytes.append(event.bytes_transferred)
            b.avg_bytes_per_day = statistics.mean(b.daily_bytes) if b.daily_bytes else 0

        return b


# ──────────────────────────────────────────────────────────────────────────────
# SQLite Store
# ──────────────────────────────────────────────────────────────────────────────

class ThreatStore:
    def __init__(self, db_path: str = "threatlens.db"):
        self.conn = sqlite3.connect(db_path, check_same_thread=False)
        self._init()

    def _init(self) -> None:
        self.conn.execute("""
            CREATE TABLE IF NOT EXISTS alerts (
                id          INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp   REAL, user TEXT, alert_type TEXT,
                severity    TEXT, description TEXT,
                mitre_id    TEXT, mitre_name TEXT,
                risk_score  REAL, evidence TEXT,
                resource    TEXT, source_ip TEXT, ai_summary TEXT
            )
        """)
        self.conn.commit()

    def save(self, alert: ThreatAlert) -> None:
        self.conn.execute(
            "INSERT INTO alerts VALUES (NULL,?,?,?,?,?,?,?,?,?,?,?,?)",
            (alert.timestamp, alert.user, alert.alert_type, alert.severity.value,
             alert.description, alert.mitre_id, alert.mitre_name,
             alert.risk_score, alert.evidence, alert.resource,
             alert.source_ip, alert.ai_summary),
        )
        self.conn.commit()

    def recent(self, limit: int = 100) -> list[dict]:
        cur  = self.conn.execute(
            "SELECT * FROM alerts ORDER BY timestamp DESC LIMIT ?", (limit,)
        )
        cols = [d[0] for d in cur.description]
        return [dict(zip(cols, row)) for row in cur.fetchall()]

    def by_user(self, user: str) -> list[dict]:
        cur  = self.conn.execute(
            "SELECT * FROM alerts WHERE user=? ORDER BY timestamp DESC", (user,)
        )
        cols = [d[0] for d in cur.description]
        return [dict(zip(cols, row)) for row in cur.fetchall()]


# ──────────────────────────────────────────────────────────────────────────────
# Main Engine
# ──────────────────────────────────────────────────────────────────────────────

class ThreatLens:
    """Central UEBA engine: ingests log events, detects threats, stores alerts."""

    def __init__(self, db_path: str = "threatlens.db"):
        self.builder   = BaselineBuilder()
        self.rules     = RuleEngine()
        self.anomaly   = AnomalyDetector()
        self.store     = ThreatStore(db_path)
        self.all_alerts: list[ThreatAlert] = []

    def ingest(self, event: LogEvent) -> list[ThreatAlert]:
        baseline = self.builder.update(event)
        alerts   = self.rules.check(event, baseline)

        self.anomaly.maybe_retrain(self.builder.baselines)
        ml_score = self.anomaly.score(baseline)
        if ml_score > 0.70:
            sev = (Severity.CRITICAL if ml_score > 0.90
                   else Severity.HIGH if ml_score > 0.80
                   else Severity.MEDIUM)
            alerts.append(ThreatAlert(
                timestamp   = event.timestamp,
                user        = event.user,
                alert_type  = "BEHAVIORAL_ANOMALY",
                severity    = sev,
                description = (
                    f"ML anomaly score {ml_score:.2f} — user behavior "
                    "significantly deviates from established baseline"
                ),
                mitre_id   = "T1078",
                mitre_name = "Valid Accounts — Anomalous Behavior",
                risk_score = ml_score,
                evidence   = f"Baseline events: {baseline.events_seen}",
            ))

        for a in alerts:
            self.store.save(a)
            self.all_alerts.append(a)

        return alerts

    @property
    def baselines(self) -> dict[str, UserBaseline]:
        return self.builder.baselines
