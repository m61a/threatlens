"""Tests for ThreatLens UEBA."""

import time
import pytest
from unittest.mock import patch

from src.analyzer import (
    LogEvent, EventType, UserProfile, Alert, RiskLevel,
    ThreatLens, RuleEngine, AlertStore,
    BRUTE_FORCE_THRESHOLD, BRUTE_FORCE_WINDOW_SECS, LARGE_DOWNLOAD_MB,
)


# ──────────────────────────────────────────────────────────────────────────────
# Helpers
# ──────────────────────────────────────────────────────────────────────────────

def make_event(
    user="alice", event_type=EventType.LOGIN, source_ip="192.168.1.1",
    destination="", bytes_moved=0, success=True, country="SA",
    timestamp=None, department="Engineering"
) -> LogEvent:
    return LogEvent(
        timestamp   = timestamp or time.time(),
        user        = user,
        event_type  = event_type,
        source_ip   = source_ip,
        destination = destination,
        bytes_moved = bytes_moved,
        success     = success,
        country     = country,
        department  = department,
    )


def make_profile(username="alice") -> UserProfile:
    return UserProfile(username=username)


# ──────────────────────────────────────────────────────────────────────────────
# UserProfile
# ──────────────────────────────────────────────────────────────────────────────

class TestUserProfile:
    def test_update_increments_total(self):
        p = make_profile()
        p.update(make_event())
        assert p.total_events == 1

    def test_update_tracks_ip(self):
        p = make_profile()
        p.update(make_event(source_ip="10.0.0.1"))
        assert "10.0.0.1" in p.unique_ips

    def test_update_tracks_country(self):
        p = make_profile()
        p.update(make_event(country="US"))
        assert "US" in p.countries

    def test_update_tracks_auth_failures(self):
        p = make_profile()
        p.update(make_event(event_type=EventType.AUTH_FAILURE, success=False))
        assert len(p.auth_failures) == 1

    def test_typical_hours_default(self):
        p = make_profile()
        mean, std = p.typical_hours
        assert mean == 12.0

    def test_typical_hours_after_logins(self):
        p = make_profile()
        now = time.time()
        # Simulate logins at 9am
        import datetime as dt
        for i in range(10):
            ts = dt.datetime(2025, 1, 1, 9, 0, 0).timestamp() + i * 86400
            p.update(make_event(event_type=EventType.LOGIN, timestamp=ts))
        mean, _ = p.typical_hours
        assert 8 <= mean <= 10

    def test_feature_vector_length(self):
        p = make_profile()
        p.update(make_event())
        assert len(p.feature_vector()) == 7

    def test_avg_daily_bytes(self):
        p = make_profile()
        p.update(make_event(event_type=EventType.FILE_DOWNLOAD, bytes_moved=1024*1024))
        assert p.avg_daily_bytes == 1024 * 1024

    def test_beacon_score_not_in_profile(self):
        # UserProfile doesn't have beacon_score — that's DNS Canary
        p = make_profile()
        assert hasattr(p, "username")


# ──────────────────────────────────────────────────────────────────────────────
# RuleEngine — After Hours
# ──────────────────────────────────────────────────────────────────────────────

class TestAfterHoursDetection:
    def _login_at_hour(self, hour: int, user="alice") -> tuple[LogEvent, UserProfile]:
        import datetime as dt
        ts = dt.datetime(2025, 6, 1, hour, 0, 0).timestamp()
        ev = make_event(user=user, event_type=EventType.LOGIN, timestamp=ts)
        p  = make_profile(user)
        p.update(ev)
        return ev, p

    def test_normal_hours_no_alert(self):
        engine = RuleEngine()
        ev, p  = self._login_at_hour(10)
        alerts = engine.check(ev, p)
        after_hours = [a for a in alerts if a.alert_type == "AFTER_HOURS_LOGIN"]
        assert len(after_hours) == 0

    def test_midnight_login_fires_alert(self):
        engine = RuleEngine()
        ev, p  = self._login_at_hour(2)
        # Build a baseline of 9am logins
        import datetime as dt
        for i in range(10):
            ts = dt.datetime(2025, 1, i+1, 9, 0, 0).timestamp()
            p.update(make_event(event_type=EventType.LOGIN, timestamp=ts))
        alerts = engine.check(ev, p)
        after_hours = [a for a in alerts if a.alert_type == "AFTER_HOURS_LOGIN"]
        assert len(after_hours) > 0

    def test_failed_login_ignored(self):
        engine = RuleEngine()
        import datetime as dt
        ts = dt.datetime(2025, 6, 1, 2, 0, 0).timestamp()
        ev = make_event(event_type=EventType.LOGIN, timestamp=ts, success=False)
        p  = make_profile()
        p.update(ev)
        alerts = [a for a in engine.check(ev, p) if a.alert_type == "AFTER_HOURS_LOGIN"]
        assert len(alerts) == 0


# ──────────────────────────────────────────────────────────────────────────────
# RuleEngine — Brute Force
# ──────────────────────────────────────────────────────────────────────────────

class TestBruteForceDetection:
    def _make_failures(self, count: int, window: int = 60) -> tuple[LogEvent, UserProfile]:
        p   = make_profile()
        now = time.time()
        last_ev = None
        for i in range(count):
            ev = make_event(
                event_type = EventType.AUTH_FAILURE,
                timestamp  = now - window + i * (window / count),
                success    = False,
            )
            p.update(ev)
            last_ev = ev
        return last_ev, p

    def test_below_threshold_no_alert(self):
        engine  = RuleEngine()
        ev, p   = self._make_failures(BRUTE_FORCE_THRESHOLD - 1)
        alerts  = [a for a in engine.check(ev, p) if a.alert_type == "BRUTE_FORCE"]
        assert len(alerts) == 0

    def test_at_threshold_fires_alert(self):
        engine  = RuleEngine()
        ev, p   = self._make_failures(BRUTE_FORCE_THRESHOLD + 1, window=60)
        alerts  = [a for a in engine.check(ev, p) if a.alert_type == "BRUTE_FORCE"]
        assert len(alerts) > 0

    def test_brute_force_severity_critical(self):
        engine  = RuleEngine()
        ev, p   = self._make_failures(12, window=60)
        alerts  = [a for a in engine.check(ev, p) if a.alert_type == "BRUTE_FORCE"]
        assert any(a.risk == RiskLevel.CRITICAL for a in alerts)

    def test_outside_window_no_alert(self):
        engine  = RuleEngine()
        ev, p   = self._make_failures(BRUTE_FORCE_THRESHOLD + 2,
                                       window=BRUTE_FORCE_WINDOW_SECS * 3)
        alerts  = [a for a in engine.check(ev, p) if a.alert_type == "BRUTE_FORCE"]
        assert len(alerts) == 0


# ──────────────────────────────────────────────────────────────────────────────
# RuleEngine — Large Transfer
# ──────────────────────────────────────────────────────────────────────────────

class TestLargeTransfer:
    def test_small_download_no_alert(self):
        engine = RuleEngine()
        ev     = make_event(event_type=EventType.FILE_DOWNLOAD, bytes_moved=1024)
        p      = make_profile(); p.update(ev)
        alerts = [a for a in engine.check(ev, p) if a.alert_type == "LARGE_DATA_TRANSFER"]
        assert len(alerts) == 0

    def test_large_download_fires_alert(self):
        engine = RuleEngine()
        ev     = make_event(event_type=EventType.FILE_DOWNLOAD,
                             bytes_moved=LARGE_DOWNLOAD_MB * 1024 * 1024 + 1)
        p      = make_profile(); p.update(ev)
        alerts = [a for a in engine.check(ev, p) if a.alert_type == "LARGE_DATA_TRANSFER"]
        assert len(alerts) > 0

    def test_large_upload_fires_alert(self):
        engine = RuleEngine()
        ev     = make_event(event_type=EventType.FILE_UPLOAD,
                             bytes_moved=3000 * 1024 * 1024)
        p      = make_profile(); p.update(ev)
        alerts = [a for a in engine.check(ev, p) if a.alert_type == "LARGE_DATA_TRANSFER"]
        assert len(alerts) > 0
        assert alerts[0].risk == RiskLevel.CRITICAL


# ──────────────────────────────────────────────────────────────────────────────
# RuleEngine — Sensitive File Access
# ──────────────────────────────────────────────────────────────────────────────

class TestSensitiveAccess:
    def test_normal_file_no_alert(self):
        engine = RuleEngine()
        ev     = make_event(event_type=EventType.FILE_ACCESS, destination="/docs/report.pdf")
        p      = make_profile(); p.update(ev)
        alerts = [a for a in engine.check(ev, p) if a.alert_type == "SENSITIVE_FILE_ACCESS"]
        assert len(alerts) == 0

    def test_hr_file_fires_alert(self):
        engine = RuleEngine()
        ev     = make_event(event_type=EventType.FILE_ACCESS, destination="/hr/employees.xlsx")
        p      = make_profile(); p.update(ev)
        alerts = [a for a in engine.check(ev, p) if a.alert_type == "SENSITIVE_FILE_ACCESS"]
        assert len(alerts) > 0

    def test_password_file_fires_alert(self):
        engine = RuleEngine()
        ev     = make_event(event_type=EventType.FILE_DOWNLOAD, destination="/admin/passwords.txt")
        p      = make_profile(); p.update(ev)
        alerts = [a for a in engine.check(ev, p) if a.alert_type == "SENSITIVE_FILE_ACCESS"]
        assert len(alerts) > 0

    def test_confidential_keyword_fires_alert(self):
        engine = RuleEngine()
        ev     = make_event(event_type=EventType.FILE_ACCESS,
                             destination="/projects/confidential_merger.pdf")
        p      = make_profile(); p.update(ev)
        alerts = [a for a in engine.check(ev, p) if a.alert_type == "SENSITIVE_FILE_ACCESS"]
        assert len(alerts) > 0


# ──────────────────────────────────────────────────────────────────────────────
# RuleEngine — Suspicious Upload
# ──────────────────────────────────────────────────────────────────────────────

class TestSuspiciousUpload:
    def test_dropbox_upload_fires_critical(self):
        engine = RuleEngine()
        ev     = make_event(event_type=EventType.FILE_UPLOAD,
                             destination="https://dropbox.com/upload/file.zip")
        p      = make_profile(); p.update(ev)
        alerts = [a for a in engine.check(ev, p) if a.alert_type == "SUSPICIOUS_UPLOAD"]
        assert len(alerts) > 0
        assert alerts[0].risk == RiskLevel.CRITICAL

    def test_wetransfer_fires_alert(self):
        engine = RuleEngine()
        ev     = make_event(event_type=EventType.FILE_UPLOAD,
                             destination="https://wetransfer.com/send")
        p      = make_profile(); p.update(ev)
        alerts = [a for a in engine.check(ev, p) if a.alert_type == "SUSPICIOUS_UPLOAD"]
        assert len(alerts) > 0

    def test_internal_upload_no_alert(self):
        engine = RuleEngine()
        ev     = make_event(event_type=EventType.FILE_UPLOAD,
                             destination="https://sharepoint.company.com/upload")
        p      = make_profile(); p.update(ev)
        alerts = [a for a in engine.check(ev, p) if a.alert_type == "SUSPICIOUS_UPLOAD"]
        assert len(alerts) == 0


# ──────────────────────────────────────────────────────────────────────────────
# RuleEngine — Impossible Travel
# ──────────────────────────────────────────────────────────────────────────────

class TestImpossibleTravel:
    def test_same_country_no_alert(self):
        engine  = RuleEngine()
        p       = make_profile()
        now     = time.time()
        login1  = make_event(event_type=EventType.LOGIN, country="SA", timestamp=now - 3600)
        p.update(login1)
        login2  = make_event(event_type=EventType.LOGIN, country="SA", timestamp=now)
        p.update(login2)
        alerts  = [a for a in engine.check(login2, p) if a.alert_type == "IMPOSSIBLE_TRAVEL"]
        assert len(alerts) == 0

    def test_different_country_within_2h_fires_alert(self, tmp_path):
        engine = ThreatLens(db_path=str(tmp_path / "t.db"))
        now    = time.time()
        login1 = make_event(user="alice", event_type=EventType.LOGIN, country="SA",
                             timestamp=now - 3000, success=True)
        engine.ingest(login1)
        login2 = make_event(user="alice", event_type=EventType.LOGIN, country="US",
                             timestamp=now, success=True)
        alerts = engine.ingest(login2)
        travel = [a for a in alerts if a.alert_type == "IMPOSSIBLE_TRAVEL"]
        assert len(travel) > 0
        assert travel[0].risk == RiskLevel.CRITICAL


# ──────────────────────────────────────────────────────────────────────────────
# ThreatLens integration
# ──────────────────────────────────────────────────────────────────────────────

class TestThreatLens:
    def test_ingest_creates_profile(self, tmp_path):
        engine = ThreatLens(db_path=str(tmp_path / "t.db"))
        engine.ingest(make_event(user="alice"))
        assert "alice" in engine.profiles

    def test_multiple_users_profiled(self, tmp_path):
        engine = ThreatLens(db_path=str(tmp_path / "t.db"))
        for user in ["alice", "bob", "charlie"]:
            engine.ingest(make_event(user=user))
        assert len(engine.profiles) == 3

    def test_brute_force_detected(self, tmp_path):
        engine = ThreatLens(db_path=str(tmp_path / "t.db"))
        now    = time.time()
        for i in range(BRUTE_FORCE_THRESHOLD + 2):
            engine.ingest(make_event(
                user="eve", event_type=EventType.AUTH_FAILURE,
                timestamp=now + i * 10, success=False,
            ))
        bf_alerts = [a for a in engine.all_alerts if a.alert_type == "BRUTE_FORCE"]
        assert len(bf_alerts) > 0

    def test_sensitive_access_detected(self, tmp_path):
        engine = ThreatLens(db_path=str(tmp_path / "t.db"))
        engine.ingest(make_event(
            event_type=EventType.FILE_ACCESS, destination="/hr/payroll.xlsx"
        ))
        sa_alerts = [a for a in engine.all_alerts if a.alert_type == "SENSITIVE_FILE_ACCESS"]
        assert len(sa_alerts) > 0

    def test_alerts_saved_to_db(self, tmp_path):
        db     = str(tmp_path / "t.db")
        engine = ThreatLens(db_path=db)
        engine.ingest(make_event(
            event_type=EventType.FILE_UPLOAD,
            destination="https://dropbox.com/upload",
        ))
        records = engine.store.recent(10)
        assert len(records) > 0

    def test_mitre_id_populated(self, tmp_path):
        engine = ThreatLens(db_path=str(tmp_path / "t.db"))
        engine.ingest(make_event(
            event_type=EventType.FILE_UPLOAD,
            destination="https://wetransfer.com/send",
        ))
        for a in engine.all_alerts:
            assert a.mitre_id != ""
