# 🧠 ThreatLens

> **User & Entity Behavior Analytics (UEBA) — Open Source, No Enterprise License Needed.**

[![Python 3.11+](https://img.shields.io/badge/python-3.11+-blue.svg)](https://python.org)
[![MITRE ATT&CK](https://img.shields.io/badge/MITRE-T1078%20%7C%20T1048%20%7C%20T1110-red)](https://attack.mitre.org)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)

---

## 🔍 The Problem

**90% of breaches involve a compromised or malicious insider.**
Enterprise UEBA tools (Splunk, Microsoft Sentinel) cost thousands per month.
ThreatLens is free, open-source, and catches the same threats.

---

## ✨ What It Detects

| Threat | MITRE ID | Detection Method |
|--------|----------|-----------------|
| After-hours login | T1078 | Baseline deviation from normal login hours |
| Impossible travel | T1078 | Different country login within 2 hours |
| Brute force attack | T1110 | 5+ failed logins in 5 minutes |
| Large data exfiltration | T1048 | Download/upload > 500MB threshold |
| Sensitive file access | T1083 | Keywords: /hr/, /payroll/, /confidential/ |
| Cloud exfiltration | T1567 | Upload to Dropbox, WeTransfer, Mega.nz |
| Privilege escalation | T1068 | Escalation event detection |
| Behavioral anomaly | T1078 | One-Class SVM ML model |

---

## 🚀 Quick Start

```bash
git clone https://github.com/yourusername/threatlens
cd threatlens
pip install -r requirements.txt

# Demo mode — simulates insider threat (no setup needed)
python -m src.cli demo
```

---

## 🖥️ Dashboard Preview

```
  🧠  THREATLENS — UEBA   2025-06-04 14:32:10   events: 142   💀 3 CRITICAL

┌─── 📋 Live Event Feed ──────────────────┐  ┌─── 👤 User Risk Profiles ──────────────┐
│ 14:32  eve   ✓ FILE_DOWNLOAD  /hr/...  │  │ eve      87 events  SA,RU  💀 CRITICAL │
│ 14:32  eve   ✓ FILE_UPLOAD    dropbox  │  │ alice    23 events  SA     🟢 CLEAN    │
│ 14:31  bob   ✗ AUTH_FAILURE           │  │ bob      15 events  SA     🔴 HIGH     │
└─────────────────────────────────────────┘  └────────────────────────────────────────┘

┌─── 🚨 Alerts (5 total, 3 critical) ────────────────────────────────────────────────┐
│ 💀  14:32  eve   CRITICAL  SUSPICIOUS_UPLOAD     Upload to dropbox.com — exfil     │
│ 💀  14:32  eve   CRITICAL  IMPOSSIBLE_TRAVEL     Login RU only 0.8h after SA login │
│ 🔴  14:31  bob   HIGH      BRUTE_FORCE           8 failures in 5 min from 10.0.0.5 │
└────────────────────────────────────────────────────────────────────────────────────┘
```

---

## 🖥️ CLI Reference

```bash
# Demo mode (simulated insider threat)
python -m src.cli demo
python -m src.cli demo --speed 0.1

# Analyze a CSV log file
python -m src.cli analyze logs/auth.csv
python -m src.cli analyze logs/auth.csv --json-output

# View stored alerts
python -m src.cli alerts
python -m src.cli alerts --user eve
python -m src.cli alerts --limit 50
```

---

## 📄 CSV Log Format

```csv
timestamp,user,event_type,source_ip,destination,bytes_moved,success,country,department
2025-06-01T09:00:00,alice,LOGIN,192.168.1.10,,0,true,SA,Engineering
2025-06-01T09:05:00,alice,FILE_DOWNLOAD,192.168.1.10,/docs/report.pdf,1048576,true,SA,Engineering
2025-06-01T02:00:00,eve,LOGIN,185.220.101.45,,0,true,RU,Marketing
```

Supported event types: `LOGIN`, `LOGOUT`, `FILE_ACCESS`, `FILE_DOWNLOAD`, `FILE_UPLOAD`, `AUTH_FAILURE`, `PRIVILEGE_ESC`, `NETWORK_ACCESS`

---

## 🧪 Running Tests

```bash
pytest --cov=src --cov-report=term-missing
# 34 tests, all passing
```

---

## 🏗️ Project Structure

```
threatlens/
├── src/
│   ├── analyzer.py    # Core: rules, ML, profiles, SQLite
│   ├── parser.py      # CSV parser + mock traffic generator
│   ├── dashboard.py   # Rich terminal dashboard
│   └── cli.py         # Click CLI: demo, analyze, alerts
├── tests/
│   └── test_threatlens.py   # 34 tests
├── requirements.txt
└── README.md
```

---

## 📄 License

MIT © 2025
