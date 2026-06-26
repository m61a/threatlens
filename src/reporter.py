"""
reporter.py — Generates professional PDF threat reports using ReportLab.
Falls back to plain-text if ReportLab is not installed.
"""

from __future__ import annotations

import os
import time
from datetime import datetime
from typing import Optional

from .ueba_engine import ThreatAlert, UserBaseline, Severity

try:
    from reportlab.lib.pagesizes import A4
    from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
    from reportlab.lib.units import cm
    from reportlab.lib import colors
    from reportlab.platypus import (
        SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle, HRFlowable
    )
    HAS_REPORTLAB = True
except ImportError:
    HAS_REPORTLAB = False


SEV_COLORS_RL = {
    "CRITICAL": colors.HexColor("#dc2626"),
    "HIGH":     colors.HexColor("#ea580c"),
    "MEDIUM":   colors.HexColor("#ca8a04"),
    "LOW":      colors.HexColor("#0891b2"),
}


def generate_report(
    alerts:    list[ThreatAlert],
    baselines: dict[str, UserBaseline],
    output:    str = "threatlens_report.pdf",
    org_name:  str = "Organization",
) -> str:
    if HAS_REPORTLAB:
        return _pdf_report(alerts, baselines, output, org_name)
    else:
        txt_path = output.replace(".pdf", ".txt")
        return _text_report(alerts, baselines, txt_path, org_name)


def _pdf_report(alerts, baselines, output, org_name) -> str:
    doc    = SimpleDocTemplate(output, pagesize=A4,
                               leftMargin=2*cm, rightMargin=2*cm,
                               topMargin=2*cm, bottomMargin=2*cm)
    styles = getSampleStyleSheet()
    story  = []

    # Title
    title_style = ParagraphStyle("title", fontSize=22, fontName="Helvetica-Bold",
                                  textColor=colors.HexColor("#1e1b4b"), spaceAfter=6)
    sub_style   = ParagraphStyle("sub",   fontSize=11, fontName="Helvetica",
                                  textColor=colors.grey, spaceAfter=20)

    story.append(Paragraph("🧠 ThreatLens — Threat Intelligence Report", title_style))
    story.append(Paragraph(
        f"Organization: {org_name}  |  Generated: {datetime.now().strftime('%Y-%m-%d %H:%M')}  "
        f"|  Period: Last 7 days", sub_style))
    story.append(HRFlowable(width="100%", thickness=2,
                             color=colors.HexColor("#7c3aed")))
    story.append(Spacer(1, 0.4*cm))

    # Executive Summary
    critical = sum(1 for a in alerts if a.severity == Severity.CRITICAL)
    high     = sum(1 for a in alerts if a.severity == Severity.HIGH)
    medium   = sum(1 for a in alerts if a.severity == Severity.MEDIUM)

    story.append(Paragraph("Executive Summary", styles["Heading1"]))
    summary_data = [
        ["Total Alerts", "Critical", "High", "Medium", "Users Monitored"],
        [str(len(alerts)), str(critical), str(high), str(medium), str(len(baselines))],
    ]
    summary_table = Table(summary_data, colWidths=[3.2*cm]*5)
    summary_table.setStyle(TableStyle([
        ("BACKGROUND",  (0,0), (-1,0), colors.HexColor("#1e1b4b")),
        ("TEXTCOLOR",   (0,0), (-1,0), colors.white),
        ("FONTNAME",    (0,0), (-1,0), "Helvetica-Bold"),
        ("FONTSIZE",    (0,0), (-1,-1), 11),
        ("ALIGN",       (0,0), (-1,-1), "CENTER"),
        ("ROWBACKGROUNDS", (0,1), (-1,-1), [colors.HexColor("#f5f3ff"), colors.white]),
        ("GRID",        (0,0), (-1,-1), 0.5, colors.HexColor("#c4b5fd")),
        ("FONTNAME",    (0,1), (-1,1), "Helvetica-Bold"),
        ("FONTSIZE",    (0,1), (-1,1), 14),
    ]))
    story.append(summary_table)
    story.append(Spacer(1, 0.5*cm))

    # Alerts Table
    story.append(Paragraph("Detected Threats", styles["Heading1"]))
    headers = ["Time", "User", "Severity", "Type", "MITRE", "Description"]
    rows    = [headers]
    for a in sorted(alerts, key=lambda x: x.risk_score, reverse=True):
        rows.append([
            a.dt.split(" ")[1],
            a.user,
            a.severity.value,
            a.alert_type.replace("_", " "),
            a.mitre_id,
            a.description[:60],
        ])

    col_widths = [1.8*cm, 3.5*cm, 2.2*cm, 4*cm, 2*cm, None]
    alert_table = Table(rows, colWidths=col_widths, repeatRows=1)

    ts = [
        ("BACKGROUND",     (0,0), (-1,0), colors.HexColor("#1e1b4b")),
        ("TEXTCOLOR",      (0,0), (-1,0), colors.white),
        ("FONTNAME",       (0,0), (-1,0), "Helvetica-Bold"),
        ("FONTSIZE",       (0,0), (-1,-1), 8),
        ("ALIGN",          (0,0), (-1,-1), "LEFT"),
        ("GRID",           (0,0), (-1,-1), 0.3, colors.lightgrey),
        ("ROWBACKGROUNDS", (1,0), (-1,-1), [colors.white, colors.HexColor("#faf5ff")]),
        ("VALIGN",         (0,0), (-1,-1), "MIDDLE"),
        ("TOPPADDING",     (0,0), (-1,-1), 4),
        ("BOTTOMPADDING",  (0,0), (-1,-1), 4),
    ]
    for i, a in enumerate(alerts, start=1):
        c = SEV_COLORS_RL.get(a.severity.value, colors.black)
        ts.append(("TEXTCOLOR", (2, i), (2, i), c))
        ts.append(("FONTNAME",  (2, i), (2, i), "Helvetica-Bold"))
    alert_table.setStyle(TableStyle(ts))
    story.append(alert_table)
    story.append(Spacer(1, 0.5*cm))

    # User Risk Summary
    story.append(Paragraph("User Risk Summary", styles["Heading1"]))
    user_rows = [["User", "Department", "Events", "Countries", "Alerts"]]
    alert_counts = {}
    for a in alerts:
        alert_counts[a.user] = alert_counts.get(a.user, 0) + 1

    for b in sorted(baselines.values(),
                     key=lambda x: alert_counts.get(x.username, 0), reverse=True):
        user_rows.append([
            b.username,
            b.department or "—",
            str(b.events_seen),
            ", ".join(sorted(b.typical_countries)) or "—",
            str(alert_counts.get(b.username, 0)),
        ])

    user_table = Table(user_rows, repeatRows=1)
    user_table.setStyle(TableStyle([
        ("BACKGROUND",     (0,0), (-1,0), colors.HexColor("#7c3aed")),
        ("TEXTCOLOR",      (0,0), (-1,0), colors.white),
        ("FONTNAME",       (0,0), (-1,0), "Helvetica-Bold"),
        ("FONTSIZE",       (0,0), (-1,-1), 9),
        ("GRID",           (0,0), (-1,-1), 0.3, colors.lightgrey),
        ("ROWBACKGROUNDS", (1,0), (-1,-1), [colors.white, colors.HexColor("#faf5ff")]),
        ("TOPPADDING",     (0,0), (-1,-1), 4),
        ("BOTTOMPADDING",  (0,0), (-1,-1), 4),
    ]))
    story.append(user_table)

    # Footer
    story.append(Spacer(1, 1*cm))
    story.append(HRFlowable(width="100%", thickness=1, color=colors.lightgrey))
    story.append(Paragraph(
        "Generated by ThreatLens — Open Source UEBA | MITRE ATT&CK Framework",
        ParagraphStyle("footer", fontSize=8, textColor=colors.grey, alignment=1)
    ))

    doc.build(story)
    return output


def _text_report(alerts, baselines, output, org_name) -> str:
    lines = [
        "=" * 60,
        f"  THREATLENS THREAT REPORT — {org_name}",
        f"  Generated: {datetime.now().strftime('%Y-%m-%d %H:%M')}",
        "=" * 60, "",
        f"Total Alerts: {len(alerts)}",
        f"Users Monitored: {len(baselines)}", "",
        "ALERTS", "-" * 40,
    ]
    for a in sorted(alerts, key=lambda x: x.risk_score, reverse=True):
        lines.append(f"[{a.severity.value}] {a.dt} | {a.user} | {a.alert_type}")
        lines.append(f"  {a.description}")
        lines.append(f"  MITRE: {a.mitre_id} — {a.mitre_name}")
        lines.append("")

    with open(output, "w", encoding="utf-8") as f:
        f.write("\n".join(lines))
    return output
