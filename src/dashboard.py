"""dashboard.py — Live Rich terminal dashboard for ThreatLens."""
from __future__ import annotations
import time, threading
from collections import deque
from datetime import datetime
from rich.console import Console
from rich.layout import Layout
from rich.live import Live
from rich.panel import Panel
from rich.table import Table
from rich.text import Text
from rich import box
from .analyzer import LogEvent, Alert, ThreatLens, UserProfile, RiskLevel

console = Console()
RISK_COLOR = {"LOW":"cyan","MEDIUM":"yellow","HIGH":"red","CRITICAL":"bold red"}
RISK_ICON  = {"LOW":"🔵","MEDIUM":"🟡","HIGH":"🔴","CRITICAL":"💀"}

class Dashboard:
    def __init__(self, engine, max_events=25, max_alerts=20):
        self.engine  = engine
        self.events  = deque(maxlen=max_events)
        self.alerts  = deque(maxlen=max_alerts)
        self._lock   = threading.Lock()
        self._start  = time.time()
        self._total  = 0

    def on_event(self, event):
        fired = self.engine.ingest(event)
        with self._lock:
            self.events.append(event)
            self.alerts.extend(fired)
            self._total += 1

    def _header(self):
        now = datetime.now().strftime("%Y-%m-%d  %H:%M:%S")
        with self._lock:
            critical = sum(1 for a in self.alerts if a.risk == RiskLevel.CRITICAL)
        t = Text(justify="center")
        t.append("  🧠  THREATLENS — UEBA  ", style="bold white on #0a0a1a")
        t.append(f"  {now}  events: {self._total}  ", style="bold cyan")
        if critical: t.append(f"  💀 {critical} CRITICAL  ", style="bold red")
        return Panel(t, border_style="cyan", padding=(0,1))

    def _events_table(self):
        t = Table(box=box.SIMPLE_HEAD, header_style="bold cyan", expand=True)
        t.add_column("Time",10); t.add_column("User",10); t.add_column("Type",14)
        t.add_column("Details",min_width=25); t.add_column("IP",15,style="grey50")
        with self._lock: events = list(self.events)
        for ev in reversed(events):
            dt     = datetime.fromtimestamp(ev.timestamp).strftime("%H:%M:%S")
            col    = "green" if ev.success else "red"
            icon   = "✓" if ev.success else "✗"
            detail = ev.destination[:28] if ev.destination else "—"
            if ev.bytes_moved > 0: detail += f" ({ev.bytes_moved/1048576:.0f}MB)"
            t.add_row(dt, f"[bold]{ev.user}[/bold]",
                      f"[{col}]{icon} {ev.event_type.value}[/{col}]", detail, ev.source_ip)
        return Panel(t, title="[bold cyan]📋 Live Event Feed[/bold cyan]", border_style="grey23")

    def _user_table(self):
        t = Table(box=box.SIMPLE_HEAD, header_style="bold magenta", expand=True)
        t.add_column("User",12); t.add_column("Events",8,justify="right")
        t.add_column("Countries",12,justify="center"); t.add_column("Status",12,justify="center")
        profiles = list(self.engine.profiles.values())
        with self._lock: ua = {}; [ua.setdefault(a.user,[]).append(a) for a in self.alerts]
        profiles.sort(key=lambda p: len(ua.get(p.username,[])), reverse=True)
        for p in profiles:
            al = ua.get(p.username,[])
            c  = sum(1 for a in al if a.risk == RiskLevel.CRITICAL)
            h  = sum(1 for a in al if a.risk == RiskLevel.HIGH)
            countries = ", ".join(p.countries) if p.countries else "SA"
            if c > 0:   status = Text("💀 CRITICAL","bold red")
            elif h > 0: status = Text("🔴 HIGH","red")
            elif al:    status = Text("🟡 MEDIUM","yellow")
            else:       status = Text("🟢 CLEAN","green")
            t.add_row(f"[bold]{p.username}[/bold]", str(p.total_events), countries, status)
        return Panel(t, title="[bold magenta]👤 User Risk Profiles[/bold magenta]", border_style="grey23")

    def _alerts_panel(self):
        t = Table(box=box.SIMPLE_HEAD, header_style="bold white", expand=True)
        t.add_column("",3); t.add_column("Time",10); t.add_column("User",10)
        t.add_column("Risk",10); t.add_column("Type",22); t.add_column("MITRE",8,style="grey50")
        t.add_column("Detail",min_width=40)
        with self._lock: alerts = list(self.alerts)
        for al in reversed(alerts):
            color = RISK_COLOR.get(al.risk,"white"); icon = RISK_ICON.get(al.risk,"•")
            t.add_row(icon, al.dt.split(" ")[1], f"[bold]{al.user}[/bold]",
                      f"[{color}]{al.risk}[/{color}]", al.alert_type, al.mitre_id, al.detail[:65])
        crit  = sum(1 for a in alerts if a.risk == RiskLevel.CRITICAL)
        tc    = "bold red" if crit else "bold yellow" if alerts else "bold green"
        return Panel(t, title=f"[{tc}]🚨 Alerts ({len(alerts)}, {crit} critical)[/{tc}]", border_style="grey23")

    def _build(self):
        layout = Layout()
        layout.split_column(Layout(name="h",size=3), Layout(name="body"), Layout(name="alerts",size=12))
        layout["body"].split_row(Layout(name="events"), Layout(name="users"))
        layout["h"].update(self._header()); layout["events"].update(self._events_table())
        layout["users"].update(self._user_table()); layout["alerts"].update(self._alerts_panel())
        return layout

    def run(self, source_fn, stop_event=None):
        t = threading.Thread(target=source_fn, daemon=True); t.start()
        with Live(self._build(), refresh_per_second=2, screen=True) as live:
            try:
                while True:
                    time.sleep(0.5); live.update(self._build())
                    if stop_event and stop_event.is_set(): break
            except KeyboardInterrupt: pass
        console.print("\n[cyan]ThreatLens stopped. Saved to threatlens.db 👋[/cyan]\n")
