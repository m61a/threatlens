#!/usr/bin/env python3
"""ThreatLens CLI"""
import threading, click
from rich.console import Console
from .analyzer import ThreatLens
from .parser import mock_traffic_generator, parse_csv
from .dashboard import Dashboard
console = Console()

@click.group()
def cli():
    """🧠 ThreatLens — User & Entity Behavior Analytics (UEBA)"""

@cli.command()
@click.option("--speed", "-s", default=0.2, show_default=True)
@click.option("--db",    default="threatlens.db", show_default=True)
def demo(speed, db):
    """Run with simulated insider threat (no setup needed)."""
    console.print("[cyan]Starting ThreatLens DEMO — simulating insider threat…[/cyan]")
    engine = ThreatLens(db_path=db)
    dash   = Dashboard(engine)
    stop   = threading.Event()
    def _src(): mock_traffic_generator(dash.on_event, speed=speed, stop_event=stop)
    dash.run(_src, stop_event=stop)

@cli.command()
@click.argument("csv_file", type=click.Path(exists=True))
@click.option("--db",          default="threatlens.db", show_default=True)
@click.option("--json-output", is_flag=True, default=False)
def analyze(csv_file, db, json_output):
    """Analyze a CSV log file."""
    engine = ThreatLens(db_path=db)
    count  = 0
    for event in parse_csv(csv_file):
        engine.ingest(event)
        count += 1
    console.print(f"[bold]Processed {count} events. {len(engine.all_alerts)} alerts found.[/bold]")
    if json_output:
        import json
        console.print_json(json.dumps([
            {"time": a.dt, "user": a.user, "type": a.alert_type,
             "risk": a.risk, "mitre": a.mitre_id, "detail": a.detail}
            for a in engine.all_alerts], indent=2))

@cli.command()
@click.option("--db",    default="threatlens.db", show_default=True)
@click.option("--limit", default=20, show_default=True)
@click.option("--user",  default=None)
def alerts(db, limit, user):
    """Show stored alerts."""
    import os
    from datetime import datetime
    from rich.table import Table
    from rich import box
    if not os.path.exists(db):
        console.print(f"[yellow]No database at {db}[/yellow]"); return
    from .analyzer import AlertStore
    store   = AlertStore(db)
    records = store.by_user(user) if user else store.recent(limit)
    if not records:
        console.print("[green]No alerts.[/green]"); return
    t = Table(box=box.ROUNDED, header_style="bold magenta")
    t.add_column("ID"); t.add_column("Time"); t.add_column("User")
    t.add_column("Risk"); t.add_column("MITRE"); t.add_column("Detail", min_width=40)
    for r in records:
        dt  = datetime.fromtimestamp(r["timestamp"]).strftime("%H:%M:%S")
        col = {"CRITICAL":"bold red","HIGH":"red","MEDIUM":"yellow","LOW":"cyan"}.get(r["risk"],"white")
        t.add_row(str(r["id"]), dt, r["user"],
                  f"[{col}]{r['risk']}[/{col}]", r["mitre_id"], r["detail"][:65])
    console.print(t)
