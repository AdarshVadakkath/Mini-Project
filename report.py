#!/usr/bin/env python3
"""
HIDS Session Report Viewer
---------------------------
Run after monitor.py session to view a summary.
Usage: python3 report.py [session_report.json]
"""

import json, sys, os
from datetime import datetime

RED    = "\033[91m"; GREEN  = "\033[92m"; YELLOW = "\033[93m"
CYAN   = "\033[96m"; ORANGE = "\033[38;5;208m"; WHITE  = "\033[97m"
DIM    = "\033[2m";  BOLD   = "\033[1m";  RESET  = "\033[0m"

def severity_color(sev):
    return {
        "CRITICAL": RED, "HIGH": ORANGE,
        "MEDIUM": YELLOW, "LOW": DIM
    }.get(sev, RESET)

def load_report(path):
    try:
        with open(path) as f:
            return json.load(f)
    except FileNotFoundError:
        # Fall back to alerts.log
        alerts = []
        try:
            with open("alerts.log") as f:
                for line in f:
                    line = line.strip()
                    if line:
                        try:
                            alerts.append(json.loads(line))
                        except:
                            pass
        except FileNotFoundError:
            print(f"{RED}No report file or alerts.log found.{RESET}")
            sys.exit(1)
        return {"alerts": alerts, "from_log": True}

def print_report(report):
    os.system("clear")
    print(f"\n{CYAN}{BOLD}{'═'*55}")
    print(f"  HIDS — Session Report")
    print(f"{'═'*55}{RESET}\n")

    if not report.get("from_log"):
        print(f"  {WHITE}Session Start  : {report.get('session_start', 'N/A')}{RESET}")
        print(f"  {WHITE}Session End    : {report.get('session_end',   'N/A')}{RESET}")
        print(f"  {WHITE}Duration       : {report.get('duration',      'N/A')}{RESET}")
        print(f"  {WHITE}Total Scans    : {report.get('total_scans',   'N/A')}{RESET}")
        print(f"  {GREEN}Unique Alerts  : {report.get('unique_alerts', 0)}{RESET}")
        print(f"  {DIM}Suppressed     : {report.get('suppressed',     0)}{RESET}")

        if report.get("highest_confidence"):
            print(f"  {RED}Peak Confidence: {report['highest_confidence']*100:.1f}%{RESET}")

        # Threat breakdown
        breakdown = report.get("threat_breakdown", {})
        if breakdown:
            print(f"\n  {YELLOW}{BOLD}Threat Breakdown:{RESET}")
            for threat, count in sorted(breakdown.items(), key=lambda x: -x[1]):
                bar = "█" * min(count * 3, 30)
                print(f"  {YELLOW}  {threat:<40} {bar} {count}x{RESET}")

    alerts = report.get("alerts", [])
    if not alerts:
        print(f"\n  {GREEN}No alerts in this session.{RESET}")
        return

    print(f"\n  {YELLOW}{BOLD}Alert Log ({len(alerts)} events):{RESET}")
    print(f"  {DIM}{'─'*53}{RESET}")

    prev_threat = None
    for a in alerts:
        t    = a.get("threat", "ANOMALOUS BEHAVIOUR")
        sev  = a.get("severity", "HIGH")
        conf = a.get("confidence", 0)
        ts   = a.get("time", "")[-8:]
        f    = a.get("features", {})
        col  = severity_color(sev)

        # Group consecutive same-threat alerts
        if t != prev_threat:
            print(f"\n  {col}{BOLD}[{sev}] {t}{RESET}")
            prev_threat = t

        feat_str = (f"open={f.get('open_count',0)} "
                    f"read={f.get('read_count',0)} "
                    f"write={f.get('write_count',0)} "
                    f"exec={f.get('exec_count',0)} "
                    f"del={f.get('delete_count',0)}")
        print(f"  {DIM}  [{ts}] conf={conf*100:.0f}%  {feat_str}{RESET}")

    print(f"\n{CYAN}{'═'*55}{RESET}\n")

if __name__ == "__main__":
    path = sys.argv[1] if len(sys.argv) > 1 else "session_report.json"
    report = load_report(path)
    print_report(report)
    print(f"  {DIM}(Tip: run after each monitor.py session — Ctrl+C saves report){RESET}\n")
