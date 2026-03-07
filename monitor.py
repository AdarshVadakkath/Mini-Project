"""
HIDS Monitor — Real-Time Detection Dashboard
---------------------------------------------
Watches auditd logs continuously, classifies syscall windows,
and displays alerts in the terminal.

Improvements over v1:
- Renamed from Ransomware to Insider/Intrusion detection
- Shows feature values that triggered the alert
- Shows confidence score prominently
- Alert history log in terminal
- Cleaner dashboard layout
"""

import time
import subprocess
import json
import os
from datetime import datetime

try:
    from pyfiglet import Figlet
    HAS_FIGLET = True
except ImportError:
    HAS_FIGLET = False

# ─────────────────────────────────────────────
# Config
# ─────────────────────────────────────────────
SCAN_INTERVAL   = 5     # seconds between each scan
MAX_ALERT_HIST  = 8     # alerts shown in history panel
ALERT_LOG_FILE  = "alerts.log"

# ─────────────────────────────────────────────
# Colors
# ─────────────────────────────────────────────
RED    = "\033[91m"
GREEN  = "\033[92m"
YELLOW = "\033[93m"
CYAN   = "\033[96m"
WHITE  = "\033[97m"
DIM    = "\033[2m"
BOLD   = "\033[1m"
RESET  = "\033[0m"

alert_history = []
scan_count    = 0
start_time    = datetime.now()

# ─────────────────────────────────────────────
# Display Helpers
# ─────────────────────────────────────────────
def clear():
    os.system("clear")

def header():
    uptime = str(datetime.now() - start_time).split(".")[0]
    if HAS_FIGLET:
        f = Figlet(font='small')
        print(f"{CYAN}{BOLD}{f.renderText('HIDS Monitor')}{RESET}", end="")
    else:
        print(f"\n{CYAN}{BOLD}  ██╗  ██╗██╗██████╗ ███████╗")
        print(f"  ██║  ██║██║██╔══██╗██╔════╝")
        print(f"  ███████║██║██║  ██║███████╗")
        print(f"  ██╔══██║██║██║  ██║╚════██║")
        print(f"  ██║  ██║██║██████╔╝███████║")
        print(f"  ╚═╝  ╚═╝╚═╝╚═════╝ ╚══════╝{RESET}")

    print(f"  {WHITE}Host-Based Intrusion Detection System{RESET}")
    print(f"  {DIM}ML-powered syscall behavioral analysis{RESET}")
    print(f"  {DIM}{'─'*45}{RESET}")
    print(f"  {DIM}Uptime: {uptime}  │  Scans: {scan_count}  │  Alerts: {len(alert_history)}{RESET}")
    print(f"  {DIM}{'─'*45}{RESET}\n")

def show_secure():
    print(f"  {GREEN}{BOLD}● SYSTEM SECURE{RESET}")
    print(f"  {GREEN}  No anomalies detected in current window{RESET}")
    print(f"  {DIM}  Next scan in {SCAN_INTERVAL}s...{RESET}\n")

def show_alert(output):
    confidence = output.get("confidence", 0)
    features   = output.get("features", {})
    timestamp  = datetime.now().strftime("%H:%M:%S")

    # Big alert banner
    if HAS_FIGLET:
        f = Figlet(font='banner3-D')
        print(f"{RED}{BOLD}{f.renderText('ALERT!')}{RESET}")
    else:
        print(f"\n{RED}{BOLD}")
        print("  ╔══════════════════════════════════════╗")
        print("  ║   ⚠  INTRUSION DETECTED  ⚠          ║")
        print("  ╚══════════════════════════════════════╝")
        print(RESET)

    print(f"  {RED}{BOLD}⚠  INSIDER THREAT / INTRUSION DETECTED{RESET}")
    print(f"  {WHITE}Timestamp  : {timestamp}{RESET}")
    print(f"  {WHITE}Confidence : {confidence*100:.1f}%{RESET}")
    print()

    # Show which features triggered
    print(f"  {YELLOW}Behavioral Features Detected:{RESET}")
    THRESHOLDS = {
        "open_count":     ("File Opens",     30),
        "read_count":     ("File Reads",     80),
        "write_count":    ("File Writes",    40),
        "exec_count":     ("Executions",     10),
        "delete_count":   ("Deletions",       3),
        "chmod_count":    ("Chmod Ops",       3),
        "privilege_used": ("Privilege Abuse", 0),
        "bulk_operation": ("Bulk Operation",  0),
    }
    for key, (label, threshold) in THRESHOLDS.items():
        val = features.get(key, "N/A")
        if isinstance(val, int) and val > threshold:
            flag = f"{RED}▲ HIGH{RESET}"
        elif key in ("privilege_used", "bulk_operation") and val == 1:
            flag = f"{RED}▲ ACTIVE{RESET}"
        else:
            flag = f"{GREEN}OK{RESET}"
        print(f"    {label:<20} {str(val):<8} {flag}")

    print()

    # Beep + optional sound
    print('\a', end='', flush=True)
    os.system('paplay /usr/share/sounds/freedesktop/stereo/alarm-clock-elapsed.oga 2>/dev/null')

def show_alert_history():
    if not alert_history:
        return
    print(f"\n  {YELLOW}Recent Alerts:{RESET}")
    for entry in alert_history[-MAX_ALERT_HIST:]:
        conf_str = f"{entry['confidence']*100:.0f}%" if entry['confidence'] else "N/A"
        print(f"  {DIM}  [{entry['time']}] Intrusion — Confidence: {conf_str}{RESET}")

def log_alert(output):
    entry = {
        "time": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "confidence": output.get("confidence", 0),
        "features": output.get("features", {})
    }
    alert_history.append(entry)
    try:
        with open(ALERT_LOG_FILE, "a") as f:
            f.write(json.dumps(entry) + "\n")
    except PermissionError:
        # alerts.log owned by root from a previous sudo run
        # fix with: sudo chown $USER alerts.log
        pass

# ─────────────────────────────────────────────
# Main Monitor Loop
# ─────────────────────────────────────────────
def monitor():
    global scan_count

    clear()
    if HAS_FIGLET:
        f = Figlet(font='slant')
        print(f"{CYAN}{BOLD}{f.renderText('HIDS')}{RESET}")
    print(f"  {GREEN}Starting HIDS Monitor...{RESET}")
    print(f"  {DIM}Scan interval: {SCAN_INTERVAL}s{RESET}\n")
    time.sleep(2)

    while True:
        scan_count += 1
        clear()
        header()

        result = subprocess.run(
            ["python3", "log_parser.py"],
            capture_output=True, text=True
        )

        try:
            if "Detection Result:" in result.stdout:
                json_part = result.stdout.split("Detection Result:")[-1].strip()
                output = json.loads(json_part)

                if output.get("prediction") == 1:
                    show_alert(output)
                    log_alert(output)
                else:
                    show_secure()

                show_alert_history()

            else:
                # No audit logs yet (auditd might not have data in this window)
                print(f"  {DIM}● Waiting for audit events...{RESET}")
                print(f"  {DIM}  (Make sure auditd rules are set — see setup guide){RESET}\n")

        except json.JSONDecodeError:
            print(f"  {DIM}● Waiting for audit data...{RESET}\n")
        except Exception as e:
            print(f"  {RED}Parser error: {e}{RESET}\n")

        time.sleep(SCAN_INTERVAL)

if __name__ == "__main__":
    monitor()
