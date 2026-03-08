import time
import subprocess
import json
import os
from datetime import datetime, timedelta

try:
    from pyfiglet import Figlet
    HAS_FIGLET = True
except ImportError:
    HAS_FIGLET = False

SCAN_INTERVAL     = 2
MAX_ALERT_HIST    = 8
ALERT_LOG_FILE    = "alerts.log"
DEDUP_WINDOW_SECS = 30
BASELINE_SCANS    = 12

RED    = "\033[91m"; GREEN  = "\033[92m"; YELLOW = "\033[93m"
CYAN   = "\033[96m"; ORANGE = "\033[38;5;208m"; WHITE  = "\033[97m"
DIM    = "\033[2m";  BOLD   = "\033[1m";  RESET  = "\033[0m"

alert_history   = []
scan_count      = 0
start_time      = datetime.now()
last_alert_time = None
session_stats   = {"total_scans": 0, "alerts": 0, "suppressed": 0}

def classify_threat(features):
    """
    Priority-ordered classification. Each scenario has a unique dominant signal:
      S5 → chmod_count > 0
      S3 → write VERY HIGH + deletes  (cp/tar/rm)
      S3 → write VERY HIGH alone
      S4 → write MEDIUM + open MEDIUM (interpreters writing staging files)
      S1 → open HIGH, write~0, del=0  (sensitive file reads only)
      S2 → open HIGH + priv=1 + write~0  (sudoers read, no bulk writes)
      Fallback → generic anomaly

    privilege_used alone is NOT enough — the sudo process that runs
    log_parser.py can still leak as priv=1. It must combine with
    high open_count AND low write_count to indicate real escalation.
    """
    w  = features.get("write_count",    0)
    d  = features.get("delete_count",   0)
    c  = features.get("chmod_count",    0)
    sh = features.get("sensitive_hits", 0)   # auditd path watch hit count
    su = features.get("sudoers_hits",   0)   # /etc/sudoers specifically
    lh = features.get("log_hits",       0)   # /var/log/auth.log hits

    # S5: chmod OR log file access with deletion = log tampering
    if c > 0 or (lh > 0 and d > 0):
        return "LOG TAMPERING / ANTI-FORENSICS", RED

    # S5: log file reads alone (without chmod/delete, still suspicious)
    if lh >= 2:
        return "LOG TAMPERING / ANTI-FORENSICS", RED

    # S3: bulk writes + cleanup deletes
    if w > 100 and d > 5:
        return "DATA EXFILTRATION + CLEANUP", RED

    # S3: bulk writes alone
    if w > 100:
        return "BULK DATA EXFILTRATION", RED

    # S4: LotL — interpreters read sensitive files AND write staging data
    if sh >= 1 and w > 20:
        return "SUSPICIOUS SCRIPT EXECUTION (LotL)", ORANGE

    # S2: sudoers specifically accessed = privilege escalation recon
    if su >= 1:
        return "PRIVILEGE ESCALATION", ORANGE

    # S1: multiple sensitive file reads, no writes
    if sh >= 2 and w < 15:
        return "SENSITIVE FILE RECONNAISSANCE", YELLOW

    # S1 single hit: at least one sensitive read with no other signals
    if sh >= 1 and w < 15 and d == 0 and c == 0:
        return "SENSITIVE FILE RECONNAISSANCE", YELLOW

    # Generic high-delete
    if d > 20:
        return "FILE DELETION / ANTI-FORENSICS", RED

    return "ANOMALOUS BEHAVIOUR", YELLOW

def severity_level(confidence, features):
    w = features.get("write_count", 0)
    d = features.get("delete_count", 0)
    c = features.get("chmod_count", 0)
    destructive = w > 100 or d > 20 or c > 0
    if confidence >= 0.95 and destructive:
        return "CRITICAL", RED
    elif confidence >= 0.95 or (confidence >= 0.85 and destructive):
        return "HIGH", ORANGE
    elif confidence >= 0.75:
        return "MEDIUM", YELLOW
    else:
        return "LOW", DIM + YELLOW

def clear():
    os.system("clear")

def header():
    uptime = str(datetime.now() - start_time).split(".")[0]
    if HAS_FIGLET:
        f = Figlet(font='small')
        print(f"{CYAN}{BOLD}{f.renderText('HIDS Monitor')}{RESET}", end="")
    else:
        print(f"\n{CYAN}{BOLD}  ██╗  ██╗██╗██████╗ ███████╗")
        print(f"  ╚═╝  ╚═╝╚═╝╚═════╝ ╚══════╝{RESET}")
    print(f"  {WHITE}Host-Based Intrusion Detection System{RESET}")
    print(f"  {DIM}ML-powered syscall behavioral analysis{RESET}")
    print(f"  {DIM}{'─'*50}{RESET}")
    print(f"  {DIM}Uptime: {uptime}  │  Scans: {scan_count}  │  "
          f"Alerts: {session_stats['alerts']}  │  "
          f"Suppressed: {session_stats['suppressed']}{RESET}")
    print(f"  {DIM}{'─'*50}{RESET}\n")

def show_calibrating(scan_num, total=BASELINE_SCANS):
    filled = "█" * scan_num
    empty  = "░" * (total - scan_num)
    pct    = int(100 * scan_num / total)
    print(f"  {CYAN}{BOLD}◉ CALIBRATING BASELINE{RESET}")
    print(f"  {CYAN}  Learning your system's idle behaviour...{RESET}")
    print(f"  {DIM}  [{filled}{empty}] {pct}%  —  Scan {scan_num}/{total}{RESET}")
    print(f"  {DIM}  Do NOT run simulations yet.{RESET}\n")

def show_secure():
    print(f"  {GREEN}{BOLD}● SYSTEM SECURE{RESET}")
    print(f"  {GREEN}  No anomalies detected in current window{RESET}")
    print(f"  {DIM}  Next scan in {SCAN_INTERVAL}s...{RESET}\n")

def show_suppressed(output):
    confidence = output.get("confidence", 0)
    threat, _  = classify_threat(output.get("features", {}))
    next_time  = (last_alert_time + timedelta(seconds=DEDUP_WINDOW_SECS)).strftime('%H:%M:%S')
    print(f"  {YELLOW}⊘  ALERT SUPPRESSED (duplicate within {DEDUP_WINDOW_SECS}s){RESET}")
    print(f"  {DIM}  Threat: {threat}  |  Confidence: {confidence*100:.1f}%{RESET}")
    print(f"  {DIM}  Next unique alert after: {next_time}{RESET}\n")

def show_alert(output):
    global last_alert_time
    confidence   = output.get("confidence", 0)
    features     = output.get("features",   {})
    timestamp    = datetime.now().strftime("%H:%M:%S")
    threat, tcol = classify_threat(features)
    severity, sc = severity_level(confidence, features)
    last_alert_time = datetime.now()

    if HAS_FIGLET:
        f = Figlet(font='banner3-D')
        print(f"{RED}{BOLD}{f.renderText('ALERT!')}{RESET}")
    else:
        print(f"\n{RED}{BOLD}  ╔══════════════════════════════════════╗")
        print(f"  ║   ⚠   INTRUSION DETECTED   ⚠        ║")
        print(f"  ╚══════════════════════════════════════╝{RESET}\n")

    print(f"  {RED}{BOLD}⚠  INSIDER THREAT / INTRUSION DETECTED{RESET}")
    print(f"  {WHITE}Timestamp  : {timestamp}{RESET}")
    print(f"  {WHITE}Confidence : {confidence*100:.1f}%{RESET}")
    print(f"  {tcol}{BOLD}Threat Type: {threat}{RESET}")
    print(f"  {sc}Severity   : {severity}{RESET}\n")

    print(f"  {YELLOW}Behavioral Features:{RESET}")
    THRESHOLDS = {
        "open_count":      ("File Opens",       25),
        "read_count":      ("File Reads",       80),
        "write_count":     ("File Writes",      40),
        "exec_count":      ("Executions",        5),
        "delete_count":    ("Deletions",          3),
        "chmod_count":     ("Chmod Ops",          0),
        "sensitive_hits":  ("Sensitive Reads",    0),
        "sudoers_hits":    ("Sudoers Access",     0),
        "log_hits":        ("Log File Access",    0),
        "privilege_used":  ("Privilege Abuse",    0),
        "bulk_operation":  ("Bulk Operation",     0),
    }
    for key, (label, threshold) in THRESHOLDS.items():
        val = features.get(key, "N/A")
        if isinstance(val, int) and val > threshold:
            flag = f"{RED}▲ HIGH{RESET}"
        elif key in ("privilege_used", "bulk_operation", "chmod_count") and val and val > 0:
            flag = f"{RED}▲ ACTIVE{RESET}"
        else:
            flag = f"{GREEN}OK{RESET}"
        print(f"    {label:<20} {str(val):<8} {flag}")

    print()
    print('\a', end='', flush=True)
    os.system('paplay /usr/share/sounds/freedesktop/stereo/alarm-clock-elapsed.oga 2>/dev/null')

def show_alert_history():
    if not alert_history:
        return
    print(f"\n  {YELLOW}Recent Alerts:{RESET}")
    for entry in alert_history[-MAX_ALERT_HIST:]:
        conf        = f"{entry['confidence']*100:.0f}%"
        threat, _   = classify_threat(entry.get('features', {}))
        sev, _      = severity_level(entry['confidence'], entry.get('features', {}))
        print(f"  {DIM}  [{entry['time'][-8:]}] [{sev}] {threat} — {conf}{RESET}")

def log_alert(output):
    features = output.get("features", {})
    entry = {
        "time":       datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "confidence": output.get("confidence", 0),
        "features":   features,
        "threat":     classify_threat(features)[0],
        "severity":   severity_level(output.get("confidence", 0), features)[0],
    }
    alert_history.append(entry)
    try:
        with open(ALERT_LOG_FILE, "a") as f:
            f.write(json.dumps(entry) + "\n")
    except PermissionError:
        pass

def is_duplicate_alert():
    if last_alert_time is None:
        return False
    return (datetime.now() - last_alert_time).total_seconds() < DEDUP_WINDOW_SECS

def generate_session_report():
    if not alert_history:
        return
    threat_counts = {}
    for a in alert_history:
        t = a.get("threat", "Unknown")
        threat_counts[t] = threat_counts.get(t, 0) + 1
    report = {
        "session_start":      start_time.strftime("%Y-%m-%d %H:%M:%S"),
        "session_end":        datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "duration":           str(datetime.now() - start_time).split(".")[0],
        "total_scans":        session_stats["total_scans"],
        "unique_alerts":      session_stats["alerts"],
        "suppressed":         session_stats["suppressed"],
        "threat_breakdown":   threat_counts,
        "highest_confidence": max(a["confidence"] for a in alert_history),
        "alerts":             alert_history,
    }
    with open("session_report.json", "w") as f:
        json.dump(report, f, indent=2)
    print(f"\n  {CYAN}Session report saved → session_report.json{RESET}")

def monitor():
    global scan_count
    clear()
    if HAS_FIGLET:
        f = Figlet(font='slant')
        print(f"{CYAN}{BOLD}{f.renderText('HIDS')}{RESET}")
    print(f"  {GREEN}Starting HIDS Monitor...{RESET}")
    print(f"  {DIM}Scan interval : {SCAN_INTERVAL}s  |  Dedup window: {DEDUP_WINDOW_SECS}s{RESET}\n")

    with open("last_timestamp.txt", "w") as f:
        f.write(time.strftime("%H:%M:%S"))
    for sf in ("baseline.json", "proc_state.json", "cmdline_state.json"):
        if os.path.exists(sf):
            os.remove(sf)

    time.sleep(2)

    try:
        while True:
            scan_count += 1
            session_stats["total_scans"] += 1
            clear()
            header()

            result = subprocess.run(
                ["sudo", "python3", "log_parser.py"],
                capture_output=True, text=True,
                env={**os.environ, "HIDS_MONITOR_PID": str(os.getpid())}
            )

            try:
                if "Detection Result:" in result.stdout:
                    json_part = result.stdout.split("Detection Result:")[-1].strip()
                    output    = json.loads(json_part)

                    if output.get("status") == "calibrating":
                        try:
                            with open("baseline.json") as bf:
                                b = json.load(bf)
                            show_calibrating(len(b.get("scans", [])))
                        except:
                            show_calibrating(min(scan_count, BASELINE_SCANS))
                    elif output.get("prediction") == 1:
                        if is_duplicate_alert():
                            session_stats["suppressed"] += 1
                            show_suppressed(output)
                        else:
                            session_stats["alerts"] += 1
                            show_alert(output)
                            log_alert(output)
                    else:
                        show_secure()

                    show_alert_history()
                else:
                    print(f"  {DIM}● Waiting for audit events...{RESET}\n")

            except json.JSONDecodeError:
                print(f"  {DIM}● Waiting for audit data...{RESET}\n")
            except Exception as e:
                print(f"  {RED}Parser error: {e}{RESET}\n")

            time.sleep(SCAN_INTERVAL)

    except KeyboardInterrupt:
        generate_session_report()

if __name__ == "__main__":
    monitor()