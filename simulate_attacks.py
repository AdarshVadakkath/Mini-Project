"""
HIDS Attack Simulator — v3
---------------------------
Each scenario now generates DISTINCT auditd-observable signals:

  S1 Recon      → sensitive path reads  → open_count HIGH, write=0
  S2 Privesc    → sudoers/shadow reads  → open_count HIGH + priv=1
  S3 Exfil      → cp/tar bulk writes    → write_count VERY HIGH + deletes
  S4 LotL       → interpreter + writes  → write_count MEDIUM + open MEDIUM
  S5 LogTamper  → chmod + log reads     → chmod_count > 0 + sensitive log boost

Usage:
    python3 simulate_attacks.py [1-5|all]
"""

import subprocess, time, sys, os

RED    = "\033[91m"; YELLOW = "\033[93m"; GREEN  = "\033[92m"
CYAN   = "\033[96m"; RESET  = "\033[0m";  BOLD   = "\033[1m"

def banner(title, color=CYAN):
    print(f"\n{color}{BOLD}{'─'*55}")
    print(f"  {title}")
    print(f"{'─'*55}{RESET}\n")

def run(cmd, desc=""):
    if desc:
        print(f"  {YELLOW}▶ {desc}{RESET}")
    try:
        result = subprocess.run(cmd, shell=True, capture_output=True,
                                text=True, timeout=15)
        out = result.stdout.strip()
        if out:
            print(f"  {out[:200]}{'...' if len(out)>200 else ''}")
    except subprocess.TimeoutExpired:
        print(f"  {YELLOW}(timed out — expected){RESET}")
    except Exception as e:
        print(f"  {RED}Error: {e}{RESET}")

def pause(s=3):
    time.sleep(s)

# ──────────────────────────────────────────────
# S1: Sensitive File Reconnaissance
# Signal: multiple sensitive path reads → open_count spike via auditd boost
# ──────────────────────────────────────────────
def scenario_1():
    banner("SCENARIO 1: Sensitive File Reconnaissance", RED)
    print("  Attacker reads credential and config files.\n")

    # Each of these triggers an auditd -w file-watch → open_count += 8 per file
    run("cat /etc/passwd",                    "Reading /etc/passwd")
    pause()
    run("cat /etc/group",                     "Reading /etc/group")
    pause()
    run("cat /etc/passwd | grep -v nologin",  "Filtering live user accounts")
    pause()
    run("cat /etc/group | grep sudo",         "Finding sudo group members")
    pause()
    run("ls -la /home/",                      "Listing home directories")
    pause()
    run("find /home -name '*.ssh' -o -name 'id_rsa' 2>/dev/null", "Hunting SSH keys")
    pause()
    run("cat /etc/passwd",                    "Re-reading passwd (persistence check)")
    pause()
    run("cat /etc/group",                     "Re-reading group file")
    pause()
    run("find /etc -name '*.conf' 2>/dev/null | head -10", "Scanning config files")

    print(f"\n  {RED}▲ Expected: open_count HIGH (sensitive path boosts), write=0, del=0{RESET}")
    print(f"  {RED}▲ Classifier → SENSITIVE FILE RECONNAISSANCE{RESET}")

# ──────────────────────────────────────────────
# S2: Privilege Escalation
# Signal: sudoers/shadow reads + privilege_used=1
# ──────────────────────────────────────────────
def scenario_2():
    banner("SCENARIO 2: Privilege Escalation Attempt", RED)
    print("  Attacker reads privilege config and hunts SUID binaries.\n")

    run("id",                                 "Checking current identity")
    pause()
    run("cat /etc/sudoers 2>/dev/null",       "Reading sudoers (triggers auditd watch)")
    pause()
    run("cat /etc/sudoers 2>/dev/null",       "Re-reading sudoers (persistence)")
    pause()
    run("ls -la /etc/sudoers.d/ 2>/dev/null", "Checking sudoers.d directory")
    pause()
    run("sudo -l 2>/dev/null",                "Listing allowed sudo commands")
    pause()
    run("find / -perm -4000 -type f 2>/dev/null | head -15", "Finding SUID binaries")
    pause()
    run("cat /etc/passwd | awk -F: '$3==0'",  "Finding UID 0 accounts")
    pause()
    run("sudo -l 2>/dev/null",                "Re-checking sudo permissions")
    pause()
    run("env | grep -i path",                 "Checking PATH for hijacking")

    print(f"\n  {RED}▲ Expected: open_count HIGH (sudoers boost), privilege_used=1{RESET}")
    print(f"  {RED}▲ Classifier → PRIVILEGE ESCALATION{RESET}")

# ──────────────────────────────────────────────
# S3: Bulk Data Exfiltration
# Signal: very high write_count from cp/tar + deletes from cleanup
# ──────────────────────────────────────────────
def scenario_3():
    banner("SCENARIO 3: Bulk Data Exfiltration", RED)
    print("  Attacker bulk-copies and archives sensitive data.\n")

    run("mkdir -p /tmp/hids_sim_data",        "Creating staging directory")
    run("for i in $(seq 1 50); do dd if=/dev/urandom bs=1K count=4 2>/dev/null | base64 > /tmp/hids_sim_data/doc_$i.txt; done",
        "Writing 50 fake sensitive files (200KB total)")
    pause()
    run("cp -r /tmp/hids_sim_data /tmp/exfil_staging", "Bulk copying files")
    pause()
    run("tar -czf /tmp/exfil_pack.tar.gz /tmp/exfil_staging/ 2>/dev/null",
        "Archiving for exfiltration")
    pause()
    run("wc -c /tmp/exfil_pack.tar.gz",       "Checking archive size")
    pause()
    run("cp /tmp/exfil_pack.tar.gz /tmp/backup_$(date +%s).tar.gz 2>/dev/null",
        "Creating decoy backup copy")
    pause()
    run("rm -rf /tmp/hids_sim_data /tmp/exfil_staging /tmp/exfil_pack.tar.gz /tmp/backup_*.tar.gz",
        "Covering tracks (mass delete)")

    print(f"\n  {RED}▲ Expected: write_count VERY HIGH, delete_count HIGH{RESET}")
    print(f"  {RED}▲ Classifier → DATA EXFILTRATION + CLEANUP{RESET}")

# ──────────────────────────────────────────────
# S4: Living-off-the-Land Script Execution
# Signal: interpreter writes + sensitive reads via interpreters
# ──────────────────────────────────────────────
def scenario_4():
    banner("SCENARIO 4: Living-off-the-Land (LotL)", RED)
    print("  Attacker uses built-in tools for recon and data staging.\n")

    # These interpreters reading /etc/passwd trigger auditd path watch → open boost
    run("python3 -c \"import os; [print(l) for l in open('/etc/passwd')]\"",
        "Python reading /etc/passwd")
    pause()
    run("awk -F: '{print $1, $3}' /etc/passwd",
        "awk parsing user accounts from /etc/passwd")
    pause()
    run("perl -ne 'print if /bash/' /etc/passwd 2>/dev/null",
        "Perl filtering shell users from /etc/passwd")
    pause()
    # Write-heavy operations to spike write_count
    run("python3 -c \"data='A'*8192; [open(f'/tmp/.hids_lot_{i}','w').write(data) for i in range(20)]\"",
        "Python writing staged payload files")
    pause()
    run("bash -c 'for f in /proc/*/status; do cat $f 2>/dev/null; done | grep -c Name'",
        "Bash enumerating all processes via /proc")
    pause()
    run("find /etc -readable -type f 2>/dev/null | head -20",
        "Finding readable config files")
    pause()
    run("python3 -c \"import subprocess; print(subprocess.check_output(['id']).decode())\"",
        "Python executing system command")
    pause()
    run("rm -f /tmp/.hids_lot_* 2>/dev/null", "Cleanup")

    print(f"\n  {RED}▲ Expected: write_count MEDIUM, open_count elevated (passwd reads){RESET}")
    print(f"  {RED}▲ Classifier → SUSPICIOUS SCRIPT EXECUTION (LotL){RESET}")

# ──────────────────────────────────────────────
# S5: Log Tampering
# Signal: chmod_count > 0 + sensitive log reads + some deletes
# ──────────────────────────────────────────────
def scenario_5():
    banner("SCENARIO 5: Log Tampering & Cleanup", RED)
    print("  Attacker reads and attempts to modify logs to cover tracks.\n")

    # Reading watched log files → auditd -w /var/log/auth.log fires
    run("cat /var/log/auth.log 2>/dev/null | tail -30",
        "Reading auth.log (triggers auditd watch)")
    pause()
    run("cat /var/log/auth.log 2>/dev/null | grep -i 'sudo\\|su\\|fail'",
        "Searching auth.log for privilege events")
    pause()
    run("cat /var/log/syslog 2>/dev/null | tail -20",
        "Reading syslog")
    pause()
    # chmod on a real file the attacker would modify
    run("touch /tmp/hids_log_sim.log && chmod 777 /tmp/hids_log_sim.log",
        "chmod 777 on staged log file (triggers auditd chmod rule)")
    pause()
    run("chmod 600 /tmp/hids_log_sim.log",
        "chmod 600 — locking down modified log")
    pause()
    run("cat /var/log/auth.log 2>/dev/null | tail -50",
        "Re-reading auth.log (finding own traces)")
    pause()
    run("ls -la /var/log/ | head -20",        "Enumerating all log files")
    pause()
    run("find /var/log -type f -name '*.log' 2>/dev/null | xargs wc -l 2>/dev/null | tail -10",
        "Measuring log file sizes")
    pause()
    run("history -c 2>/dev/null; rm -f /tmp/hids_log_sim.log",
        "Clearing history and cleanup")

    print(f"\n  {RED}▲ Expected: chmod_count > 0, open_count elevated (auth.log boost){RESET}")
    print(f"  {RED}▲ Classifier → LOG TAMPERING / ANTI-FORENSICS{RESET}")

# ──────────────────────────────────────────────
SCENARIOS = {"1": scenario_1, "2": scenario_2, "3": scenario_3,
             "4": scenario_4, "5": scenario_5}

if __name__ == "__main__":
    print(f"\n{CYAN}{BOLD}")
    print("  ██╗  ██╗██╗██████╗ ███████╗")
    print("  ██║  ██║██║██╔══██╗██╔════╝")
    print("  ███████║██║██║  ██║███████╗")
    print("  ██╔══██║██║██║  ██║╚════██║")
    print("  ██║  ██║██║██████╔╝███████║")
    print("  ╚═╝  ╚═╝╚═╝╚═════╝ ╚══════╝")
    print(f"  Attack Simulator v3.0{RESET}")
    print(f"\n  {YELLOW}⚠  Educational use only — your own system only{RESET}")
    print(f"  {YELLOW}⚠  Make sure monitor.py is running and SECURE before starting{RESET}\n")

    if len(sys.argv) < 2:
        print("  Usage:")
        for k, fn in SCENARIOS.items():
            print(f"    python3 simulate_attacks.py {k}")
        print("    python3 simulate_attacks.py all\n")
        sys.exit(0)

    arg = sys.argv[1].lower()
    if arg == "all":
        for key, fn in SCENARIOS.items():
            fn()
            print(f"\n  {GREEN}Waiting 8s before next scenario...{RESET}\n")
            time.sleep(8)
        print(f"\n{GREEN}{BOLD}  All scenarios complete. Check monitor.py for alerts.{RESET}\n")
    elif arg in SCENARIOS:
        SCENARIOS[arg]()
        print(f"\n{GREEN}  Scenario {arg} complete.{RESET}\n")
    else:
        print(f"{RED}  Unknown: {arg}{RESET}")
