"""
HIDS Attack Simulator
---------------------
Simulates realistic insider attack scenarios on a Linux system.
Run this in a SEPARATE terminal while monitor.py is running.

Usage:
    python3 simulate_attacks.py [scenario_number]
    python3 simulate_attacks.py all    # run all scenarios sequentially

Scenarios:
    1 - Sensitive file reconnaissance
    2 - Privilege escalation attempt
    3 - Bulk data exfiltration
    4 - Suspicious script execution
    5 - Log tampering / cleanup
"""

import subprocess
import time
import sys
import os

RED    = "\033[91m"
YELLOW = "\033[93m"
GREEN  = "\033[92m"
CYAN   = "\033[96m"
RESET  = "\033[0m"
BOLD   = "\033[1m"

def banner(title, color=CYAN):
    print(f"\n{color}{BOLD}{'─'*55}")
    print(f"  {title}")
    print(f"{'─'*55}{RESET}\n")

def run_cmd(cmd, description=""):
    if description:
        print(f"  {YELLOW}▶ {description}{RESET}")
    try:
        result = subprocess.run(cmd, shell=True, capture_output=True, text=True, timeout=10)
        if result.stdout.strip():
            # Truncate long output
            out = result.stdout.strip()
            if len(out) > 200:
                out = out[:200] + "..."
            print(f"  {out}")
    except subprocess.TimeoutExpired:
        print(f"  {YELLOW}(timed out — expected for some commands){RESET}")
    except Exception as e:
        print(f"  {RED}Error: {e}{RESET}")

def pause(seconds=1):
    time.sleep(seconds)

# ─────────────────────────────────────────────
# SCENARIO 1: Sensitive File Reconnaissance
# ─────────────────────────────────────────────
def scenario_1():
    banner("SCENARIO 1: Sensitive File Reconnaissance", RED)
    print("  An attacker scans for credential files and user info.\n")

    run_cmd("cat /etc/passwd",               "Reading /etc/passwd (user accounts)")
    pause()
    run_cmd("cat /etc/group",                "Reading /etc/group (group memberships)")
    pause()
    run_cmd("ls -la /home/",                 "Listing all home directories")
    pause()
    run_cmd("find /home -name '*.ssh' 2>/dev/null", "Searching for SSH keys")
    pause()
    run_cmd("find /etc -name '*.conf' 2>/dev/null | head -20", "Scanning config files")
    pause()
    run_cmd("ls -la /root/ 2>/dev/null",     "Attempting to list /root")
    pause()
    run_cmd("cat /proc/version",             "Reading kernel version info")
    pause()
    run_cmd("uname -a",                      "System information gathering")

    print(f"\n  {RED}▲ HIDS should detect: high open/read counts, sensitive path access{RESET}")

# ─────────────────────────────────────────────
# SCENARIO 2: Privilege Escalation Attempt
# ─────────────────────────────────────────────
def scenario_2():
    banner("SCENARIO 2: Privilege Escalation Attempt", RED)
    print("  Attacker tries to escalate privileges using available tools.\n")

    run_cmd("id",                            "Checking current user and groups")
    pause()
    run_cmd("sudo -l 2>/dev/null",           "Checking sudo permissions")
    pause()
    run_cmd("find / -perm -4000 2>/dev/null | head -15", "Finding SUID binaries")
    pause()
    run_cmd("find / -perm -2000 2>/dev/null | head -15", "Finding SGID binaries")
    pause()
    run_cmd("cat /etc/sudoers 2>/dev/null",  "Reading sudoers file")
    pause()
    run_cmd("env",                           "Dumping environment variables")
    pause()
    run_cmd("ps aux",                        "Listing all processes")
    pause()
    run_cmd("cat /proc/1/status 2>/dev/null", "Reading init process info")

    print(f"\n  {RED}▲ HIDS should detect: high exec_count, privilege_used=1, chmod activity{RESET}")

# ─────────────────────────────────────────────
# SCENARIO 3: Bulk Data Exfiltration
# ─────────────────────────────────────────────
def scenario_3():
    banner("SCENARIO 3: Bulk Data Exfiltration", RED)
    print("  Attacker bulk-copies and compresses files before exfil.\n")

    # Create dummy sensitive data first (safe simulation)
    run_cmd("mkdir -p /tmp/hids_sim_data",   "Creating simulation directory")
    run_cmd("for i in $(seq 1 20); do echo 'sensitive_data_'$i > /tmp/hids_sim_data/file_$i.txt; done",
            "Creating 20 dummy sensitive files")
    pause()

    run_cmd("cp -r /tmp/hids_sim_data /tmp/stolen_data", "Bulk copying files")
    pause()
    run_cmd("ls -la /tmp/stolen_data/",      "Listing copied files")
    pause()
    run_cmd("tar -czf /tmp/exfil.tar.gz /tmp/stolen_data/ 2>/dev/null",
            "Compressing data for exfiltration")
    pause()
    run_cmd("wc -c /tmp/exfil.tar.gz",       "Checking archive size")
    pause()

    # Cleanup sim data
    run_cmd("rm -rf /tmp/hids_sim_data /tmp/stolen_data /tmp/exfil.tar.gz",
            "Cleaning up simulation files")

    print(f"\n  {RED}▲ HIDS should detect: bulk_operation=1, very high open/read/write counts{RESET}")

# ─────────────────────────────────────────────
# SCENARIO 4: Living-off-the-Land Script Execution
# ─────────────────────────────────────────────
def scenario_4():
    banner("SCENARIO 4: Suspicious Script Execution (LotL)", RED)
    print("  Attacker uses legitimate system tools for malicious purposes.\n")

    run_cmd("python3 -c \"import os; print(os.listdir('/etc'))\"",
            "Python reading /etc via interpreter")
    pause()
    run_cmd("awk 'BEGIN{print \"recon via awk\"}' /etc/passwd",
            "Using awk to parse /etc/passwd")
    pause()
    run_cmd("perl -e 'open(F,\"/etc/passwd\"); while(<F>){print}' 2>/dev/null",
            "Using perl to read passwd")
    pause()
    run_cmd("bash -c 'for f in /proc/*/status; do cat $f 2>/dev/null | grep Name; done | head -20'",
            "Process enumeration via /proc")
    pause()
    run_cmd("find / -newer /tmp -type f 2>/dev/null | head -20",
            "Finding recently modified files")
    pause()
    run_cmd("netstat -tulpn 2>/dev/null || ss -tulpn",
            "Network port enumeration")

    print(f"\n  {RED}▲ HIDS should detect: high exec_count, many interpreter invocations{RESET}")

# ─────────────────────────────────────────────
# SCENARIO 5: Log Tampering / Cleanup
# ─────────────────────────────────────────────
def scenario_5():
    banner("SCENARIO 5: Log Tampering & Cleanup", RED)
    print("  Attacker attempts to cover tracks by manipulating logs.\n")

    run_cmd("ls -la /var/log/",              "Enumerating log files")
    pause()
    run_cmd("cat /var/log/auth.log 2>/dev/null | tail -20",
            "Reading auth log (reconnaissance)")
    pause()
    run_cmd("cat /var/log/syslog 2>/dev/null | tail -20",
            "Reading syslog")
    pause()
    # Safe simulation — only tries, won't actually truncate
    run_cmd("echo '' > /tmp/fake_log_tampering.txt && chmod 600 /tmp/fake_log_tampering.txt",
            "Simulating log file modification (safe sim)")
    pause()
    run_cmd("history -c 2>/dev/null; echo 'history cleared'",
            "Clearing bash history")
    pause()
    run_cmd("find /var/log -type f -name '*.log' 2>/dev/null | wc -l",
            "Counting log files")

    print(f"\n  {RED}▲ HIDS should detect: delete_count elevated, chmod activity, sensitive log reads{RESET}")

# ─────────────────────────────────────────────
# Main
# ─────────────────────────────────────────────
SCENARIOS = {
    "1": scenario_1,
    "2": scenario_2,
    "3": scenario_3,
    "4": scenario_4,
    "5": scenario_5,
}

if __name__ == "__main__":
    print(f"\n{CYAN}{BOLD}")
    print("  ██╗  ██╗██╗██████╗ ███████╗")
    print("  ██║  ██║██║██╔══██╗██╔════╝")
    print("  ███████║██║██║  ██║███████╗")
    print("  ██╔══██║██║██║  ██║╚════██║")
    print("  ██║  ██║██║██████╔╝███████║")
    print("  ╚═╝  ╚═╝╚═╝╚═════╝ ╚══════╝")
    print(f"  Attack Simulator v2.0{RESET}")
    print(f"\n  {YELLOW}⚠ For educational/research use only on YOUR OWN system{RESET}")
    print(f"  {YELLOW}⚠ Make sure monitor.py is running in another terminal{RESET}\n")

    if len(sys.argv) < 2:
        print("  Usage:")
        print("    python3 simulate_attacks.py 1     — Sensitive file recon")
        print("    python3 simulate_attacks.py 2     — Privilege escalation")
        print("    python3 simulate_attacks.py 3     — Bulk data exfiltration")
        print("    python3 simulate_attacks.py 4     — Suspicious script execution")
        print("    python3 simulate_attacks.py 5     — Log tampering")
        print("    python3 simulate_attacks.py all   — Run all scenarios\n")
        sys.exit(0)

    arg = sys.argv[1].lower()

    if arg == "all":
        for key, fn in SCENARIOS.items():
            fn()
            print(f"\n  {GREEN}Waiting 10 seconds before next scenario...{RESET}")
            time.sleep(10)
        print(f"\n{GREEN}{BOLD}  All scenarios complete. Check monitor.py for alerts.{RESET}\n")

    elif arg in SCENARIOS:
        SCENARIOS[arg]()
        print(f"\n{GREEN}  Scenario {arg} complete. Check monitor.py for alerts.{RESET}\n")

    else:
        print(f"{RED}  Unknown scenario: {arg}{RESET}")
        print("  Valid options: 1, 2, 3, 4, 5, all")
