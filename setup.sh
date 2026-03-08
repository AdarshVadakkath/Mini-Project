#!/bin/bash
# ─────────────────────────────────────────────────────────
# HIDS Setup Script — v6 (/proc-based, minimal auditd rules)
# Usage: sudo bash setup.sh
#
# Strategy: auditd only for sensitive file-watches + deletes/chmod.
# write/exec/read counts come from /proc sampling in log_parser.py.
# ─────────────────────────────────────────────────────────

GREEN="\033[92m"; YELLOW="\033[93m"; RED="\033[91m"
DIM="\033[2m"; RESET="\033[0m"; BOLD="\033[1m"

echo -e "\n${GREEN}${BOLD}HIDS — Setup Script v6${RESET}\n"

echo -e "${YELLOW}[1/5] Installing auditd...${RESET}"
apt-get install -y auditd audispd-plugins python3-pip 2>/dev/null
systemctl enable auditd && systemctl start auditd
echo -e "${GREEN}  ✔ auditd running${RESET}\n"

echo -e "${YELLOW}[2/5] Installing Python packages...${RESET}"
pip3 install pandas numpy scikit-learn joblib pyfiglet --break-system-packages 2>/dev/null || \
pip3 install pandas numpy scikit-learn joblib pyfiglet
echo -e "${GREEN}  ✔ Python packages installed${RESET}\n"

echo -e "${YELLOW}[3/5] Configuring audit rules...${RESET}"
auditctl -D 2>/dev/null

# ── FILE WATCHES — sensitive paths only (low noise, high signal) ──────
auditctl -w /etc/shadow       -p rwa -k hids_monitor
auditctl -w /etc/sudoers      -p rwa -k hids_monitor
auditctl -w /etc/sudoers.d    -p rwa -k hids_monitor
auditctl -w /etc/crontab      -p rwa -k hids_monitor
auditctl -w /etc/cron.d       -p rwa -k hids_monitor
auditctl -w /etc/passwd       -p rwa -k hids_monitor
auditctl -w /etc/group        -p rwa -k hids_monitor
auditctl -w /var/log/auth.log -p rwa -k hids_monitor
auditctl -w /var/log/syslog   -p rwa -k hids_monitor

# ── DELETIONS — low volume, targeted (attacker covering tracks) ───────
auditctl -a always,exit -F arch=b64 -S unlink -S unlinkat -S rmdir \
    '-F' 'auid!=-1' -k hids_monitor

# ── CHMOD — low volume, targeted ──────────────────────────────────────
auditctl -a always,exit -F arch=b64 -S chmod -S fchmod -S fchmodat \
    '-F' 'auid!=-1' -k hids_monitor

# NOTE: write, execve, read — NOT in auditd rules.
# These are now collected via /proc sampling in log_parser.py.

mkdir -p /etc/audit/rules.d
auditctl -l > /etc/audit/rules.d/hids.rules

RULE_COUNT=$(auditctl -l | grep -c hids_monitor)
echo -e "${GREEN}  ✔ ${RULE_COUNT} rules active (intentionally minimal)${RESET}"
echo -e "  Active rules:"
auditctl -l | grep hids_monitor | sed 's/^/    /'
echo ""

echo -e "${YELLOW}[4/5] Configuring passwordless ausearch...${RESET}"
CURRENT_USER=$(logname 2>/dev/null || echo $SUDO_USER)
if [ -n "$CURRENT_USER" ]; then
    echo "$CURRENT_USER ALL=(ALL) NOPASSWD: /usr/sbin/ausearch" \
        > /etc/sudoers.d/hids_ausearch
    chmod 440 /etc/sudoers.d/hids_ausearch
    echo -e "${GREEN}  ✔ Added for: $CURRENT_USER${RESET}\n"
fi

echo -e "${YELLOW}[5/5] Smoke test...${RESET}"
systemctl is-active auditd \
    && echo -e "${GREEN}  ✔ auditd running${RESET}" \
    || echo -e "${RED}  ✗ auditd not running${RESET}"

# Trigger a sensitive file read — should be captured
cat /etc/passwd > /dev/null
sleep 1
TEST=$(ausearch -k hids_monitor -ts recent 2>/dev/null | wc -l)
echo -e "  Audit lines from /etc/passwd read: ${TEST}"
[ "$TEST" -gt 0 ] \
    && echo -e "${GREEN}  ✔ File-watch logging verified${RESET}\n" \
    || echo -e "${RED}  ✗ No events captured${RESET}\n"

echo -e "${GREEN}${BOLD}Setup complete!${RESET}"
echo -e "\n${DIM}Next steps:"
echo -e "  1. python3 generate_dataset.py   (regenerate with /proc-realistic features)"
echo -e "  2. python3 train.py              (retrain model)"
echo -e "  3. python3 monitor.py            (Terminal 1 — should show SECURE at idle)"
echo -e "  4. python3 simulate_attacks.py all (Terminal 2)${RESET}\n"
