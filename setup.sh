#!/bin/bash
# ─────────────────────────────────────────────────────────
# HIDS Setup Script
# Run once on your Linux VM before starting the system
# Usage: sudo bash setup.sh
# ─────────────────────────────────────────────────────────

GREEN="\033[92m"
YELLOW="\033[93m"
RED="\033[91m"
RESET="\033[0m"
BOLD="\033[1m"

echo -e "\n${GREEN}${BOLD}HIDS — Setup Script${RESET}"
echo -e "${GREEN}─────────────────────────────────────────${RESET}\n"

# 1. Install auditd
echo -e "${YELLOW}[1/4] Installing auditd...${RESET}"
apt-get install -y auditd audispd-plugins python3-pip 2>/dev/null
systemctl enable auditd
systemctl start auditd
echo -e "${GREEN}  ✔ auditd installed and running${RESET}\n"

# 2. Install Python dependencies
echo -e "${YELLOW}[2/4] Installing Python packages...${RESET}"
pip3 install pandas numpy scikit-learn joblib pyfiglet --break-system-packages 2>/dev/null || \
pip3 install pandas numpy scikit-learn joblib pyfiglet
echo -e "${GREEN}  ✔ Python packages installed${RESET}\n"

# 3. Set auditd rules — only truly sensitive files, no noisy ones
echo -e "${YELLOW}[3/4] Configuring audit rules...${RESET}"

auditctl -D 2>/dev/null

# Exclusion: never audit our own HIDS python process
auditctl -a never,exit -F exe=/usr/bin/python3.12 -k hids_monitor
auditctl -a never,exit -F exe=/usr/bin/python3    -k hids_monitor

# ONLY watch files that are NEVER touched during normal desktop use:
# /etc/shadow  — only read by su/sudo/pam, never by background daemons
# /etc/sudoers — only read during sudo attempts
# /etc/crontab — only read by cron daemon
# NOT /etc/passwd — read constantly by GNOME/desktop for user lookups
# NOT /etc/hosts  — read constantly by network daemons for DNS
auditctl -w /etc/shadow      -p rwa -k hids_monitor
auditctl -w /etc/sudoers     -p rwa -k hids_monitor
auditctl -w /etc/sudoers.d   -p rwa -k hids_monitor
auditctl -w /etc/crontab     -p rwa -k hids_monitor
auditctl -w /etc/cron.d      -p rwa -k hids_monitor

# Privilege escalation: real user running as root (not system daemons)
auditctl -a always,exit -F arch=b64 -S execve \
    -F euid=0 -F auid!=4294967295 \
    -F exe!=/usr/bin/python3.12 \
    -k hids_monitor

# File deletions — attacker covering tracks
auditctl -a always,exit -F arch=b64 -S unlink,unlinkat -k hids_monitor

# Chmod on sensitive directories
auditctl -a always,exit -F arch=b64 -S chmod,fchmodat \
    -F path=/etc -k hids_monitor

mkdir -p /etc/audit/rules.d
auditctl -l > /etc/audit/rules.d/hids.rules
echo -e "${GREEN}  ✔ Audit rules configured (shadow/sudoers/crontab only)${RESET}\n"

# 4. Sudoers rule — allows ausearch to run without password prompt
# This fixes the "Waiting for audit events" issue when monitor.py
# calls log_parser.py via subprocess (which has no sudo context)
echo -e "${YELLOW}[4/5] Configuring passwordless ausearch for current user...${RESET}"
CURRENT_USER=$(logname 2>/dev/null || echo $SUDO_USER)
if [ -n "$CURRENT_USER" ]; then
    SUDOERS_LINE="$CURRENT_USER ALL=(ALL) NOPASSWD: /usr/sbin/ausearch"
    SUDOERS_FILE="/etc/sudoers.d/hids_ausearch"
    echo "$SUDOERS_LINE" > "$SUDOERS_FILE"
    chmod 440 "$SUDOERS_FILE"
    echo -e "${GREEN}  ✔ Sudoers rule added for: $CURRENT_USER${RESET}"
    echo -e "${DIM}  File: $SUDOERS_FILE${RESET}\n"
else
    echo -e "${YELLOW}  ⚠ Could not detect user — run monitor.py with sudo manually${RESET}\n"
fi

# 5. Verify
echo -e "${YELLOW}[5/5] Verifying setup...${RESET}"
systemctl is-active auditd && echo -e "${GREEN}  ✔ auditd is running${RESET}" || echo -e "${RED}  ✗ auditd not running${RESET}"

echo -e "  Active audit rules:"
auditctl -l | grep hids_monitor | head -5

# Quick smoke test — trigger a syscall and check it gets logged
cat /etc/passwd > /dev/null
sleep 1
TEST=$(ausearch -k hids_monitor -ts recent 2>/dev/null | wc -l)
if [ "$TEST" -gt "0" ]; then
    echo -e "${GREEN}  ✔ Audit logging verified ($TEST log lines captured)${RESET}"
else
    echo -e "${YELLOW}  ⚠ No audit events yet — try running a command and check again${RESET}"
fi

echo -e "\n${GREEN}${BOLD}Setup complete!${RESET}"
echo -e "\nNext steps:"
echo -e "  1. cd machine-learning"
echo -e "  2. python3 generate_dataset.py      # generate hybrid dataset"
echo -e "  3. python3 train.py                 # train models"
echo -e "  4. python3 monitor.py               # start HIDS — Terminal 1 (no sudo needed now)"
echo -e "  5. python3 simulate_attacks.py all  # run attacks — Terminal 2\n"
