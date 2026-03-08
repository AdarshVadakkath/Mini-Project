"""
Drop this in ~/Mini-Project and run:
  sudo python3 debug_audit.py

It shows raw ausearch output and what extract_audit_features sees.
"""
import subprocess, os, time

def get_login_uid():
    import pwd
    result = subprocess.run(["who"], capture_output=True, text=True)
    for line in result.stdout.splitlines():
        parts = line.split()
        if parts:
            try: return pwd.getpwnam(parts[0]).pw_uid
            except: continue
    return 1000

TARGET_UID_STR = str(get_login_uid())
print(f"TARGET_UID_STR = {TARGET_UID_STR!r}")
print()

# Get last 60s of hids_monitor audit events
result = subprocess.run(
    ["sudo", "ausearch", "-k", "hids_monitor", "-ts", "recent"],
    capture_output=True, text=True
)
log_data = result.stdout

if not log_data.strip():
    print("NO AUDIT EVENTS FOUND.")
    print("ausearch returned nothing — auditd rules may not be firing.")
    print()
    print("Check rules with: sudo auditctl -l")
    print("Trigger a test:   cat /etc/passwd && cat /etc/sudoers")
    print("Then re-run this script.")
else:
    entries = [e for e in log_data.split("----") if e.strip()]
    print(f"Total entries: {len(entries)}")
    print()
    for i, entry in enumerate(entries[:10]):  # show first 10
        lines = [l for l in entry.strip().split("\n") if l.strip()]
        print(f"--- Entry {i+1} ---")
        for line in lines:
            if any(t in line for t in ("type=SYSCALL", "type=PATH", "type=CWD")):
                # Extract key fields
                fields = {}
                for part in line.split():
                    if "=" in part:
                        k, v = part.split("=", 1)
                        fields[k] = v.strip('"')
                if "type=SYSCALL" in line:
                    print(f"  SYSCALL: pid={fields.get('pid','?')} "
                          f"auid={fields.get('auid','?')} "
                          f"uid={fields.get('uid','?')} "
                          f"syscall={fields.get('syscall','?')} "
                          f"comm={fields.get('comm','?')}")
                    auid = fields.get('auid', '?')
                    match = "✔ MATCH" if auid == TARGET_UID_STR else f"✗ SKIP (auid={auid})"
                    print(f"           → {match}")
                elif "type=PATH" in line:
                    print(f"  PATH:    name={fields.get('name','?')}")
        print()
