"""
debug_audit2.py — Check if file-watch rules are firing at all.
Run: sudo python3 debug_audit2.py
"""
import subprocess, os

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

print("=== 1. ACTIVE AUDITD RULES ===")
result = subprocess.run(["sudo", "auditctl", "-l"], capture_output=True, text=True)
print(result.stdout or "(none)")

print("=== 2. SEARCHING FOR /etc/passwd EVENTS ===")
result = subprocess.run(
    ["sudo", "ausearch", "-f", "/etc/passwd", "-ts", "recent"],
    capture_output=True, text=True
)
print(result.stdout[:2000] if result.stdout.strip() else "NO EVENTS FOUND for /etc/passwd")
print()

print("=== 3. SEARCHING FOR /etc/sudoers EVENTS ===")
result = subprocess.run(
    ["sudo", "ausearch", "-f", "/etc/sudoers", "-ts", "recent"],
    capture_output=True, text=True
)
print(result.stdout[:2000] if result.stdout.strip() else "NO EVENTS FOUND for /etc/sudoers")
print()

print("=== 4. ALL hids_monitor EVENTS — SYSCALL SUMMARY ===")
result = subprocess.run(
    ["sudo", "ausearch", "-k", "hids_monitor", "-ts", "recent"],
    capture_output=True, text=True
)
log = result.stdout
entries = [e for e in log.split("----") if e.strip()]
print(f"Total entries: {len(entries)}")

from collections import Counter
syscalls = Counter()
comms    = Counter()
paths    = []
for entry in entries:
    for line in entry.split("\n"):
        if "type=SYSCALL" in line:
            sc = comm = "?"
            for p in line.split():
                if p.startswith("syscall="): sc   = p.split("=")[1]
                if p.startswith("comm="):    comm = p.split("=")[1]
            syscalls[sc] += 1
            comms[comm]  += 1
        elif "type=PATH" in line and "name=" in line:
            for p in line.split():
                if p.startswith("name="):
                    paths.append(p.split("=",1)[1].strip('"'))

print("\nTop syscalls:")
for sc, n in syscalls.most_common(10):
    names = {87:"unlink",263:"unlinkat",84:"rmdir",90:"chmod",91:"fchmod",268:"fchmodat"}
    print(f"  syscall {sc} ({names.get(sc,'?'):<10}): {n}x")

print("\nTop comms (processes):")
for comm, n in comms.most_common(10):
    print(f"  {comm}: {n}x")

print("\nSample paths (first 20):")
for p in paths[:20]:
    print(f"  {p}")

# Check if any sensitive paths appear
sensitive = ["/etc/passwd","/etc/group","/etc/sudoers","/var/log/auth.log"]
print("\nSensitive path hits in full log:")
for s in sensitive:
    hits = sum(1 for p in paths if p.startswith(s))
    print(f"  {s}: {hits} hits")
