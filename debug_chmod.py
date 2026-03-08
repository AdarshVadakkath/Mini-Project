"""Run: sudo python3 debug_chmod.py"""
import subprocess

result = subprocess.run(
    ["sudo", "ausearch", "-k", "hids_monitor", "-ts", "recent"],
    capture_output=True, text=True
)

print("=== chmod events (syscall 90/91/268) ===")
for entry in result.stdout.split("----"):
    if not entry.strip(): continue
    has_chmod = False
    exe = comm = auid = path = "?"
    for line in entry.split("\n"):
        if "type=SYSCALL" in line:
            for p in line.split():
                if p.startswith("syscall=") and p.split("=")[1] in ("90","91","268"):
                    has_chmod = True
                if p.startswith("exe="): exe  = p.split("=",1)[1].strip('"')
                if p.startswith("comm="): comm = p.split("=",1)[1].strip('"')
                if p.startswith("auid="): auid = p.split("=")[1]
        elif "type=PATH" in line and "name=" in line:
            for p in line.split():
                if p.startswith("name="): path = p.split("=",1)[1].strip('"')
    if has_chmod:
        print(f"  auid={auid} exe={exe} comm={comm} path={path}")

print()
print("=== syscall=257 openat on watched paths ===")
WATCHED = {"/etc/passwd","/etc/group","/etc/sudoers","/etc/shadow",
           "/var/log/auth.log","/var/log/syslog","/etc/crontab"}
for entry in result.stdout.split("----"):
    if not entry.strip(): continue
    exe = comm = auid = "?"
    paths = []
    sc = None
    for line in entry.split("\n"):
        if "type=SYSCALL" in line:
            for p in line.split():
                if p.startswith("syscall="): sc   = p.split("=")[1]
                if p.startswith("exe="):     exe  = p.split("=",1)[1].strip('"')
                if p.startswith("comm="):    comm = p.split("=",1)[1].strip('"')
                if p.startswith("auid="):    auid = p.split("=")[1]
        elif "type=PATH" in line and "name=" in line:
            for p in line.split():
                if p.startswith("name="): paths.append(p.split("=",1)[1].strip('"'))
    if sc == "257" and auid == "1000":
        for path in paths:
            if any(path.startswith(w) for w in WATCHED):
                print(f"  exe={exe} comm={comm} path={path}")
