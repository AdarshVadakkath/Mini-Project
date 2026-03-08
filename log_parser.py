"""
HIDS Log Parser — v6 (clean rewrite)
--------------------------------------
Feature sources:
  /proc sampling (normalized against baseline):
    open_count, read_count, write_count, exec_count, privilege_used

  auditd (direct, reliable, zero desktop noise):
    delete_count   — unlink/unlinkat/rmdir, user auid only
    chmod_count    — chmod/fchmod/fchmodat, user auid only
    sensitive_hits — count of PATH events on watched sensitive files
    sudoers_hits   — /etc/sudoers specifically (S2 signal)
    log_hits       — /var/log/auth.log or syslog (S5 signal)

  derived:
    bulk_operation — open_count > 20

Key fixes in v6:
  - auid filter uses TARGET_UID string (not just !=daemon) to avoid system noise
  - monitor PID excluded from /proc sampling via HIDS_MONITOR_PID env var
  - collect_raw_proc is a single clean function (no v1/v2 patch layers)
  - sensitive_hits is a count (not set) so repeated reads register
  - BASELINE_SCANS=12 for stable write floor
"""

import subprocess, json, time, os, joblib, pandas as pd

MODEL_PATH = "/home/aslam/Mini-Project/model.pkl"
TYPE_PATH  = "/home/aslam/Mini-Project/model_type.txt"

model = joblib.load(MODEL_PATH)
model_type = "rf"
if os.path.exists(TYPE_PATH):
    with open(TYPE_PATH) as f:
        model_type = f.read().strip()

TIMESTAMP_FILE     = "last_timestamp.txt"
BASELINE_FILE      = "baseline.json"
PROC_STATE_FILE    = "proc_state.json"
CMDLINE_STATE_FILE = "cmdline_state.json"
BASELINE_SCANS     = 12

HIDS_FILES = {
    "model.pkl","model_rf.pkl","model_svm.pkl","scaler.pkl","model_type.txt",
    "last_timestamp.txt","dataset.csv","alerts.log","log_parser.py",
    "monitor.py","predict.py","train.py","generate_dataset.py",
    "proc_state.json","baseline.json","cmdline_state.json","session_report.json"
}

SENSITIVE_PATHS = {
    "/etc/shadow", "/etc/sudoers", "/etc/sudoers.d",
    "/etc/crontab", "/etc/cron.d",
}
SUDOERS_PATHS = {"/etc/sudoers", "/etc/sudoers.d"}
LOG_PATHS     = {"/var/log/auth.log", "/var/log/syslog"}
ALL_WATCHED   = SENSITIVE_PATHS | LOG_PATHS | {"/etc/passwd", "/etc/group"}

# Executables that generate chmod noise at idle — block from chmod_count
CHMOD_EXE_BLOCK = {
    "/usr/bin/gnome-shell", "/usr/share/antigravity/antigravity",
    "/usr/bin/apt-get", "/usr/bin/apt", "/usr/libexec/dconf-service",
    "/snap/firefox/7766/usr/lib/firefox/firefox",
    # block any firefox snap variant
}

# Executables that legitimately read sensitive files — block from sensitive_hits
SENSITIVE_EXE_BLOCK = {
    "/usr/bin/sudo", "/usr/sbin/cron", "/usr/lib/polkit-1/polkitd",
    "/usr/libexec/gdm-session-worker", "/usr/lib/tracker-miner-fs-3",
    "/usr/bin/dconf", "/usr/sbin/sssd",
    # our own HIDS tools
    "/usr/bin/python3.12", "/usr/bin/python3",
    "/usr/sbin/ausearch", "/usr/bin/ausearch",
    # GNOME background indexers
    "/usr/libexec/tracker-miner-fs-3", "/usr/libexec/tracker-extract-3",
}

SUSPICIOUS_CMDS = {
    "find","cat","grep","awk","perl","python3","python","bash","sh",
    "curl","wget","nc","ncat","netcat","tar","cp","dd","base64",
    "ps","netstat","ss","id","sudo","chmod","su","passwd",
}

# ─────────────────────────────────────────────
# UID helpers
# ─────────────────────────────────────────────
def get_login_uid():
    try:
        import pwd
        result = subprocess.run(["who"], capture_output=True, text=True)
        for line in result.stdout.splitlines():
            parts = line.split()
            if parts:
                try:
                    return pwd.getpwnam(parts[0]).pw_uid
                except:
                    continue
    except:
        pass
    uid = os.environ.get("SUDO_UID") or os.environ.get("UID")
    return int(uid) if uid else 1000

TARGET_UID     = get_login_uid()
TARGET_UID_STR = str(TARGET_UID)

# ─────────────────────────────────────────────
# /proc helpers
# ─────────────────────────────────────────────
def get_user_pids(excluded=None):
    excluded = excluded or set()
    pids = []
    try:
        for entry in os.scandir("/proc"):
            if not entry.name.isdigit():
                continue
            pid = int(entry.name)
            if pid in excluded:
                continue
            try:
                with open(f"/proc/{pid}/status") as f:
                    for line in f:
                        if line.startswith("Uid:"):
                            if TARGET_UID_STR in line.split()[1:]:
                                pids.append(pid)
                            break
            except (PermissionError, FileNotFoundError, ProcessLookupError):
                continue
    except:
        pass
    return pids

def read_proc_syscalls(pid):
    """Return (syscr, syscw) — actual syscall counts, not bytes."""
    try:
        with open(f"/proc/{pid}/io") as f:
            d = {}
            for line in f:
                parts = line.strip().split(": ")
                if len(parts) == 2:
                    d[parts[0]] = int(parts[1])
            return d.get("syscr", 0), d.get("syscw", 0)
    except:
        return 0, 0

def count_open_fds(pid):
    try:
        return len(os.listdir(f"/proc/{pid}/fd"))
    except:
        return 0

def get_cmdline(pid):
    try:
        with open(f"/proc/{pid}/cmdline", "rb") as f:
            return f.read().replace(b'\x00', b' ').decode(errors='ignore').strip()
    except:
        return ""

def check_new_privileged_pids(pids, prev_pids, excluded):
    """Flag if a NEW process appeared with euid=0 and ruid=TARGET_UID."""
    BENIGN = {"polkitd","pkexec","dbus-daemon","systemd","Xorg","gdm","gdm3","sudo"}
    new_pids = set(pids) - prev_pids - excluded
    for pid in new_pids:
        try:
            name = ""
            ruid = euid = None
            with open(f"/proc/{pid}/status") as f:
                for line in f:
                    if line.startswith("Name:"): name = line.split()[1].strip()
                    if line.startswith("Uid:"):
                        parts = line.split()
                        ruid, euid = parts[1], parts[2]
            if euid == "0" and ruid == TARGET_UID_STR and name not in BENIGN:
                return 1
        except:
            continue
    return 0

def load_state(path, default):
    try:
        with open(path) as f:
            return json.load(f)
    except:
        return default

def save_state(path, data):
    with open(path, "w") as f:
        json.dump(data, f)

# ─────────────────────────────────────────────
# /proc feature collection
# ─────────────────────────────────────────────
def collect_raw_proc():
    own_pid     = os.getpid()
    own_ppid    = os.getppid()
    monitor_pid = int(os.environ.get("HIDS_MONITOR_PID", "0"))
    excluded    = {own_pid, own_ppid, monitor_pid}

    pids     = get_user_pids(excluded)
    pid_set  = set(pids)
    prev_io  = load_state(PROC_STATE_FILE, {}).get("io", {})
    prev_pid_set = set(load_state(PROC_STATE_FILE, {}).get("pids", []))

    curr_io   = {}
    total_fds = 0
    for pid in pids:
        syscr, syscw = read_proc_syscalls(pid)
        curr_io[str(pid)] = {"syscr": syscr, "syscw": syscw}
        total_fds += count_open_fds(pid)

    delta_r = delta_w = 0
    for pid_str, vals in curr_io.items():
        prev = prev_io.get(pid_str, {"syscr": 0, "syscw": 0})
        delta_r += max(0, vals["syscr"] - prev.get("syscr", 0))
        delta_w += max(0, vals["syscw"] - prev.get("syscw", 0))

    # exec: new suspicious cmdlines since last scan
    curr_cmdlines = set()
    for pid in pids:
        cmd = get_cmdline(pid)
        if cmd:
            curr_cmdlines.add(f"{pid}:{cmd[:60]}")
    prev_cmdlines = set(load_state(CMDLINE_STATE_FILE, []))
    new_cmds = curr_cmdlines - prev_cmdlines
    exec_count = sum(
        1 for c in new_cmds
        if any(s in c.lower() for s in SUSPICIOUS_CMDS)
    )

    priv_used = check_new_privileged_pids(pids, prev_pid_set, excluded)

    save_state(PROC_STATE_FILE, {"io": curr_io, "pids": list(pid_set)})
    save_state(CMDLINE_STATE_FILE, list(curr_cmdlines))

    return {
        "open_count":     total_fds,
        "read_count":     min(delta_r, 600),
        "write_count":    min(delta_w, 600),
        "exec_count":     exec_count,
        "privilege_used": priv_used,
    }

# ─────────────────────────────────────────────
# Baseline
# ─────────────────────────────────────────────
def load_baseline():
    return load_state(BASELINE_FILE, None)

def is_baseline_ready():
    b = load_baseline()
    return b is not None and b.get("ready", False)

def update_baseline(raw):
    b = load_baseline() or {"scans": [], "ready": False}
    b["scans"].append(raw)
    if len(b["scans"]) >= BASELINE_SCANS:
        keys = ["open_count", "read_count", "write_count", "exec_count"]
        b["avg"] = {k: sum(s[k] for s in b["scans"]) / len(b["scans"]) for k in keys}
        b["ready"] = True
    save_state(BASELINE_FILE, b)
    return b.get("ready", False)

def normalize(raw, avg):
    return {
        "open_count":     max(0, raw["open_count"]  - int(avg["open_count"])),
        "read_count":     max(0, raw["read_count"]  - int(avg["read_count"])),
        "write_count":    max(0, raw["write_count"] - int(avg["write_count"])),
        "exec_count":     max(0, raw["exec_count"]  - int(avg.get("exec_count", 0))),
        "privilege_used": raw["privilege_used"],
    }

# ─────────────────────────────────────────────
# Auditd
# ─────────────────────────────────────────────
def ensure_chmod_rule():
    result = subprocess.run(["sudo","auditctl","-l"], capture_output=True, text=True)
    if "chmod" not in result.stdout:
        subprocess.run([
            "sudo","auditctl","-a","always,exit","-F","arch=b64",
            "-S","chmod","-S","fchmod","-S","fchmodat",
            "-F", f"auid={TARGET_UID_STR}", "-k","hids_monitor"
        ], capture_output=True)

def get_recent_audit_logs():
    try:
        with open(TIMESTAMP_FILE) as f:
            last_ts = f.read().strip()
    except:
        last_ts = None
    current_ts = time.strftime("%H:%M:%S")
    with open(TIMESTAMP_FILE, "w") as f:
        f.write(current_ts)
    cmd = (["sudo","ausearch","-k","hids_monitor","-ts",last_ts,"-te",current_ts]
           if last_ts else
           ["sudo","ausearch","-k","hids_monitor","-ts","recent"])
    result = subprocess.run(cmd, capture_output=True, text=True)
    return result.stdout

def extract_audit_features(log_data):
    feats = {
        "delete_count":   0,
        "chmod_count":    0,
        "sensitive_hits": 0,
        "sudoers_hits":   0,
        "log_hits":       0,
    }
    OWN_PID  = str(os.getpid())
    OWN_PPID = str(os.getppid())

    for entry in log_data.split("----"):
        if not entry.strip():
            continue
        # Skip HIDS own process events
        if f"pid={OWN_PID} " in entry or f"pid={OWN_PPID} " in entry:
            continue
        # Skip entries that only touch HIDS internal files
        entry_paths = [
            p.split("=",1)[1].strip('"')
            for line in entry.split("\n")
            if "type=PATH" in line and "name=" in line
            for p in line.split() if p.startswith("name=")
        ]
        if entry_paths and all(os.path.basename(p) in HIDS_FILES for p in entry_paths):
            continue

        auid_in_entry = None
        sc_in_entry   = None
        exe_in_entry  = None

        for line in entry.split("\n"):
            if "type=SYSCALL" in line:
                for part in line.split():
                    if part.startswith("syscall="): sc_in_entry   = part.split("=")[1]
                    if part.startswith("auid="):    auid_in_entry = part.split("=")[1]
                    if part.startswith("exe="):     exe_in_entry  = part.split("=",1)[1].strip('"')

                # Only count events from the actual login user
                if auid_in_entry != TARGET_UID_STR:
                    continue

                if sc_in_entry in ("87","263","84"):   # unlink, unlinkat, rmdir
                    feats["delete_count"] += 1

                if sc_in_entry in ("90","91","268"):   # chmod, fchmod, fchmodat
                    # Block known desktop/system noise sources
                    if exe_in_entry and exe_in_entry in CHMOD_EXE_BLOCK:
                        pass  # skip
                    elif exe_in_entry and "firefox" in exe_in_entry:
                        pass  # skip all firefox variants
                    else:
                        feats["chmod_count"] += 1

            elif "type=PATH" in line and "name=" in line:
                # For sensitive_hits: skip if exe is in the block list
                if exe_in_entry and (
                    exe_in_entry in SENSITIVE_EXE_BLOCK
                    or "tracker" in exe_in_entry
                    or "python3" in exe_in_entry
                    or "ausearch" in exe_in_entry
                ):
                    continue

                for part in line.split():
                    if part.startswith("name="):
                        path = part.split("=",1)[1].strip('"')
                        # Check all watched path prefixes
                        for watched in ALL_WATCHED:
                            if path.startswith(watched):
                                feats["sensitive_hits"] += 1
                                if any(path.startswith(s) for s in SUDOERS_PATHS):
                                    feats["sudoers_hits"] += 1
                                if any(path.startswith(l) for l in LOG_PATHS):
                                    feats["log_hits"] += 1
                                break   # count each path once per entry
    return feats

# ─────────────────────────────────────────────
# ML prediction (uses only the 8 trained features)
# ─────────────────────────────────────────────
def predict(features):
    order = ["open_count","read_count","write_count","exec_count",
             "delete_count","chmod_count","privilege_used","bulk_operation"]
    x = pd.DataFrame([[features.get(f, 0) for f in order]], columns=order)
    pred  = model.predict(x)[0]
    proba = model.predict_proba(x)[0]
    conf  = proba[1] if pred == 1 else proba[0]
    return int(pred), float(conf)

# ─────────────────────────────────────────────
# Main
# ─────────────────────────────────────────────
if __name__ == "__main__":
    ensure_chmod_rule()
    raw = collect_raw_proc()

    if not is_baseline_ready():
        update_baseline(raw)
        print("Detection Result:" + json.dumps({
            "prediction": 0, "confidence": 0.0,
            "features": {**raw, "delete_count":0, "chmod_count":0,
                         "sensitive_hits":0, "sudoers_hits":0,
                         "log_hits":0, "bulk_operation":0},
            "model_used": model_type, "status": "calibrating"
        }))
    else:
        b       = load_baseline()
        features = normalize(raw, b["avg"])
        audit   = extract_audit_features(get_recent_audit_logs())
        features.update(audit)
        features["bulk_operation"] = 1 if features["open_count"] > 20 else 0

        pred, conf = predict(features)
        print("Detection Result:" + json.dumps({
            "prediction": int(pred),
            "confidence": float(conf),
            "features":   features,
            "model_used": model_type
        }))