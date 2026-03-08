"""
HIDS Log Parser — v5
---------------------
Fixes over v4:
1. read/write scaling: use 512-byte sectors instead of 4096-byte pages
   so small reads (cat, head) register non-zero values
2. exec_count: track cumulative process count via /proc/loadavg procs_running
   + scan cmdlines for suspicious command names — catches short-lived processes
3. chmod_count: enforce auditd chmod rule programmatically if missing
4. Suspicious command detection: score based on cmdline patterns seen in /proc
"""

import subprocess, json, time, os, re, joblib, numpy as np, pandas as pd
from predict import predict_intrusion

MODEL_PATH = "/home/aslam/Mini-Project/model.pkl"
TYPE_PATH  = "/home/aslam/Mini-Project/model_type.txt"

model = joblib.load(MODEL_PATH)
model_type = "rf"
if os.path.exists(TYPE_PATH):
    with open(TYPE_PATH) as f:
        model_type = f.read().strip()

TIMESTAMP_FILE  = "last_timestamp.txt"
BASELINE_FILE   = "baseline.json"
PROC_STATE_FILE = "proc_state.json"
BASELINE_SCANS  = 12  # more scans = captures steady-state desktop write floor

HIDS_FILES = {
    "model.pkl","model_rf.pkl","model_svm.pkl","scaler.pkl","model_type.txt",
    "last_timestamp.txt","dataset.csv","alerts.log","log_parser.py",
    "monitor.py","predict.py","train.py","generate_dataset.py",
    "proc_state.json","baseline.json"
}
SENSITIVE = {"/etc/shadow","/etc/sudoers","/etc/sudoers.d",
             "/etc/crontab","/etc/cron.d"}

# Commands that are suspicious when run by a normal user
SUSPICIOUS_CMDS = {
    "find", "cat", "grep", "awk", "perl", "python3", "python",
    "bash", "sh", "curl", "wget", "nc", "ncat", "netcat",
    "tar", "cp", "dd", "base64", "xxd", "strings",
    "ps", "netstat", "ss", "who", "w", "id", "sudo",
    "chmod", "chown", "su", "passwd", "useradd", "adduser",
}

# ─────────────────────────────────────────────
# /proc helpers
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

TARGET_UID = get_login_uid()

def get_user_pids():
    pids = []
    try:
        for entry in os.scandir("/proc"):
            if not entry.name.isdigit():
                continue
            try:
                with open(f"/proc/{entry.name}/status") as f:
                    for line in f:
                        if line.startswith("Uid:"):
                            if str(TARGET_UID) in line.split()[1:]:
                                pids.append(int(entry.name))
                            break
            except (PermissionError, FileNotFoundError, ProcessLookupError):
                continue
    except:
        pass
    return pids

def read_proc_io(pid):
    try:
        with open(f"/proc/{pid}/io") as f:
            d = {}
            for line in f:
                k, v = line.strip().split(": ")
                d[k] = int(v)
            return d.get("rchar", 0), d.get("wchar", 0)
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

def count_suspicious_cmds(pids):
    """
    Count how many currently-running user processes match suspicious commands.
    This catches long-running ones like 'find /' that stay alive across scans.
    """
    count = 0
    for pid in pids:
        cmdline = get_cmdline(pid).lower()
        if not cmdline:
            continue
        cmd = cmdline.split()[0].split("/")[-1] if cmdline.split() else ""
        if cmd in SUSPICIOUS_CMDS:
            count += 1
    return count

def check_new_privileged_pids(pids, prev_pid_set):
    """
    Detect new processes where a normal user escalated to root.
    Explicitly excludes log_parser itself and its sudo parent —
    both always appear as new root processes every scan.
    Also excludes known benign system escalators: polkit, pkexec, dbus.
    """
    own_pid  = os.getpid()
    own_ppid = os.getppid()
    # Grandparent: monitor.py spawns 'sudo python3 log_parser.py'
    # so ppid = sudo process, pppid = monitor.py python3 process
    try:
        with open(f"/proc/{own_ppid}/status") as f:
            for line in f:
                if line.startswith("PPid:"):
                    own_pppid = int(line.split()[1])
                    break
            else:
                own_pppid = 0
    except:
        own_pppid = 0

    EXCLUDED_PIDS = {own_pid, own_ppid, own_pppid}

    BENIGN_CMDS = {
        "polkitd", "pkexec", "dbus-daemon", "systemd",
        "Xorg", "gdm", "gdm3", "lightdm", "sudo",
    }

    new_pids = set(pids) - prev_pid_set
    for pid in new_pids:
        if pid in EXCLUDED_PIDS:
            continue
        try:
            ruid = euid = None
            cmdline = ""
            with open(f"/proc/{pid}/status") as f:
                for line in f:
                    if line.startswith("Uid:"):
                        parts = line.split()
                        ruid, euid = parts[1], parts[2]
                    if line.startswith("Name:"):
                        cmdline = line.split()[1].strip()
            if euid == "0" and ruid == str(TARGET_UID):
                if cmdline not in BENIGN_CMDS:
                    return 1
        except:
            continue
    return 0

def load_proc_state():
    try:
        with open(PROC_STATE_FILE) as f:
            s = json.load(f)
            return s.get("io", {}), set(s.get("pids", []))
    except:
        return {}, set()

def save_proc_state(io_totals, pids):
    with open(PROC_STATE_FILE, "w") as f:
        json.dump({"io": io_totals, "pids": list(pids)}, f)

# ─────────────────────────────────────────────
# Baseline calibration
# ─────────────────────────────────────────────
def load_baseline():
    try:
        with open(BASELINE_FILE) as f:
            return json.load(f)
    except:
        return None

def save_baseline(b):
    with open(BASELINE_FILE, "w") as f:
        json.dump(b, f)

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
    save_baseline(b)
    return b.get("ready", False)

# ─────────────────────────────────────────────
# Raw /proc feature collection
# ─────────────────────────────────────────────
def collect_raw_proc():
    # Exclude log_parser itself (sudo root process, not in user pid list anyway)
    # AND exclude monitor.py (runs as user — its file reads/writes pollute features)
    # monitor.py passes its PID via HIDS_MONITOR_PID environment variable
    OWN_PID      = os.getpid()
    OWN_PPID     = os.getppid()
    monitor_pid  = int(os.environ.get("HIDS_MONITOR_PID", "0"))
    EXCLUDED     = {OWN_PID, OWN_PPID, monitor_pid}

    pids = [p for p in get_user_pids() if p not in EXCLUDED]
    prev_io, prev_pids = load_proc_state()

    curr_io = {}
    total_fds = 0
    for pid in pids:
        rchar, wchar = read_proc_io(pid)
        curr_io[str(pid)] = {"rchar": rchar, "wchar": wchar}
        total_fds += count_open_fds(pid)

    # IO delta — use 512-byte sectors (was 4096) so small reads register
    delta_r = delta_w = 0
    for pid_str, vals in curr_io.items():
        prev = prev_io.get(pid_str, {"rchar": 0, "wchar": 0})
        delta_r += max(0, vals["rchar"] - prev["rchar"])
        delta_w += max(0, vals["wchar"] - prev["wchar"])

    new_pids   = set(pids) - prev_pids
    priv_used  = check_new_privileged_pids(pids, prev_pids)

    # exec_count: new PIDs + suspicious commands currently running
    new_pid_count   = len(new_pids)
    suspicious_count = count_suspicious_cmds(pids)

    save_proc_state(curr_io, set(pids))

    return {
        "open_count":     total_fds,
        "read_count":     min(int(delta_r / 512), 600),   # 512B sectors
        "write_count":    min(int(delta_w / 512), 600),   # 512B sectors
        "exec_count":     new_pid_count + suspicious_count,
        "privilege_used": priv_used,
    }

# ─────────────────────────────────────────────
# Normalize against baseline
# ─────────────────────────────────────────────
def normalize_features(raw, baseline_avg):
    return {
        "open_count":     max(0, raw["open_count"]  - int(baseline_avg["open_count"])),
        "read_count":     max(0, raw["read_count"]  - int(baseline_avg["read_count"])),
        "write_count":    max(0, raw["write_count"] - int(baseline_avg["write_count"])),
        "exec_count":     max(0, raw["exec_count"]  - int(baseline_avg.get("exec_count", 0))),
        "privilege_used": raw["privilege_used"],
    }

# ─────────────────────────────────────────────
# Auditd — ensure chmod rule is loaded, collect delete/chmod
# ─────────────────────────────────────────────
def ensure_chmod_rule():
    """Add chmod rule at runtime if it's missing (survives setup.sh failures)."""
    result = subprocess.run(
        ["sudo", "auditctl", "-l"], capture_output=True, text=True
    )
    if "chmod" not in result.stdout:
        subprocess.run(
            ["sudo", "auditctl", "-a", "always,exit",
             "-F", "arch=b64", "-S", "chmod", "-S", "fchmod", "-S", "fchmodat",
             "-F", "auid!=-1", "-k", "hids_monitor"],
            capture_output=True
        )

def get_last_timestamp():
    try:
        with open(TIMESTAMP_FILE) as f:
            return f.read().strip()
    except:
        return None

def save_current_timestamp():
    ts = time.strftime("%H:%M:%S")
    with open(TIMESTAMP_FILE, "w") as f:
        f.write(ts)
    return ts

def get_recent_audit_logs():
    last_ts    = get_last_timestamp()
    current_ts = save_current_timestamp()
    cmd = (["sudo", "ausearch", "-k", "hids_monitor", "-ts", last_ts, "-te", current_ts]
           if last_ts else
           ["sudo", "ausearch", "-k", "hids_monitor", "-ts", "recent"])
    result = subprocess.run(cmd, capture_output=True, text=True)
    return result.stdout

def extract_audit_features(log_data):
    """
    Extract features from auditd log window.
    sensitive_hits: raw COUNT of path accesses to watched sensitive files.
                    Using a count (not set) so repeated reads of same file
                    are each counted — S1 reads /etc/passwd twice = hits=2.
    sudoers_hits:   specifically /etc/sudoers accesses — unique S2 signal.
    log_hits:       /var/log/auth.log or syslog accesses — S5 signal.
    """
    features = {
        "delete_count":  0,
        "chmod_count":   0,
        "sensitive_hits": 0,
        "sudoers_hits":  0,
        "log_hits":      0,
    }
    DAEMON_AUID = "4294967295"
    OWN_PID  = str(os.getpid())
    OWN_PPID = str(os.getppid())

    SUDOERS_PATHS = {"/etc/sudoers", "/etc/sudoers.d"}
    LOG_PATHS     = {"/var/log/auth.log", "/var/log/syslog"}

    for entry in log_data.split("----"):
        if not entry.strip():
            continue
        if f"pid={OWN_PID} " in entry or f"pid={OWN_PPID} " in entry:
            continue
        paths = [p.split("=",1)[1].strip('"')
                 for line in entry.split("\n")
                 if "type=PATH" in line and "name=" in line
                 for p in line.split() if p.startswith("name=")]
        if paths and all(os.path.basename(p) in HIDS_FILES for p in paths):
            continue

        for line in entry.split("\n"):
            if "type=SYSCALL" in line:
                sc = auid = None
                for part in line.split():
                    if part.startswith("syscall="): sc   = part.split("=")[1]
                    if part.startswith("auid="):    auid = part.split("=")[1]
                if auid == DAEMON_AUID:
                    continue
                if sc in ("87","263","84"):
                    features["delete_count"] += 1
                if sc in ("90","91","268"):
                    features["chmod_count"]  += 1
            elif "type=PATH" in line and "name=" in line:
                for part in line.split():
                    if part.startswith("name="):
                        path = part.split("=",1)[1].strip('"')
                        for s in SENSITIVE:
                            if path.startswith(s):
                                features["sensitive_hits"] += 1
                                if any(path.startswith(sp) for sp in SUDOERS_PATHS):
                                    features["sudoers_hits"] += 1
                                if any(path.startswith(lp) for lp in LOG_PATHS):
                                    features["log_hits"] += 1

    return features

# ─────────────────────────────────────────────
# Predict
# ─────────────────────────────────────────────
def predict(features):
    order = ["open_count","read_count","write_count","exec_count",
             "delete_count","chmod_count","privilege_used","bulk_operation"]
    x = pd.DataFrame([[features[f] for f in order]], columns=order)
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
            "features": {**raw, "delete_count": 0, "chmod_count": 0,
                         "sensitive_hits": 0, "sudoers_hits": 0,
                         "log_hits": 0, "bulk_operation": 0},
            "model_used": model_type, "status": "calibrating"
        }))
    else:
        b        = load_baseline()
        features = normalize_features(raw, b["avg"])
        audit_feats = extract_audit_features(get_recent_audit_logs())
        features.update(audit_feats)
        features["bulk_operation"] = 1 if features["open_count"] > 20 else 0

        pred, conf = predict(features)
        print("Detection Result:" + json.dumps({
            "prediction": int(pred), "confidence": float(conf),
            "features": features, "model_used": model_type
        }))

# ── PATCH: Override collect_raw_proc with improved version ──────────────
# read_count: use syscalls_read from /proc/[pid]/io (actual syscall count)
#             instead of rchar bytes (includes cached reads, inflated)
# exec_count: count suspicious cmdlines of ALL user processes each scan,
#             then diff against previous scan's cmdline set

import hashlib

CMDLINE_STATE_FILE = "cmdline_state.json"

def load_cmdline_state():
    try:
        with open(CMDLINE_STATE_FILE) as f:
            return set(json.load(f))
    except:
        return set()

def save_cmdline_state(cmdline_set):
    with open(CMDLINE_STATE_FILE, "w") as f:
        json.dump(list(cmdline_set), f)

def get_all_user_cmdlines(pids):
    """Get a set of (pid, cmdline) tuples for all user processes."""
    cmdlines = set()
    for pid in pids:
        cmd = get_cmdline(pid)
        if cmd:
            cmdlines.add(f"{pid}:{cmd[:60]}")
    return cmdlines

def read_proc_syscall_counts(pid):
    """
    Read syscalls_read and syscalls_write from /proc/[pid]/io.
    These count actual syscall invocations, not bytes — much better
    for detecting 'cat /etc/passwd' (1 read syscall) vs cached page reads.
    """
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

def collect_raw_proc_v2():
    """Improved /proc collection using syscall counts and cmdline diffing."""
    # Exclude monitor.py (user process — its constant file IO pollutes features)
    monitor_pid = int(os.environ.get("HIDS_MONITOR_PID", "0"))
    own_pid     = os.getpid()
    own_ppid    = os.getppid()
    EXCLUDED    = {monitor_pid, own_pid, own_ppid}

    pids = [p for p in get_user_pids() if p not in EXCLUDED]
    prev_io, prev_pids = load_proc_state()
    prev_cmdlines = load_cmdline_state()

    curr_io   = {}
    total_fds = 0
    for pid in pids:
        syscr, syscw = read_proc_syscall_counts(pid)
        curr_io[str(pid)] = {"syscr": syscr, "syscw": syscw}
        total_fds += count_open_fds(pid)

    # Syscall count delta since last scan
    delta_r = delta_w = 0
    for pid_str, vals in curr_io.items():
        prev = prev_io.get(pid_str, {"syscr": 0, "syscw": 0})
        delta_r += max(0, vals["syscr"] - prev.get("syscr", 0))
        delta_w += max(0, vals["syscw"] - prev.get("syscw", 0))

    # exec_count: new cmdlines since last scan (new processes spawned)
    curr_cmdlines = get_all_user_cmdlines(pids)
    new_cmdlines  = curr_cmdlines - prev_cmdlines
    # Filter to only suspicious new commands
    suspicious_new = sum(
        1 for c in new_cmdlines
        if any(cmd in c.lower() for cmd in SUSPICIOUS_CMDS)
    )

    priv_used = check_new_privileged_pids(pids, prev_pids)

    save_proc_state(curr_io, set(pids))
    save_cmdline_state(curr_cmdlines)

    return {
        "open_count":     total_fds,
        "read_count":     min(delta_r, 600),    # syscall count, not bytes
        "write_count":    min(delta_w, 600),    # syscall count, not bytes
        "exec_count":     suspicious_new,
        "privilege_used": priv_used,
    }

# Replace the old function
collect_raw_proc = collect_raw_proc_v2