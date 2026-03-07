"""
HIDS Log Parser
---------------
Reads auditd logs via ausearch, extracts behavioral features
from syscall traces, and feeds them to predict.py.

Fixes over v1:
- Added read syscall (syscall 0) — was missing, causing feature mismatch
- Added socket/connect for network awareness
- Added mmap for memory-mapped file reads (common in recon)
- Applies StandardScaler if model is SVM
- Cleaner feature extraction with better bulk_operation logic
"""

import subprocess
import json
import time
import os
import joblib
import numpy as np
from predict import predict_intrusion

# ─────────────────────────────────────────────
# Syscall number → feature mapping (x86_64 Linux)
# ─────────────────────────────────────────────
SYSCALL_MAP = {
    "2":   "open_count",    # open
    "257": "open_count",    # openat
    "0":   "read_count",    # read       ← WAS MISSING IN V1
    "17":  "read_count",    # pread64
    "9":   "read_count",    # mmap (memory-mapped reads)
    "1":   "write_count",   # write
    "18":  "write_count",   # pwrite64
    "87":  "delete_count",  # unlink
    "263": "delete_count",  # unlinkat
    "90":  "chmod_count",   # chmod
    "268": "chmod_count",   # fchmodat
    "59":  "exec_count",    # execve
    "322": "exec_count",    # execveat
    "41":  "network_count", # socket
    "42":  "network_count", # connect
}

LAST_TIMESTAMP_FILE = "last_timestamp.txt"

def get_last_timestamp():
    try:
        with open(LAST_TIMESTAMP_FILE, "r") as f:
            return f.read().strip()
    except FileNotFoundError:
        return None

def save_current_timestamp():
    current_time = time.strftime("%H:%M:%S")
    with open(LAST_TIMESTAMP_FILE, "w") as f:
        f.write(current_time)
    return current_time

def get_recent_audit_logs():
    last_ts = get_last_timestamp()
    current_ts = save_current_timestamp()

    if last_ts:
        cmd = ["sudo", "ausearch", "-k", "hids_monitor",
               "-ts", last_ts, "-te", current_ts]
    else:
        cmd = ["sudo", "ausearch", "-k", "hids_monitor", "-ts", "recent"]

    result = subprocess.run(cmd, capture_output=True, text=True)
    return result.stdout

def extract_features(log_data):
    features = {
        "open_count":       0,
        "read_count":       0,
        "write_count":      0,
        "exec_count":       0,
        "delete_count":     0,
        "chmod_count":      0,
        "privilege_used":   0,
        "bulk_operation":   0,
        "network_count":    0,
        "_unique_paths":    set(),
        "_sensitive_paths": set(),
    }

    # Only these paths are genuinely suspicious — never touched by normal desktop
    SENSITIVE  = {"/etc/shadow", "/etc/sudoers", "/etc/sudoers.d",
                  "/etc/crontab", "/etc/cron.d"}

    # System paths that are legitimately noisy — ignore completely
    IGNORE_PATHS = {"/run/systemd", "/run/user", "/var/run/nscd",
                    "/proc", "/sys", "/dev"}

    HIDS_FILES = {"model.pkl", "model_rf.pkl", "model_svm.pkl", "scaler.pkl",
                  "model_type.txt", "last_timestamp.txt", "dataset.csv",
                  "alerts.log", "log_parser.py", "monitor.py",
                  "predict.py", "train.py", "generate_dataset.py"}
    DAEMON_AUID = "4294967295"

    # Use our own PID to skip self-generated events
    OWN_PID  = str(os.getpid())
    OWN_PPID = str(os.getppid())

    # Audit log blocks are separated by "----"
    entries = log_data.split("----")

    for entry in entries:
        if not entry.strip():
            continue

        # Skip events from our own HIDS process
        if f"pid={OWN_PID} " in entry or f"pid={OWN_PPID} " in entry:
            continue

        # Skip if every path in this entry is an HIDS internal file
        paths_in_entry = []
        for line in entry.split("\n"):
            if "type=PATH" in line and "name=" in line:
                for part in line.split():
                    if part.startswith("name="):
                        p = part.split("=", 1)[1].strip('"')
                        paths_in_entry.append(os.path.basename(p))
        if paths_in_entry and all(p in HIDS_FILES for p in paths_in_entry):
            continue

        # Process each line in the entry
        for line in entry.split("\n"):

            # SYSCALL line
            if "type=SYSCALL" in line:
                parts       = line.split()
                syscall_num = None
                uid_val     = None
                auid_val    = None
                euid_val    = None

                for part in parts:
                    if part.startswith("syscall="):
                        syscall_num = part.split("=")[1]
                    elif part.startswith("uid="):
                        uid_val = part.split("=")[1]
                    elif part.startswith("auid="):
                        auid_val = part.split("=")[1]
                    elif part.startswith("euid="):
                        euid_val = part.split("=")[1]

                if syscall_num:
                    feat = SYSCALL_MAP.get(syscall_num)
                    if feat:
                        features[feat] += 1

                # Privilege abuse: real user running as root
                if (euid_val == "0"
                        and uid_val not in (None, "0")
                        and auid_val not in (None, DAEMON_AUID)):
                    features["privilege_used"] = 1

            # PATH line
            elif "type=PATH" in line and "name=" in line:
                for part in line.split():
                    if part.startswith("name="):
                        path = part.split("=", 1)[1].strip('"')
                        # Skip system noise paths
                        if any(path.startswith(ig) for ig in IGNORE_PATHS):
                            continue
                        features["_unique_paths"].add(path)
                        for s in SENSITIVE:
                            if path.startswith(s):
                                features["_sensitive_paths"].add(path)

    # Bulk operation flag
    unique_path_count = len(features["_unique_paths"])
    sensitive_count   = len(features["_sensitive_paths"])

    if unique_path_count > 5 or sensitive_count >= 2:
        features["bulk_operation"] = 1

    # Boost counts for truly sensitive file accesses (shadow/sudoers only)
    # These files have near-zero legitimate access so any hit is significant
    features["open_count"] += sensitive_count * 8
    features["read_count"] += sensitive_count * 4

    EXCLUDE = {"network_count", "_unique_paths", "_sensitive_paths"}
    return {k: v for k, v in features.items()
            if k not in EXCLUDE and not k.startswith("_")}


if __name__ == "__main__":
    logs = get_recent_audit_logs()
    features = extract_features(logs)
    result, confidence = predict_intrusion(features)

    response = {
        "prediction": int(result),
        "confidence": float(confidence) if confidence else 0.0,
        "features": features
    }

    print("Detection Result:" + json.dumps(response))
